//! An `OpenID` Connect provider for the tests (OAC-12): its discovery document, its key set,
//! its token endpoint and its userinfo endpoint.
//!
//! The ML-DSA tokens have real signatures from the signer of the workspace. pqauth has no
//! classical signing code (POL-5). Thus the RS256 tokens use the fake foreign verifier of the
//! testkit.

use std::sync::Arc;

use http::Response;
use pqauth_codec::base64url;
use pqauth_core::ports::{ForeignAlg, ForeignKey};
use pqauth_crypto::sig::{self, SigContext, SigningKey};
use pqauth_http::Buffered;
use pqauth_oauth_client::id_token::IdTokenAlg;
use pqauth_oauth_client::{OAuthClientConfig, ProviderConfig, ProviderDefinition};
use pqauth_testkit::{FakeEntropy, FakeForeignVerifier};
use serde_json::{Value, json};

use super::{Browser, Sent, World, secret};

pub const ISSUER: &str = "https://oidc.example";
pub const DOCUMENT: &str = "https://oidc.example/.well-known/openid-configuration";
pub const AUTHORIZE: &str = "https://oidc.example/oauth/authorize";
pub const TOKEN: &str = "https://oidc.example/oauth/token";
pub const JWKS: &str = "https://oidc.example/jwks";
pub const USERINFO: &str = "https://oidc.example/userinfo";
pub const CLIENT_ID: &str = "oidc-client";
pub const SUBJECT: &str = "oidc-subject-1";
pub const EMAIL: &str = "ada@example.com";
pub const ACCESS: &str = "oidc-access-token";
pub const REFRESH: &str = "oidc-refresh-token";

/// The discovery document of the provider.
pub fn document() -> Value {
    json!({
        "issuer": ISSUER,
        "authorization_endpoint": AUTHORIZE,
        "token_endpoint": TOKEN,
        "jwks_uri": JWKS,
        "userinfo_endpoint": USERINFO,
    })
}

/// The provider `oidc` with the algorithms `algorithms`.
pub fn provider(algorithms: &[IdTokenAlg]) -> ProviderConfig {
    let mut definition = ProviderDefinition::oidc("oidc", "Example OIDC", ISSUER);
    definition.oidc.as_mut().unwrap().algorithms = algorithms.to_vec().into();
    ProviderConfig::new(definition, CLIENT_ID, secret("oidc-secret"))
}

/// Adds the provider `oidc` for ML-DSA-65 and RS256, and the fake classical verifier.
pub fn add(config: &mut OAuthClientConfig) {
    config
        .providers
        .push(provider(&[IdTokenAlg::MlDsa65, IdTokenAlg::Rs256]));
    config.classical_verifier = Some(Arc::new(FakeForeignVerifier::new()));
}

/// The provider answers with its document and its key set.
pub fn serve(world: &World) {
    world.idp.always(DOCUMENT, &document());
    world
        .idp
        .always(JWKS, &json!({ "keys": [ml_jwk(), rsa_jwk()] }));
}

/// The ML-DSA-65 key of the provider.
pub fn ml_key() -> SigningKey {
    sig::generate(&FakeEntropy::with_seed(65)).unwrap()
}

pub fn ml_jwk() -> Value {
    json!({
        "kty": "AKP",
        "alg": "ML-DSA-65",
        "kid": "m1",
        "use": "sig",
        "pub": base64url::encode(ml_key().verifying_key().as_bytes()),
    })
}

// The RSA key of the fake verifier. The fake does not examine the modulus.
const RSA_N: [u8; 256] = [0xc5; 256];
const RSA_E: [u8; 3] = [0x01, 0x00, 0x01];

pub fn rsa_jwk() -> Value {
    json!({
        "kty": "RSA",
        "kid": "r1",
        "use": "sig",
        "n": base64url::encode(&RSA_N),
        "e": base64url::encode(&RSA_E),
    })
}

/// Gives the time of the fake clock in seconds.
pub fn seconds(world: &World) -> u64 {
    u64::try_from(world.now().unix_micros() / 1_000_000).unwrap()
}

/// The claims of a correct ID token for the flow with the nonce `nonce`.
pub fn claims(world: &World, nonce: &str) -> Value {
    let now = seconds(world);
    json!({
        "iss": ISSUER,
        "aud": CLIENT_ID,
        "sub": SUBJECT,
        "nonce": nonce,
        "iat": now,
        "exp": now + 3600,
        "email": EMAIL,
        "email_verified": true,
        "name": "Ada",
    })
}

fn encode(value: &Value) -> String {
    base64url::encode(value.to_string().as_bytes())
}

/// Signs `claims` with the ML-DSA-65 key of the provider.
pub fn ml_token(claims: &Value) -> String {
    let header = json!({ "alg": "ML-DSA-65", "kid": "m1", "typ": "JWT" });
    let input = format!("{}.{}", encode(&header), encode(claims));
    let signature = sig::sign(
        &ml_key(),
        SigContext::Jws,
        input.as_bytes(),
        &FakeEntropy::with_seed(1),
    )
    .unwrap();
    format!("{input}.{}", base64url::encode(signature.as_bytes()))
}

/// Signs `claims` with the fake RS256 signature of the RSA key of the provider.
pub fn rs_token(claims: &Value) -> String {
    let header = json!({ "alg": "RS256", "kid": "r1", "typ": "JWT" });
    let input = format!("{}.{}", encode(&header), encode(claims));
    let key = ForeignKey::Rsa {
        n: &RSA_N,
        e: &RSA_E,
    };
    let signature = FakeForeignVerifier::signature(ForeignAlg::Rs256, &key, input.as_bytes());
    format!("{input}.{}", base64url::encode(&signature))
}

/// The token endpoint answers with the ID token `id_token`.
pub fn answer(world: &World, id_token: Option<&str>) {
    let mut body = json!({
        "access_token": ACCESS,
        "token_type": "Bearer",
        "refresh_token": REFRESH,
        "expires_in": 3600,
    });
    if let Some(token) = id_token {
        body["id_token"] = json!(token);
    }
    world.idp.always(TOKEN, &body);
}

/// Comes back from the provider with the code, the state of `sent` and the query `extra`.
pub fn come_back(
    world: &World,
    browser: &mut Browser,
    sent: &Sent,
    extra: &str,
) -> Response<Buffered> {
    let state = sent.get("state");
    let path = format!("/v1/oauth/callback/oidc?code=the-code&state={state}{extra}");
    browser.navigate(world, &path)
}

/// Starts a flow at `path`, gives the ID token of `token` for the nonce of the flow, and
/// comes back with the query `extra`.
pub fn round_trip_at(
    world: &World,
    browser: &mut Browser,
    path: &str,
    token: impl FnOnce(&str) -> Option<String>,
    extra: &str,
) -> Response<Buffered> {
    let sent = browser.start_path(world, path);
    answer(world, token(sent.get("nonce")).as_deref());
    come_back(world, browser, &sent, extra)
}

/// Does a sign-in with the ID token of `token` for the nonce of the flow.
pub fn round_trip(
    world: &World,
    browser: &mut Browser,
    token: impl FnOnce(&str) -> Option<String>,
) -> Response<Buffered> {
    round_trip_at(world, browser, "/v1/sign-in/oauth/oidc", token, "")
}

/// Does a sign-in with an ML-DSA-65 ID token with the claims of [`claims`] after `change`.
pub fn sign_in_with(
    world: &World,
    browser: &mut Browser,
    change: impl FnOnce(&mut Value),
) -> Response<Buffered> {
    round_trip(world, browser, |nonce| {
        let mut value = claims(world, nonce);
        change(&mut value);
        Some(ml_token(&value))
    })
}
