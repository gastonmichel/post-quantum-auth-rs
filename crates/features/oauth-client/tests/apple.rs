//! Sign in with Apple (OAC-15).
//!
//! The discovery document and the key set have the form of the real ones of 2026-12-28. The
//! test writes them itself, and it sends no request to Apple. The RS256 tokens use the fake
//! foreign verifier of the testkit, because pqauth has no classical signing code (POL-5). The
//! client secret is a test JWT that this file makes. Its signature is not a real signature.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod world;

use std::sync::Arc;

use http::Response;
use pqauth_codec::base64url;
use pqauth_codec::cookie::SameSite;
use pqauth_codec::form::Form;
use pqauth_core::ports::{ForeignAlg, ForeignKey};
use pqauth_http::Buffered;
use pqauth_oauth_client::{APPLE, OAuthClientConfig, ProviderConfig};
use pqauth_testkit::FakeForeignVerifier;
use pqauth_types::Secret;
use serde_json::{Value, json};
use world::{Browser, Sent, WELCOME, World, error_page, location, oops, provider};

const ISSUER: &str = "https://appleid.apple.com";
const DOCUMENT: &str = "https://appleid.apple.com/.well-known/openid-configuration";
const AUTHORIZE: &str = "https://appleid.apple.com/auth/authorize";
const TOKEN: &str = "https://appleid.apple.com/auth/token";
const KEYS: &str = "https://appleid.apple.com/auth/keys";
const CALLBACK: &str = "/v1/oauth/callback/apple";
const FLOW_POST: &str = "__Host-pqauth.oauth-post";
/// The Services ID of the test application.
const SERVICES_ID: &str = "com.example.web";
const SUBJECT: &str = "001234.0123456789abcdef0123456789abcdef.1234";
const EMAIL: &str = "ada@privaterelay.appleid.com";
const KID: &str = "Sf2lFqwkpX";

// The RSA key of the fake verifier. The fake does not examine the modulus.
const RSA_N: [u8; 256] = [0xb3; 256];
const RSA_E: [u8; 3] = [0x01, 0x00, 0x01];

fn encode(value: &Value) -> String {
    base64url::encode(value.to_string().as_bytes())
}

/// Makes a test client secret with the header `header` and the claims `claims`. The signature
/// is 64 bytes of test data, not a signature of a real key.
fn test_jwt(header: &Value, claims: &Value) -> String {
    let signature = base64url::encode(&[0x5a; 64]);
    format!("{}.{}.{signature}", encode(header), encode(claims))
}

/// The claims of the test client secret that ends at `exp`.
fn secret_claims(exp: u64) -> Value {
    json!({
        "iss": "TEAMID1234",
        "iat": exp - 86_400 * 150,
        "exp": exp,
        "aud": ISSUER,
        "sub": SERVICES_ID,
    })
}

/// A test client secret that ends in the year 2100.
fn client_secret() -> String {
    let header = json!({ "alg": "ES256", "kid": "TESTKEY123" });
    test_jwt(&header, &secret_claims(4_102_444_800))
}

/// The discovery document of Apple.
fn document() -> Value {
    json!({
        "issuer": ISSUER,
        "authorization_endpoint": AUTHORIZE,
        "token_endpoint": TOKEN,
        "revocation_endpoint": "https://appleid.apple.com/auth/revoke",
        "jwks_uri": KEYS,
        "response_types_supported": ["code"],
        "response_modes_supported": ["query", "fragment", "form_post"],
        "subject_types_supported": ["pairwise"],
        "id_token_signing_alg_values_supported": ["RS256"],
        "scopes_supported": ["openid", "email", "name"],
        "token_endpoint_auth_methods_supported": ["client_secret_post"],
        "claims_supported": [
            "aud", "email", "email_verified", "exp", "iat", "is_private_email", "iss",
            "nonce", "nonce_supported", "real_user_status", "sub", "transfer_sub"
        ]
    })
}

fn keys() -> Value {
    json!({ "keys": [{
        "kty": "RSA",
        "kid": KID,
        "use": "sig",
        "alg": "RS256",
        "n": base64url::encode(&RSA_N),
        "e": base64url::encode(&RSA_E),
    }]})
}

/// Signs `claims` with the fake RS256 signature of the key of Apple.
fn rs_token(claims: &Value) -> String {
    let header = json!({ "kid": KID, "alg": "RS256" });
    let input = format!("{}.{}", encode(&header), encode(claims));
    let key = ForeignKey::Rsa {
        n: &RSA_N,
        e: &RSA_E,
    };
    let signature = FakeForeignVerifier::signature(ForeignAlg::Rs256, &key, input.as_bytes());
    format!("{input}.{}", base64url::encode(&signature))
}

fn seconds(world: &World) -> u64 {
    u64::try_from(world.now().unix_micros() / 1_000_000).unwrap()
}

/// The claims of an ID token of Apple. Apple gives no `auth_time`.
fn claims(world: &World, nonce: &str) -> Value {
    let now = seconds(world);
    json!({
        "iss": ISSUER,
        "aud": SERVICES_ID,
        "exp": now + 600,
        "iat": now,
        "sub": SUBJECT,
        "nonce": nonce,
        "c_hash": "x3dS1sGfJmCvS8rVIDx7tA",
        "email": EMAIL,
        "email_verified": true,
        "is_private_email": true,
        "nonce_supported": true,
        "real_user_status": 2,
    })
}

/// The configuration of Apple with the test client secret.
fn apple() -> ProviderConfig {
    ProviderConfig::new(APPLE, SERVICES_ID, Secret::new(client_secret()))
}

/// A world with Apple and the fake classical verifier, after `configure`.
fn apple_world(configure: impl FnOnce(&mut OAuthClientConfig)) -> World {
    let world = World::configured(|config| {
        config.providers.push(apple());
        config.classical_verifier = Some(Arc::new(FakeForeignVerifier::new()));
        configure(config);
    });
    world.idp.always(DOCUMENT, &document());
    world.idp.always(KEYS, &keys());
    world
}

/// The token endpoint answers with the ID token `id_token`.
fn answer(world: &World, id_token: &str) {
    let body = json!({
        "access_token": "apple-access",
        "token_type": "Bearer",
        "expires_in": 3600,
        "refresh_token": "apple-refresh",
        "id_token": id_token,
    });
    world.idp.always(TOKEN, &body);
}

/// Starts a flow at `path`, and gives the ID token of `change` to the token endpoint.
fn start_at(
    world: &World,
    browser: &mut Browser,
    path: &str,
    change: impl FnOnce(&mut Value),
) -> Sent {
    let sent = browser.start_path(world, path);
    let mut value = claims(world, sent.get("nonce"));
    change(&mut value);
    answer(world, &rs_token(&value));
    sent
}

/// Sends the form of Apple for the flow `sent`, with the fields `extra`.
fn post(world: &World, browser: &mut Browser, sent: &Sent, extra: &str) -> Response<Buffered> {
    let form = format!("code=the-code&state={}{extra}", sent.get("state"));
    browser.post_form(world, CALLBACK, ISSUER, &form)
}

/// Does a sign-in with Apple, with the ID token of `change` and the form fields `extra`.
fn sign_in(
    world: &World,
    browser: &mut Browser,
    extra: &str,
    change: impl FnOnce(&mut Value),
) -> Response<Buffered> {
    let sent = start_at(world, browser, "/v1/sign-in/oauth/apple", change);
    post(world, browser, &sent, extra)
}

#[test]
fn oac_15_apple_is_a_constant_with_the_values_of_the_record() {
    use pqauth_oauth_client::id_token::IdTokenAlg;
    use pqauth_oauth_client::{ClientAuthentication, ResponseMode};
    let oidc = APPLE.oidc.as_ref().unwrap();
    assert_eq!(APPLE.id, "apple");
    assert_eq!(APPLE.name, "Apple");
    assert_eq!(oidc.issuer, ISSUER);
    assert!(oidc.additional_origins.is_empty());
    assert_eq!(oidc.algorithms.as_ref(), [IdTokenAlg::Rs256]);
    assert_eq!(APPLE.default_scopes, ["openid", "email", "name"]);
    assert_eq!(APPLE.response_mode, ResponseMode::FormPost);
    assert_eq!(
        APPLE.client_authentication,
        ClientAuthentication::SecretPost
    );
    assert_eq!(APPLE.login_hint_parameter, None);
}

#[test]
fn oac_15_a_sign_in_with_apple_uses_the_form_and_the_cookie_of_form_post() {
    let world = apple_world(|_| {});
    let mut browser = Browser::default();
    let sent = start_at(&world, &mut browser, "/v1/sign-in/oauth/apple", |_| {});
    assert_eq!(sent.endpoint, AUTHORIZE);
    assert_eq!(sent.get("response_type"), "code");
    assert_eq!(sent.get("response_mode"), "form_post");
    assert_eq!(sent.get("scope"), "openid email name");
    assert_eq!(sent.get("client_id"), SERVICES_ID);
    assert!(sent.has("nonce") && sent.has("code_challenge"));
    assert_eq!(browser.cookies[FLOW_POST].1, SameSite::None);
    let response = post(&world, &mut browser, &sent, "");
    assert_eq!(location(&response), WELCOME);
    let user = world.find_user(EMAIL).unwrap();
    assert!(user.email_verified_at.is_some());
    assert_eq!(world.signed_in(&browser), Some(user.id));
    let row = world.identity("apple", SUBJECT).unwrap();
    assert!(row.email_verified);
    assert_eq!(browser.cookie(FLOW_POST), None);
}

#[test]
fn oac_15_api_5_the_form_of_apple_comes_only_from_the_origin_of_apple() {
    let world = apple_world(|_| {});
    let mut browser = Browser::default();
    let sent = start_at(&world, &mut browser, "/v1/sign-in/oauth/apple", |_| {});
    let form = format!("code=the-code&state={}", sent.get("state"));
    for origin in [
        "https://evil.example",
        "https://www.appleid.apple.com",
        "https://apple.com",
        "http://appleid.apple.com",
        "https://appleid.apple.com:8443",
        "null",
    ] {
        let response = browser.post_form(&world, CALLBACK, origin, &form);
        assert_eq!(response.status().as_u16(), 403, "{origin}");
    }
    // The origin of Apple cannot send the form of a different provider.
    let response = browser.post_form(&world, "/v1/oauth/callback/forms", ISSUER, &form);
    assert_eq!(response.status().as_u16(), 403);
    assert_eq!(location(&post(&world, &mut browser, &sent, "")), WELCOME);
}

#[test]
fn oac_15_the_query_callback_of_apple_gives_not_found() {
    let world = apple_world(|_| {});
    let mut browser = Browser::default();
    let sent = start_at(&world, &mut browser, "/v1/sign-in/oauth/apple", |_| {});
    let path = format!("{CALLBACK}?code=the-code&state={}", sent.get("state"));
    let response = browser.navigate(&world, &path);
    assert_eq!(location(&response), error_page("not_found"));
    assert_eq!(world.signed_in(&browser), None);
}

#[test]
fn oac_15_apple_gets_the_client_secret_in_the_form_and_no_login_hint() {
    let world = apple_world(|_| {});
    let mut browser = Browser::default();
    let body = json!({
        "redirect_to": "/welcome", "error_redirect_to": "/oops", "login_hint": "ada@example.com",
    });
    let response = browser.call(
        &world,
        http::Method::POST,
        "/v1/sign-in/oauth/apple",
        &body.to_string(),
    );
    let sent = world::sent(&response);
    assert!(!sent.url.contains("ada%40example.com"), "{}", sent.url);
    assert!(!sent.has("login_hint"));
    answer(&world, &rs_token(&claims(&world, sent.get("nonce"))));
    world.idp.take_requests();
    assert_eq!(location(&post(&world, &mut browser, &sent, "")), WELCOME);
    let requests = world.idp.take_requests();
    let token = requests.iter().find(|r| r.url == TOKEN).unwrap();
    let form = Form::parse(&token.body).unwrap();
    assert_eq!(form.get("client_id"), Some(SERVICES_ID));
    assert_eq!(form.get("client_secret"), Some(client_secret().as_str()));
    assert_eq!(form.get("grant_type"), Some("authorization_code"));
    assert!(form.get("code_verifier").is_some());
    assert!(
        !token
            .headers
            .iter()
            .any(|(name, _)| name.eq_ignore_ascii_case("authorization")),
        "{:?}",
        token.headers
    );
}

#[test]
fn oac_15_apple_refuses_an_expired_client_secret_and_the_sign_in_gives_unavailable() {
    let world = apple_world(|_| {});
    let mut browser = Browser::default();
    let sent = start_at(&world, &mut browser, "/v1/sign-in/oauth/apple", |_| {});
    let refusal = json!({ "error": "invalid_client" });
    world
        .idp
        .always_raw(TOKEN, Ok(world::answer(400, &refusal)));
    let response = post(&world, &mut browser, &sent, "");
    assert_eq!(location(&response), oops("unavailable"));
    assert_eq!(world.signed_in(&browser), None);
    assert!(world.identity("apple", SUBJECT).is_none());
}

#[test]
fn oac_15_an_id_token_in_the_form_of_apple_has_no_effect() {
    let world = apple_world(|_| {});
    let mut browser = Browser::default();
    let sent = start_at(&world, &mut browser, "/v1/sign-in/oauth/apple", |_| {});
    let mut other = claims(&world, sent.get("nonce"));
    other["sub"] = json!("009999.other.0001");
    other["email"] = json!("eve@example.com");
    let extra = format!("&id_token={}", rs_token(&other));
    assert_eq!(
        location(&post(&world, &mut browser, &sent, &extra)),
        WELCOME
    );
    assert!(world.identity("apple", SUBJECT).is_some());
    assert!(world.identity("apple", "009999.other.0001").is_none());
    assert!(world.find_user("eve@example.com").is_none());
}

#[test]
fn oac_15_the_form_of_apple_needs_the_flow_cookie() {
    let world = apple_world(|_| {});
    let mut browser = Browser::default();
    let sent = start_at(&world, &mut browser, "/v1/sign-in/oauth/apple", |_| {});
    let response = post(&world, &mut Browser::default(), &sent, "");
    assert_eq!(location(&response), error_page("wrong_browser"));
    let mut other = Browser::default();
    start_at(&world, &mut other, "/v1/sign-in/oauth/apple", |_| {});
    let response = post(&world, &mut other, &sent, "");
    assert_eq!(location(&response), error_page("wrong_browser"));
    assert_eq!(world.signed_in(&other), None);
    answer(&world, &rs_token(&claims(&world, sent.get("nonce"))));
    assert_eq!(location(&post(&world, &mut browser, &sent, "")), WELCOME);
}

#[test]
fn oac_15_an_oauth_2_provider_with_form_post_operates_as_before() {
    let world = apple_world(|config| provider(config, "forms").trusted = false);
    world.generic_with("forms", "sub-1", "f@example.com", &json!(true));
    let mut browser = Browser::default();
    let sent = browser.start(&world, "forms");
    assert_eq!(sent.get("response_mode"), "form_post");
    let form = format!("code=c&state={}", sent.get("state"));
    let path = "/v1/oauth/callback/forms";
    let response = browser.post_form(&world, path, ISSUER, &form);
    assert_eq!(response.status().as_u16(), 403);
    let response = browser.post_form(&world, path, "https://forms.example", &form);
    assert_eq!(location(&response), WELCOME);
}

#[test]
fn oac_15_apple_states_a_verified_address_with_true_or_the_text_true() {
    for (value, verified) in [
        (Some(json!(true)), true),
        (Some(json!("true")), true),
        (Some(json!("TRUE")), false),
        (Some(json!("yes")), false),
        (Some(json!(1)), false),
        (Some(json!(false)), false),
        (Some(json!("false")), false),
        (Some(Value::Null), false),
        (None, false),
    ] {
        let world = apple_world(|_| {});
        let mut browser = Browser::default();
        let response = sign_in(&world, &mut browser, "", |claims| match &value {
            Some(value) => claims["email_verified"] = value.clone(),
            None => {
                claims.as_object_mut().unwrap().remove("email_verified");
            }
        });
        let expected = if verified {
            WELCOME.to_owned()
        } else {
            oops("email_not_verified")
        };
        assert_eq!(location(&response), expected, "{value:?}");
    }
}

#[test]
fn oac_15_the_text_true_is_not_verified_for_a_generic_provider() {
    use world::oidc;
    let world = World::configured(oidc::add);
    oidc::serve(&world);
    let response = oidc::sign_in_with(&world, &mut Browser::default(), |claims| {
        claims["email_verified"] = json!("true");
    });
    assert_eq!(location(&response), oops("email_not_verified"));
    assert!(world.find_user(oidc::EMAIL).is_none());
}
