//! The `OpenID` Connect engine in the redirect flow (OAC-12).
//!
//! The provider of these tests has a discovery document, a key set, a token endpoint and a
//! userinfo endpoint. The ML-DSA tokens have real signatures from the signer of the workspace.
//! pqauth has no classical signing code (POL-5). Thus the RS256 tokens use the fake foreign
//! verifier of the testkit.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod world;

use std::sync::Arc;

use http::header::SET_COOKIE;
use pqauth_codec::base64url;
use pqauth_core::ports::UrlSource;
use pqauth_crypto::digest::{pkce_s256, sha256};
use pqauth_oauth_client::id_token::IdTokenAlg;
use pqauth_oauth_client::{OAuthClientConfig, ProviderConfig, ProviderDefinition};
use pqauth_testkit::FakeForeignVerifier;
use serde_json::{Value, json};
use world::{Browser, Sent, World, problem, secret};

const ISSUER: &str = "https://oidc.example";
const DOCUMENT: &str = "https://oidc.example/.well-known/openid-configuration";
const AUTHORIZE: &str = "https://oidc.example/oauth/authorize";
const TOKEN: &str = "https://oidc.example/oauth/token";
const JWKS: &str = "https://oidc.example/jwks";
const USERINFO: &str = "https://oidc.example/userinfo";
const CLIENT_ID: &str = "oidc-client";

/// The discovery document of the provider of the tests.
fn document() -> Value {
    json!({
        "issuer": ISSUER,
        "authorization_endpoint": AUTHORIZE,
        "token_endpoint": TOKEN,
        "jwks_uri": JWKS,
        "userinfo_endpoint": USERINFO,
    })
}

/// The `OpenID` Connect provider `oidc` with the algorithms `algorithms`.
fn oidc_provider(algorithms: &[IdTokenAlg]) -> ProviderConfig {
    let mut definition = ProviderDefinition::oidc("oidc", "Example OIDC", ISSUER);
    definition.oidc.as_mut().unwrap().algorithms = algorithms.to_vec().into();
    ProviderConfig::new(definition, CLIENT_ID, secret("oidc-secret"))
}

/// A world with the provider `oidc` for ML-DSA-65 and RS256, and the fake classical verifier.
/// The provider answers with its document. `configure` changes the configuration after that.
fn world_with(configure: impl FnOnce(&mut OAuthClientConfig)) -> World {
    let world = World::configured(|config| {
        config
            .providers
            .push(oidc_provider(&[IdTokenAlg::MlDsa65, IdTokenAlg::Rs256]));
        config.classical_verifier = Some(Arc::new(FakeForeignVerifier::new()));
        configure(config);
    });
    world.idp.always(DOCUMENT, &document());
    world
}

fn oidc_world() -> World {
    world_with(|_| {})
}

fn start_body() -> String {
    json!({ "redirect_to": "/welcome", "error_redirect_to": "/oops?tab=1#top" }).to_string()
}

#[test]
fn oac_12_the_start_sends_the_browser_to_the_authorization_endpoint_of_the_document() {
    let world = oidc_world();
    let mut browser = Browser::default();
    let sent = browser.start(&world, "oidc");
    assert_eq!(sent.endpoint, AUTHORIZE);
    assert_eq!(sent.get("client_id"), CLIENT_ID);
    assert_eq!(sent.get("response_type"), "code");
    assert_eq!(sent.get("scope"), "openid email profile");
    assert_eq!(sent.get("code_challenge_method"), "S256");
    assert_eq!(
        sent.get("redirect_uri"),
        "https://app.example/v1/oauth/callback/oidc"
    );
    assert!(!sent.has("max_age"));
    // The start fetched only the document, from the configuration (OAC-11).
    let requests = world.idp.take_requests();
    let urls: Vec<_> = requests
        .iter()
        .map(|r| (r.url.as_str(), r.url_source))
        .collect();
    assert_eq!(urls, [(DOCUMENT, UrlSource::Configuration)]);
}

#[test]
fn oac_12_a_failure_of_the_document_at_the_start_gives_unavailable_and_no_flow() {
    for answer in [None, Some(json!({ "issuer": "https://other.example" }))] {
        let world = oidc_world();
        match &answer {
            Some(body) => world.idp.always(DOCUMENT, body),
            None => world.idp.always_raw(
                DOCUMENT,
                Err(pqauth_core::ports::HttpClientError::Transport),
            ),
        }
        let mut browser = Browser::default();
        let response = browser.call(
            &world,
            http::Method::POST,
            "/v1/sign-in/oauth/oidc",
            &start_body(),
        );
        assert_eq!(problem(&response), (503, String::from("unavailable")));
        assert!(world.ports.store.challenges().is_empty());
        assert!(response.headers().get(SET_COOKIE).is_none());
        assert!(browser.cookies.is_empty());
    }
}

/// Gives the nonce and the PKCE challenge of a start.
fn nonce_of(sent: &Sent) -> (String, String) {
    (
        sent.get("nonce").to_owned(),
        sent.get("code_challenge").to_owned(),
    )
}

#[test]
fn oac_12_the_nonce_is_in_the_url_different_for_each_flow_and_not_the_pkce_challenge() {
    let world = oidc_world();
    let mut browser = Browser::default();
    let (first, challenge) = nonce_of(&browser.start(&world, "oidc"));
    let (second, _) = nonce_of(&browser.start(&world, "oidc"));
    let (third, _) = nonce_of(&Browser::default().start(&world, "oidc"));
    assert_ne!(first, second);
    assert_ne!(first, third);
    assert_ne!(second, third);
    assert_ne!(first, challenge);
    // A digest of 32 bytes in base64url.
    assert_eq!(base64url::decode(&first).unwrap().len(), 32);
    // The OAuth 2 engine sends no nonce.
    assert!(!browser.start(&world, "github").has("nonce"));
}

#[test]
fn oac_12_the_nonce_is_not_a_digest_of_the_verifier_alone() {
    // The verifier is in the code exchange of the callback. The nonce of the flow is not its
    // PKCE challenge and not its plain digest.
    let world = oidc_world();
    world
        .idp
        .always(TOKEN, &json!({ "error": "invalid_grant" }));
    let mut browser = Browser::default();
    let sent = browser.start(&world, "oidc");
    browser.come_back(&world, "oidc", sent.get("state"));
    let requests = world.idp.take_requests();
    let exchange = requests.iter().find(|r| r.url == TOKEN).unwrap();
    let form = pqauth_codec::form::Form::parse(&exchange.body).unwrap();
    let verifier = form.get("code_verifier").unwrap();
    let nonce = sent.get("nonce");
    assert_ne!(nonce, base64url::encode(&pkce_s256(verifier)));
    assert_ne!(nonce, base64url::encode(&sha256(verifier.as_bytes())));
    assert!(!nonce.contains(verifier));
}

#[test]
fn oac_12_a_document_that_does_not_announce_pkce_does_not_change_the_start() {
    let world = oidc_world();
    let mut value = document();
    value["code_challenge_methods_supported"] = json!(["plain"]);
    value["claims_parameter_supported"] = json!(false);
    world.idp.always(DOCUMENT, &value);
    let sent = Browser::default().start(&world, "oidc");
    assert_eq!(sent.endpoint, AUTHORIZE);
    assert_eq!(sent.get("code_challenge_method"), "S256");
    assert_eq!(
        base64url::decode(sent.get("code_challenge")).unwrap().len(),
        32
    );
    assert_eq!(base64url::decode(sent.get("nonce")).unwrap().len(), 32);
}

#[test]
fn oac_12_an_authorization_endpoint_with_a_query_keeps_its_query() {
    let world = oidc_world();
    let mut value = document();
    value["authorization_endpoint"] = json!("https://oidc.example/authorize?tenant=a");
    world.idp.always(DOCUMENT, &value);
    let sent = Browser::default().start(&world, "oidc");
    assert_eq!(sent.endpoint, "https://oidc.example/authorize");
    assert_eq!(sent.get("tenant"), "a");
    assert!(sent.has("nonce"));
}
