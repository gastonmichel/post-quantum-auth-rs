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
    const EXP: u64 = 1_000_000_000;
    let header = json!({ "alg": "ES256", "kid": "TESTKEY123" });
    let expired = test_jwt(&header, &secret_claims(EXP));
    let world = apple_world(|config| {
        provider(config, "apple").client_secret = Some(Secret::new(expired.clone()));
    });
    assert!(seconds(&world) > EXP);
    let mut browser = Browser::default();
    let sent = start_at(&world, &mut browser, "/v1/sign-in/oauth/apple", |_| {});
    let refusal = json!({ "error": "invalid_client" });
    world
        .idp
        .always_raw(TOKEN, Ok(world::answer(400, &refusal)));
    world.idp.take_requests();
    let response = post(&world, &mut browser, &sent, "");
    assert_eq!(location(&response), oops("unavailable"));
    let requests = world.idp.take_requests();
    let token = requests.iter().find(|r| r.url == TOKEN).unwrap();
    let form = Form::parse(&token.body).unwrap();
    assert_eq!(form.get("client_secret"), Some(expired.as_str()));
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

// The field `user` of the form.

/// The form field `user` with the text `text`, with the encoding of a form.
fn user_field(text: &str) -> String {
    format!("&{}", pqauth_codec::form::encode_form([("user", text)]))
}

/// The field `user` that Apple sends at the first sign-in.
fn ada_user() -> String {
    let user = json!({
        "name": { "firstName": "Ada", "lastName": "Lovelace" },
        "email": EMAIL,
    });
    user_field(&user.to_string())
}

/// Gives the name of the user with the address `email`.
fn name_of(world: &World, email: &str) -> Option<String> {
    world.find_user(email).unwrap().name
}

#[test]
fn oac_15_a_new_user_gets_the_name_of_the_field_user() {
    let world = apple_world(|_| {});
    let response = sign_in(&world, &mut Browser::default(), &ada_user(), |_| {});
    assert_eq!(location(&response), WELCOME);
    assert_eq!(name_of(&world, EMAIL).as_deref(), Some("Ada Lovelace"));
}

#[test]
fn oac_15_the_field_user_does_not_change_the_name_of_a_user_that_exists() {
    let world = apple_world(|_| {});
    assert_eq!(
        location(&sign_in(&world, &mut Browser::default(), "", |_| {})),
        WELCOME
    );
    assert_eq!(name_of(&world, EMAIL), None);
    let other = json!({ "name": { "firstName": "Eve", "lastName": "Other" } });
    let extra = user_field(&other.to_string());
    let response = sign_in(&world, &mut Browser::default(), &extra, |_| {});
    assert_eq!(location(&response), WELCOME);
    assert_eq!(name_of(&world, EMAIL), None);
}

#[test]
fn oac_15_the_name_of_the_field_user_obeys_the_rules_of_a_display_name() {
    let long = "é".repeat(300);
    for (user, expected) in [
        (
            json!({ "name": { "firstName": " Ada\u{7}", "lastName": "Love\nlace " } }),
            Some("Ada Lovelace".to_owned()),
        ),
        (
            json!({ "name": { "firstName": "Ada" } }),
            Some("Ada".to_owned()),
        ),
        (
            json!({ "name": { "lastName": "Lovelace" } }),
            Some("Lovelace".to_owned()),
        ),
        (
            json!({ "name": { "firstName": long } }),
            Some("é".repeat(200)),
        ),
        (
            json!({ "name": { "firstName": "", "lastName": " \u{0}" } }),
            None,
        ),
        (json!({ "name": {} }), None),
        (json!({ "email": EMAIL }), None),
    ] {
        let world = apple_world(|_| {});
        let extra = user_field(&user.to_string());
        let response = sign_in(&world, &mut Browser::default(), &extra, |_| {});
        assert_eq!(location(&response), WELCOME, "{user}");
        assert_eq!(name_of(&world, EMAIL), expected, "{user}");
    }
}

#[test]
fn oac_15_a_field_user_that_is_not_correct_has_no_effect() {
    let too_long = json!({ "name": { "firstName": "Ada", "lastName": "a".repeat(1100) } });
    for text in [
        too_long.to_string(),
        String::from("not json"),
        String::from("{\"name\":{\"firstName\":\"Ada\""),
        String::from("[\"Ada\"]"),
        String::from("\"Ada Lovelace\""),
        json!({ "name": "Ada Lovelace" }).to_string(),
        json!({ "name": { "firstName": 5, "lastName": "Lovelace" } }).to_string(),
        json!({ "name": { "firstName": "Ada", "lastName": null } }).to_string(),
        json!({ "name": { "firstName": ["Ada"] } }).to_string(),
        String::from("{\"name\":{\"firstName\":\"Ada\"},\"name\":{\"firstName\":\"Eve\"}}"),
        String::new(),
    ] {
        let world = apple_world(|_| {});
        let response = sign_in(&world, &mut Browser::default(), &user_field(&text), |_| {});
        assert_eq!(location(&response), WELCOME, "{text}");
        assert_eq!(name_of(&world, EMAIL), None, "{text}");
    }
}

#[test]
fn oac_15_an_address_in_the_field_user_has_no_effect() {
    let world = apple_world(|_| {});
    let user = json!({
        "name": { "firstName": "Ada", "lastName": "Lovelace" },
        "email": "victim@example.com",
    });
    let extra = user_field(&user.to_string());
    let response = sign_in(&world, &mut Browser::default(), &extra, |claims| {
        let claims = claims.as_object_mut().unwrap();
        claims.remove("email");
        claims.remove("email_verified");
    });
    assert_eq!(location(&response), oops("email_required"));
    assert!(world.find_user("victim@example.com").is_none());
    assert!(world.identity("apple", SUBJECT).is_none());
}

#[test]
fn oac_15_the_field_user_of_a_different_provider_has_no_effect() {
    let world = apple_world(|_| {});
    // An OAuth 2 provider with `form_post`.
    world.generic_with("forms", "sub-1", "f@example.com", &json!(true));
    let mut browser = Browser::default();
    let sent = browser.start(&world, "forms");
    let form = format!("code=c&state={}{}", sent.get("state"), ada_user());
    let path = "/v1/oauth/callback/forms";
    let response = browser.post_form(&world, path, "https://forms.example", &form);
    assert_eq!(location(&response), WELCOME);
    assert_eq!(name_of(&world, "f@example.com"), None);
    // A provider with the query.
    world.github_with(7, "octo@example.com", true);
    let mut browser = Browser::default();
    let sent = browser.start(&world, "github");
    let path = format!(
        "/v1/oauth/callback/github?code=c&state={}{}",
        sent.get("state"),
        ada_user()
    );
    assert_eq!(location(&browser.navigate(&world, &path)), WELCOME);
    assert_eq!(
        name_of(&world, "octo@example.com").as_deref(),
        Some("The Octocat")
    );
}

#[test]
fn oac_15_the_field_user_of_an_openid_connect_provider_with_form_post_has_no_effect() {
    use world::oidc;
    let world = World::configured(|config| {
        oidc::add(config);
        provider(config, "oidc").definition.response_mode =
            pqauth_oauth_client::ResponseMode::FormPost;
    });
    oidc::serve(&world);
    let mut browser = Browser::default();
    let sent = browser.start(&world, "oidc");
    let mut value = oidc::claims(&world, sent.get("nonce"));
    value.as_object_mut().unwrap().remove("name");
    oidc::answer(&world, Some(&oidc::ml_token(&value)));
    let form = format!("code=c&state={}{}", sent.get("state"), ada_user());
    let path = "/v1/oauth/callback/oidc";
    let response = browser.post_form(&world, path, oidc::ISSUER, &form);
    assert_eq!(location(&response), WELCOME);
    assert_eq!(name_of(&world, oidc::EMAIL), None);
}

#[test]
fn oac_15_a_cancel_at_apple_gives_permission_denied() {
    let world = apple_world(|_| {});
    for (error, code) in [
        ("user_cancelled_authorize", "permission_denied"),
        ("access_denied", "permission_denied"),
        ("invalid_request", "unavailable"),
    ] {
        let mut browser = Browser::default();
        let sent = browser.start(&world, "apple");
        let form = format!("state={}&error={error}", sent.get("state"));
        let response = browser.post_form(&world, CALLBACK, ISSUER, &form);
        assert_eq!(location(&response), oops(code), "{error}");
        assert_eq!(world.signed_in(&browser), None);
    }
}

// The client secret.

/// Gives the settings that the builder refuses for Apple with the client secret `secret`, and
/// the text of the build error.
fn refused_secret(
    definition: pqauth_oauth_client::ProviderDefinition,
    secret: &str,
) -> (Vec<&'static str>, String) {
    use pqauth_core::ConfigProblem;
    let ports = pqauth_testkit::TestPorts::new();
    let provider = ProviderConfig::new(definition, SERVICES_ID, Secret::new(secret.to_owned()));
    let mut config = OAuthClientConfig::new([provider]);
    config.classical_verifier = Some(Arc::new(FakeForeignVerifier::new()));
    let result = pqauth_testkit::builder(&ports)
        .unwrap()
        .http_client(world::Idp::default())
        .feature(pqauth_oauth_client::OAuthClient::new(
            config,
            ports.store.clone(),
        ))
        .build();
    let Err(error) = result else {
        return (Vec::new(), String::new());
    };
    let text = format!("{error} {error:?}");
    let settings = error
        .problems()
        .iter()
        .filter_map(|problem| match problem {
            ConfigProblem::SettingOutOfRange { setting, .. } => Some(*setting),
            _ => None,
        })
        .collect();
    (settings, text)
}

/// The header of the test client secret.
fn es256() -> Value {
    json!({ "alg": "ES256", "kid": "TESTKEY123" })
}

#[test]
fn oac_15_the_builder_refuses_a_client_secret_of_apple_that_is_not_correct() {
    let claims = secret_claims(4_102_444_800);
    let with = |name: &str, value: Option<Value>| {
        let mut claims = claims.clone();
        match value {
            Some(value) => claims[name] = value,
            None => {
                claims.as_object_mut().unwrap().remove(name);
            }
        }
        test_jwt(&es256(), &claims)
    };
    let header = |value: Value| test_jwt(&value, &claims);
    let good = client_secret();
    let (head, rest) = good.split_once('.').unwrap();
    let signature = good.rsplit('.').next().unwrap();
    let cases = [
        String::from("not-a-jwt"),
        String::from("a.b"),
        format!("{good}.x"),
        good.rsplit_once('.').unwrap().0.to_owned() + ".",
        format!("{head}x!.{rest}"),
        format!(
            "{}.{}.{signature}",
            base64url::encode(b"not json"),
            encode(&claims)
        ),
        format!("{head}.{}.{signature}", base64url::encode(b"not json")),
        format!("{good}\n"),
        header(json!({ "alg": "RS256", "kid": "TESTKEY123" })),
        header(json!({ "alg": "es256", "kid": "TESTKEY123" })),
        header(json!({ "alg": "none" })),
        header(json!({ "kid": "TESTKEY123" })),
        with("sub", Some(json!("com.example.other"))),
        with("sub", Some(json!(["com.example.web"]))),
        with("sub", None),
        with("aud", Some(json!("https://appleid.apple.com/"))),
        with("aud", Some(json!([ISSUER]))),
        with("aud", None),
        with("exp", Some(json!("4102444800"))),
        with("exp", Some(json!(4.1e9))),
        with("exp", None),
        format!("{}.{}.{signature}", encode(&es256()), "A".repeat(5000)),
    ];
    for secret in cases {
        let (settings, text) = refused_secret(APPLE, &secret);
        assert_eq!(settings, ["client_secret"], "{secret}");
        // The problem never contains the secret.
        assert!(!text.contains(&secret), "{text}");
        assert!(!text.contains(signature), "{text}");
    }
    // The rule applies to each definition with the issuer of Apple.
    let other = pqauth_oauth_client::ProviderDefinition::oidc("apple-2", "Apple", ISSUER);
    assert_eq!(refused_secret(other, "not-a-jwt").0, ["client_secret"]);
    // A different provider can have a client secret that is not a JWT.
    let generic =
        pqauth_oauth_client::ProviderDefinition::oidc("idp", "IdP", "https://idp.example");
    assert_eq!(refused_secret(generic, "not-a-jwt").0, [""; 0]);
}

#[test]
fn oac_15_the_builder_accepts_an_expired_client_secret_of_apple() {
    let expired = test_jwt(&es256(), &secret_claims(1_000_000_000));
    assert_eq!(refused_secret(APPLE, &expired).0, [""; 0]);
    assert_eq!(refused_secret(APPLE, &client_secret()).0, [""; 0]);
}

#[test]
fn oac_15_the_client_secret_reader_gives_the_subject_and_the_end_time() {
    use pqauth_oauth_client::apple::AppleClientSecret;
    let secret = AppleClientSecret::parse(&client_secret()).unwrap();
    assert_eq!(secret.subject(), SERVICES_ID);
    assert_eq!(secret.expires_at(), 4_102_444_800);
    assert!(AppleClientSecret::parse("not-a-jwt").is_err());
    let text = format!("{secret:?} {:?}", AppleClientSecret::parse("a.b.c"));
    assert!(!text.contains(&client_secret()), "{text}");
}

// The ID token from a native application (OAC-14).

/// The bundle identifier of the test application for iOS.
const BUNDLE_ID: &str = "com.example.ios";

/// Sends a request of a native client: the body transport, no `Origin` and no cookie.
fn native(world: &World, path: &str, mut body: Value) -> Response<Buffered> {
    use http::header::CONTENT_TYPE;
    body["token_transport"] = json!("body");
    let request = http::Request::builder()
        .method(http::Method::POST)
        .uri(path)
        .header(CONTENT_TYPE, "application/json")
        .body(Buffered::from(body.to_string().into_bytes()))
        .unwrap();
    world.send(request)
}

#[test]
fn oac_15_oac_14_a_native_application_signs_in_with_an_id_token_of_apple() {
    let world = apple_world(|config| {
        let apple = provider(config, "apple");
        apple.id_token_sign_in = true;
        apple.native_client_ids = vec![BUNDLE_ID.into()];
    });
    let response = native(
        &world,
        "/v1/sign-in/oauth/apple/id-token/options",
        json!({}),
    );
    assert_eq!(response.status(), 200, "{:?}", world::json(&response));
    let nonce = world::json(&response)["nonce"].as_str().unwrap().to_owned();
    let mut value = claims(&world, &nonce);
    value["aud"] = json!(BUNDLE_ID);
    value["email_verified"] = json!("true");
    let body = json!({ "id_token": rs_token(&value), "nonce": nonce });
    let response = native(&world, "/v1/sign-in/oauth/apple/id-token", body);
    assert_eq!(response.status(), 200, "{:?}", world::json(&response));
    assert_eq!(world::json(&response)["status"], "complete");
    let user = world.find_user(EMAIL).unwrap();
    assert!(user.email_verified_at.is_some());
    assert_eq!(user.name, None);
    assert!(world.identity("apple", SUBJECT).unwrap().email_verified);
    // The redirect flow does not accept the bundle identifier.
    let mut browser = Browser::default();
    let response = sign_in(&world, &mut browser, "", |claims| {
        claims["aud"] = json!(BUNDLE_ID);
    });
    assert_eq!(location(&response), oops("invalid_token"));
}

// Link, step-up, confirmation and secrets.

#[test]
fn oac_15_oac_5_a_link_of_apple_uses_the_form() {
    let world = apple_world(|_| {});
    let user = world.user(1, true);
    let mut browser = world.session_browser(user, 1);
    let sent = start_at(
        &world,
        &mut browser,
        "/v1/user/identities/apple/link",
        |_| {},
    );
    assert_eq!(sent.get("response_mode"), "form_post");
    assert_eq!(
        location(&post(&world, &mut browser, &sent, &ada_user())),
        WELCOME
    );
    assert_eq!(world.identity("apple", SUBJECT).unwrap().user_id, user);
    // The field `user` does not change the name of the user.
    assert_eq!(
        name_of(&world, "user1@example.com").as_deref(),
        Some("User 1")
    );
}

#[test]
fn oac_15_ses_5_a_step_up_with_apple_accepts_a_token_with_no_auth_time() {
    let world = apple_world(|_| {});
    let mut browser = Browser::default();
    assert_eq!(
        location(&sign_in(&world, &mut browser, "", |_| {})),
        WELCOME
    );
    let user = world.signed_in(&browser).unwrap();
    world
        .ports
        .clock
        .advance(core::time::Duration::from_mins(20));
    let sent = start_at(
        &world,
        &mut browser,
        "/v1/reauthenticate/oauth/apple",
        |claims| {
            assert!(claims.get("auth_time").is_none());
        },
    );
    assert_eq!(sent.get("max_age"), "0");
    assert_eq!(location(&post(&world, &mut browser, &sent, "")), WELCOME);
    assert_eq!(world.signed_in(&browser), Some(user));
    // A different person at Apple cannot do the step-up.
    let sent = start_at(
        &world,
        &mut browser,
        "/v1/reauthenticate/oauth/apple",
        |claims| {
            claims["sub"] = json!("009999.other.0001");
        },
    );
    let response = post(&world, &mut browser, &sent, "");
    assert_eq!(location(&response), oops("invalid_credentials"));
}

#[test]
fn oac_15_ses_12_a_sign_in_with_apple_on_a_browser_must_have_a_confirmation() {
    use pqauth_core::session::SessionConfig;
    let world = World::with(
        |config| {
            config.providers.push(apple());
            config.classical_verifier = Some(Arc::new(FakeForeignVerifier::new()));
        },
        |builder, _| {
            let mut sessions = SessionConfig::default();
            sessions.confirm_provider_sign_in = true;
            builder.sessions(sessions)
        },
    );
    world.idp.always(DOCUMENT, &document());
    world.idp.always(KEYS, &keys());
    let mut browser = Browser::default();
    // The sign-in that creates the account is exempt.
    assert_eq!(
        location(&sign_in(&world, &mut browser, "", |_| {})),
        WELCOME
    );
    let user = world.signed_in(&browser).unwrap();
    browser.cookies.remove("__Host-pqauth.session");
    // The form is a cross-site request, thus the known-device cookie does not come with it.
    let target = location(&sign_in(&world, &mut browser, "", |_| {}));
    let query = target
        .strip_prefix("https://app.example/sign-in/challenge?challenge=")
        .unwrap_or_else(|| panic!("{target}"));
    let (id, methods) = query.split_once("&methods=").unwrap();
    assert_eq!(methods, "provider_sign_in");
    assert_eq!(world.signed_in(&browser), None);
    // The page of the application completes the sign-in with a same-site request.
    let path = format!("/v1/challenges/{id}/verify");
    let body = json!({ "method": "provider_sign_in" }).to_string();
    let response = browser.call(&world, http::Method::POST, &path, &body);
    assert_eq!(world::json(&response)["status"], "complete");
    assert_eq!(world.signed_in(&browser), Some(user));
}

#[test]
fn oac_15_pol_8_no_event_and_no_redirect_has_a_secret_of_the_flow() {
    let world = apple_world(|_| {});
    let mut browser = Browser::default();
    let sent = start_at(&world, &mut browser, "/v1/sign-in/oauth/apple", |_| {});
    let cookie = browser.cookie(FLOW_POST).unwrap().to_owned();
    let user = json!({ "name": { "firstName": "Zyxwv", "lastName": "Qponm" } }).to_string();
    let response = post(&world, &mut browser, &sent, &user_field(&user));
    assert_eq!(location(&response), WELCOME);
    // A failed flow with the same fields.
    let mut other = Browser::default();
    let failed = start_at(&world, &mut other, "/v1/sign-in/oauth/apple", |_| {});
    let refusal = json!({ "error": "invalid_client", "error_description": "secret-text" });
    world
        .idp
        .always_raw(TOKEN, Ok(world::answer(400, &refusal)));
    let response = post(&world, &mut other, &failed, &user_field(&user));
    let target = location(&response);
    assert_eq!(target, oops("unavailable"));
    let text = format!("{:?} {target}", world.event_list());
    assert!(text.contains("SignIn"), "{text}");
    for secret in [
        sent.get("state"),
        failed.get("state"),
        cookie.as_str(),
        "the-code",
        "apple-access",
        "apple-refresh",
        client_secret().as_str(),
        &base64url::encode(&[0x5a; 64]),
        user.as_str(),
        "Zyxwv",
        "secret-text",
    ] {
        assert!(!text.contains(secret), "{secret}: {text}");
    }
}

#[test]
fn oac_15_user_cancelled_authorize_gives_unavailable_for_a_different_provider() {
    let world = apple_world(|_| {});
    let mut browser = Browser::default();
    let sent = browser.start(&world, "github");
    let path = format!(
        "/v1/oauth/callback/github?state={}&error=user_cancelled_authorize",
        sent.get("state")
    );
    assert_eq!(
        location(&browser.navigate(&world, &path)),
        oops("unavailable")
    );
    let mut browser = Browser::default();
    let sent = browser.start(&world, "forms");
    let form = format!("state={}&error=user_cancelled_authorize", sent.get("state"));
    let response = browser.post_form(
        &world,
        "/v1/oauth/callback/forms",
        "https://forms.example",
        &form,
    );
    assert_eq!(location(&response), oops("unavailable"));
}

#[test]
fn oac_15_api_10_only_the_form_callback_documents_the_field_user() {
    let world = apple_world(|_| {});
    let response = Browser::default().call(&world, http::Method::GET, "/v1/openapi.json", "");
    assert_eq!(response.status().as_u16(), 200);
    let document = world::json(&response);
    let path = &document["paths"]["/v1/oauth/callback/{provider}"];
    let get = path["get"].to_string();
    assert!(
        path["get"].is_object() && !get.contains("\"user\""),
        "{get}"
    );
    let content = &path["post"]["requestBody"]["content"];
    let mut schema = &content["application/x-www-form-urlencoded"]["schema"];
    if let Some(reference) = schema["$ref"].as_str() {
        let name = reference.strip_prefix("#/components/schemas/").unwrap();
        schema = &document["components"]["schemas"][name];
    }
    assert!(schema["properties"]["user"].is_object(), "{schema}");
}

#[test]
fn oac_15_a_query_callback_with_the_field_user_two_times_completes() {
    let world = apple_world(|_| {});
    world.github_with(7, "octo@example.com", true);
    let mut browser = Browser::default();
    let sent = browser.start(&world, "github");
    let path = format!(
        "/v1/oauth/callback/github?code=c&state={}&user=a&user=b",
        sent.get("state")
    );
    assert_eq!(location(&browser.navigate(&world, &path)), WELCOME);
}
