//! The sign-in with an ID token from the client, and Google One Tap (OAC-14).
//!
//! The client asks for a nonce at the options route. Then it sends the ID token and the nonce
//! to the sign-in route. A browser also gets the nonce in the cookie `__Host-pqauth.id-token`.
//! The provider `oidc` of these tests signs with ML-DSA-65. Google and Microsoft use the fake
//! RS256 signature of `world::oidc`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod world;

use core::time::Duration;
use std::sync::{Arc, Mutex};

use http::header::{CONTENT_TYPE, SET_COOKIE};
use http::{Method, Request, Response};
use pqauth_codec::base64url;
use pqauth_core::ErrorCode;
use pqauth_core::challenge::ChallengePurpose;
use pqauth_core::deployment::capabilities;
use pqauth_core::hooks::{HookDecision, HookError, Hooks, Refusal, SignInCompleting};
use pqauth_core::limits::{Limit, RateLimits};
use pqauth_core::ports::BoxFuture;
use pqauth_core::session::{AuthMethod, SessionConfig, SessionStore as _, Strength};
use pqauth_core::user::UserStore as _;
use pqauth_crypto::digest::sha256;
use pqauth_http::Buffered;
use pqauth_oauth_client::{GOOGLE, OAuthClientConfig, ProviderConfig, ProviderDefinition};
use pqauth_types::{Timestamp, UserId};
use serde_json::{Value, json};
use world::oidc::{
    self, ACCESS, CLIENT_ID, DOCUMENT, EMAIL, JWKS, REFRESH, SUBJECT, claims, ml_token, rs_token,
    seconds,
};
use world::{Browser, Builder, WELCOME, World, json, location, oops, problem, run, secret};

/// A change of the claims of an ID token.
type Change<'a> = Box<dyn Fn(&mut Value) + 'a>;

const COOKIE: &str = "__Host-pqauth.id-token";
const FLOW: &str = "__Host-pqauth.oauth";
const NATIVE: &str = "ios-client";

const GOOGLE_CLIENT: &str = "1234987819200-web.apps.googleusercontent.com";
const GOOGLE_NATIVE: &str = "1234987819200-ios.apps.googleusercontent.com";
const GOOGLE_DOCUMENT: &str = "https://accounts.google.com/.well-known/openid-configuration";
const GOOGLE_JWKS: &str = "https://www.googleapis.com/oauth2/v3/certs";
const GOOGLE_SUBJECT: &str = "110169484474386276334";

const MS_CLIENT: &str = "6731de76-14a6-49ae-97bc-6eba6914391e";
const MS_TENANT: &str = "72f988bf-86f1-41af-91ab-2d7cd011db47";
const MS_TEMPLATE: &str = "https://login.microsoftonline.com/{tenantid}/v2.0";
const MS_BASE: &str = "https://login.microsoftonline.com/common";
const MS_SUBJECT: &str = "AAAAAAAAAAAAAAAAAAAAAIkzqFVrSaSaFHy782bbtaQ";

/// Enables the sign-in with an ID token for the provider `id`, with the native client
/// identifiers `native`.
fn enable(config: &mut OAuthClientConfig, id: &str, native: &[&str]) {
    let provider = world::provider(config, id);
    provider.id_token_sign_in = true;
    provider.native_client_ids = native.iter().map(|id| (*id).to_owned()).collect();
}

/// Adds Google with the web client identifier and the setting off.
fn add_google(config: &mut OAuthClientConfig) {
    let provider = ProviderConfig::new(GOOGLE, GOOGLE_CLIENT, secret("google-secret"));
    config.providers.push(provider);
}

/// Adds Microsoft for all accounts, with the setting.
fn add_microsoft(config: &mut OAuthClientConfig) {
    let definition = ProviderDefinition::microsoft(pqauth_oauth_client::MicrosoftAccounts::Common);
    let mut provider = ProviderConfig::new(definition, MS_CLIENT, secret("ms-secret"));
    provider.id_token_sign_in = true;
    config.providers.push(provider);
}

/// The answers of Google and Microsoft: their documents and their key sets.
fn serve_others(world: &World) {
    world.idp.always(
        GOOGLE_DOCUMENT,
        &json!({
            "issuer": "https://accounts.google.com",
            "authorization_endpoint": "https://accounts.google.com/o/oauth2/v2/auth",
            "token_endpoint": "https://oauth2.googleapis.com/token",
            "userinfo_endpoint": "https://openidconnect.googleapis.com/v1/userinfo",
            "jwks_uri": GOOGLE_JWKS,
        }),
    );
    world
        .idp
        .always(GOOGLE_JWKS, &json!({ "keys": [oidc::rsa_jwk()] }));
    let mut ms_key = oidc::rsa_jwk();
    ms_key["issuer"] = json!(MS_TEMPLATE);
    world.idp.always(
        &format!("{MS_BASE}/v2.0/.well-known/openid-configuration"),
        &json!({
            "issuer": MS_TEMPLATE,
            "authorization_endpoint": format!("{MS_BASE}/oauth2/v2.0/authorize"),
            "token_endpoint": format!("{MS_BASE}/oauth2/v2.0/token"),
            "userinfo_endpoint": "https://graph.microsoft.com/oidc/userinfo",
            "jwks_uri": format!("{MS_BASE}/discovery/v2.0/keys"),
        }),
    );
    world.idp.always(
        &format!("{MS_BASE}/discovery/v2.0/keys"),
        &json!({ "keys": [ms_key] }),
    );
}

/// The default world of this file: `oidc` with the setting and the native client, Google with
/// the setting and its native client, and Microsoft with the setting. `configure` changes the
/// configuration after that.
fn world_with(configure: impl FnOnce(&mut OAuthClientConfig)) -> World {
    extended(configure, |builder| builder)
}

/// A world of this file with the change `extend` of the builder. The limit of the client
/// address is higher than the default, because the tests send many requests.
fn extended(
    configure: impl FnOnce(&mut OAuthClientConfig),
    extend: impl FnOnce(Builder) -> Builder,
) -> World {
    limited(configure, |builder| {
        extend(builder).rate_limits(RateLimits {
            credential: Limit::new(1_000, Duration::from_mins(1)),
            ..RateLimits::default()
        })
    })
}

/// A world of this file with the default limits.
fn limited(
    configure: impl FnOnce(&mut OAuthClientConfig),
    extend: impl FnOnce(Builder) -> Builder,
) -> World {
    let world = World::with(
        |config| {
            oidc::add(config);
            enable(config, "oidc", &[NATIVE]);
            add_google(config);
            enable(config, "google", &[GOOGLE_NATIVE]);
            add_microsoft(config);
            configure(config);
        },
        |builder, _| extend(builder),
    );
    oidc::serve(&world);
    serve_others(&world);
    world
}

fn id_world() -> World {
    world_with(|_| {})
}

fn options_path(provider: &str) -> String {
    format!("/v1/sign-in/oauth/{provider}/id-token/options")
}

fn sign_in_path(provider: &str) -> String {
    format!("/v1/sign-in/oauth/{provider}/id-token")
}

/// Asks for a nonce in `browser`.
fn options(world: &World, browser: &mut Browser, provider: &str) -> Response<Buffered> {
    browser.call(world, Method::POST, &options_path(provider), "{}")
}

/// Asks for a nonce in `browser` and gives it.
fn new_nonce(world: &World, browser: &mut Browser) -> String {
    let response = options(world, browser, "oidc");
    assert_eq!(response.status(), 200, "{:?}", json(&response));
    nonce_of(&response)
}

fn nonce_of(response: &Response<Buffered>) -> String {
    json(response)["nonce"].as_str().unwrap().to_owned()
}

/// Sends the ID token `token` and the nonce `nonce` from `browser`.
fn send(
    world: &World,
    browser: &mut Browser,
    provider: &str,
    token: &str,
    nonce: &str,
) -> Response<Buffered> {
    let body = json!({ "id_token": token, "nonce": nonce });
    browser.call(
        world,
        Method::POST,
        &sign_in_path(provider),
        &body.to_string(),
    )
}

/// An ML-DSA token of `oidc` for `nonce`, with the claims of `oidc::claims` after `change`.
fn token(world: &World, nonce: &str, change: impl FnOnce(&mut Value)) -> String {
    let mut value = claims(world, nonce);
    change(&mut value);
    ml_token(&value)
}

/// Does a complete sign-in at `oidc` in `browser`.
fn sign_in(world: &World, browser: &mut Browser) -> Response<Buffered> {
    let nonce = new_nonce(world, browser);
    send(
        world,
        browser,
        "oidc",
        &token(world, &nonce, |_| {}),
        &nonce,
    )
}

/// Sends a request of a native client: the body transport, no `Origin` and no cookie.
fn native(world: &World, path: &str, mut body: Value) -> Response<Buffered> {
    body["token_transport"] = json!("body");
    let request = Request::builder()
        .method(Method::POST)
        .uri(path)
        .header(CONTENT_TYPE, "application/json")
        .body(Buffered::from(body.to_string().into_bytes()))
        .unwrap();
    world.send(request)
}

fn set_cookies(response: &Response<Buffered>) -> Vec<String> {
    let values = response.headers().get_all(SET_COOKIE).iter();
    values
        .map(|value| value.to_str().unwrap().to_owned())
        .collect()
}

fn after(at: Timestamp, by: Duration) -> Timestamp {
    let by = i64::try_from(by.as_micros()).unwrap();
    Timestamp::from_unix_micros(at.unix_micros() + by).unwrap()
}

/// Gives the URLs of the requests to the providers, and removes them from the list.
fn requests(world: &World) -> Vec<String> {
    let requests = world.idp.take_requests();
    requests.into_iter().map(|r| r.url).collect()
}

fn user_of(world: &World, email: &str) -> UserId {
    world.find_user(email).unwrap().id
}

/// The claims of an ID token of Google for `nonce`, with the audience `client`.
fn google_claims(world: &World, nonce: &str, client: &str) -> Value {
    let now = seconds(world);
    json!({
        "iss": "https://accounts.google.com",
        "azp": client,
        "aud": client,
        "sub": GOOGLE_SUBJECT,
        "hd": "example.com",
        "email": "ada@example.com",
        "email_verified": true,
        "nonce": nonce,
        "name": "Ada Lovelace",
        "iat": now,
        "exp": now + 3599,
    })
}

/// The claims of an ID token of Microsoft for `nonce`.
fn ms_claims(world: &World, nonce: &str) -> Value {
    let now = seconds(world);
    json!({
        "aud": MS_CLIENT,
        "iss": format!("https://login.microsoftonline.com/{MS_TENANT}/v2.0"),
        "iat": now,
        "exp": now + 3600,
        "email": "ada@example.com",
        "name": "Ada Lovelace",
        "nonce": nonce,
        "sub": MS_SUBJECT,
        "tid": MS_TENANT,
        "xms_edov": true,
    })
}

// The options route.

#[test]
fn oac_14_the_options_give_a_nonce_the_client_identifier_and_the_end_time() {
    let world = id_world();
    let mut browser = Browser::default();
    let response = options(&world, &mut browser, "oidc");
    assert_eq!(response.status(), 200, "{:?}", json(&response));
    let body = json(&response);
    let nonce = nonce_of(&response);
    // 256 random bits in base64url.
    assert_eq!(base64url::decode(&nonce).unwrap().len(), 32);
    assert_eq!(body["client_id"], CLIENT_ID);
    let end = after(world.now(), Duration::from_mins(10));
    assert_eq!(body["expires_at"], serde_json::to_value(end).unwrap());
    assert_eq!(
        set_cookies(&response),
        [format!(
            "{COOKIE}={nonce}; Path=/; Max-Age=600; Secure; HttpOnly; SameSite=Strict"
        )]
    );
    // A second request gives a different nonce.
    let other = new_nonce(&world, &mut Browser::default());
    assert_ne!(other, nonce);
}

#[test]
fn oac_14_the_store_holds_only_the_digest_of_the_nonce_in_a_challenge_with_no_user() {
    let world = id_world();
    let nonce = new_nonce(&world, &mut Browser::default());
    let challenges = world.ports.store.challenges();
    assert_eq!(challenges.len(), 1);
    let challenge = &challenges[0];
    assert_eq!(challenge.purpose, ChallengePurpose::IdTokenSignIn);
    assert_eq!(challenge.user_id, None);
    assert_eq!(challenge.max_attempts, 1);
    assert_eq!(
        challenge.expires_at,
        after(world.now(), Duration::from_mins(10))
    );
    let stored = *challenge.secret_digest.unwrap().as_bytes();
    let bytes = base64url::decode(&nonce).unwrap();
    // The digest has a domain separation text: it is not the plain digest of the nonce.
    assert_ne!(stored.as_slice(), bytes.as_slice());
    assert_ne!(stored, sha256(nonce.as_bytes()));
    assert_ne!(stored, sha256(&bytes));
    let rows = format!("{:?}", world.ports.store.challenges());
    assert!(!rows.contains(&nonce));
}

// The sign-in.

#[test]
fn oac_14_a_sign_in_with_the_cookie_gives_a_session_and_deletes_the_cookie() {
    let world = id_world();
    let mut browser = Browser::default();
    let nonce = new_nonce(&world, &mut browser);
    assert_eq!(browser.cookie(COOKIE), Some(nonce.as_str()));
    let response = send(
        &world,
        &mut browser,
        "oidc",
        &token(&world, &nonce, |_| {}),
        &nonce,
    );
    assert_eq!(response.status(), 200, "{:?}", json(&response));
    let body = json(&response);
    assert_eq!(body["status"], "complete");
    assert_eq!(body["user"]["email"], EMAIL);
    assert!(body.get("session_token").is_none());
    assert!(
        set_cookies(&response).iter().any(
            |cookie| cookie.starts_with(&format!("{COOKIE}=;")) && cookie.contains("Max-Age=0")
        )
    );
    assert_eq!(browser.cookie(COOKIE), None);
    let user = user_of(&world, EMAIL);
    assert_eq!(world.signed_in(&browser), Some(user));
    let row = world.identity("oidc", SUBJECT).unwrap();
    assert_eq!(row.user_id, user);
    let sessions = run(world.ports.store.list_sessions(user, world.now())).unwrap();
    let methods: Vec<_> = sessions[0]
        .1
        .iter()
        .map(|m| (m.method, m.strength))
        .collect();
    assert_eq!(methods, [(AuthMethod::Provider, Strength::PostQuantum)]);
}

#[test]
fn oac_14_a_native_client_with_the_body_transport_gets_no_cookie_and_sends_none() {
    let world = id_world();
    let response = native(&world, &options_path("oidc"), json!({}));
    assert_eq!(response.status(), 200, "{:?}", json(&response));
    assert_eq!(set_cookies(&response), [""; 0]);
    let nonce = nonce_of(&response);
    let body = json!({ "id_token": token(&world, &nonce, |_| {}), "nonce": nonce });
    let response = native(&world, &sign_in_path("oidc"), body);
    assert_eq!(response.status(), 200, "{:?}", json(&response));
    let body = json(&response);
    assert_eq!(body["status"], "complete");
    assert!(body["session_token"].as_str().unwrap().starts_with("pqs_"));
    assert_eq!(set_cookies(&response), [""; 0]);
}

#[test]
fn oac_14_a_browser_cannot_ask_for_the_body_transport_to_skip_the_cookie() {
    let world = id_world();
    let mut browser = Browser::default();
    let nonce = new_nonce(&world, &mut browser);
    let body = json!({
        "id_token": token(&world, &nonce, |_| {}),
        "nonce": nonce,
        "token_transport": "body",
    });
    // A request from the page of a different browser, with no cookie.
    let response = world.send(Browser::default().request(
        Method::POST,
        &sign_in_path("oidc"),
        &body.to_string(),
    ));
    assert_eq!(
        problem(&response),
        (403, String::from("origin_not_allowed"))
    );
    // The nonce stays open for its own browser.
    let response = send(
        &world,
        &mut browser,
        "oidc",
        &token(&world, &nonce, |_| {}),
        &nonce,
    );
    assert_eq!(json(&response)["status"], "complete");
}

#[test]
fn oac_14_a_missing_or_a_different_cookie_gives_wrong_browser_and_the_nonce_stays_open() {
    let world = id_world();
    let mut browser = Browser::default();
    let nonce = new_nonce(&world, &mut browser);
    let id_token = token(&world, &nonce, |_| {});
    let mut other = Browser::default();
    let response = send(&world, &mut other, "oidc", &id_token, &nonce);
    assert_eq!(problem(&response), (403, String::from("wrong_browser")));
    // A browser with its own nonce in the cookie.
    new_nonce(&world, &mut other);
    let response = send(&world, &mut other, "oidc", &id_token, &nonce);
    assert_eq!(problem(&response), (403, String::from("wrong_browser")));
    assert_eq!(world.signed_in(&other), None);
    let response = send(&world, &mut browser, "oidc", &id_token, &nonce);
    assert_eq!(json(&response)["status"], "complete");
}

#[test]
fn oac_14_an_unknown_or_a_used_nonce_gives_invalid_token() {
    let world = id_world();
    let mut browser = Browser::default();
    let unknown = base64url::encode(&[7; 32]);
    browser.cookies.insert(
        COOKIE.to_owned(),
        (unknown.clone(), pqauth_codec::cookie::SameSite::Strict),
    );
    let response = send(
        &world,
        &mut browser,
        "oidc",
        &token(&world, &unknown, |_| {}),
        &unknown,
    );
    assert_eq!(problem(&response), (401, String::from("invalid_token")));

    let mut browser = Browser::default();
    let nonce = new_nonce(&world, &mut browser);
    let id_token = token(&world, &nonce, |_| {});
    let cookie = browser.cookies.clone();
    let response = send(&world, &mut browser, "oidc", &id_token, &nonce);
    assert_eq!(json(&response)["status"], "complete");
    // The same token and nonce a second time, also with the cookie.
    browser.cookies = cookie;
    let response = send(&world, &mut browser, "oidc", &id_token, &nonce);
    assert_eq!(problem(&response), (401, String::from("invalid_token")));
    // A used nonce gives invalid_token before the check of the cookie.
    let response = send(&world, &mut Browser::default(), "oidc", &id_token, &nonce);
    assert_eq!(problem(&response), (401, String::from("invalid_token")));
    let user = user_of(&world, EMAIL);
    assert_eq!(world.ports.store.session_count(user), 1);
}

#[test]
fn oac_14_a_nonce_expires_at_exactly_10_minutes() {
    let world = id_world();
    let mut browser = Browser::default();
    let nonce = new_nonce(&world, &mut browser);
    world.ports.clock.advance(Duration::from_mins(10));
    let response = send(
        &world,
        &mut browser,
        "oidc",
        &token(&world, &nonce, |_| {}),
        &nonce,
    );
    assert_eq!(problem(&response), (401, String::from("invalid_token")));
    // An expired nonce gives invalid_token before the check of the cookie.
    let response = send(
        &world,
        &mut Browser::default(),
        "oidc",
        &token(&world, &nonce, |_| {}),
        &nonce,
    );
    assert_eq!(problem(&response), (401, String::from("invalid_token")));

    let mut browser = Browser::default();
    let nonce = new_nonce(&world, &mut browser);
    world
        .ports
        .clock
        .advance(Duration::from_mins(10) - Duration::from_micros(1));
    let response = send(
        &world,
        &mut browser,
        "oidc",
        &token(&world, &nonce, |_| {}),
        &nonce,
    );
    assert_eq!(json(&response)["status"], "complete");
}

#[test]
fn oac_14_the_nonce_of_the_token_must_be_exactly_the_nonce_of_the_request() {
    let world = id_world();
    let mut browser = Browser::default();
    let nonce = new_nonce(&world, &mut browser);
    let other = new_nonce(&world, &mut Browser::default());
    let changes: [Change; 4] = [
        Box::new(|c| c["nonce"] = json!(other.clone())),
        Box::new(|c| {
            c.as_object_mut().unwrap().remove("nonce");
        }),
        Box::new(|c| c["nonce"] = json!(format!("{nonce} "))),
        Box::new(|c| c["nonce"] = json!(nonce.to_uppercase())),
    ];
    for change in changes {
        let response = send(
            &world,
            &mut browser,
            "oidc",
            &token(&world, &nonce, change),
            &nonce,
        );
        assert_eq!(problem(&response), (401, String::from("invalid_token")));
    }
    // A failed verification does not claim the nonce.
    assert_eq!(browser.cookie(COOKIE), Some(nonce.as_str()));
    let response = send(
        &world,
        &mut browser,
        "oidc",
        &token(&world, &nonce, |_| {}),
        &nonce,
    );
    assert_eq!(json(&response)["status"], "complete");
}

#[test]
fn oac_14_a_token_that_is_too_old_or_from_a_different_issuer_gives_invalid_token() {
    let world = id_world();
    let mut browser = Browser::default();
    let nonce = new_nonce(&world, &mut browser);
    let changes: [Change; 3] = [
        // The maximum age is 10 minutes, and the clock skew adds 60 seconds.
        Box::new(|c| c["iat"] = json!(c["iat"].as_u64().unwrap() - 661)),
        Box::new(|c| c["iss"] = json!("https://other.example")),
        Box::new(|c| c["exp"] = json!(c["iat"].as_u64().unwrap() - 61)),
    ];
    for change in changes {
        let response = send(
            &world,
            &mut browser,
            "oidc",
            &token(&world, &nonce, change),
            &nonce,
        );
        assert_eq!(problem(&response), (401, String::from("invalid_token")));
    }
    let response = send(
        &world,
        &mut browser,
        "oidc",
        &token(&world, &nonce, |_| {}),
        &nonce,
    );
    assert_eq!(json(&response)["status"], "complete");
}

#[test]
fn oac_14_two_requests_that_find_one_open_nonce_give_one_session() {
    let world = Arc::new(id_world());
    let mut browser = Browser::default();
    let nonce = new_nonce(&world, &mut browser);
    let id_token = token(&world, &nonce, |_| {});
    // The second request runs after the lookup of the first request. Thus the two requests
    // find an open challenge, and only the claim stops the first request.
    let second = Arc::new(Mutex::new(None));
    {
        let (world2, browser2, id_token2, nonce2, second2) = (
            Arc::clone(&world),
            browser.clone(),
            id_token.clone(),
            nonce.clone(),
            Arc::clone(&second),
        );
        world.double.after("find_id_token_challenge", move || {
            let mut browser = browser2;
            let response = send(&world2, &mut browser, "oidc", &id_token2, &nonce2);
            *second2.lock().unwrap() = Some(response);
        });
    }
    let first = send(&world, &mut browser, "oidc", &id_token, &nonce);
    let second = second.lock().unwrap().take().unwrap();
    assert_eq!(second.status(), 200);
    assert_eq!(problem(&first), (401, String::from("invalid_token")));
    let user = user_of(&world, EMAIL);
    assert_eq!(world.ports.store.session_count(user), 1);
}

#[test]
fn oac_14_a_nonce_claimed_during_the_verification_gives_invalid_token() {
    let world = Arc::new(id_world());
    let mut browser = Browser::default();
    let nonce = new_nonce(&world, &mut browser);
    let id_token = token(&world, &nonce, |_| {});
    // The second request runs while the first request fetches the keys of the provider. Thus
    // the first request passed its checks of the challenge, and only the claim stops it.
    let second = Arc::new(Mutex::new(None));
    {
        let (world2, browser2, id_token2, nonce2, second2) = (
            Arc::clone(&world),
            browser.clone(),
            id_token.clone(),
            nonce.clone(),
            Arc::clone(&second),
        );
        world.idp.during(JWKS, move || {
            let mut browser = browser2;
            let response = send(&world2, &mut browser, "oidc", &id_token2, &nonce2);
            *second2.lock().unwrap() = Some(response);
        });
    }
    let first = send(&world, &mut browser, "oidc", &id_token, &nonce);
    let second = second.lock().unwrap().take().unwrap();
    assert_eq!(second.status(), 200);
    assert_eq!(problem(&first), (401, String::from("invalid_token")));
    let user = user_of(&world, EMAIL);
    assert_eq!(world.ports.store.session_count(user), 1);
}

#[test]
fn oac_14_the_redirect_flow_of_a_different_tab_continues_after_an_options_request() {
    let world = id_world();
    let mut browser = Browser::default();
    let sent = browser.start(&world, "oidc");
    let flow_cookie = browser.cookie(FLOW).unwrap().to_owned();
    let response = options(&world, &mut browser, "oidc");
    assert!(
        set_cookies(&response)
            .iter()
            .all(|cookie| cookie.starts_with(&format!("{COOKIE}=")))
    );
    assert_eq!(browser.cookie(FLOW), Some(flow_cookie.as_str()));
    oidc::answer(&world, Some(&ml_token(&claims(&world, sent.get("nonce")))));
    let response = oidc::come_back(&world, &mut browser, &sent, "");
    assert_eq!(location(&response), WELCOME);
    // The redirect flow does not use the nonce of the options.
    assert!(browser.cookie(COOKIE).is_some());
}

#[test]
fn oac_14_a_sign_in_does_not_change_the_cookie_of_the_redirect_flow() {
    let world = id_world();
    let mut browser = Browser::default();
    browser.start(&world, "oidc");
    let flow_cookie = browser.cookie(FLOW).unwrap().to_owned();
    let response = sign_in(&world, &mut browser);
    assert_eq!(json(&response)["status"], "complete");
    assert!(
        set_cookies(&response)
            .iter()
            .all(|cookie| !cookie.starts_with(&format!("{FLOW}=")))
    );
    assert_eq!(browser.cookie(FLOW), Some(flow_cookie.as_str()));
}

#[test]
fn oac_14_one_nonce_has_no_provider_and_signs_in_one_time() {
    let world = id_world();
    let mut browser = Browser::default();
    // The page asks for the nonce of `oidc`, and the person selects Google.
    let nonce = new_nonce(&world, &mut browser);
    let cookie = browser.cookies.clone();
    let google = rs_token(&google_claims(&world, &nonce, GOOGLE_CLIENT));
    let response = send(&world, &mut browser, "google", &google, &nonce);
    assert_eq!(json(&response)["status"], "complete");
    assert!(world.identity("google", GOOGLE_SUBJECT).is_some());
    browser.cookies = cookie;
    let response = send(
        &world,
        &mut browser,
        "oidc",
        &token(&world, &nonce, |_| {}),
        &nonce,
    );
    assert_eq!(problem(&response), (401, String::from("invalid_token")));
}

#[test]
fn oac_14_without_the_setting_or_for_an_unknown_provider_the_routes_give_not_found() {
    // `oidc` without the setting, and the OAuth 2 provider GitHub.
    let world = world_with(|config| {
        world::provider(config, "oidc").id_token_sign_in = false;
        world::provider(config, "oidc").native_client_ids.clear();
    });
    let mut browser = Browser::default();
    let nonce = new_nonce_at(&world, &mut browser, "google");
    for provider in ["oidc", "github", "unknown"] {
        let response = options(&world, &mut browser, provider);
        assert_eq!(
            problem(&response),
            (404, String::from("not_found")),
            "{provider}"
        );
        let response = send(&world, &mut browser, provider, "a.b.c", &nonce);
        assert_eq!(
            problem(&response),
            (404, String::from("not_found")),
            "{provider}"
        );
    }
    // The nonce stays open.
    let google = rs_token(&google_claims(&world, &nonce, GOOGLE_CLIENT));
    let response = send(&world, &mut browser, "google", &google, &nonce);
    assert_eq!(json(&response)["status"], "complete");
}

fn new_nonce_at(world: &World, browser: &mut Browser, provider: &str) -> String {
    let response = options(world, browser, provider);
    assert_eq!(response.status(), 200, "{:?}", json(&response));
    nonce_of(&response)
}

// The audience.

#[test]
fn oac_14_google_accepts_the_web_client_and_the_native_client_in_aud() {
    let world = id_world();
    let mut browser = Browser::default();
    let response = options(&world, &mut browser, "google");
    assert_eq!(json(&response)["client_id"], GOOGLE_CLIENT);
    for (n, client) in [GOOGLE_CLIENT, GOOGLE_NATIVE].into_iter().enumerate() {
        let mut browser = Browser::default();
        let nonce = new_nonce_at(&world, &mut browser, "google");
        let mut value = google_claims(&world, &nonce, client);
        value["sub"] = json!(format!("{GOOGLE_SUBJECT}{n}"));
        value["email"] = json!(format!("ada{n}@example.com"));
        let response = send(&world, &mut browser, "google", &rs_token(&value), &nonce);
        assert_eq!(json(&response)["status"], "complete", "{client}");
    }
}

#[test]
fn oac_14_an_unlisted_aud_or_azp_gives_invalid_token() {
    let world = id_world();
    let mut browser = Browser::default();
    let nonce = new_nonce_at(&world, &mut browser, "google");
    let changes: [fn(&mut Value); 4] = [
        |c| c["aud"] = json!("other.apps.googleusercontent.com"),
        |c| c["azp"] = json!("other.apps.googleusercontent.com"),
        |c| c["aud"] = json!([GOOGLE_NATIVE, "other.apps.googleusercontent.com"]),
        |c| c["aud"] = json!([]),
    ];
    for change in changes {
        let mut value = google_claims(&world, &nonce, GOOGLE_NATIVE);
        change(&mut value);
        let response = send(&world, &mut browser, "google", &rs_token(&value), &nonce);
        assert_eq!(problem(&response), (401, String::from("invalid_token")));
    }
    // A native client identifier of a different provider is not on the list of Google.
    let mut value = google_claims(&world, &nonce, NATIVE);
    value["azp"] = json!(NATIVE);
    let response = send(&world, &mut browser, "google", &rs_token(&value), &nonce);
    assert_eq!(problem(&response), (401, String::from("invalid_token")));
}

#[test]
fn oac_14_the_redirect_flow_refuses_a_native_client_identifier() {
    let world = id_world();
    let response = oidc::round_trip(&world, &mut Browser::default(), |nonce| {
        let mut value = claims(&world, nonce);
        value["aud"] = json!(NATIVE);
        Some(ml_token(&value))
    });
    assert_eq!(location(&response), oops("invalid_token"));
    let response = oidc::round_trip(&world, &mut Browser::default(), |nonce| {
        let mut value = claims(&world, nonce);
        value["aud"] = json!([CLIENT_ID, NATIVE]);
        value["azp"] = json!(NATIVE);
        Some(ml_token(&value))
    });
    assert_eq!(location(&response), oops("invalid_token"));
    // With an `aud` of the client identifier only, the redirect flow continues.
    let response = oidc::round_trip(&world, &mut Browser::default(), |nonce| {
        Some(ml_token(&claims(&world, nonce)))
    });
    assert_eq!(location(&response), WELCOME);
}

#[test]
fn oac_14_a_native_client_identifier_signs_in_at_oidc() {
    let world = id_world();
    let mut browser = Browser::default();
    let nonce = new_nonce(&world, &mut browser);
    let id_token = token(&world, &nonce, |c| {
        c["aud"] = json!(NATIVE);
        c["azp"] = json!(NATIVE);
    });
    let response = send(&world, &mut browser, "oidc", &id_token, &nonce);
    assert_eq!(json(&response)["status"], "complete");
}

#[test]
fn oac_14_required_claims_give_permission_denied_and_do_not_claim_the_nonce() {
    let world = world_with(|config| {
        let domains = vec![String::from("example.com")];
        world::provider(config, "google").required_claims = vec![(String::from("hd"), domains)];
    });
    let mut browser = Browser::default();
    let nonce = new_nonce_at(&world, &mut browser, "google");
    let mut value = google_claims(&world, &nonce, GOOGLE_CLIENT);
    value["hd"] = json!("other.example");
    let response = send(&world, &mut browser, "google", &rs_token(&value), &nonce);
    assert_eq!(problem(&response), (403, String::from("permission_denied")));
    assert_eq!(world.find_user("ada@example.com"), None);
    let value = google_claims(&world, &nonce, GOOGLE_CLIENT);
    let response = send(&world, &mut browser, "google", &rs_token(&value), &nonce);
    assert_eq!(json(&response)["status"], "complete");
}

// The profile.

#[test]
fn oac_14_the_profile_comes_only_from_the_id_token() {
    let world = id_world();
    requests(&world);
    let response = sign_in(&world, &mut Browser::default());
    assert_eq!(json(&response)["status"], "complete");
    assert_eq!(requests(&world), [DOCUMENT, JWKS]);
    // A token with no address: no request to the userinfo endpoint.
    let mut browser = Browser::default();
    let nonce = new_nonce(&world, &mut browser);
    let id_token = token(&world, &nonce, |c| {
        c["sub"] = json!("no-address");
        c.as_object_mut().unwrap().remove("email");
        c.as_object_mut().unwrap().remove("email_verified");
    });
    let response = send(&world, &mut browser, "oidc", &id_token, &nonce);
    assert_eq!(problem(&response).1, "email_required");
    assert_eq!(requests(&world), [""; 0]);
}

#[test]
fn oac_14_no_provider_token_is_stored_and_the_earlier_tokens_do_not_change() {
    let world = id_world();
    let response = oidc::round_trip(&world, &mut Browser::default(), |nonce| {
        Some(ml_token(&claims(&world, nonce)))
    });
    assert_eq!(location(&response), WELCOME);
    let before = world.identity("oidc", SUBJECT).unwrap();
    assert!(before.tokens.is_some());
    world.ports.clock.advance(Duration::from_mins(1));
    let mut browser = Browser::default();
    let nonce = new_nonce(&world, &mut browser);
    let body = json!({
        "id_token": token(&world, &nonce, |c| c["email"] = json!("new@example.com")),
        "nonce": nonce,
        "access_token": "client-access-token",
        "refresh_token": "client-refresh-token",
    });
    let response = browser.call(
        &world,
        Method::POST,
        &sign_in_path("oidc"),
        &body.to_string(),
    );
    assert_eq!(json(&response)["status"], "complete");
    assert_eq!(world.identity("oidc", SUBJECT).unwrap(), before);

    // A new identity has no tokens.
    let mut browser = Browser::default();
    let nonce = new_nonce(&world, &mut browser);
    let id_token = token(&world, &nonce, |c| {
        c["sub"] = json!("second-subject");
        c["email"] = json!("second@example.com");
    });
    let response = send(&world, &mut browser, "oidc", &id_token, &nonce);
    assert_eq!(json(&response)["status"], "complete");
    let row = world.identity("oidc", "second-subject").unwrap();
    assert_eq!(row.tokens, None);
    let text = format!("{:?}", world.ports.store);
    for secret in ["client-access-token", "client-refresh-token"] {
        assert!(!text.contains(secret));
    }
    let _ = (ACCESS, REFRESH);
}

#[test]
fn oac_14_microsoft_gives_the_subject_with_the_tenant_and_the_rule_of_xms_edov() {
    let world = id_world();
    let mut browser = Browser::default();
    let nonce = new_nonce_at(&world, &mut browser, "microsoft");
    let value = ms_claims(&world, &nonce);
    let response = send(&world, &mut browser, "microsoft", &rs_token(&value), &nonce);
    assert_eq!(
        json(&response)["status"],
        "complete",
        "{:?}",
        json(&response)
    );
    let row = world
        .identity("microsoft", &format!("{MS_TENANT}:{MS_SUBJECT}"))
        .unwrap();
    assert!(row.email_verified);
    assert!(world.identity("microsoft", MS_SUBJECT).is_none());

    // With no `xms_edov`, the address is not verified.
    let mut browser = Browser::default();
    let nonce = new_nonce_at(&world, &mut browser, "microsoft");
    let mut value = ms_claims(&world, &nonce);
    value["sub"] = json!("other-subject");
    value["email"] = json!("other@example.com");
    value.as_object_mut().unwrap().remove("xms_edov");
    let response = send(&world, &mut browser, "microsoft", &rs_token(&value), &nonce);
    assert_eq!(problem(&response).1, "email_not_verified");
}

#[test]
fn oac_14_a_google_address_with_no_hd_gives_account_link_required() {
    let world = world_with(|config| world::provider(config, "google").trusted = true);
    let user = world.user(1, true);
    let mut browser = Browser::default();
    let nonce = new_nonce_at(&world, &mut browser, "google");
    let mut value = google_claims(&world, &nonce, GOOGLE_CLIENT);
    value["email"] = json!("user1@example.com");
    value.as_object_mut().unwrap().remove("hd");
    let response = send(&world, &mut browser, "google", &rs_token(&value), &nonce);
    assert_eq!(problem(&response).1, "account_link_required");
    assert_eq!(world.identities(user), []);
    // With `hd`, Google controls the address, and the identity links.
    let mut browser = Browser::default();
    let nonce = new_nonce_at(&world, &mut browser, "google");
    let mut value = google_claims(&world, &nonce, GOOGLE_CLIENT);
    value["email"] = json!("user1@example.com");
    let response = send(&world, &mut browser, "google", &rs_token(&value), &nonce);
    assert_eq!(json(&response)["status"], "complete");
    assert_eq!(world.identities(user).len(), 1);
}

#[test]
fn oac_14_an_address_of_an_account_that_exists_does_not_link_without_trust() {
    let world = id_world();
    let user = world.user(1, true);
    let mut browser = Browser::default();
    let nonce = new_nonce(&world, &mut browser);
    let id_token = token(&world, &nonce, |c| c["email"] = json!("user1@example.com"));
    let response = send(&world, &mut browser, "oidc", &id_token, &nonce);
    assert_eq!(problem(&response).1, "account_link_required");
    assert_eq!(world.identities(user), []);
}

// The result.

#[test]
fn oac_14_a_second_factor_gives_a_challenge() {
    let world = World::with(
        |config| {
            oidc::add(config);
            enable(config, "oidc", &[]);
        },
        |builder, ports| {
            let config = pqauth_two_factor::TwoFactorConfig::default();
            builder.feature(pqauth_two_factor::TwoFactor::new(
                config,
                ports.store.clone(),
            ))
        },
    );
    oidc::serve(&world);
    let response = sign_in(&world, &mut Browser::default());
    assert_eq!(json(&response)["status"], "complete");
    let user = user_of(&world, EMAIL);
    second_factor(&world, user);
    let mut browser = Browser::default();
    let response = sign_in(&world, &mut browser);
    let body = json(&response);
    assert_eq!(body["status"], "challenge_required", "{body:?}");
    assert_eq!(
        body["challenge"]["methods"],
        json!(["totp", "recovery_code"])
    );
    assert!(browser.cookie("__Host-pqauth.challenge").is_some());
    assert_eq!(browser.cookie(COOKIE), None);
    assert_eq!(world.signed_in(&browser), None);
}

/// Writes an active second factor of `user`.
fn second_factor(world: &World, user: UserId) {
    use pqauth_crypto::seal::{self, SealPurpose};
    use pqauth_two_factor::store::{StoredTotp, TotpAlgorithm, TotpStatus, TwoFactorStore as _};
    use pqauth_types::EnrollmentId;
    let store = &world.ports.store;
    let mut row = StoredTotp {
        user_id: user,
        enrollment: EnrollmentId::new(world.now(), [1; 10]).unwrap(),
        secret: seal::seal(
            &pqauth_testkit::fixtures::keyring(),
            SealPurpose::TotpSeed,
            user.to_string().as_bytes(),
            &[7; 20],
            &pqauth_testkit::FakeEntropy::with_seed(5),
        )
        .unwrap(),
        algorithm: TotpAlgorithm::Sha256,
        status: TotpStatus::Pending,
        last_step: None,
        created_at: world.now(),
        confirmed_at: None,
    };
    assert!(run(store.write_pending_totp(&row)).unwrap());
    row.status = TotpStatus::Active;
    let earlier = Timestamp::from_unix_micros(0).unwrap();
    assert!(run(store.activate_totp(&row, 1, world.now(), earlier, &[])).unwrap());
}

#[test]
fn oac_14_ses_12_the_confirmation_of_a_social_sign_in_gives_a_device_confirmation() {
    let world = extended(
        |_| {},
        |builder| {
            let mut sessions = SessionConfig::default();
            sessions.confirm_provider_sign_in = true;
            builder.sessions(sessions)
        },
    );
    // A sign-in that creates the account is exempt.
    let response = sign_in(&world, &mut Browser::default());
    assert_eq!(json(&response)["status"], "complete");
    // A new browser of the same account must confirm.
    let mut browser = Browser::default();
    let response = sign_in(&world, &mut browser);
    let body = json(&response);
    assert_eq!(body["status"], "challenge_required", "{body:?}");
    assert_eq!(body["challenge"]["methods"], json!(["device_confirmation"]));
    assert_eq!(world.signed_in(&browser), None);
}

#[test]
fn oac_14_ses_12_a_native_client_must_confirm_in_the_browser_except_for_a_new_account() {
    let world = extended(
        |_| {},
        |builder| {
            let mut sessions = SessionConfig::default();
            sessions.confirm_provider_sign_in = true;
            builder.sessions(sessions)
        },
    );
    let native_sign_in = || {
        let response = native(&world, &options_path("oidc"), json!({}));
        let nonce = nonce_of(&response);
        let body = json!({ "id_token": token(&world, &nonce, |_| {}), "nonce": nonce });
        native(&world, &sign_in_path("oidc"), body)
    };
    // A sign-in that creates the account is exempt.
    let response = native_sign_in();
    assert_eq!(
        json(&response)["status"],
        "complete",
        "{:?}",
        json(&response)
    );
    let user = user_of(&world, EMAIL);
    assert_eq!(world.ports.store.session_count(user), 1);
    // A native client has no cookies. Thus it cannot confirm, and the application must use the
    // redirect flow in the system browser.
    let response = native_sign_in();
    assert_eq!(problem(&response), (403, String::from("handoff_required")));
    assert_eq!(world.ports.store.session_count(user), 1);
    // The document of the route has the code.
    let route = world
        .auth
        .routes()
        .find(|route| route.operation.as_str() == "oauth_client.id_token_sign_in")
        .unwrap();
    assert!(
        (route.describe)()
            .errors
            .contains(&ErrorCode::HandoffRequired)
    );
}

#[test]
fn oac_14_the_sign_in_route_declares_each_code_of_the_kernel_sign_in() {
    let world = id_world();
    let route = world
        .auth
        .routes()
        .find(|route| route.operation.as_str() == "oauth_client.id_token_sign_in")
        .unwrap();
    let errors = (route.describe)().errors;
    // `complete_sign_in` gives `invalid_credentials` if the user is gone before the session.
    for code in [ErrorCode::HandoffRequired, ErrorCode::InvalidCredentials] {
        assert!(errors.contains(&code), "{code:?}");
    }
}

/// A hook that refuses each sign-in as an application that blocks the account.
#[derive(Clone)]
struct Blocks;

impl Hooks for Blocks {
    fn sign_in_completing<'a>(
        &'a self,
        _: &'a SignInCompleting,
    ) -> BoxFuture<'a, Result<HookDecision, HookError>> {
        let refusal = Refusal::AccountDisabled("The application blocks the account.".into());
        Box::pin(async move { Ok(HookDecision::Refuse(refusal)) })
    }
}

#[test]
fn oac_14_a_blocked_or_a_deleted_user_does_not_sign_in() {
    let world = extended(|_| {}, |builder| builder.hooks(Blocks));
    let mut browser = Browser::default();
    let response = sign_in(&world, &mut browser);
    assert_eq!(problem(&response), (403, String::from("account_disabled")));
    assert_eq!(world.signed_in(&browser), None);

    let world = id_world();
    let response = sign_in(&world, &mut Browser::default());
    assert_eq!(json(&response)["status"], "complete");
    let user = user_of(&world, EMAIL);
    run(world.ports.store.delete_user(user, world.now())).unwrap();
    let mut browser = Browser::default();
    let response = sign_in(&world, &mut browser);
    assert_eq!(problem(&response).1, "account_link_required");
    assert_eq!(world.signed_in(&browser), None);
    assert_eq!(world.find_user(EMAIL), None);
}

#[test]
fn oac_14_pol_8_no_part_of_the_token_or_the_nonce_is_in_an_event_an_error_or_a_header() {
    let world = id_world();
    let mut browser = Browser::default();
    let nonce = new_nonce(&world, &mut browser);
    let refused = token(&world, &nonce, |c| c["aud"] = json!("refused-client"));
    let mut texts = Vec::new();
    for (token, nonce) in [
        (refused.as_str(), nonce.as_str()),
        (refused.as_str(), "unknown-nonce-text"),
    ] {
        let response = send(&world, &mut browser, "oidc", token, nonce);
        assert_eq!(response.status(), 401);
        texts.push(format!("{:?} {:?}", response.headers(), response.body()));
    }
    let mut other = Browser::default();
    let response = send(&world, &mut other, "oidc", &refused, &nonce);
    assert_eq!(problem(&response).1, "wrong_browser");
    texts.push(format!("{:?} {:?}", response.headers(), response.body()));
    let accepted = token(&world, &nonce, |_| {});
    let response = send(&world, &mut browser, "oidc", &accepted, &nonce);
    assert_eq!(json(&response)["status"], "complete");
    texts.push(format!("{:?}", response.headers()));
    texts.push(format!("{:?}", world.event_list()));
    let mut secrets = vec![
        refused.as_str(),
        accepted.as_str(),
        nonce.as_str(),
        "unknown-nonce-text",
    ];
    secrets.extend(refused.split('.'));
    secrets.extend(accepted.split('.'));
    for text in &texts {
        for secret in &secrets {
            assert!(
                !text.contains(secret),
                "{} in {text}",
                &secret[..8.min(secret.len())]
            );
        }
    }
}

#[test]
fn oac_14_the_capabilities_document_lists_the_providers_with_the_setting() {
    let world = id_world();
    let document = capabilities(&world.auth);
    let providers = vec![
        String::from("oidc"),
        String::from("google"),
        "microsoft".into(),
    ];
    assert_eq!(document.id_token_sign_in, Some(providers));
    // The field is additive: the earlier members stay.
    let body = serde_json::to_value(&document).unwrap();
    assert_eq!(body["providers"].as_array().unwrap().len(), 7);
    assert!(
        body["sign_in_methods"]
            .as_array()
            .unwrap()
            .contains(&json!("oauth"))
    );
    assert_eq!(
        body["id_token_sign_in"],
        json!(["oidc", "google", "microsoft"])
    );
    // With no provider with the setting, the list is empty.
    let world = World::new();
    assert_eq!(capabilities(&world.auth).id_token_sign_in, Some(Vec::new()));
}

#[test]
fn oac_14_the_routes_have_the_limit_of_a_sign_in_for_each_client_address() {
    // Many options requests do not use the limit of the sign-ins. Each page load can ask for a
    // nonce.
    let world = limited(|_| {}, |builder| builder);
    let mut browser = Browser::default();
    for _ in 0..20 {
        assert_eq!(options(&world, &mut browser, "oidc").status(), 200);
    }
    // The sign-in route stops after 5 requests from one client address.
    let mut codes = Vec::new();
    for _ in 0..6 {
        let response = send(&world, &mut browser, "oidc", "a.b.c", "nonce");
        codes.push(response.status().as_u16());
    }
    assert_eq!(codes, [401, 401, 401, 401, 401, 429]);

    // The options route has the default limit.
    let world = limited(
        |_| {},
        |builder| {
            builder.rate_limits(RateLimits {
                default: Limit::new(3, Duration::from_mins(1)),
                ..RateLimits::default()
            })
        },
    );
    let mut browser = Browser::default();
    let mut codes = Vec::new();
    for _ in 0..4 {
        codes.push(options(&world, &mut browser, "oidc").status().as_u16());
    }
    assert_eq!(codes, [200, 200, 200, 429]);
}
