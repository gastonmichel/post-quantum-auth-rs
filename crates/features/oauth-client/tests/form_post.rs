//! The answer with a form for an `OpenID` Connect provider (OAC-15, OAC-1, API-5).
//!
//! The provider of the tests is the provider `oidc` of the test world with `form_post`. The
//! test writes its documents and its tokens itself, and it sends no request to a provider.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod world;

use http::Response;
use pqauth_codec::cookie::SameSite;
use pqauth_http::Buffered;
use pqauth_oauth_client::{OAuthClientConfig, ResponseMode};
use serde_json::json;
use world::oidc::{self, ISSUER, SUBJECT};
use world::{Browser, Sent, WELCOME, World, error_page, location, problem, provider};

const PATH: &str = "/v1/oauth/callback/oidc";
const FLOW_POST: &str = "__Host-pqauth.oauth-post";

/// A world with the provider `oidc` with `form_post`, after `change`.
fn form_world(change: impl FnOnce(&mut OAuthClientConfig)) -> World {
    let world = World::configured(|config| {
        oidc::add(config);
        provider(config, "oidc").definition.response_mode = ResponseMode::FormPost;
        change(config);
    });
    oidc::serve(&world);
    world
}

/// Starts a sign-in, and gives the ID token of the flow to the token endpoint.
fn start(world: &World, browser: &mut Browser) -> Sent {
    let sent = browser.start(world, "oidc");
    let token = oidc::ml_token(&oidc::claims(world, sent.get("nonce")));
    oidc::answer(world, Some(&token));
    sent
}

/// Sends the form of the flow `sent` from `origin`, with the fields `extra`.
fn post(
    world: &World,
    browser: &mut Browser,
    sent: &Sent,
    origin: &str,
    extra: &str,
) -> Response<Buffered> {
    let form = format!("code=the-code&state={}{extra}", sent.get("state"));
    browser.post_form(world, PATH, origin, &form)
}

#[test]
fn oac_15_an_openid_connect_provider_answers_with_a_form_from_the_origin_of_its_issuer() {
    let world = form_world(|_| {});
    let mut browser = Browser::default();
    let sent = start(&world, &mut browser);
    assert_eq!(sent.get("response_mode"), "form_post");
    assert_eq!(sent.get("response_type"), "code");
    assert_eq!(browser.cookies[FLOW_POST].1, SameSite::None);
    let response = post(&world, &mut browser, &sent, ISSUER, "");
    assert_eq!(location(&response), WELCOME);
    assert!(world.signed_in(&browser).is_some());
    assert!(world.identity("oidc", SUBJECT).is_some());
    assert_eq!(browser.cookie(FLOW_POST), None);
}

#[test]
fn oac_15_api_5_the_form_from_each_other_origin_is_refused() {
    let world = form_world(|_| {});
    let mut browser = Browser::default();
    let sent = start(&world, &mut browser);
    for origin in [
        "https://evil.example",
        "https://login.oidc.example",
        "http://oidc.example",
        "https://oidc.example:8443",
        "null",
    ] {
        let response = post(&world, &mut browser, &sent, origin, "");
        assert_eq!(response.status().as_u16(), 403, "{origin}");
    }
    // The flow is still open for the origin of the issuer.
    let response = post(&world, &mut browser, &sent, ISSUER, "");
    assert_eq!(location(&response), WELCOME);
}

#[test]
fn oac_15_an_additional_origin_cannot_send_the_form() {
    const OTHER: &str = "https://login.oidc-cdn.example";
    let world = form_world(|config| {
        let oidc = provider(config, "oidc").definition.oidc.as_mut().unwrap();
        oidc.additional_origins = vec![OTHER.into()].into();
    });
    let mut browser = Browser::default();
    let sent = start(&world, &mut browser);
    let response = post(&world, &mut browser, &sent, OTHER, "");
    assert_eq!(response.status().as_u16(), 403);
    let response = post(&world, &mut browser, &sent, ISSUER, "");
    assert_eq!(location(&response), WELCOME);
}

#[test]
fn oac_15_an_authorization_endpoint_at_a_different_origin_gives_unavailable() {
    const OTHER: &str = "https://login.oidc-cdn.example";
    let world = form_world(|config| {
        let oidc = provider(config, "oidc").definition.oidc.as_mut().unwrap();
        oidc.additional_origins = vec![OTHER.into()].into();
    });
    let mut document = oidc::document();
    document["authorization_endpoint"] = json!(format!("{OTHER}/authorize"));
    world.idp.always(oidc::DOCUMENT, &document);
    let mut browser = Browser::default();
    let response = browser.call(
        &world,
        http::Method::POST,
        "/v1/sign-in/oauth/oidc",
        &json!({ "redirect_to": "/welcome", "error_redirect_to": "/oops" }).to_string(),
    );
    assert_eq!(problem(&response).1, "unavailable");
    // The server stored no flow, and the browser has no flow cookie.
    assert!(world.ports.store.challenges().is_empty());
    assert_eq!(browser.cookie(FLOW_POST), None);
}

#[test]
fn oac_15_the_same_document_operates_for_a_provider_with_the_query() {
    const OTHER: &str = "https://login.oidc-cdn.example";
    let world = form_world(|config| {
        let oidc = provider(config, "oidc");
        oidc.definition.response_mode = ResponseMode::Query;
        let definition = oidc.definition.oidc.as_mut().unwrap();
        definition.additional_origins = vec![OTHER.into()].into();
    });
    let mut document = oidc::document();
    document["authorization_endpoint"] = json!(format!("{OTHER}/authorize"));
    world.idp.always(oidc::DOCUMENT, &document);
    let sent = Browser::default().start(&world, "oidc");
    assert_eq!(sent.endpoint, format!("{OTHER}/authorize"));
}

#[test]
fn oac_15_an_id_token_in_the_form_has_no_effect() {
    let world = form_world(|_| {});
    let mut browser = Browser::default();
    let sent = start(&world, &mut browser);
    let mut other = oidc::claims(&world, sent.get("nonce"));
    other["sub"] = json!("other-subject");
    other["email"] = json!("eve@example.com");
    let extra = format!("&id_token={}", oidc::ml_token(&other));
    let response = post(&world, &mut browser, &sent, ISSUER, &extra);
    assert_eq!(location(&response), WELCOME);
    assert!(world.identity("oidc", SUBJECT).is_some());
    assert!(world.identity("oidc", "other-subject").is_none());
    assert!(world.find_user("eve@example.com").is_none());
}

#[test]
fn oac_15_oac_1_the_form_needs_the_flow_cookie_of_the_browser() {
    let world = form_world(|_| {});
    let mut browser = Browser::default();
    let sent = start(&world, &mut browser);
    // No cookie.
    let response = post(&world, &mut Browser::default(), &sent, ISSUER, "");
    assert_eq!(location(&response), error_page("wrong_browser"));
    // The cookie of a different flow.
    let mut other = Browser::default();
    start(&world, &mut other);
    let response = post(&world, &mut other, &sent, ISSUER, "");
    assert_eq!(location(&response), error_page("wrong_browser"));
    assert_eq!(world.signed_in(&other), None);
    // The flow stays open for its own browser.
    let token = oidc::ml_token(&oidc::claims(&world, sent.get("nonce")));
    oidc::answer(&world, Some(&token));
    let response = post(&world, &mut browser, &sent, ISSUER, "");
    assert_eq!(location(&response), WELCOME);
}

#[test]
fn oac_15_the_query_callback_does_not_accept_a_form_provider() {
    let world = form_world(|_| {});
    let mut browser = Browser::default();
    let sent = start(&world, &mut browser);
    let response = oidc::come_back(&world, &mut browser, &sent, "");
    assert_eq!(location(&response), error_page("not_found"));
    assert_eq!(world.signed_in(&browser), None);
}
