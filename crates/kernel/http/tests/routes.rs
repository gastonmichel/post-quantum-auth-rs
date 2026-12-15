//! One success test for each kernel route, and one test for each error code that the route documents.
//!
//! Each test calls the service with an `http::Request`, and the fake ports of `pqauth-testkit`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod world;

use core::time::Duration;

use http::Method;
use pqauth_testkit::now_or_never;
use world::{Browser, GOOD_CODE, World, json, problem, set_cookie, sign_in_body, text};

const SESSION: &str = "__Host-pqauth.session";
const CHALLENGE: &str = "__Host-pqauth.challenge";
const DEVICE: &str = "__Host-pqauth.device";

/// A time after the fresh period of 15 minutes, and before the idle expiry (SES-2, SES-5).
const NOT_FRESH: Duration = Duration::from_mins(16);

/// A well-formed session identifier that no session has.
const UNKNOWN_ID: &str = "0193a5e3-0000-7000-8000-000000000000";

fn expect_problem(response: &http::Response<pqauth_http::Buffered>, status: u16, code: &str) {
    assert_eq!(
        problem(response),
        (status, code.to_owned()),
        "{}",
        text(response)
    );
}

// GET /v1/session (API-13)

#[test]
fn api_13_an_anonymous_session_read_returns_200_with_null() {
    let world = World::new();
    let response = Browser::default().send(&world, Method::GET, "/v1/session", "");
    assert_eq!(response.status(), 200);
    assert_eq!(json(&response), serde_json::json!({ "session": null }));
    assert_eq!(response.headers()["cache-control"], "no-store");
}

#[test]
fn api_13_a_session_read_with_a_session_returns_the_session_and_the_user() {
    let world = World::new();
    let user = world.user(1);
    let mut browser = world.signed_in(user);
    let response = browser.send(&world, Method::GET, "/v1/session", "");
    assert_eq!(response.status(), 200);
    let body = json(&response);
    assert_eq!(body["user"]["id"], user.to_string());
    assert_eq!(body["session"]["assurance"], 1);
    assert!(body["session"].get("token").is_none());
}

#[test]
fn ses_1_a_session_cookie_that_gives_no_session_is_cleared() {
    let world = World::new();
    let mut browser = Browser::default();
    browser
        .cookies
        .insert(SESSION.to_owned(), String::from("pqs_unknown"));
    let response = browser.send(&world, Method::GET, "/v1/session", "");
    assert_eq!(json(&response), serde_json::json!({ "session": null }));
    assert_eq!(set_cookie(&response, SESSION).unwrap().max_age, Some(0));
    assert!(browser.cookie(SESSION).is_none());
}

#[test]
fn ses_2_a_request_that_extends_a_persistent_session_sets_the_cookie_again() {
    let world = World::new();
    let mut browser = world.signed_in(world.user(1));
    let token = browser.cookie(SESSION).unwrap().to_owned();
    world.advance(Duration::from_mins(6));
    let response = browser.send(&world, Method::GET, "/v1/session", "");
    let cookie = set_cookie(&response, SESSION).unwrap();
    assert_eq!(cookie.value, token);
    assert_eq!(cookie.max_age, Some(7 * 24 * 60 * 60));
}

#[test]
fn ses_2_a_session_that_is_not_persistent_has_a_cookie_with_no_max_age() {
    let world = World::new();
    let user = world.user(1);
    let mut browser = Browser::default();
    let body = format!(r#"{{"user":"{user}","persistent":false}}"#);
    let response = browser.send(&world, Method::POST, "/v1/sign-in/test", &body);
    let cookie = set_cookie(&response, SESSION).unwrap();
    assert_eq!(cookie.max_age, None);
    world.advance(Duration::from_mins(6));
    let response = browser.send(&world, Method::GET, "/v1/session", "");
    assert!(set_cookie(&response, SESSION).is_none());
}

#[test]
fn ses_2_an_error_response_also_sets_the_cookie_of_an_extended_persistent_session_again() {
    let world = World::new();
    let mut browser = world.signed_in(world.user(1));
    let token = browser.cookie(SESSION).unwrap().to_owned();
    world.advance(NOT_FRESH);
    let response = browser.send(&world, Method::GET, "/v1/sessions", "");
    expect_problem(&response, 403, "reauthentication_required");
    let cookie = set_cookie(&response, SESSION).unwrap();
    assert_eq!(cookie.value, token);
    assert_eq!(cookie.max_age, Some(7 * 24 * 60 * 60));
}

#[test]
fn ses_2_an_error_response_clears_a_stale_session_cookie_and_does_not_set_it() {
    let world = World::new();
    let mut browser = Browser::default();
    browser
        .cookies
        .insert(SESSION.to_owned(), String::from("pqs_unknown"));
    let response = browser.send(&world, Method::GET, "/v1/sessions", "");
    expect_problem(&response, 401, "unauthenticated");
    let cookies: Vec<_> = response
        .headers()
        .get_all("set-cookie")
        .iter()
        .filter(|value| value.to_str().unwrap().starts_with(SESSION))
        .collect();
    assert_eq!(cookies.len(), 1);
    assert_eq!(set_cookie(&response, SESSION).unwrap().max_age, Some(0));
}

// DELETE /v1/session (SES-6)

#[test]
fn ses_6_sign_out_returns_204_and_clears_the_session_cookie() {
    let world = World::new();
    let mut browser = world.signed_in(world.user(1));
    let response = browser.send(&world, Method::DELETE, "/v1/session", "");
    assert_eq!(response.status(), 204);
    assert_eq!(response.body().bytes(), &[] as &[u8]);
    assert!(browser.cookie(SESSION).is_none());
    let response = browser.send(&world, Method::GET, "/v1/session", "");
    assert_eq!(json(&response), serde_json::json!({ "session": null }));
}

#[test]
fn ses_6_sign_out_with_no_session_is_unauthenticated() {
    let world = World::new();
    let response = Browser::default().send(&world, Method::DELETE, "/v1/session", "");
    expect_problem(&response, 401, "unauthenticated");
}

// GET /v1/sessions (SES-6, API-8)

#[test]
fn api_8_the_session_list_has_items_and_no_cursor() {
    let world = World::new();
    let user = world.user(1);
    let _other = world.signed_in(user);
    let mut browser = world.signed_in(user);
    let response = browser.send(&world, Method::GET, "/v1/sessions", "");
    assert_eq!(response.status(), 200);
    let body = json(&response);
    let items = body["items"].as_array().unwrap();
    assert_eq!(items.len(), 2);
    assert_eq!(
        items.iter().filter(|item| item["current"] == true).count(),
        1
    );
    assert!(body.get("next_cursor").is_none());
}

#[test]
fn ses_6_the_session_list_with_no_session_is_unauthenticated() {
    let world = World::new();
    let response = Browser::default().send(&world, Method::GET, "/v1/sessions", "");
    expect_problem(&response, 401, "unauthenticated");
}

#[test]
fn ses_5_the_session_list_with_a_session_that_is_not_fresh_needs_reauthentication() {
    let world = World::new();
    let mut browser = world.signed_in(world.user(1));
    world.advance(NOT_FRESH);
    let response = browser.send(&world, Method::GET, "/v1/sessions", "");
    expect_problem(&response, 403, "reauthentication_required");
}

// DELETE /v1/sessions/{id} (SES-6)

fn session_ids(world: &World, browser: &mut Browser) -> Vec<(String, bool)> {
    let response = browser.send(world, Method::GET, "/v1/sessions", "");
    json(&response)["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| {
            (
                item["id"].as_str().unwrap().to_owned(),
                item["current"] == true,
            )
        })
        .collect()
}

#[test]
fn ses_6_revoke_one_session_returns_204_and_the_session_stops() {
    let world = World::new();
    let user = world.user(1);
    let mut other = world.signed_in(user);
    let mut browser = world.signed_in(user);
    let ids = session_ids(&world, &mut browser);
    let (other_id, _) = ids.iter().find(|(_, current)| !current).unwrap();
    let response = browser.send(
        &world,
        Method::DELETE,
        &format!("/v1/sessions/{other_id}"),
        "",
    );
    assert_eq!(response.status(), 204);
    let response = other.send(&world, Method::GET, "/v1/session", "");
    assert_eq!(json(&response), serde_json::json!({ "session": null }));
}

#[test]
fn ses_6_revoke_one_session_with_no_session_is_unauthenticated() {
    let world = World::new();
    let path = format!("/v1/sessions/{UNKNOWN_ID}");
    let response = Browser::default().send(&world, Method::DELETE, &path, "");
    expect_problem(&response, 401, "unauthenticated");
}

#[test]
fn ses_5_revoke_one_session_with_a_session_that_is_not_fresh_needs_reauthentication() {
    let world = World::new();
    let mut browser = world.signed_in(world.user(1));
    world.advance(NOT_FRESH);
    let path = format!("/v1/sessions/{UNKNOWN_ID}");
    let response = browser.send(&world, Method::DELETE, &path, "");
    expect_problem(&response, 403, "reauthentication_required");
}

#[test]
fn ses_6_revoke_one_session_that_the_user_does_not_have_is_not_found() {
    let world = World::new();
    let mut browser = world.signed_in(world.user(1));
    let path = format!("/v1/sessions/{UNKNOWN_ID}");
    let response = browser.send(&world, Method::DELETE, &path, "");
    expect_problem(&response, 404, "not_found");
}

#[test]
fn api_2_a_malformed_identifier_in_the_path_is_refused_when_the_server_parses_the_request() {
    let world = World::new();
    let mut browser = world.signed_in(world.user(1));
    let response = browser.send(&world, Method::DELETE, "/v1/sessions/not-an-id", "");
    expect_problem(&response, 400, "malformed_request");
}

// POST /v1/sessions/revoke (SES-6)

#[test]
fn ses_6_revoke_all_sessions_except_the_current_one_keeps_the_cookie() {
    let world = World::new();
    let user = world.user(1);
    let mut other = world.signed_in(user);
    let mut browser = world.signed_in(user);
    let response = browser.send(
        &world,
        Method::POST,
        "/v1/sessions/revoke",
        r#"{"keep_current":true}"#,
    );
    assert_eq!(response.status(), 204);
    assert!(set_cookie(&response, SESSION).is_none());
    let response = other.send(&world, Method::GET, "/v1/session", "");
    assert_eq!(json(&response), serde_json::json!({ "session": null }));
    let response = browser.send(&world, Method::GET, "/v1/session", "");
    assert_ne!(json(&response)["session"], serde_json::Value::Null);
}

#[test]
fn ses_6_revoke_all_sessions_with_no_session_is_unauthenticated() {
    let world = World::new();
    let response = Browser::default().send(&world, Method::POST, "/v1/sessions/revoke", "{}");
    expect_problem(&response, 401, "unauthenticated");
}

#[test]
fn ses_5_revoke_all_sessions_with_a_session_that_is_not_fresh_needs_reauthentication() {
    let world = World::new();
    let mut browser = world.signed_in(world.user(1));
    world.advance(NOT_FRESH);
    let response = browser.send(&world, Method::POST, "/v1/sessions/revoke", "{}");
    expect_problem(&response, 403, "reauthentication_required");
}

// GET /v1/devices (SES-11)

/// Signs in with a password on a new browser, and confirms the browser with the link (SES-10).
fn known_browser(world: &World, user: pqauth_types::UserId) -> Browser {
    let mut browser = Browser::default();
    let body = format!(r#"{{"user":"{user}","password":true}}"#);
    let response = browser.send(world, Method::POST, "/v1/sign-in/test", &body);
    assert_eq!(
        json(&response)["challenge"]["methods"],
        serde_json::json!(["device_confirmation"])
    );
    let (id, token) = world.confirmation_link();
    let body = format!(r#"{{"method":"device_confirmation","token":"{token}"}}"#);
    let response = browser.send(
        world,
        Method::POST,
        &format!("/v1/challenges/{id}/verify"),
        &body,
    );
    assert_eq!(response.status(), 200, "{}", text(&response));
    assert!(browser.cookie(DEVICE).is_some());
    browser
}

#[test]
fn ses_11_the_device_list_gives_the_known_devices_of_the_user() {
    let world = World::new();
    let mut browser = known_browser(&world, world.user(1));
    let response = browser.send(&world, Method::GET, "/v1/devices", "");
    assert_eq!(response.status(), 200);
    assert_eq!(json(&response)["items"].as_array().unwrap().len(), 1);
}

#[test]
fn ses_11_the_device_list_with_no_session_is_unauthenticated() {
    let world = World::new();
    let response = Browser::default().send(&world, Method::GET, "/v1/devices", "");
    expect_problem(&response, 401, "unauthenticated");
}

// DELETE /v1/devices/{id} (SES-11)

fn device_id(world: &World, browser: &mut Browser) -> String {
    let response = browser.send(world, Method::GET, "/v1/devices", "");
    json(&response)["items"][0]["id"]
        .as_str()
        .unwrap()
        .to_owned()
}

#[test]
fn ses_11_revoke_one_device_returns_204_and_the_list_is_empty() {
    let world = World::new();
    let mut browser = known_browser(&world, world.user(1));
    let id = device_id(&world, &mut browser);
    let response = browser.send(&world, Method::DELETE, &format!("/v1/devices/{id}"), "");
    assert_eq!(response.status(), 204);
    let response = browser.send(&world, Method::GET, "/v1/devices", "");
    assert_eq!(json(&response)["items"], serde_json::json!([]));
}

#[test]
fn ses_11_revoke_one_device_with_no_session_is_unauthenticated() {
    let world = World::new();
    let path = format!("/v1/devices/{UNKNOWN_ID}");
    let response = Browser::default().send(&world, Method::DELETE, &path, "");
    expect_problem(&response, 401, "unauthenticated");
}

#[test]
fn ses_11_revoke_one_device_with_a_session_that_is_not_fresh_needs_reauthentication() {
    let world = World::new();
    let mut browser = known_browser(&world, world.user(1));
    let id = device_id(&world, &mut browser);
    world.advance(NOT_FRESH);
    let response = browser.send(&world, Method::DELETE, &format!("/v1/devices/{id}"), "");
    expect_problem(&response, 403, "reauthentication_required");
}

#[test]
fn ses_11_revoke_one_device_that_the_user_does_not_have_is_not_found() {
    let world = World::new();
    let mut browser = world.signed_in(world.user(1));
    let path = format!("/v1/devices/{UNKNOWN_ID}");
    let response = browser.send(&world, Method::DELETE, &path, "");
    expect_problem(&response, 404, "not_found");
}

// POST /v1/reauthenticate (SES-5)

#[test]
fn ses_5_reauthenticate_makes_the_session_fresh_and_sets_a_new_cookie() {
    let world = World::new();
    let mut browser = world.signed_in(world.user(1));
    let old = browser.cookie(SESSION).unwrap().to_owned();
    world.advance(NOT_FRESH);
    let body = format!(r#"{{"method":"totp","code":"{GOOD_CODE}"}}"#);
    let response = browser.send(&world, Method::POST, "/v1/reauthenticate", &body);
    assert_eq!(response.status(), 200, "{}", text(&response));
    assert_ne!(browser.cookie(SESSION).unwrap(), old);
    let response = browser.send(&world, Method::GET, "/v1/sessions", "");
    assert_eq!(response.status(), 200);
}

#[test]
fn ses_5_reauthenticate_with_no_session_is_unauthenticated() {
    let world = World::new();
    let body = format!(r#"{{"method":"totp","code":"{GOOD_CODE}"}}"#);
    let response = Browser::default().send(&world, Method::POST, "/v1/reauthenticate", &body);
    expect_problem(&response, 401, "unauthenticated");
}

#[test]
fn ses_5_reauthenticate_with_a_method_that_has_no_verifier_fails_validation() {
    let world = World::new();
    let mut browser = world.signed_in(world.user(1));
    let response = browser.send(
        &world,
        Method::POST,
        "/v1/reauthenticate",
        r#"{"method":"recovery_code","code":"x"}"#,
    );
    expect_problem(&response, 422, "validation_failed");
}

#[test]
fn ses_5_reauthenticate_with_a_password_and_no_feature_that_verifies_it_fails_validation() {
    let world = World::new();
    let mut browser = world.signed_in(world.user(1));
    let response = browser.send(
        &world,
        Method::POST,
        "/v1/reauthenticate",
        r#"{"method":"password","password":"correct horse battery staple"}"#,
    );
    expect_problem(&response, 422, "validation_failed");
}

#[test]
fn api_10_ses_5_reauthenticate_declares_invalid_credentials_for_a_wrong_answer() {
    let world = World::new();
    let mut browser = world.signed_in(world.user(1));
    let response = browser.send(
        &world,
        Method::POST,
        "/v1/reauthenticate",
        r#"{"method":"totp","code":"000000"}"#,
    );
    // The factor verifier refuses the answer (SES-5).
    expect_problem(&response, 401, "invalid_credentials");
    let route = pqauth_core::kernel_routes::KERNEL_ROUTES
        .iter()
        .find(|route| route.path == "/v1/reauthenticate")
        .unwrap();
    let declared = (route.describe)().errors;
    assert!(
        declared.contains(&pqauth_core::ErrorCode::InvalidCredentials),
        "{declared:?}"
    );
}

// POST /v1/challenges/{id}/verify (API-7)

/// Starts a sign-in that asks for a TOTP code. Gives the browser and the challenge identifier.
fn pending(world: &World) -> (Browser, String) {
    let user = world.user(1);
    let mut browser = Browser::default();
    let response = browser.send(world, Method::POST, "/v1/sign-in/test", &sign_in_body(user));
    assert_eq!(response.status(), 200);
    let body = json(&response);
    assert_eq!(body["status"], "challenge_required");
    assert!(body["challenge"].get("binding").is_none());
    assert!(browser.cookie(CHALLENGE).is_some());
    let id = body["challenge"]["id"].as_str().unwrap().to_owned();
    (browser, id)
}

fn totp_body(code: &str) -> String {
    format!(r#"{{"method":"totp","code":"{code}"}}"#)
}

#[test]
fn api_7_verify_completes_the_sign_in_sets_the_session_and_clears_the_challenge_cookie() {
    let world = World::two_factor();
    let (mut browser, id) = pending(&world);
    let path = format!("/v1/challenges/{id}/verify");
    let response = browser.send(&world, Method::POST, &path, &totp_body(GOOD_CODE));
    assert_eq!(response.status(), 200, "{}", text(&response));
    assert_eq!(json(&response)["status"], "complete");
    assert!(browser.cookie(SESSION).is_some());
    assert_eq!(set_cookie(&response, CHALLENGE).unwrap().max_age, Some(0));
}

#[test]
fn api_7_verify_with_no_binding_is_not_found() {
    let world = World::two_factor();
    let (mut browser, id) = pending(&world);
    browser.cookies.remove(CHALLENGE);
    let path = format!("/v1/challenges/{id}/verify");
    let response = browser.send(&world, Method::POST, &path, &totp_body(GOOD_CODE));
    expect_problem(&response, 404, "not_found");
}

#[test]
fn api_7_verify_with_the_link_token_in_a_different_browser_is_wrong_browser() {
    let world = World::new();
    let user = world.user(1);
    let mut browser = Browser::default();
    let body = format!(r#"{{"user":"{user}","password":true}}"#);
    browser.send(&world, Method::POST, "/v1/sign-in/test", &body);
    let (id, token) = world.confirmation_link();
    let body = format!(r#"{{"method":"device_confirmation","token":"{token}"}}"#);
    let path = format!("/v1/challenges/{id}/verify");
    let response = Browser::default().send(&world, Method::POST, &path, &body);
    expect_problem(&response, 403, "wrong_browser");
}

#[test]
fn api_7_verify_after_the_expiry_is_challenge_expired() {
    let world = World::two_factor();
    let (mut browser, id) = pending(&world);
    let cookies = browser.cookies.clone();
    world.advance(Duration::from_hours(1));
    browser.cookies = cookies;
    let path = format!("/v1/challenges/{id}/verify");
    let response = browser.send(&world, Method::POST, &path, &totp_body(GOOD_CODE));
    expect_problem(&response, 410, "challenge_expired");
}

#[test]
fn api_7_verify_of_a_used_challenge_is_challenge_consumed() {
    let world = World::two_factor();
    let (mut browser, id) = pending(&world);
    let binding = browser.cookie(CHALLENGE).unwrap().to_owned();
    let path = format!("/v1/challenges/{id}/verify");
    browser.send(&world, Method::POST, &path, &totp_body(GOOD_CODE));
    browser.cookies.insert(CHALLENGE.to_owned(), binding);
    let response = browser.send(&world, Method::POST, &path, &totp_body(GOOD_CODE));
    expect_problem(&response, 410, "challenge_consumed");
}

#[test]
fn api_7_verify_with_a_wrong_link_token_is_invalid_token() {
    let world = World::new();
    let user = world.user(1);
    let mut browser = Browser::default();
    let body = format!(r#"{{"user":"{user}","password":true}}"#);
    browser.send(&world, Method::POST, "/v1/sign-in/test", &body);
    let (id, _) = world.confirmation_link();
    let body = r#"{"method":"device_confirmation","token":"pqc_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAB"}"#;
    let path = format!("/v1/challenges/{id}/verify");
    let response = browser.send(&world, Method::POST, &path, body);
    expect_problem(&response, 401, "invalid_token");
}

#[test]
fn tfa_1_verify_with_a_kind_that_the_challenge_does_not_accept_fails_validation() {
    let world = World::two_factor();
    let (mut browser, id) = pending(&world);
    let path = format!("/v1/challenges/{id}/verify");
    let body = r#"{"method":"recovery_code","code":"123456"}"#;
    let response = browser.send(&world, Method::POST, &path, body);
    expect_problem(&response, 422, "validation_failed");
}

#[test]
fn ses_12_a_bearer_client_that_must_confirm_its_device_gets_handoff_required() {
    let world = World::new();
    let user = world.user(1);
    let body = format!(r#"{{"user":"{user}","password":true,"token_transport":"body"}}"#);
    let response = world.send(world::plain(Method::POST, "/v1/sign-in/test", &body));
    expect_problem(&response, 403, "handoff_required");
}

// POST /v1/challenges/{id}/deny (SES-11)

#[test]
fn ses_11_deny_with_the_link_token_returns_204() {
    let world = World::new();
    let user = world.user(1);
    let mut browser = Browser::default();
    let body = format!(r#"{{"user":"{user}","password":true}}"#);
    browser.send(&world, Method::POST, "/v1/sign-in/test", &body);
    let (id, token) = world.confirmation_link();
    let path = format!("/v1/challenges/{id}/deny");
    let response = Browser::default().send(
        &world,
        Method::POST,
        &path,
        &format!(r#"{{"token":"{token}"}}"#),
    );
    assert_eq!(response.status(), 204, "{}", text(&response));
}

#[test]
fn ses_11_deny_with_a_wrong_link_token_is_not_found() {
    let world = World::new();
    let user = world.user(1);
    let body = format!(r#"{{"user":"{user}","password":true}}"#);
    Browser::default().send(&world, Method::POST, "/v1/sign-in/test", &body);
    let (id, _) = world.confirmation_link();
    let path = format!("/v1/challenges/{id}/deny");
    let body = r#"{"token":"pqc_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAB"}"#;
    let response = Browser::default().send(&world, Method::POST, &path, body);
    expect_problem(&response, 404, "not_found");
}

#[test]
fn ses_11_a_second_deny_is_challenge_expired() {
    let world = World::new();
    let user = world.user(1);
    let body = format!(r#"{{"user":"{user}","password":true}}"#);
    Browser::default().send(&world, Method::POST, "/v1/sign-in/test", &body);
    let (id, token) = world.confirmation_link();
    let path = format!("/v1/challenges/{id}/deny");
    let body = format!(r#"{{"token":"{token}"}}"#);
    Browser::default().send(&world, Method::POST, &path, &body);
    let response = Browser::default().send(&world, Method::POST, &path, &body);
    expect_problem(&response, 410, "challenge_expired");
}

// The cacheable response (TOK-2)

#[test]
fn tok_2_only_the_cache_effect_gives_a_cacheable_response_and_it_sets_no_cookie() {
    let world = World::new();
    let mut browser = world.signed_in(world.user(1));
    // SES-2: after this time, the request extends the session, and other responses set the cookie.
    world.advance(Duration::from_hours(1));
    let response = browser.send(&world, Method::GET, "/v1/test/cached", "");
    assert_eq!(response.status(), 200);
    assert_eq!(response.headers()["cache-control"], "public, max-age=300");
    assert!(!response.headers().contains_key("set-cookie"));

    let other = browser.send(&world, Method::GET, "/v1/test/none", "");
    assert_eq!(other.headers()["cache-control"], "no-store");
}

#[test]
fn tok_2_a_cacheable_response_does_not_clear_a_stale_session_cookie() {
    let world = World::new();
    let user = world.user(1);
    let mut browser = world.signed_in(user);
    now_or_never(world.auth.store().delete_sessions(user, None))
        .unwrap()
        .unwrap();
    let response = browser.send(&world, Method::GET, "/v1/test/cached", "");
    assert_eq!(response.headers()["cache-control"], "public, max-age=300");
    assert!(!response.headers().contains_key("set-cookie"));
}
