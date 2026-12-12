//! The scenarios of the password change and of the first password (CRD-6, SES-3, SES-5,
//! SES-6, ADP-20).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod world;

use core::time::Duration;

use http::header::COOKIE;
use http::{Method, Request};
use pqauth_core::mail::{OutboundEmail, PasswordChangeCause};
use pqauth_credentials::store::CredentialStore as _;
use pqauth_http::Buffered;
use pqauth_testkit::now_or_never;
use world::{Browser, World, json, problem};

const CHANGE: &str = "/v1/password/change";
const SET: &str = "/v1/password/set";
const SIGN_IN: &str = "/v1/sign-in/password";
const SESSION: &str = "__Host-pqauth.session";
const GOOD: &str = "correct horse battery staple";
const NEW: &str = "a new and long enough password";

fn change_body(current: &str, new: &str) -> String {
    serde_json::json!({"current_password": current, "new_password": new}).to_string()
}

fn sign_in_body(password: &str) -> String {
    serde_json::json!({"email": "user1@example.com", "password": password}).to_string()
}

/// Gives the body of `GET /v1/session` for `browser`.
fn current_session(world: &World, browser: &Browser) -> serde_json::Value {
    let mut request = Request::builder().method(Method::GET).uri("/v1/session");
    if let Some(token) = browser.cookie(SESSION) {
        request = request.header(COOKIE, format!("{SESSION}={token}"));
    }
    let response = world.send(request.body(Buffered::from(Vec::new())).unwrap());
    json(&response)
}

#[test]
fn ses_6_a_password_change_revokes_the_other_sessions_and_rotates_the_token() {
    let world = World::new();
    let user = world.password_user(1, GOOD);
    let mut browser = world.session_browser(user, 1);
    let other = world.session_browser(user, 2);
    let before = browser.cookie(SESSION).unwrap().to_owned();
    let response = browser.post(&world, CHANGE, &change_body(GOOD, NEW));
    assert_eq!(response.status(), 204, "{}", world::text(&response));
    let after = browser.cookie(SESSION).unwrap().to_owned();
    assert_ne!(before, after);
    assert_eq!(world.ports.store.session_count(user), 1);
    assert!(current_session(&world, &browser)["session"].is_object());
    assert!(current_session(&world, &other)["session"].is_null());
    let messages = world.messages();
    let Some(OutboundEmail::PasswordChanged(message)) = messages.last() else {
        panic!("the outbox has no PasswordChanged message: {messages:?}");
    };
    assert_eq!(message.cause, PasswordChangeCause::Change);
    let mut known = world.known_browser(user, 3);
    let response = known.post(&world, SIGN_IN, &sign_in_body(NEW));
    assert_eq!(json(&response)["status"], "complete");
    let response = known.post(&world, SIGN_IN, &sign_in_body(GOOD));
    assert_eq!(
        problem(&response),
        (401, String::from("invalid_credentials"))
    );
}

#[test]
fn crd_6_a_password_change_needs_the_current_password() {
    let world = World::new();
    let user = world.password_user(1, GOOD);
    let mut browser = world.session_browser(user, 1);
    let other = world.session_browser(user, 2);
    let response = browser.post(
        &world,
        CHANGE,
        &change_body("a wrong password, but long", NEW),
    );
    assert_eq!(
        problem(&response),
        (401, String::from("invalid_credentials"))
    );
    assert_eq!(world.ports.store.session_count(user), 2);
    assert!(current_session(&world, &other)["session"].is_object());
    assert_eq!(world.messages(), []);
}

#[test]
fn crd_6_a_password_change_needs_a_fresh_session() {
    let world = World::new();
    let user = world.password_user(1, GOOD);
    let mut browser = world.session_browser(user, 1);
    world.ports.clock.advance(Duration::from_mins(16));
    let response = browser.post(&world, CHANGE, &change_body(GOOD, NEW));
    assert_eq!(
        problem(&response),
        (403, String::from("reauthentication_required"))
    );
}

#[test]
fn crd_6_a_new_password_that_the_policy_rejects_changes_nothing() {
    let world = World::new();
    let user = world.password_user(1, GOOD);
    let mut browser = world.session_browser(user, 1);
    let response = browser.post(&world, CHANGE, &change_body(GOOD, "too short"));
    assert_eq!(problem(&response), (422, String::from("validation_failed")));
    assert_eq!(json(&response)["errors"][0]["code"], "too_short");
    let mut known = world.known_browser(user, 3);
    let response = known.post(&world, SIGN_IN, &sign_in_body(GOOD));
    assert_eq!(json(&response)["status"], "complete");
}

#[test]
fn crd_6_set_password_gives_a_first_password_to_an_account_with_none() {
    let world = World::new();
    let user = world.user(1);
    let mut browser = world.session_browser(user, 1);
    let body = serde_json::json!({"password": NEW}).to_string();
    let response = browser.post(&world, SET, &body);
    assert_eq!(response.status(), 204, "{}", world::text(&response));
    assert!(
        now_or_never(world.ports.store.find_password(user))
            .unwrap()
            .unwrap()
            .is_some()
    );
    let mut known = world.known_browser(user, 3);
    let response = known.post(&world, SIGN_IN, &sign_in_body(NEW));
    assert_eq!(json(&response)["status"], "complete");
}

#[test]
fn crd_6_set_password_refuses_an_account_that_has_a_password() {
    let world = World::new();
    let user = world.password_user(1, GOOD);
    let mut browser = world.session_browser(user, 1);
    let body = serde_json::json!({"password": NEW}).to_string();
    let response = browser.post(&world, SET, &body);
    assert_eq!(problem(&response), (409, String::from("already_exists")));
}

#[test]
fn crd_6_set_password_needs_a_fresh_session() {
    let world = World::new();
    let user = world.user(1);
    let mut browser = world.session_browser(user, 1);
    world.ports.clock.advance(Duration::from_mins(16));
    let body = serde_json::json!({"password": NEW}).to_string();
    let response = browser.post(&world, SET, &body);
    assert_eq!(
        problem(&response),
        (403, String::from("reauthentication_required"))
    );
}
