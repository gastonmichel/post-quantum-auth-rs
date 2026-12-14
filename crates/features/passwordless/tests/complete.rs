//! `POST /v1/sign-in/email/complete`: the link and the code complete the sign-in in the
//! browser that asked for them (PWL-1, PWL-2, PWL-3).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod world;

use core::time::Duration;

use pqauth_core::sign_in::CHALLENGE_COOKIE;
use pqauth_core::user::UserStore as _;
use pqauth_passwordless::store::PasswordlessStore as _;
use pqauth_testkit::now_or_never;
use pqauth_types::Email;
use world::{Browser, World, json, problem};

fn relaxed() -> World {
    World::with(
        |mut config| {
            config.same_device = false;
            config
        },
        |builder| builder,
    )
}

fn allow_sign_up() -> World {
    World::with(
        |mut config| {
            config.allow_sign_up = true;
            config
        },
        |builder| builder,
    )
}

/// Asks for a sign-in for `email` in `browser`, and gives the challenge identifier.
fn ask(world: &World, browser: &mut Browser, email: &str) -> String {
    let response = browser.ask(world, email);
    assert_eq!(response.status(), 202);
    json(&response)["challenge_id"].as_str().unwrap().to_owned()
}

#[test]
fn pwl_1_the_link_signs_in_the_browser_that_asked_for_it() {
    let world = World::new();
    let user = world.user(1);
    let mut browser = Browser::default();
    ask(&world, &mut browser, "user1@example.com");
    let response = browser.open_link(&world, &world.link_token());
    assert_eq!(response.status(), 200);
    let body = json(&response);
    assert_eq!(body["status"], "complete");
    assert_eq!(body["user"]["id"], user.to_string());
    assert_eq!(
        body["session"]["methods"],
        serde_json::json!(["email_link"])
    );
    // API-7: the complete sign-in clears the challenge cookie.
    assert!(browser.cookie(CHALLENGE_COOKIE).is_none());
}

#[test]
fn pwl_2_the_link_in_a_different_browser_gives_403_wrong_browser() {
    let world = World::new();
    world.user(1);
    let mut asked = Browser::default();
    ask(&world, &mut asked, "user1@example.com");
    let token = world.link_token();
    let mut other = Browser::default();
    let response = other.open_link(&world, &token);
    assert_eq!(problem(&response), (403, String::from("wrong_browser")));
    // The challenge stays open for the browser that asked for it.
    assert_eq!(asked.open_link(&world, &token).status(), 200);
}

#[test]
fn pwl_1_the_link_is_single_use() {
    let world = World::new();
    world.user(1);
    let mut browser = Browser::default();
    ask(&world, &mut browser, "user1@example.com");
    let token = world.link_token();
    let binding = browser.cookie(CHALLENGE_COOKIE).unwrap().to_owned();
    assert_eq!(browser.open_link(&world, &token).status(), 200);
    browser
        .cookies
        .insert(String::from(CHALLENGE_COOKIE), binding);
    let response = browser.open_link(&world, &token);
    assert_eq!(
        problem(&response),
        (410, String::from("challenge_consumed"))
    );
}

#[test]
fn pwl_1_the_link_expires_after_its_lifetime() {
    let world = World::new();
    world.user(1);
    let mut browser = Browser::default();
    ask(&world, &mut browser, "user1@example.com");
    let token = world.link_token();
    world.ports.clock.advance(Duration::from_mins(10));
    let response = browser.open_link(&world, &token);
    assert_eq!(problem(&response), (410, String::from("challenge_expired")));
}

#[test]
fn pwl_1_a_new_request_makes_the_earlier_link_invalid() {
    let world = World::new();
    world.user(1);
    let mut browser = Browser::default();
    ask(&world, &mut browser, "user1@example.com");
    let first = world.link_token();
    world.ports.clock.advance(Duration::from_secs(61));
    ask(&world, &mut browser, "user1@example.com");
    let second = world.link_token();
    let response = browser.open_link(&world, &first);
    assert_eq!(problem(&response), (410, String::from("challenge_expired")));
    assert_eq!(browser.open_link(&world, &second).status(), 200);
}

#[test]
fn pwl_1_an_unknown_token_gives_401_invalid_token() {
    let world = World::new();
    world.user(1);
    let mut browser = Browser::default();
    ask(&world, &mut browser, "user1@example.com");
    let unknown = "pqc_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAB";
    let response = browser.open_link(&world, unknown);
    assert_eq!(problem(&response), (401, String::from("invalid_token")));
    let response = browser.open_link(&world, "not a token");
    assert_eq!(problem(&response), (401, String::from("invalid_token")));
}

#[test]
fn pwl_1_a_body_with_a_token_and_a_code_gives_422() {
    let world = relaxed();
    world.user(1);
    let mut browser = Browser::default();
    let challenge = ask(&world, &mut browser, "user1@example.com");
    let body = serde_json::json!({
        "token": world.link_token(),
        "challenge_id": challenge,
        "code": world.last_link().code,
    })
    .to_string();
    let response = browser.post(&world, world::COMPLETE, &body);
    assert_eq!(problem(&response), (422, String::from("validation_failed")));
}

#[test]
fn pwl_2_without_the_relaxed_setting_a_code_gives_422() {
    let world = World::new();
    world.user(1);
    let mut browser = Browser::default();
    let challenge = ask(&world, &mut browser, "user1@example.com");
    let response = browser.type_code(&world, &challenge, "123456");
    assert_eq!(problem(&response), (422, String::from("validation_failed")));
}

#[test]
fn pwl_1_the_code_signs_in_the_browser_that_asked_for_it() {
    let world = relaxed();
    world.user(1);
    let mut browser = Browser::default();
    let challenge = ask(&world, &mut browser, "user1@example.com");
    let code = world.last_link().code;
    let response = browser.type_code(&world, &challenge, &code);
    assert_eq!(response.status(), 200);
    let body = json(&response);
    assert_eq!(body["status"], "complete");
    assert_eq!(
        body["session"]["methods"],
        serde_json::json!(["email_code"])
    );
}

#[test]
fn pwl_2_the_code_in_a_different_browser_gives_404() {
    let world = relaxed();
    world.user(1);
    let mut asked = Browser::default();
    let challenge = ask(&world, &mut asked, "user1@example.com");
    let code = world.last_link().code;
    let mut other = Browser::default();
    let response = other.type_code(&world, &challenge, &code);
    assert_eq!(problem(&response), (404, String::from("not_found")));
    // API-7: a missing binding counts no attempt, and the challenge stays open.
    assert_eq!(asked.type_code(&world, &challenge, &code).status(), 200);
}

#[test]
fn pwl_1_the_code_and_the_link_share_one_challenge() {
    let world = relaxed();
    world.user(1);
    let mut browser = Browser::default();
    let challenge = ask(&world, &mut browser, "user1@example.com");
    let message = world.last_link();
    let binding = browser.cookie(CHALLENGE_COOKIE).unwrap().to_owned();
    assert_eq!(browser.open_link(&world, &world.link_token()).status(), 200);
    browser
        .cookies
        .insert(String::from(CHALLENGE_COOKIE), binding);
    let response = browser.type_code(&world, &challenge, &message.code);
    assert_eq!(
        problem(&response),
        (410, String::from("challenge_consumed"))
    );
}

fn wrong(code: &str) -> String {
    let digit = (code.as_bytes()[0] - b'0' + 1) % 10;
    format!("{digit}{}", &code[1..])
}

#[test]
fn pwl_1_the_fifth_wrong_code_closes_the_challenge() {
    let world = relaxed();
    world.user(1);
    let mut browser = Browser::default();
    let challenge = ask(&world, &mut browser, "user1@example.com");
    let code = world.last_link().code;
    for _ in 0..5 {
        let response = browser.type_code(&world, &challenge, &wrong(&code));
        assert_eq!(
            problem(&response),
            (401, String::from("invalid_credentials"))
        );
    }
    let response = browser.type_code(&world, &challenge, &code);
    assert_eq!(
        problem(&response),
        (410, String::from("challenge_consumed"))
    );
}

#[test]
fn pwl_1_a_code_that_is_not_six_digits_gives_422_and_counts_no_attempt() {
    let world = relaxed();
    world.user(1);
    let mut browser = Browser::default();
    let challenge = ask(&world, &mut browser, "user1@example.com");
    let code = world.last_link().code;
    for text in ["12345", "1234567", "abcdef"] {
        let response = browser.type_code(&world, &challenge, text);
        assert_eq!(problem(&response), (422, String::from("validation_failed")));
    }
    for _ in 0..4 {
        browser.type_code(&world, &challenge, &wrong(&code));
    }
    assert_eq!(browser.type_code(&world, &challenge, &code).status(), 200);
}

#[test]
fn pwl_3_a_successful_challenge_marks_the_address_as_verified() {
    let world = World::new();
    let user = world.unverified_user(1);
    let mut browser = Browser::default();
    ask(&world, &mut browser, "user1@example.com");
    let at = world.now();
    assert_eq!(browser.open_link(&world, &world.link_token()).status(), 200);
    let stored = now_or_never(world.ports.store.find_user(user))
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(stored.email_verified_at, Some(at));
}

#[test]
fn pwl_3_with_allow_sign_up_the_link_creates_a_verified_user() {
    let world = allow_sign_up();
    let mut browser = Browser::default();
    let body = serde_json::json!({ "email": "New@example.com", "name": "New User" }).to_string();
    assert_eq!(browser.post(&world, world::REQUEST, &body).status(), 202);
    let response = browser.open_link(&world, &world.link_token());
    assert_eq!(response.status(), 200);
    let body = json(&response);
    assert_eq!(body["status"], "complete");
    let email = Email::new("new@example.com");
    let user = now_or_never(world.ports.store.find_user_by_email(&email))
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(body["user"]["id"], user.id.to_string());
    assert_eq!(user.name.as_deref(), Some("New User"));
    assert!(user.email_verified_at.is_some());
}

#[test]
fn ses_2_remember_me_false_gives_a_session_cookie_with_no_max_age() {
    let world = World::new();
    world.user(1);
    let mut browser = Browser::default();
    let body =
        serde_json::json!({ "email": "user1@example.com", "remember_me": false }).to_string();
    assert_eq!(browser.post(&world, world::REQUEST, &body).status(), 202);
    let response = browser.open_link(&world, &world.link_token());
    assert_eq!(response.status(), 200);
    let session = response
        .headers()
        .get_all(http::header::SET_COOKIE)
        .iter()
        .map(|value| value.to_str().unwrap().to_owned())
        .find(|value| value.starts_with("__Host-pqauth.session="))
        .unwrap();
    assert!(!session.contains("Max-Age"), "{session}");
}

#[test]
fn pwl_1_a_link_for_an_earlier_address_gives_no_session_and_verifies_nothing() {
    let world = World::new();
    let user = world.unverified_user(1);
    let mut browser = Browser::default();
    ask(&world, &mut browser, "user1@example.com");
    // The address of the user changes after the request. The kernel function of an email
    // change is not on this branch. Thus the test writes the user row again.
    world.ports.store.insert_user(pqauth_core::user::User {
        id: user,
        email: Some(Email::new("other@example.com")),
        email_verified_at: None,
        name: Some(String::from("User 1")),
    });
    let response = browser.open_link(&world, &world.link_token());
    assert_eq!(problem(&response), (410, String::from("challenge_expired")));
    assert_eq!(world.ports.store.session_count(user), 0);
    let stored = now_or_never(world.ports.store.find_user(user))
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(stored.email_verified_at, None);
}

#[test]
fn pwl_2_a_code_from_an_earlier_configuration_gives_422() {
    let world = relaxed();
    let user = world.user(1);
    let mut browser = Browser::default();
    let challenge = ask(&world, &mut browser, "user1@example.com");
    let code = world.last_link().code;
    // The application turns same_device on again. The stored challenge keeps its code MAC.
    let strict = World::on_ports(
        world.ports.clone(),
        |config| config,
        |builder| builder,
        |ports| ports.store.clone(),
    );
    let response = browser.type_code(&strict, &challenge, &code);
    assert_eq!(problem(&response), (422, String::from("validation_failed")));
    assert_eq!(strict.ports.store.session_count(user), 0);
}
