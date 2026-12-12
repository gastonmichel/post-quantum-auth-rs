//! The scenarios of sign-up (CRD-1, CRD-4).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod world;

use pqauth_core::mail::OutboundEmail;
use pqauth_types::Email;
use serde_json::json;
use world::{Browser, World, json};

const SIGN_UP: &str = "/v1/sign-up/password";

#[test]
fn crd_1_sign_up_gives_202_verification_required_and_sends_a_verify_email_message() {
    let world = World::new();
    let response = Browser::default().post(&world, SIGN_UP, r#"{"email":"ada@example.com"}"#);
    assert_eq!(response.status(), 202);
    assert_eq!(json(&response), json!({"status": "verification_required"}));
    let messages = world.messages();
    let [OutboundEmail::VerifyEmail(message)] = messages.as_slice() else {
        panic!("{messages:?}");
    };
    assert_eq!(message.to, Email::new("ada@example.com"));
}

/// Each header of a response: the name and the bytes of the value.
type Headers = Vec<(String, Vec<u8>)>;

/// Gives the status, each header and the body of a response, as bytes.
fn wire(response: &http::Response<pqauth_http::Buffered>) -> (u16, Headers, Vec<u8>) {
    let headers = response
        .headers()
        .iter()
        .map(|(name, value)| (name.as_str().to_owned(), value.as_bytes().to_vec()))
        .collect();
    (
        response.status().as_u16(),
        headers,
        response.body().bytes().to_vec(),
    )
}

#[test]
fn crd_1_sign_up_gives_the_same_response_for_a_registered_address() {
    let new = World::new();
    let registered = World::new();
    registered.user(1);
    let body = r#"{"email":"user1@example.com","name":"Ada"}"#;
    let first = Browser::default().post(&new, SIGN_UP, body);
    let second = Browser::default().post(&registered, SIGN_UP, body);
    assert_eq!(first.status(), 202);
    // QA-4: the two responses are the same byte for byte: status, headers and body.
    assert_eq!(wire(&first), wire(&second));
    assert!(matches!(
        new.messages().as_slice(),
        [OutboundEmail::VerifyEmail(_)]
    ));
    assert!(matches!(
        registered.messages().as_slice(),
        [OutboundEmail::AccountExists(_)]
    ));
}

#[test]
fn crd_1_the_account_exists_message_links_to_the_sign_in_page() {
    let world = World::new();
    world.user(1);
    Browser::default().post(&world, SIGN_UP, r#"{"email":"USER1@example.com"}"#);
    let messages = world.messages();
    let [OutboundEmail::AccountExists(message)] = messages.as_slice() else {
        panic!("{messages:?}");
    };
    assert_eq!(
        message.link,
        format!("{}/sign-in", pqauth_testkit::fixtures::BASE_URL)
    );
    assert_eq!(message.display_name.as_deref(), Some("User 1"));
    assert!(!message.link.contains("token="));
}

#[test]
fn crd_4_the_verify_email_link_opens_the_page_of_the_application_with_a_token() {
    let world = World::new();
    Browser::default().post(&world, SIGN_UP, r#"{"email":"ada@example.com"}"#);
    let messages = world.messages();
    let [OutboundEmail::VerifyEmail(message)] = messages.as_slice() else {
        panic!("{messages:?}");
    };
    let page = format!(
        "{}/verify-email?token=pqc_",
        pqauth_testkit::fixtures::BASE_URL
    );
    assert!(message.link.starts_with(&page), "{}", message.link);
    let hour = core::time::Duration::from_secs(3600);
    assert_eq!(
        message.expires_at.unix_micros(),
        i64::try_from((pqauth_testkit::fixtures::START + hour).as_micros()).unwrap()
    );
}

#[test]
fn crd_4_sign_up_sets_the_challenge_cookie_that_binds_the_browser() {
    let world = World::new();
    let mut browser = Browser::default();
    browser.post(&world, SIGN_UP, r#"{"email":"ada@example.com"}"#);
    let binding = browser.cookie("__Host-pqauth.challenge").unwrap();
    assert!(binding.starts_with("pqc_"));
}

#[test]
fn arc_13_sign_up_in_the_closed_mode_gives_the_same_202_and_sends_no_message() {
    let world = World::with(
        |config| config,
        |builder| builder.sign_up_mode(pqauth_core::users::SignUpMode::Closed),
    );
    let response = Browser::default().post(&world, SIGN_UP, r#"{"email":"ada@example.com"}"#);
    assert_eq!(response.status(), 202);
    assert_eq!(json(&response), json!({"status": "verification_required"}));
    assert_eq!(world.messages(), []);
}

#[test]
fn crd_1_sign_up_with_a_text_that_is_not_an_address_gives_validation_failed() {
    let world = World::new();
    let response = Browser::default().post(&world, SIGN_UP, r#"{"email":"ada"}"#);
    assert_eq!(
        world::problem(&response),
        (422, String::from("validation_failed"))
    );
    assert_eq!(world.messages(), []);
}

#[test]
fn crd_1_sign_up_with_two_at_signs_or_a_space_gives_validation_failed() {
    let world = World::new();
    for email in ["a@b@c", "ada lovelace@example.com"] {
        let body = serde_json::json!({ "email": email }).to_string();
        let response = Browser::default().post(&world, SIGN_UP, &body);
        assert_eq!(
            world::problem(&response),
            (422, String::from("validation_failed")),
            "{email}"
        );
    }
    assert_eq!(world.messages(), []);
}
