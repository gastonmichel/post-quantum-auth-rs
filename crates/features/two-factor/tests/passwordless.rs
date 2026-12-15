//! The second factor after a sign-in with an email link (TFA-1, PWL-1).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod world;

use std::cell::RefCell;

use pqauth_core::mail::OutboundEmail;
use pqauth_passwordless::{Passwordless, PasswordlessConfig};
use pqauth_testkit::MemoryStore;
use world::{Browser, SESSION_COOKIE, World, json, text};

#[test]
fn tfa_1_pwl_1_an_email_link_of_a_user_with_an_active_factor_gives_a_challenge_and_no_session() {
    // The two features use the one store of the fake ports.
    let shared: RefCell<Option<MemoryStore>> = RefCell::new(None);
    let world = World::with_store(
        |ports| {
            *shared.borrow_mut() = Some(ports.store.clone());
            ports.store.clone()
        },
        |builder| {
            let store = shared.borrow_mut().take().unwrap();
            builder.feature(Passwordless::new(PasswordlessConfig::default(), store))
        },
    );
    let user = world.user(1);
    let (secret, _) = world.enrolled(user);
    let sessions = world.ports.store.session_count(user);

    let mut browser = Browser::default();
    let body = serde_json::json!({"email": "user1@example.com"}).to_string();
    let response = browser.post(&world, "/v1/sign-in/email", &body);
    assert_eq!(response.status(), 202, "{}", text(&response));
    let messages = world.messages();
    let Some(OutboundEmail::SignInLink(message)) = messages.last() else {
        panic!("the outbox has no SignInLink message: {messages:?}");
    };
    let query = message.link.split_once('?').unwrap().1;
    let token = query
        .split('&')
        .find_map(|pair| pair.strip_prefix("token="))
        .unwrap();

    let body = serde_json::json!({"token": token}).to_string();
    let response = browser.post(&world, "/v1/sign-in/email/complete", &body);
    assert_eq!(response.status(), 200, "{}", text(&response));
    let reply = json(&response);
    assert_eq!(reply["status"], "challenge_required", "{reply}");
    assert!(reply.get("session").is_none(), "{reply}");
    assert_eq!(
        reply["challenge"]["methods"],
        serde_json::json!(["totp", "recovery_code"])
    );
    assert!(!browser.cookies.contains_key(SESSION_COOKIE));
    assert_eq!(world.ports.store.session_count(user), sessions);

    // The answer of the second factor completes the sign-in.
    let id = reply["challenge"]["id"].as_str().unwrap().parse().unwrap();
    let answer = serde_json::json!({"method": "totp", "code": world.code(&secret)});
    let response = world.verify(&mut browser, id, &answer);
    assert_eq!(response.status(), 200, "{}", text(&response));
    let reply = json(&response);
    assert_eq!(reply["status"], "complete");
    assert_eq!(reply["session"]["assurance"], 2);
    assert!(browser.cookies.contains_key(SESSION_COOKIE));
    assert_eq!(world.ports.store.session_count(user), sessions + 1);
}
