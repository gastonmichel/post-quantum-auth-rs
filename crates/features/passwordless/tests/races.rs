//! A completion and a concurrent operation at an exact place in the completion (PWL-1,
//! SES-11). The store of the feature runs a step of the test between two calls.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod world;

use core::time::Duration;

use pqauth_core::challenge::{Challenge, ChallengePurpose};
use pqauth_crypto::token::{self, TokenKind};
use pqauth_passwordless::store::{PasswordlessStore as _, PendingEmailSignIn};
use pqauth_testkit::{FakeEntropy, MemoryStore, now_or_never};
use pqauth_types::{ChallengeId, Email, Timestamp};
use world::hooked::{Hooked, Steps};
use world::{Browser, World, json, problem};

/// A world whose feature store runs the steps of `steps`.
fn hooked(same_device: bool, steps: &Steps) -> World {
    let steps = steps.clone();
    World::with_store(
        |mut config| {
            config.same_device = same_device;
            config
        },
        |builder| builder,
        |ports| Hooked {
            inner: ports.store.clone(),
            steps,
        },
    )
}

fn at(micros: i64) -> Timestamp {
    Timestamp::from_unix_micros(micros).unwrap()
}

/// Writes a new challenge for `email` at the time `now`, as a new request does (PWL-1).
fn new_request(store: &MemoryStore, email: &str, now: Timestamp) {
    let entropy = FakeEntropy::with_seed(9);
    let secret = token::generate(TokenKind::OneTime, &entropy).unwrap();
    let challenge = Challenge {
        id: ChallengeId::new(now, [9; 10]).unwrap(),
        purpose: ChallengePurpose::EmailSignIn,
        user_id: None,
        secret_digest: Some(token::digest(&secret)),
        attempts: 0,
        max_attempts: 5,
        created_at: now,
        expires_at: at(now.unix_micros() + 600_000_000),
        consumed_at: None,
        denied_after_sign_in: None,
    };
    let pending = PendingEmailSignIn {
        email: Email::new(email),
        name: None,
        persistent: true,
        binding_digest: token::digest(&secret),
        code: None,
    };
    now_or_never(store.replace_email_sign_in(&challenge, &pending))
        .unwrap()
        .unwrap();
}

#[test]
fn pwl_1_a_link_that_a_new_request_replaced_during_the_completion_gives_no_session() {
    let steps = Steps::default();
    let world = hooked(true, &steps);
    let user = world.user(1);
    let mut browser = Browser::default();
    browser.ask(&world, "user1@example.com");
    let token = world.link_token();
    // The new request comes after the completion read the challenge, at a later time.
    let (clock, store, start) = (
        world.ports.clock.clone(),
        world.ports.store.clone(),
        world.now(),
    );
    *steps.after_find.lock().unwrap() = Some(Box::new(move || {
        clock.advance(Duration::from_secs(61));
        new_request(
            &store,
            "user1@example.com",
            at(start.unix_micros() + 61_000_000),
        );
    }));
    let response = browser.open_link(&world, &token);
    assert_eq!(problem(&response).0, 410, "{}", json(&response));
    assert_eq!(world.ports.store.session_count(user), 0);
}

#[test]
fn pwl_1_a_code_that_expires_during_the_completion_gives_no_session() {
    let steps = Steps::default();
    let world = hooked(false, &steps);
    let user = world.user(1);
    let mut browser = Browser::default();
    let response = browser.ask(&world, "user1@example.com");
    let challenge = json(&response)["challenge_id"].as_str().unwrap().to_owned();
    let code = world.last_link().code;
    // The lifetime ends after the completion read the challenge.
    let clock = world.ports.clock.clone();
    *steps.after_find.lock().unwrap() = Some(Box::new(move || {
        clock.advance(Duration::from_mins(10));
    }));
    let response = browser.type_code(&world, &challenge, &code);
    assert_eq!(problem(&response), (410, String::from("challenge_expired")));
    assert_eq!(world.ports.store.session_count(user), 0);
}

#[test]
fn pwl_1_a_link_that_expires_during_the_completion_gives_no_session() {
    let steps = Steps::default();
    let world = hooked(true, &steps);
    let user = world.user(1);
    let mut browser = Browser::default();
    browser.ask(&world, "user1@example.com");
    let token = world.link_token();
    let clock = world.ports.clock.clone();
    *steps.after_find.lock().unwrap() = Some(Box::new(move || {
        clock.advance(Duration::from_mins(10));
    }));
    let response = browser.open_link(&world, &token);
    assert_eq!(problem(&response), (410, String::from("challenge_expired")));
    assert_eq!(world.ports.store.session_count(user), 0);
}
