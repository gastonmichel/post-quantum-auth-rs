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

use pqauth_core::challenge::{Challenge, ChallengePurpose, ChallengeStore as _};
use pqauth_core::contracts::Authenticated;
use pqauth_core::mail::OutboundEmail;
use pqauth_core::session::{AuthMethod, Strength};
use pqauth_core::sign_in::complete_sign_in;
use pqauth_core::user::UserStore as _;
use pqauth_core::{Caller, Cx};
use pqauth_credentials::store::{
    CredentialStore as _, EmailChangeStep, PendingEmailChange, StoredPassword,
};
use pqauth_crypto::password::PasswordHash;
use pqauth_crypto::token::{self, TokenKind};
use pqauth_passwordless::store::{PasswordlessStore as _, PendingEmailSignIn};
use pqauth_testkit::{FakeEntropy, MemoryStore, now_or_never};
use pqauth_types::{ChallengeId, Email, Timestamp, UserId};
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

/// Completes a password reset of `user` with the store batch of the credentials feature
/// (CRD-5, SES-11).
fn reset(store: &MemoryStore, user: UserId, now: Timestamp) {
    let challenge = Challenge {
        id: ChallengeId::new(now, [8; 10]).unwrap(),
        purpose: ChallengePurpose::PasswordReset,
        user_id: Some(user),
        secret_digest: None,
        attempts: 0,
        max_attempts: 5,
        created_at: now,
        expires_at: at(now.unix_micros() + 600_000_000),
        consumed_at: None,
        denied_after_sign_in: None,
    };
    now_or_never(store.create_challenge(&challenge))
        .unwrap()
        .unwrap();
    let password = StoredPassword {
        hash: PasswordHash::from_phc("$argon2id$v=19$m=8,t=1,p=1$c2FsdHNhbHQ$aGFzaGhhc2hoYXNo"),
        pepper_version: None,
        reset_required_at: None,
        updated_at: now,
    };
    let revoked = now_or_never(store.complete_password_reset(challenge.id, user, &password, now))
        .unwrap()
        .unwrap();
    assert!(revoked.is_some());
}

/// Denies the sign-ins of `user`, as the deny route does (SES-11).
fn deny(store: &MemoryStore, user: UserId, now: Timestamp) {
    now_or_never(store.deny_sign_ins(user, now))
        .unwrap()
        .unwrap();
}

#[test]
fn ses_11_a_password_reset_ends_an_open_email_link() {
    let world = World::new();
    let user = world.user(1);
    let mut browser = Browser::default();
    browser.ask(&world, "user1@example.com");
    reset(&world.ports.store, user, world.now());
    let response = browser.open_link(&world, &world.link_token());
    assert_eq!(problem(&response).0, 410, "{}", json(&response));
    assert_eq!(world.ports.store.session_count(user), 0);
}

#[test]
fn ses_11_a_deny_ends_an_open_email_code() {
    let world = World::with(
        |mut config| {
            config.same_device = false;
            config
        },
        |builder| builder,
    );
    let user = world.user(1);
    let mut browser = Browser::default();
    let response = browser.ask(&world, "user1@example.com");
    let challenge = json(&response)["challenge_id"].as_str().unwrap().to_owned();
    deny(&world.ports.store, user, world.now());
    let response = browser.type_code(&world, &challenge, &world.last_link().code);
    assert_eq!(problem(&response).0, 410, "{}", json(&response));
    assert_eq!(world.ports.store.session_count(user), 0);
}

#[test]
fn ses_11_a_password_reset_after_the_claim_removes_the_session_of_the_link() {
    let steps = Steps::default();
    let world = hooked(true, &steps);
    let user = world.unverified_user(1);
    let mut browser = Browser::default();
    browser.ask(&world, "user1@example.com");
    let (store, now) = (world.ports.store.clone(), world.now());
    *steps.after_verify.lock().unwrap() = Some(Box::new(move || reset(&store, user, now)));
    let response = browser.open_link(&world, &world.link_token());
    assert_eq!(
        problem(&response),
        (410, String::from("challenge_consumed")),
        "{}",
        json(&response)
    );
    assert_eq!(world.ports.store.session_count(user), 0);
}

#[test]
fn ses_11_a_deny_after_the_claim_removes_the_session_of_the_code() {
    let steps = Steps::default();
    let world = hooked(false, &steps);
    let user = world.unverified_user(1);
    let mut browser = Browser::default();
    let response = browser.ask(&world, "user1@example.com");
    let challenge = json(&response)["challenge_id"].as_str().unwrap().to_owned();
    let (store, now) = (world.ports.store.clone(), world.now());
    *steps.after_verify.lock().unwrap() = Some(Box::new(move || deny(&store, user, now)));
    let response = browser.type_code(&world, &challenge, &world.last_link().code);
    assert_eq!(
        problem(&response),
        (410, String::from("challenge_consumed")),
        "{}",
        json(&response)
    );
    assert_eq!(world.ports.store.session_count(user), 0);
}

#[test]
fn ses_11_a_deletion_ends_an_open_email_link_also_after_a_restore() {
    let world = World::new();
    let user = world.user(1);
    let mut browser = Browser::default();
    browser.ask(&world, "user1@example.com");
    let store = &world.ports.store;
    assert_eq!(
        now_or_never(store.delete_user(user, world.now())).unwrap(),
        Ok(true)
    );
    assert_eq!(now_or_never(store.restore_user(user)).unwrap(), Ok(true));
    let response = browser.open_link(&world, &world.link_token());
    assert_eq!(problem(&response).0, 410, "{}", json(&response));
    assert_eq!(world.ports.store.session_count(user), 0);
}

/// Changes the address of `user` with `Users::set_email` of the kernel (CRD-6).
fn set_email(auth: &pqauth_core::Auth, user: UserId, email: &str) {
    now_or_never(auth.users().set_email(user, Email::new(email)))
        .unwrap()
        .unwrap();
}

/// Applies a change of the address of `user` to `email` with the store batch of the
/// credentials feature (CRD-6). The old address has no link to approve.
fn apply_email_change(store: &MemoryStore, user: UserId, email: &str, now: Timestamp) {
    let verify = Challenge {
        id: ChallengeId::new(now, [7; 10]).unwrap(),
        purpose: ChallengePurpose::EmailChangeVerify,
        user_id: Some(user),
        secret_digest: None,
        attempts: 0,
        max_attempts: 5,
        created_at: now,
        expires_at: at(now.unix_micros() + 600_000_000),
        consumed_at: None,
        denied_after_sign_in: None,
    };
    let pending = PendingEmailChange {
        user_id: user,
        email: Email::new(email),
        verify: verify.id,
        approve: None,
        session: None,
    };
    now_or_never(store.create_email_change(&pending, &verify, None))
        .unwrap()
        .unwrap();
    let step = now_or_never(store.answer_email_change(user, verify.id, now))
        .unwrap()
        .unwrap();
    assert!(matches!(step, EmailChangeStep::Applied { .. }), "{step:?}");
}

#[test]
fn pwl_1_set_email_ends_an_open_email_link_also_after_a_change_back() {
    let world = World::new();
    let user = world.user(1);
    let mut browser = Browser::default();
    browser.ask(&world, "user1@example.com");
    let token = world.link_token();
    set_email(&world.auth, user, "other@example.com");
    // The address of the challenge is the address of the user again.
    set_email(&world.auth, user, "user1@example.com");
    let response = browser.open_link(&world, &token);
    assert_eq!(problem(&response).0, 410, "{}", json(&response));
    assert_eq!(world.ports.store.session_count(user), 0);
}

#[test]
fn pwl_1_ses_11_set_email_after_the_claim_removes_the_session_of_the_link() {
    let steps = Steps::default();
    let world = hooked(true, &steps);
    let user = world.unverified_user(1);
    let mut browser = Browser::default();
    browser.ask(&world, "user1@example.com");
    let auth = world.auth.clone();
    *steps.after_verify.lock().unwrap() = Some(Box::new(move || {
        set_email(&auth, user, "other@example.com");
    }));
    let response = browser.open_link(&world, &world.link_token());
    assert_eq!(
        problem(&response),
        (410, String::from("challenge_consumed")),
        "{}",
        json(&response)
    );
    assert_eq!(world.ports.store.session_count(user), 0);
}

#[test]
fn pwl_1_an_applied_email_change_ends_an_open_email_code() {
    let world = World::with(
        |mut config| {
            config.same_device = false;
            config
        },
        |builder| builder,
    );
    let user = world.user(1);
    let mut browser = Browser::default();
    let response = browser.ask(&world, "user1@example.com");
    let challenge = json(&response)["challenge_id"].as_str().unwrap().to_owned();
    let code = world.last_link().code;
    let store = &world.ports.store;
    apply_email_change(store, user, "other@example.com", world.now());
    // The test writes the first address again, with no other change. Thus the address of
    // the challenge is the address of the user again.
    world.user(1);
    let response = browser.type_code(&world, &challenge, &code);
    assert_eq!(problem(&response).0, 410, "{}", json(&response));
    assert_eq!(world.ports.store.session_count(user), 0);
}

#[test]
fn pwl_1_ses_11_an_applied_email_change_after_the_claim_removes_the_session_of_the_link() {
    let steps = Steps::default();
    let world = hooked(true, &steps);
    let user = world.unverified_user(1);
    let mut browser = Browser::default();
    browser.ask(&world, "user1@example.com");
    let (store, now) = (world.ports.store.clone(), world.now());
    *steps.after_verify.lock().unwrap() = Some(Box::new(move || {
        apply_email_change(&store, user, "other@example.com", now);
    }));
    let response = browser.open_link(&world, &world.link_token());
    assert_eq!(
        problem(&response),
        (410, String::from("challenge_consumed")),
        "{}",
        json(&response)
    );
    assert_eq!(world.ports.store.session_count(user), 0);
}

/// Starts a password sign-in of `user` in an unknown browser, and denies it with the link
/// "this was not me". The sign-in is still pending, thus no confirmation completed it.
fn deny_a_pending_sign_in(world: &World, user: UserId) {
    let cx = Cx::new(&world.auth, Caller::default());
    let attempt = Authenticated::new(user).method(AuthMethod::Password, Strength::Symmetric);
    now_or_never(complete_sign_in(&cx, attempt))
        .unwrap()
        .unwrap();
    let messages = world.messages();
    let Some(OutboundEmail::DeviceConfirmation(message)) = messages.last() else {
        panic!("the outbox has no DeviceConfirmation message: {messages:?}");
    };
    let query = message.link.split_once('?').unwrap().1;
    let value = |name: &str| {
        query
            .split('&')
            .find_map(|pair| pair.strip_prefix(name))
            .unwrap()
            .to_owned()
    };
    let path = format!("/v1/challenges/{}/deny", value("challenge="));
    let body = serde_json::json!({ "token": value("token=") }).to_string();
    let response = Browser::default().post(world, &path, &body);
    assert!(response.status().is_success(), "{}", json(&response));
}

#[test]
fn pwl_1_ses_11_a_deny_of_a_pending_sign_in_ends_an_open_email_link() {
    let world = World::new();
    let user = world.user(1);
    let mut browser = Browser::default();
    browser.ask(&world, "user1@example.com");
    let token = world.link_token();
    deny_a_pending_sign_in(&world, user);
    let response = browser.open_link(&world, &token);
    assert_eq!(problem(&response).0, 410, "{}", json(&response));
    assert_eq!(world.ports.store.session_count(user), 0);
}

#[test]
fn pwl_1_ses_11_a_deny_after_the_expiry_of_a_claimed_link_removes_the_session_of_the_link() {
    let steps = Steps::default();
    let world = hooked(true, &steps);
    let user = world.user(1);
    let mut browser = Browser::default();
    browser.ask(&world, "user1@example.com");
    // The completion claims the link in its lifetime. The link expires, and then the deny
    // comes before the completion writes its session.
    let (clock, store) = (world.ports.clock.clone(), world.ports.store.clone());
    let denied_at = at(world.now().unix_micros() + 600_000_000);
    *steps.after_verify.lock().unwrap() = Some(Box::new(move || {
        clock.advance(Duration::from_mins(10));
        now_or_never(store.deny_email_sign_ins(user, denied_at))
            .unwrap()
            .unwrap();
    }));
    let response = browser.open_link(&world, &world.link_token());
    assert_eq!(
        problem(&response),
        (410, String::from("challenge_consumed")),
        "{}",
        json(&response)
    );
    assert_eq!(world.ports.store.session_count(user), 0);
}
