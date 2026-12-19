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
use std::sync::{Arc, Mutex};

use http::header::COOKIE;
use http::{Method, Request};
use pqauth_core::mail::{OutboundEmail, PasswordChangeCause};
use pqauth_core::session::{Rotation, SessionStore as _};
use pqauth_credentials::store::{CredentialStore as _, StoredPassword};
use pqauth_crypto::password::PasswordHash;
use pqauth_crypto::token::{self, SecretToken, TokenDigest, TokenKind};
use pqauth_http::Buffered;
use pqauth_testkit::{MemoryStore, fixtures, now_or_never};
use pqauth_types::Timestamp;
use world::{Browser, Hooked, World, breach_check_down, declared, json, problem};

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

/// The time of the fake clock at the start of a test.
fn start() -> pqauth_types::Timestamp {
    let micros = i64::try_from(pqauth_testkit::fixtures::START.as_micros()).unwrap();
    pqauth_types::Timestamp::from_unix_micros(micros).unwrap()
}

/// The row that a concurrent reset writes in [`Hooked`]: a new hash and no reset mark.
fn reset_row(at: pqauth_types::Timestamp) -> StoredPassword {
    StoredPassword {
        hash: PasswordHash::from_phc("$argon2id$v=19$m=8,t=1,p=1$c2FsdHNhbHQ$cmVzZXRyZXNldHJlc2V0"),
        pepper_version: None,
        reset_required_at: None,
        updated_at: at,
    }
}

#[test]
fn crd_6_a_password_change_does_not_write_over_a_reset() {
    // A reset completes after the change read the password, and before the change writes.
    let world = World::with_store(|memory| {
        Hooked::new(memory, |inner, user| {
            let row = reset_row(start());
            now_or_never(inner.replace_password(user, &row))
                .unwrap()
                .unwrap();
        })
    });
    let user = world.password_user(1, GOOD);
    let mut browser = world.session_browser(user, 1);
    let other = world.session_browser(user, 2);
    let response = browser.post(&world, CHANGE, &change_body(GOOD, NEW));
    assert_eq!(response.status(), 401, "{}", world::text(&response));
    assert_eq!(
        problem(&response),
        (401, String::from("invalid_credentials"))
    );
    let stored = now_or_never(world.ports.store.find_password(user))
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(stored, reset_row(start()));
    assert!(current_session(&world, &other)["session"].is_object());
    assert_eq!(world.messages(), []);
}

#[test]
fn ses_11_a_password_change_does_not_remove_the_mark_of_a_deny() {
    // A deny completes after the change read the password, and before the change writes.
    let world = World::with_store(|memory| {
        Hooked::new(memory, |inner, user| {
            let at = start();
            now_or_never(inner.require_password_reset(user, at))
                .unwrap()
                .unwrap();
        })
    });
    let user = world.password_user(1, GOOD);
    let mut browser = world.session_browser(user, 1);
    let other = world.session_browser(user, 2);
    let response = browser.post(&world, CHANGE, &change_body(GOOD, NEW));
    assert_eq!(response.status(), 401, "{}", world::text(&response));
    assert_eq!(
        problem(&response),
        (401, String::from("invalid_credentials"))
    );
    let stored = now_or_never(world.ports.store.find_password(user))
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(stored.reset_required_at.is_some());
    assert!(current_session(&world, &other)["session"].is_object());
    assert_eq!(world.messages(), []);
}

#[test]
fn crd_6_a_password_change_ends_each_pending_sign_in() {
    let world = World::new();
    let user = world.password_user(1, GOOD);
    // A sign-in with the old password waits for its device confirmation.
    let mut pending = Browser::default();
    let response = pending.post(&world, SIGN_IN, &sign_in_body(GOOD));
    assert_eq!(json(&response)["status"], "challenge_required");
    let (challenge, link_token) = world::confirmation_link(&world);
    let mut browser = world.session_browser(user, 1);
    let response = browser.post(&world, CHANGE, &change_body(GOOD, NEW));
    assert_eq!(response.status(), 204, "{}", world::text(&response));
    let response = world::confirm_device(&world, &mut pending, &challenge, &link_token);
    assert_eq!(
        problem(&response),
        (410, String::from("challenge_consumed")),
        "{}",
        world::text(&response)
    );
    assert!(pending.cookie(SESSION).is_none());
    assert_eq!(world.ports.store.session_count(user), 1);
    // A sign-in that starts after the change still works.
    let mut known = world.known_browser(user, 3);
    let response = known.post(&world, SIGN_IN, &sign_in_body(NEW));
    assert_eq!(json(&response)["status"], "complete");
}

#[test]
fn crd_7_a_password_change_gives_the_declared_503_when_the_breach_check_fails() {
    let world = breach_check_down();
    let user = world.password_user(1, GOOD);
    let mut browser = world.session_browser(user, 1);
    let response = browser.post(&world, CHANGE, &change_body(GOOD, NEW));
    assert_eq!(problem(&response), (503, String::from("unavailable")));
    assert!(declared(&world, CHANGE).contains(&"unavailable"));
}

#[test]
fn crd_7_set_password_gives_the_declared_503_when_the_breach_check_fails() {
    let world = breach_check_down();
    let user = world.user(1);
    let mut browser = world.session_browser(user, 1);
    let body = serde_json::json!({"password": NEW}).to_string();
    let response = browser.post(&world, SET, &body);
    assert_eq!(problem(&response), (503, String::from("unavailable")));
    assert!(declared(&world, SET).contains(&"unavailable"));
}

/// A feature with a listener that fails for each kernel event.
struct FailingListener;

impl pqauth_core::contracts::Listener for FailingListener {
    fn on<'a>(
        &'a self,
        _cx: &'a pqauth_core::Cx<'a>,
        _event: &'a pqauth_core::contracts::KernelEvent,
    ) -> pqauth_core::ports::BoxFuture<'a, Result<(), pqauth_core::AuthError>> {
        Box::pin(async {
            Err(pqauth_core::AuthError::new(
                pqauth_core::ErrorCode::Unavailable,
            ))
        })
    }
}

impl pqauth_core::feature::Feature for FailingListener {
    fn id(&self) -> pqauth_core::feature::FeatureId {
        pqauth_core::feature::FeatureId::Admin
    }

    fn routes(&self) -> &'static [pqauth_core::route::Route] {
        &[]
    }

    fn contracts(&self, reg: &mut pqauth_core::contracts::Contracts) {
        reg.listener(std::sync::Arc::new(FailingListener));
    }

    fn call<'a>(
        &'a self,
        _cx: &'a pqauth_core::Cx<'a>,
        _op: pqauth_core::operation::OperationId,
        _input: pqauth_core::feature::RawInput<'a>,
    ) -> pqauth_core::ports::BoxFuture<
        'a,
        Result<pqauth_core::feature::RawReply, pqauth_core::AuthError>,
    > {
        Box::pin(async {
            Err(pqauth_core::AuthError::new(
                pqauth_core::ErrorCode::NotFound,
            ))
        })
    }
}

#[test]
fn arc_8_a_failed_listener_does_not_fail_a_password_change() {
    let world = World::with(|config| config, |builder| builder.feature(FailingListener));
    let user = world.password_user(1, GOOD);
    let mut browser = world.session_browser(user, 1);
    world.session_browser(user, 2);
    let response = browser.post(&world, CHANGE, &change_body(GOOD, NEW));
    assert_eq!(response.status(), 204, "{}", world::text(&response));
    assert_eq!(world.ports.store.session_count(user), 1);
    assert!(
        world
            .messages()
            .iter()
            .any(|message| matches!(message, OutboundEmail::PasswordChanged(_)))
    );
}

#[test]
fn crd_6_a_password_change_that_fails_changes_no_row() {
    let switch = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
    let failing = switch.clone();
    let world = World::with_store(move |memory| Hooked::failing(memory, failing));
    let user = world.password_user(1, GOOD);
    let mut pending = Browser::default();
    let response = pending.post(&world, SIGN_IN, &sign_in_body(GOOD));
    assert_eq!(json(&response)["status"], "challenge_required");
    let (challenge, link_token) = world::confirmation_link(&world);
    let mut browser = world.session_browser(user, 1);
    let other = world.session_browser(user, 2);
    let sent = world.messages().len();
    let response = browser.post(&world, CHANGE, &change_body(GOOD, NEW));
    // The database stops during the batch.
    assert_eq!(problem(&response), (500, String::from("internal")));
    assert_eq!(world.messages().len(), sent);
    assert!(current_session(&world, &other)["session"].is_object());
    let mut known = world.known_browser(user, 3);
    let response = known.post(&world, SIGN_IN, &sign_in_body(GOOD));
    assert_eq!(json(&response)["status"], "complete");
    // The pending sign-in did not get the deny mark.
    let response = world::confirm_device(&world, &mut pending, &challenge, &link_token);
    assert_eq!(response.status(), 200, "{}", world::text(&response));
    switch.store(false, std::sync::atomic::Ordering::SeqCst);
    let response = browser.post(&world, CHANGE, &change_body(GOOD, NEW));
    assert_eq!(response.status(), 204, "{}", world::text(&response));
}

#[test]
fn crd_6_a_wrong_current_password_counts_for_the_lock() {
    let world = World::with(
        |config| config,
        |builder| {
            let mut limits = pqauth_core::limits::RateLimits::default();
            limits.lock.failures = 2;
            builder.rate_limits(limits)
        },
    );
    let user = world.password_user(1, GOOD);
    let mut browser = world.session_browser(user, 1);
    let wrong = change_body("a wrong password, but long", NEW);
    for _ in 0..2 {
        let response = browser.post(&world, CHANGE, &wrong);
        assert_eq!(
            problem(&response),
            (401, String::from("invalid_credentials"))
        );
    }
    // ARC-7: the lock applies, and the correct password gets the same generic error.
    let response = browser.post(&world, CHANGE, &change_body(GOOD, NEW));
    assert_eq!(
        problem(&response),
        (401, String::from("invalid_credentials"))
    );
    // The password sign-in of an unknown browser counts the same failures.
    world.ports.clock.advance(Duration::from_mins(1));
    let response = Browser::default().post(&world, SIGN_IN, &sign_in_body(GOOD));
    assert_eq!(problem(&response), (429, String::from("rate_limited")));
    let mut known = world.known_browser(user, 3);
    let response = known.post(&world, SIGN_IN, &sign_in_body(GOOD));
    assert_eq!(json(&response)["status"], "complete");
}

#[test]
fn crd_6_set_password_sends_the_notice_and_revokes_the_other_sessions() {
    let world = World::new();
    let user = world.user(1);
    let mut browser = world.session_browser(user, 1);
    let other = world.session_browser(user, 2);
    world.known_browser(user, 3);
    let body = serde_json::json!({"password": NEW}).to_string();
    let response = browser.post(&world, SET, &body);
    assert_eq!(response.status(), 204, "{}", world::text(&response));
    assert!(current_session(&world, &browser)["session"].is_object());
    assert!(current_session(&world, &other)["session"].is_null());
    assert_eq!(world.ports.store.session_count(user), 1);
    assert_eq!(world.ports.store.devices(user).len(), 1);
    let messages = world.messages();
    let Some(OutboundEmail::PasswordChanged(message)) = messages.last() else {
        panic!("the outbox has no PasswordChanged message: {messages:?}");
    };
    assert_eq!(message.cause, PasswordChangeCause::Change);
}

#[test]
fn arc_7_a_known_browser_gets_no_exemption_from_the_lock_at_a_password_change() {
    let world = World::with(
        |config| config,
        |builder| {
            let mut limits = pqauth_core::limits::RateLimits::default();
            limits.lock.failures = 2;
            builder.rate_limits(limits)
        },
    );
    let user = world.password_user(1, GOOD);
    for n in 1..=2 {
        let response = Browser::default().post(
            &world,
            SIGN_IN,
            &sign_in_body(&format!("a wrong password, number {n}")),
        );
        assert_eq!(
            problem(&response),
            (401, String::from("invalid_credentials"))
        );
    }
    // The browser has a session and a valid known device cookie of the user.
    let known = world.known_browser(user, 3);
    let mut browser = world.session_browser(user, 1);
    for (name, value) in &known.cookies {
        browser.cookies.insert(name.clone(), value.clone());
    }
    for current in ["a wrong password, but long", GOOD] {
        let response = browser.post(&world, CHANGE, &change_body(current, NEW));
        assert_eq!(
            response.status(),
            401,
            "{current}: {}",
            world::text(&response)
        );
        assert_eq!(
            problem(&response),
            (401, String::from("invalid_credentials"))
        );
    }
    // The password did not change, and the sign-in keeps its exemption.
    let mut sign_in = world.known_browser(user, 4);
    let response = sign_in.post(&world, SIGN_IN, &sign_in_body(GOOD));
    assert_eq!(json(&response)["status"], "complete");
}

#[test]
fn cry_9_each_new_password_hash_gets_a_salt_from_the_entropy_port() {
    let world = World::new();
    let first = world.password_user(1, GOOD);
    let second = world.password_user(2, GOOD);
    for (n, user) in [(1, first), (2, second)] {
        let mut browser = world.session_browser(user, n);
        let response = browser.post(&world, CHANGE, &change_body(GOOD, NEW));
        assert_eq!(response.status(), 204, "{}", world::text(&response));
    }
    let hash = |user| {
        now_or_never(world.ports.store.find_password(user))
            .unwrap()
            .unwrap()
            .unwrap()
            .hash
    };
    let (first, second) = (hash(first), hash(second));
    // The same password with a different salt gives a different PHC string.
    assert_ne!(first.as_str(), second.as_str());
    // A salt of 16 zero bytes is "AAAAAAAAAAAAAAAAAAAAAA" in the PHC string.
    assert!(
        !first.as_str().contains("$AAAAAAAAAAAAAAAAAAAAAA$"),
        "{}",
        first.as_str()
    );
}

/// Gives the session of `token` a new token, as a request at the same time does (SES-3).
fn rotate(store: &MemoryStore, token: &str) {
    let token = SecretToken::parse(TokenKind::Session, token).unwrap();
    let old = token::digest(&token);
    let now = fixtures::START.as_micros().try_into().unwrap();
    let now = Timestamp::from_unix_micros(now).unwrap();
    let found = now_or_never(store.find_session(&old, now)).unwrap();
    let (session, _) = found.unwrap().unwrap();
    let rotation = Rotation {
        new_digest: TokenDigest::from_bytes([7; 32]),
        authenticated_at: session.authenticated_at,
        assurance: session.assurance,
        fresh_assurance: session.fresh_assurance,
        classical: session.classical,
        method: None,
    };
    let rotated = now_or_never(store.rotate_session(session.id, &old, &rotation)).unwrap();
    assert_eq!(rotated, Ok(true));
}

/// A request at the same time rotates the token of the session after the read of the password.
/// Then the rotation of the change fails after the commit.
#[test]
fn sto_3_crd_6_a_password_change_whose_rotation_fails_sends_the_notice_and_gives_the_error() {
    let token = Arc::new(Mutex::new(None::<String>));
    let world = {
        let token = Arc::clone(&token);
        World::with_store(move |store| {
            Hooked::new(store, move |store, _| {
                let Some(token) = token.lock().unwrap().take() else {
                    return;
                };
                rotate(store, &token);
            })
        })
    };
    let user = world.password_user(1, GOOD);
    let mut browser = world.session_browser(user, 1);
    *token.lock().unwrap() = Some(browser.cookie(SESSION).unwrap().to_owned());
    let response = browser.post(&world, CHANGE, &change_body(GOOD, NEW));
    assert_eq!(problem(&response), (401, String::from("unauthenticated")));
    let messages = world.messages();
    let [OutboundEmail::PasswordChanged(message)] = messages.as_slice() else {
        panic!("the change did not send one notice: {messages:?}");
    };
    assert_eq!(message.cause, PasswordChangeCause::Change);
    let response = world
        .known_browser(user, 3)
        .post(&world, SIGN_IN, &sign_in_body(NEW));
    assert_eq!(json(&response)["status"], "complete");
}
