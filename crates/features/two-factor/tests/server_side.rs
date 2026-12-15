//! The server-side functions for the factors of a user: the removal by the application
//! (TFA-4).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod world;

use pqauth_core::events::{Actor, EventKind, Outcome};
use pqauth_core::mail::{OutboundEmail, SecondFactorChange};
use pqauth_core::sign_in::SignInOutcome;
use pqauth_core::user::User;
use pqauth_core::{AuthError, ErrorCode};
use pqauth_testkit::{MemoryEventSink, fixtures, now_or_never};
use pqauth_types::UserId;
use world::{World, json, text};

fn remove(world: &World, user: UserId) -> Result<(), AuthError> {
    now_or_never(world.auth.users().remove_factors(user)).unwrap()
}

fn recorded() -> (World, MemoryEventSink) {
    let sink = MemoryEventSink::new();
    let world = World::with(|builder| builder.event_sink(sink.clone()));
    (world, sink)
}

/// Gives the actor and the outcome of each event `SecondFactorRemoved` of `user`.
fn removals(sink: &MemoryEventSink, user: UserId) -> Vec<(Actor, Outcome)> {
    sink.events()
        .into_iter()
        .filter(|e| e.kind == EventKind::SecondFactorRemoved && e.subject == Some(user))
        .map(|e| (e.actor, e.outcome))
        .collect()
}

#[test]
fn tfa_4_remove_factors_removes_totp_and_the_recovery_codes() {
    let world = World::new();
    let user = world.user(1);
    world.enrolled(user);
    let mut session = world.session_browser(user, 1);
    remove(&world, user).unwrap();
    // The session of the user stays.
    let status = json(&session.get(&world, "/v1/two-factor"));
    assert_eq!(status["totp"], serde_json::Value::Null);
    assert_eq!(status["recovery_codes"], 0);
    assert!(matches!(
        world.first_factor(user),
        SignInOutcome::Complete(_)
    ));
}

#[test]
fn tfa_4_remove_factors_emits_an_audit_event_and_sends_a_notice() {
    let (world, sink) = recorded();
    let user = world.user(1);
    world.enrolled(user);
    let sent = world.messages().len();
    remove(&world, user).unwrap();
    assert_eq!(removals(&sink, user), [(Actor::System, Outcome::Success)]);
    let messages = world.messages();
    let [OutboundEmail::SecondFactorChanged(message)] = &messages[sent..] else {
        panic!("the removal did not send one notice: {messages:?}");
    };
    assert_eq!(message.to.as_str(), "user1@example.com");
    assert_eq!(message.change, SecondFactorChange::Removed);
    assert_eq!(message.occurred_at, world.now());
}

#[test]
fn tfa_4_remove_factors_ends_the_pending_second_factor_challenge() {
    let world = World::new();
    let user = world.user(1);
    let (secret, _) = world.enrolled(user);
    let (id, mut browser) = world.pending(user);
    remove(&world, user).unwrap();
    let body = serde_json::json!({"method": "totp", "code": world.code(&secret)});
    let response = world.verify(&mut browser, id, &body);
    assert_eq!(
        json(&response)["code"],
        "challenge_consumed",
        "{}",
        text(&response)
    );
}

#[test]
fn tfa_4_remove_factors_during_an_answer_keeps_no_session_of_the_old_factor() {
    use world::double::Hooked;

    let double = std::cell::OnceCell::new();
    let world = World::with_store(
        |ports| {
            double
                .get_or_init(|| Hooked::new(ports.store.clone()))
                .clone()
        },
        |builder| builder,
    );
    let user = world.user(1);
    let (_, codes) = world.enrolled(user);
    let (id, mut browser) = world.pending(user);
    let sessions = world.ports.store.session_count(user);
    // The removal runs after the verifier accepted the recovery code.
    let at = world.now();
    double.get().unwrap().after_use(move |store| {
        use pqauth_two_factor::store::TwoFactorStore as _;
        assert_eq!(
            now_or_never(store.remove_factors(user, at)).unwrap(),
            Ok(true)
        );
    });
    let body = serde_json::json!({"method": "recovery_code", "code": codes[0]});
    let response = world.verify(&mut browser, id, &body);
    assert_eq!(json(&response)["code"], "challenge_consumed");
    assert_eq!(world.ports.store.session_count(user), sessions);
}

#[test]
fn tfa_4_remove_factors_of_an_unknown_a_deleted_or_a_bare_user_gives_not_found() {
    let (world, sink) = recorded();
    let deleted = world.user(1);
    world.enrolled(deleted);
    let bare = world.user(2);
    now_or_never(world.auth.store().delete_user(deleted, world.now()))
        .unwrap()
        .unwrap();
    let sent = world.messages().len();
    for user in [fixtures::user_id(9), deleted, bare] {
        let error = remove(&world, user).unwrap_err();
        assert_eq!(error.code(), ErrorCode::NotFound);
        assert_eq!(removals(&sink, user), []);
    }
    assert_eq!(world.messages().len(), sent);
}

#[test]
fn tfa_4_remove_factors_of_a_user_with_no_verified_address_sends_no_notice() {
    let (world, sink) = recorded();
    let user = world.user(1);
    world.enrolled(user);
    let sent = world.messages().len();
    world.ports.store.insert_user(User {
        id: user,
        email: None,
        email_verified_at: None,
        name: None,
    });
    remove(&world, user).unwrap();
    assert_eq!(removals(&sink, user).len(), 1);
    assert_eq!(world.messages().len(), sent);
}
