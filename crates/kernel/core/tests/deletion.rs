//! The scenarios of the soft delete, the restore and the purge of a user (STO-19, CRD-10).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod world;

use core::time::Duration;

use pqauth_core::challenge::{Challenge, ChallengePurpose};
use pqauth_core::contracts::Authenticated;
use pqauth_core::deletion::PLAN_LIFETIME;
use pqauth_core::events::{Actor, AuditEvent, EventKind, EventSink, Outcome, SinkError};
use pqauth_core::hooks::{HookDecision, HookError, HookName, Hooks, SessionCreating};
use pqauth_core::mail::{EmailChangeCause, OutboundEmail};
use pqauth_core::ports::BoxFuture;
use pqauth_core::session::{AuthMethod, Strength};
use pqauth_core::store::TokenDigest;
use pqauth_core::user::{TableRows, User, UserStore as _};
use pqauth_core::{AuthError, Caller, ErrorCode};
use pqauth_testkit::{MemoryEventSink, MemoryStore, TestPorts, fixtures, now_or_never};
use pqauth_types::{ChallengeId, Email, PrincipalId, UserId};
use world::{World, caller_with_token};

/// Gives the kind and the subject of each event of `sink` with the outcome success.
fn successes(sink: &MemoryEventSink) -> Vec<(EventKind, Option<UserId>)> {
    sink.events()
        .into_iter()
        .filter(|event| event.outcome == Outcome::Success)
        .map(|event| (event.kind, event.subject))
        .collect()
}

#[test]
fn crd_10_delete_marks_the_user_deleted_and_removes_its_sessions_and_known_devices() {
    let sink = MemoryEventSink::new();
    let world = World::with(|builder| builder.event_sink(sink.clone()));
    let user = world.user(1);
    let issued = world.sign_in(user);
    assert_eq!(world.ports.store.devices(user).len(), 1);

    now_or_never(world.auth.users().delete(user))
        .unwrap()
        .unwrap();

    let cx = world
        .resolve(caller_with_token(issued.token.expose_secret()))
        .unwrap();
    assert!(cx.session().is_none());
    assert_eq!(
        now_or_never(world.auth.store().find_user(user)).unwrap(),
        Ok(None)
    );
    assert_eq!(world.ports.store.session_count(user), 0);
    assert!(world.ports.store.devices(user).is_empty());
    assert!(successes(&sink).contains(&(EventKind::UserDeleted, Some(user))));
}

/// Hooks that refuse at one lifecycle point.
struct RefuseAt(HookName);

impl Hooks for RefuseAt {
    fn user_deleting<'a>(
        &'a self,
        _user: &'a User,
    ) -> BoxFuture<'a, Result<HookDecision, HookError>> {
        let refuse = self.0 == HookName::UserDeleting;
        Box::pin(async move { Ok(decision(refuse)) })
    }

    fn user_purging(&self, _user: UserId) -> BoxFuture<'_, Result<HookDecision, HookError>> {
        let refuse = self.0 == HookName::UserPurging;
        Box::pin(async move { Ok(decision(refuse)) })
    }
}

fn decision(refuse: bool) -> HookDecision {
    if refuse {
        HookDecision::Refuse(AuthError::new(ErrorCode::PermissionDenied))
    } else {
        HookDecision::Continue(())
    }
}

#[test]
fn crd_10_the_user_deleting_hook_runs_before_the_delete_and_can_stop_it() {
    let sink = MemoryEventSink::new();
    let world = World::with(|builder| {
        builder
            .event_sink(sink.clone())
            .hooks(RefuseAt(HookName::UserDeleting))
    });
    let user = world.user(1);
    world.sign_in(user);

    let error = now_or_never(world.auth.users().delete(user))
        .unwrap()
        .unwrap_err();

    assert_eq!(error.code(), ErrorCode::PermissionDenied);
    assert!(
        now_or_never(world.auth.store().find_user(user))
            .unwrap()
            .unwrap()
            .is_some()
    );
    assert_eq!(world.ports.store.session_count(user), 1);
    assert!(!successes(&sink).contains(&(EventKind::UserDeleted, Some(user))));
}

#[test]
fn crd_10_delete_of_an_unknown_or_a_deleted_user_gives_not_found() {
    let world = World::new();
    let user = world.user(1);
    now_or_never(world.auth.users().delete(user))
        .unwrap()
        .unwrap();
    for id in [user, fixtures::user_id(9)] {
        let error = now_or_never(world.auth.users().delete(id))
            .unwrap()
            .unwrap_err();
        assert_eq!(error.code(), ErrorCode::NotFound);
    }
}

#[test]
fn crd_10_restore_brings_the_user_back_with_no_session_and_emits_user_restored() {
    let sink = MemoryEventSink::new();
    let world = World::with(|builder| builder.event_sink(sink.clone()));
    let user = world.user(1);
    world.sign_in(user);
    now_or_never(world.auth.users().delete(user))
        .unwrap()
        .unwrap();

    now_or_never(world.auth.users().restore(user))
        .unwrap()
        .unwrap();

    assert!(
        now_or_never(world.auth.store().find_user(user))
            .unwrap()
            .unwrap()
            .is_some()
    );
    // A restore does not sign the user in.
    assert_eq!(world.ports.store.session_count(user), 0);
    assert!(successes(&sink).contains(&(EventKind::UserRestored, Some(user))));
    for id in [user, fixtures::user_id(9)] {
        let error = now_or_never(world.auth.users().restore(id))
            .unwrap()
            .unwrap_err();
        assert_eq!(error.code(), ErrorCode::NotFound);
    }
}

/// Writes the user 1, deletes it, and gives its identifier.
fn deleted_user(world: &World) -> UserId {
    let user = world.user(1);
    now_or_never(world.auth.users().delete(user))
        .unwrap()
        .unwrap();
    user
}

fn is_deleted(world: &World, user: UserId) -> bool {
    now_or_never(world.auth.store().count_purge(user))
        .unwrap()
        .unwrap()
        .is_some()
}

#[test]
fn sto_19_a_purge_without_a_current_plan_is_refused() {
    let world = World::new();
    let user = deleted_user(&world);
    let plan = now_or_never(world.auth.users().plan_purge(user))
        .unwrap()
        .unwrap();
    world.advance(PLAN_LIFETIME + Duration::from_micros(1));

    let error = now_or_never(world.auth.users().purge(plan))
        .unwrap()
        .unwrap_err();

    assert_eq!(error.code(), ErrorCode::Conflict);
    assert!(is_deleted(&world, user));
}

#[test]
fn sto_19_a_plan_lists_the_rows_and_works_for_5_minutes() {
    let sink = MemoryEventSink::new();
    let world = World::with(|builder| builder.event_sink(sink.clone()));
    let user = deleted_user(&world);
    let plan = now_or_never(world.auth.users().plan_purge(user))
        .unwrap()
        .unwrap();
    assert_eq!(PLAN_LIFETIME, Duration::from_mins(5));
    assert_eq!(plan.user(), user);
    assert!(plan.rows().contains(&TableRows {
        table: "pqauth_users",
        rows: 1
    }));
    world.advance(PLAN_LIFETIME);

    now_or_never(world.auth.users().purge(plan))
        .unwrap()
        .unwrap();

    assert!(!is_deleted(&world, user));
    assert!(successes(&sink).contains(&(EventKind::UserPurged, Some(user))));
}

#[test]
fn sto_19_an_active_user_has_no_plan_and_cannot_be_purged() {
    let world = World::new();
    let user = world.user(1);
    let plan = |id| {
        now_or_never(world.auth.users().plan_purge(id))
            .unwrap()
            .unwrap_err()
            .code()
    };
    assert_eq!(plan(user), ErrorCode::Conflict);
    assert_eq!(plan(fixtures::user_id(9)), ErrorCode::NotFound);
    assert!(
        now_or_never(world.auth.store().find_user(user))
            .unwrap()
            .unwrap()
            .is_some()
    );
}

#[test]
fn crd_10_the_user_purging_hook_runs_before_the_purge_and_can_stop_it() {
    let world = World::with(|builder| builder.hooks(RefuseAt(HookName::UserPurging)));
    let user = deleted_user(&world);
    let plan = now_or_never(world.auth.users().plan_purge(user))
        .unwrap()
        .unwrap();

    let error = now_or_never(world.auth.users().purge(plan))
        .unwrap()
        .unwrap_err();

    assert_eq!(error.code(), ErrorCode::PermissionDenied);
    assert!(is_deleted(&world, user));
}

#[test]
fn sto_19_a_row_of_the_application_with_restrict_stops_the_purge_with_conflict() {
    let world = World::new();
    let user = deleted_user(&world);
    world
        .ports
        .store
        .add_restricting_row(PrincipalId::from(user));
    let plan = now_or_never(world.auth.users().plan_purge(user))
        .unwrap()
        .unwrap();

    let error = now_or_never(world.auth.users().purge(plan))
        .unwrap()
        .unwrap_err();

    assert_eq!(error.code(), ErrorCode::Conflict);
    assert!(is_deleted(&world, user));
}

/// Deletes the user of a sign-in with the store, as a concurrent delete batch does.
fn delete_in_the_store(store: &MemoryStore, user: UserId) {
    let at = pqauth_types::Timestamp::from_unix_micros(0).unwrap();
    assert_eq!(now_or_never(store.delete_user(user, at)).unwrap(), Ok(true));
}

/// Hooks that let the delete batch run after the sign-in read the user and before the
/// session write.
struct DeleteBeforeTheSession(MemoryStore);

impl Hooks for DeleteBeforeTheSession {
    fn session_creating<'a>(
        &'a self,
        session: &'a SessionCreating,
    ) -> BoxFuture<'a, Result<HookDecision, HookError>> {
        delete_in_the_store(&self.0, session.user_id);
        Box::pin(async { Ok(HookDecision::Continue(())) })
    }
}

#[test]
fn sto_19_a_sign_in_that_read_the_user_before_the_delete_gets_no_session() {
    let ports = TestPorts::new();
    let store = ports.store.clone();
    let world = World::with_ports(ports, |builder| {
        builder.hooks(DeleteBeforeTheSession(store))
    });
    let user = world.user(1);
    let attempt = Authenticated::new(user).method(AuthMethod::EmailLink, Strength::Symmetric);

    let error = world
        .complete(&world.cx(Caller::default()), attempt)
        .unwrap_err();

    assert_eq!(error.code(), ErrorCode::InvalidCredentials);
    now_or_never(world.auth.users().restore(user))
        .unwrap()
        .unwrap();
    assert_eq!(world.ports.store.session_count(user), 0);
    assert!(world.ports.store.devices(user).is_empty());
}

/// An event sink that lets the delete batch run after the session write and before
/// the write of the known device.
struct DeleteAfterTheSession(MemoryStore);

impl EventSink for DeleteAfterTheSession {
    fn record<'a>(&'a self, event: &'a AuditEvent) -> BoxFuture<'a, Result<(), SinkError>> {
        if let (EventKind::SessionCreated(_), Some(user)) = (&event.kind, event.subject) {
            delete_in_the_store(&self.0, user);
        }
        Box::pin(async { Ok(()) })
    }
}

#[test]
fn sto_19_a_sign_in_that_the_delete_passes_after_the_session_write_gets_no_known_device() {
    let ports = TestPorts::new();
    let store = ports.store.clone();
    let world = World::with_ports(ports, |builder| {
        builder.event_sink(DeleteAfterTheSession(store))
    });
    let user = world.user(1);
    let attempt = Authenticated::new(user).method(AuthMethod::EmailLink, Strength::Symmetric);

    let error = world
        .complete(&world.cx(Caller::default()), attempt)
        .unwrap_err();

    assert_eq!(error.code(), ErrorCode::InvalidCredentials);
    now_or_never(world.auth.users().restore(user))
        .unwrap()
        .unwrap();
    assert_eq!(world.ports.store.session_count(user), 0);
    assert!(world.ports.store.devices(user).is_empty());
}

/// Gives the recipient and the cause of each `EmailChanged` message of the outbox.
fn email_notices(world: &World) -> Vec<(String, EmailChangeCause)> {
    world.ports.spawner.run_until_idle();
    world
        .ports
        .outbox
        .messages()
        .into_iter()
        .filter_map(|message| match message {
            OutboundEmail::EmailChanged(notice) => Some((notice.to.to_string(), notice.cause)),
            _ => None,
        })
        .collect()
}

#[test]
fn crd_6_set_email_writes_the_address_and_revokes_the_sessions_and_known_devices() {
    let sink = MemoryEventSink::new();
    let world = World::with(|builder| builder.event_sink(sink.clone()));
    let user = world.user(1);
    world.sign_in(user);
    assert_eq!(world.ports.store.devices(user).len(), 1);

    now_or_never(
        world
            .auth
            .users()
            .set_email(user, Email::new("New@example.com")),
    )
    .unwrap()
    .unwrap();

    let found = now_or_never(world.auth.store().find_user(user))
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(found.email, Some(Email::new("New@example.com")));
    assert_eq!(found.email_verified_at, Some(world.now()));
    assert_eq!(world.ports.store.session_count(user), 0);
    assert!(world.ports.store.devices(user).is_empty());
    assert!(successes(&sink).contains(&(EventKind::EmailChanged, Some(user))));
    assert_eq!(
        email_notices(&world),
        [
            (
                String::from("user1@example.com"),
                EmailChangeCause::Administrator
            ),
            (
                String::from("New@example.com"),
                EmailChangeCause::Administrator
            ),
        ]
    );
}

#[test]
fn crd_6_set_email_refuses_the_address_of_a_different_user() {
    let world = World::new();
    let user = world.user(1);
    world.user(2);
    world.sign_in(user);

    let result = now_or_never(
        world
            .auth
            .users()
            .set_email(user, Email::new("USER2@example.com")),
    )
    .unwrap();

    assert_eq!(result.unwrap_err().code(), ErrorCode::AlreadyExists);
    let found = now_or_never(world.auth.store().find_user(user))
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(found.email, Some(Email::new("user1@example.com")));
    assert_eq!(world.ports.store.session_count(user), 1);
    assert_eq!(email_notices(&world), []);
}

#[test]
fn crd_6_set_email_of_an_unknown_or_a_deleted_user_is_not_found() {
    let world = World::new();
    let user = world.user(1);
    now_or_never(world.auth.users().delete(user))
        .unwrap()
        .unwrap();
    for id in [user, fixtures::user_id(9)] {
        let result = now_or_never(
            world
                .auth
                .users()
                .set_email(id, Email::new("new@example.com")),
        )
        .unwrap();
        assert_eq!(result.unwrap_err().code(), ErrorCode::NotFound);
    }
    assert_eq!(email_notices(&world), []);
}

#[test]
fn crd_6_set_email_ends_each_open_link_of_an_email_change() {
    let world = World::new();
    let user = world.user(1);
    let link = Challenge {
        id: ChallengeId::new(world.now(), [5; 10]).unwrap(),
        purpose: ChallengePurpose::EmailChangeVerify,
        user_id: Some(user),
        secret_digest: Some(TokenDigest::from_bytes([5; 32])),
        attempts: 0,
        max_attempts: 5,
        created_at: world.now(),
        expires_at: world.now_plus(Duration::from_hours(1)),
        consumed_at: None,
        denied_after_sign_in: None,
    };
    now_or_never(world.auth.store().create_challenge(&link))
        .unwrap()
        .unwrap();

    now_or_never(
        world
            .auth
            .users()
            .set_email(user, Email::new("new@example.com")),
    )
    .unwrap()
    .unwrap();

    let ended = world.ports.store.challenge(link.id).unwrap();
    assert_eq!(ended.expires_at, world.now());
}

#[test]
fn plt_2_the_events_of_delete_restore_and_purge_have_the_actor_system() {
    let sink = MemoryEventSink::new();
    let world = World::with(|builder| builder.event_sink(sink.clone()));
    let user = deleted_user(&world);
    now_or_never(world.auth.users().restore(user))
        .unwrap()
        .unwrap();
    now_or_never(world.auth.users().delete(user))
        .unwrap()
        .unwrap();
    let plan = now_or_never(world.auth.users().plan_purge(user))
        .unwrap()
        .unwrap();
    now_or_never(world.auth.users().purge(plan))
        .unwrap()
        .unwrap();

    let events = sink.events();
    let kinds: Vec<EventKind> = events.iter().map(|event| event.kind.clone()).collect();
    assert_eq!(
        kinds,
        [
            EventKind::UserDeleted,
            EventKind::UserRestored,
            EventKind::UserDeleted,
            EventKind::UserPurged
        ]
    );
    assert!(events.iter().all(|event| event.actor == Actor::System));
}

#[test]
fn plt_2_the_events_of_set_email_have_the_actor_system() {
    let sink = MemoryEventSink::new();
    let world = World::with(|builder| builder.event_sink(sink.clone()));
    let user = world.user(1);
    world.sign_in(user);
    let before = sink.events().len();

    now_or_never(
        world
            .auth
            .users()
            .set_email(user, Email::new("new@example.com")),
    )
    .unwrap()
    .unwrap();

    let events = sink.events().split_off(before);
    let kinds: Vec<EventKind> = events.iter().map(|event| event.kind.clone()).collect();
    assert!(kinds.contains(&EventKind::EmailChanged), "{kinds:?}");
    assert!(
        events.iter().all(|event| event.actor == Actor::System),
        "{events:?}"
    );
}
