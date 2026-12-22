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
use pqauth_core::contracts::{Authenticated, KernelEvent};
use pqauth_core::deletion::PLAN_LIFETIME;
use pqauth_core::events::{Actor, AuditEvent, EventKind, EventSink, Outcome, Principal, SinkError};
use pqauth_core::hooks::{HookDecision, HookError, HookName, Hooks, Refusal, SessionCreating};
use pqauth_core::mail::{EmailChangeCause, OutboundEmail};
use pqauth_core::ports::BoxFuture;
use pqauth_core::session::{AuthMethod, Strength};
use pqauth_core::store::TokenDigest;
use pqauth_core::user::{TableRows, User, UserStore as _};
use pqauth_core::{Caller, ErrorCode};
use pqauth_testkit::{MemoryEventSink, MemoryStore, TestPorts, fixtures, now_or_never};
use pqauth_types::{ChallengeId, Email, PrincipalId, UserId};
use world::{EventLog, Listening, World, caller_with_token};

/// Gives the kind and the subject of each event of `sink` with the outcome success.
fn successes(sink: &MemoryEventSink) -> Vec<(EventKind, Option<Principal>)> {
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
    assert!(successes(&sink).contains(&(EventKind::UserDeleted, Some(user.into()))));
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
        HookDecision::Refuse(Refusal::PermissionDenied("No deletion.".into()))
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
    assert!(!successes(&sink).contains(&(EventKind::UserDeleted, Some(user.into()))));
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
    assert!(successes(&sink).contains(&(EventKind::UserRestored, Some(user.into()))));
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
    assert!(successes(&sink).contains(&(EventKind::UserPurged, Some(user.into()))));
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
        if let (EventKind::SessionCreated(_), Some(subject)) = (&event.kind, &event.subject) {
            delete_in_the_store(&self.0, subject.user().unwrap());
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
    assert!(successes(&sink).contains(&(EventKind::EmailChanged, Some(user.into()))));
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
fn crd_1_set_email_refuses_an_address_that_is_not_permitted_and_changes_nothing() {
    let world = World::new();
    let user = world.user(1);
    world.sign_in(user);
    for address in ["eve,ada@example.com", "ada@127.0.0.1", "ada@example.com."] {
        let result = now_or_never(world.auth.users().set_email(user, Email::new(address))).unwrap();
        assert_eq!(
            result.unwrap_err().code(),
            ErrorCode::ValidationFailed,
            "{address}"
        );
    }
    let found = now_or_never(world.auth.store().find_user(user))
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(found.email, Some(Email::new("user1@example.com")));
    assert_eq!(world.ports.store.session_count(user), 1);
    assert_eq!(email_notices(&world), []);
}

#[test]
fn crd_1_set_email_stores_and_sends_the_ascii_form_of_an_international_domain() {
    let world = World::new();
    let user = world.user(1);
    now_or_never(
        world
            .auth
            .users()
            .set_email(user, Email::new("ada@b\u{fc}cher.example")),
    )
    .unwrap()
    .unwrap();
    let found = now_or_never(world.auth.store().find_user(user))
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(found.email, Some(Email::new("ada@xn--bcher-kva.example")));
    let recipients: Vec<String> = email_notices(&world)
        .into_iter()
        .map(|(to, _)| to)
        .collect();
    assert_eq!(
        recipients,
        ["user1@example.com", "ada@xn--bcher-kva.example"]
    );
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

#[test]
fn crd_6_set_email_sends_the_notices_to_the_address_that_its_write_replaced() {
    use std::sync::Arc;
    let ports = TestPorts::new();
    let auth = pqauth_core::Auth::builder_unchecked()
        .base_url(fixtures::BASE_URL)
        .unwrap()
        .store(middle_write::MiddleWrite(ports.store.clone()))
        .keyring(fixtures::keyring())
        .runtime(ports.runtime())
        .entropy(ports.entropy())
        .mailer(ports.outbox.clone())
        .key_value(pqauth_testkit::MemoryKeyValue::new(Arc::new(
            ports.clock.clone(),
        )))
        .build()
        .unwrap();
    let world = World { ports, auth };
    let user = world.user(1);

    now_or_never(
        world
            .auth
            .users()
            .set_email(user, Email::new("new@example.com")),
    )
    .unwrap()
    .unwrap();

    world.ports.spawner.run_until_idle();
    let notices: Vec<_> = world
        .ports
        .outbox
        .messages()
        .into_iter()
        .filter_map(|message| match message {
            OutboundEmail::EmailChanged(notice) => Some((
                notice.to.to_string(),
                notice.old_address.to_string(),
                notice.new_address.to_string(),
            )),
            _ => None,
        })
        .collect();
    let notice = |to: &str| {
        (
            String::from(to),
            String::from("middle@example.com"),
            String::from("new@example.com"),
        )
    };
    // The first address got the notice of the write that replaced it. It does not learn
    // the last address.
    assert_eq!(
        notices,
        [notice("middle@example.com"), notice("new@example.com")]
    );
}

/// The store of `crd_6_set_email_sends_the_notices_to_the_address_that_its_write_replaced`.
mod middle_write {
    use core::net::IpAddr;

    use pqauth_core::challenge::{Challenge, ChallengeStore, PendingSignIn};
    use pqauth_core::device::{DeviceStore, KnownDevice};
    use pqauth_core::maintenance::MaintenanceStore;
    use pqauth_core::ports::BoxFuture;
    use pqauth_core::session::{MethodRecord, Rotation, Session, SessionRows, SessionStore};
    use pqauth_core::store::{StoreError, TokenDigest};
    use pqauth_core::user::{TableRows, User, UserStore};
    use pqauth_testkit::MemoryStore;
    use pqauth_types::{ChallengeId, DeviceId, Email, SessionId, Timestamp, UserId};

    /// A kernel store in memory. After its user lookup, a second `set_email` writes the address
    /// `middle@example.com`. Thus the read of the caller is old when its own write runs (CRD-6).
    #[derive(Clone)]
    pub(super) struct MiddleWrite(pub(super) MemoryStore);

    impl UserStore for MiddleWrite {
        fn find_user_profile(
            &self,
            id: UserId,
        ) -> BoxFuture<'_, Result<Option<pqauth_core::user::UserProfile>, StoreError>> {
            self.0.find_user_profile(id)
        }

        fn change_user_profile<'a>(
            &'a self,
            id: UserId,
            update: pqauth_core::user::ProfileUpdate<'a>,
            at: Timestamp,
        ) -> BoxFuture<'a, Result<Option<pqauth_core::user::ProfileChange>, StoreError>> {
            self.0.change_user_profile(id, update, at)
        }

        fn update_user_profile<'a>(
            &'a self,
            id: UserId,
            update: pqauth_core::user::ProfileUpdate<'a>,
            at: Timestamp,
        ) -> BoxFuture<'a, Result<Option<pqauth_core::user::UserProfile>, StoreError>> {
            self.0.update_user_profile(id, update, at)
        }

        fn find_user(&self, id: UserId) -> BoxFuture<'_, Result<Option<User>, StoreError>> {
            Box::pin(async move {
                let found = self.0.find_user(id).await;
                let middle = Email::new("middle@example.com");
                let at = Timestamp::from_unix_micros(0).unwrap();
                self.0.set_user_email(id, &middle, at).await?;
                found
            })
        }

        fn create_user<'a>(
            &'a self,
            user: &'a User,
            created_at: Timestamp,
        ) -> BoxFuture<'a, Result<(), StoreError>> {
            self.0.create_user(user, created_at)
        }

        fn delete_user(
            &self,
            id: UserId,
            at: Timestamp,
        ) -> BoxFuture<'_, Result<bool, StoreError>> {
            self.0.delete_user(id, at)
        }

        fn restore_user(&self, id: UserId) -> BoxFuture<'_, Result<bool, StoreError>> {
            self.0.restore_user(id)
        }

        fn count_purge(
            &self,
            id: UserId,
        ) -> BoxFuture<'_, Result<Option<Vec<TableRows>>, StoreError>> {
            self.0.count_purge(id)
        }

        fn purge_user(&self, id: UserId) -> BoxFuture<'_, Result<bool, StoreError>> {
            self.0.purge_user(id)
        }

        fn set_user_email<'a>(
            &'a self,
            id: UserId,
            email: &'a Email,
            at: Timestamp,
        ) -> BoxFuture<'a, Result<Option<pqauth_core::user::EmailReplaced>, StoreError>> {
            self.0.set_user_email(id, email, at)
        }
    }

    impl SessionStore for MiddleWrite {
        fn find_session<'a>(
            &'a self,
            digest: &'a TokenDigest,
            now: Timestamp,
        ) -> BoxFuture<'a, Result<Option<(Session, User)>, StoreError>> {
            self.0.find_session(digest, now)
        }

        fn find_session_by_id(
            &self,
            id: SessionId,
            now: Timestamp,
        ) -> BoxFuture<'_, Result<Option<(Session, User, TokenDigest)>, StoreError>> {
            self.0.find_session_by_id(id, now)
        }

        fn create_session<'a>(
            &'a self,
            rows: &'a SessionRows,
        ) -> BoxFuture<'a, Result<(), StoreError>> {
            self.0.create_session(rows)
        }

        fn touch_session(
            &self,
            id: SessionId,
            seen_at: Timestamp,
            idle_expires_at: Timestamp,
            older_than: Timestamp,
        ) -> BoxFuture<'_, Result<bool, StoreError>> {
            self.0
                .touch_session(id, seen_at, idle_expires_at, older_than)
        }

        fn rotate_session<'a>(
            &'a self,
            id: SessionId,
            old: &'a TokenDigest,
            rotation: &'a Rotation,
        ) -> BoxFuture<'a, Result<bool, StoreError>> {
            self.0.rotate_session(id, old, rotation)
        }

        fn list_sessions(
            &self,
            user: UserId,
            now: Timestamp,
        ) -> BoxFuture<'_, Result<Vec<(Session, Vec<MethodRecord>)>, StoreError>> {
            self.0.list_sessions(user, now)
        }

        fn delete_session(
            &self,
            user: UserId,
            id: SessionId,
        ) -> BoxFuture<'_, Result<bool, StoreError>> {
            self.0.delete_session(user, id)
        }

        fn delete_sessions(
            &self,
            user: UserId,
            except: Option<SessionId>,
        ) -> BoxFuture<'_, Result<Vec<SessionId>, StoreError>> {
            self.0.delete_sessions(user, except)
        }
    }

    impl ChallengeStore for MiddleWrite {
        fn replace_challenge<'a>(
            &'a self,
            challenge: &'a Challenge,
        ) -> BoxFuture<'a, Result<(), StoreError>> {
            self.0.replace_challenge(challenge)
        }

        fn create_challenge<'a>(
            &'a self,
            challenge: &'a Challenge,
        ) -> BoxFuture<'a, Result<(), StoreError>> {
            self.0.create_challenge(challenge)
        }

        fn create_pending_sign_in<'a>(
            &'a self,
            challenge: &'a Challenge,
            pending: &'a PendingSignIn,
        ) -> BoxFuture<'a, Result<(), StoreError>> {
            self.0.create_pending_sign_in(challenge, pending)
        }

        fn find_pending_sign_in(
            &self,
            id: ChallengeId,
        ) -> BoxFuture<'_, Result<Option<(Challenge, PendingSignIn)>, StoreError>> {
            self.0.find_pending_sign_in(id)
        }

        fn claim_challenge(
            &self,
            id: ChallengeId,
            now: Timestamp,
        ) -> BoxFuture<'_, Result<bool, StoreError>> {
            self.0.claim_challenge(id, now)
        }

        fn count_failure(
            &self,
            id: ChallengeId,
            now: Timestamp,
        ) -> BoxFuture<'_, Result<bool, StoreError>> {
            self.0.count_failure(id, now)
        }

        fn expire_challenge(
            &self,
            id: ChallengeId,
            now: Timestamp,
        ) -> BoxFuture<'_, Result<bool, StoreError>> {
            self.0.expire_challenge(id, now)
        }

        fn deny_challenge(
            &self,
            id: ChallengeId,
            now: Timestamp,
        ) -> BoxFuture<'_, Result<Option<bool>, StoreError>> {
            self.0.deny_challenge(id, now)
        }

        fn deny_sign_ins(
            &self,
            user: UserId,
            now: Timestamp,
        ) -> BoxFuture<'_, Result<(), StoreError>> {
            self.0.deny_sign_ins(user, now)
        }

        fn deny_email_sign_ins(
            &self,
            user: UserId,
            now: Timestamp,
        ) -> BoxFuture<'_, Result<(), StoreError>> {
            self.0.deny_email_sign_ins(user, now)
        }
    }

    impl DeviceStore for MiddleWrite {
        fn find_device<'a>(
            &'a self,
            user: UserId,
            digest: &'a TokenDigest,
            now: Timestamp,
        ) -> BoxFuture<'a, Result<Option<KnownDevice>, StoreError>> {
            self.0.find_device(user, digest, now)
        }

        fn create_device<'a>(
            &'a self,
            device: &'a KnownDevice,
        ) -> BoxFuture<'a, Result<(), StoreError>> {
            self.0.create_device(device)
        }

        fn touch_device(
            &self,
            id: DeviceId,
            used_at: Timestamp,
            expires_at: Timestamp,
            ip: Option<IpAddr>,
        ) -> BoxFuture<'_, Result<(), StoreError>> {
            self.0.touch_device(id, used_at, expires_at, ip)
        }

        fn delete_devices(&self, user: UserId) -> BoxFuture<'_, Result<(), StoreError>> {
            self.0.delete_devices(user)
        }

        fn set_device_skip(
            &self,
            user: UserId,
            device: DeviceId,
            sign_in: ChallengeId,
            until: Timestamp,
        ) -> BoxFuture<'_, Result<bool, StoreError>> {
            self.0.set_device_skip(user, device, sign_in, until)
        }

        fn clear_device_skip(
            &self,
            user: UserId,
            device: DeviceId,
        ) -> BoxFuture<'_, Result<bool, StoreError>> {
            self.0.clear_device_skip(user, device)
        }

        fn list_devices(
            &self,
            user: UserId,
            now: Timestamp,
        ) -> BoxFuture<'_, Result<Vec<KnownDevice>, StoreError>> {
            self.0.list_devices(user, now)
        }

        fn delete_device(
            &self,
            user: UserId,
            id: DeviceId,
        ) -> BoxFuture<'_, Result<bool, StoreError>> {
            self.0.delete_device(user, id)
        }
    }

    impl MaintenanceStore for MiddleWrite {
        fn delete_expired_sessions(
            &self,
            now: Timestamp,
            limit: u32,
        ) -> BoxFuture<'_, Result<u64, StoreError>> {
            self.0.delete_expired_sessions(now, limit)
        }

        fn delete_expired_challenges(
            &self,
            now: Timestamp,
            limit: u32,
        ) -> BoxFuture<'_, Result<u64, StoreError>> {
            self.0.delete_expired_challenges(now, limit)
        }

        fn delete_expired_counters(
            &self,
            now: Timestamp,
            limit: u32,
        ) -> BoxFuture<'_, Result<u64, StoreError>> {
            self.0.delete_expired_counters(now, limit)
        }

        fn list_deleted_users(
            &self,
            before: Timestamp,
            after: Option<UserId>,
            limit: u32,
        ) -> BoxFuture<'_, Result<Vec<UserId>, StoreError>> {
            self.0.list_deleted_users(before, after, limit)
        }

        fn purge_deleted_user(
            &self,
            id: UserId,
            before: Timestamp,
        ) -> BoxFuture<'_, Result<bool, StoreError>> {
            self.0.purge_deleted_user(id, before)
        }
    }
}

#[test]
fn tfa_4_remove_factors_with_no_feature_for_the_factors_is_not_a_success() {
    let sink = MemoryEventSink::new();
    let world = World::with(|builder| builder.event_sink(sink.clone()));
    let user = world.user(1);
    let error = now_or_never(world.auth.users().remove_factors(user))
        .unwrap()
        .unwrap_err();
    assert_eq!(error.code(), ErrorCode::Unavailable);
    assert_eq!(successes(&sink), []);
    let error = now_or_never(world.auth.users().remove_factors(fixtures::user_id(9)))
        .unwrap()
        .unwrap_err();
    assert_eq!(error.code(), ErrorCode::NotFound);
}

/// Makes a world with a log of the kernel events.
fn listening() -> (World, std::sync::Arc<EventLog>) {
    let log = std::sync::Arc::new(EventLog::default());
    let feature = Listening(log.clone());
    (World::with(|builder| builder.feature(feature)), log)
}

fn set_email(world: &World, user: UserId, email: &str) -> Result<(), ErrorCode> {
    let users = world.auth.users();
    let change = users.set_email(user, Email::new(email));
    now_or_never(change).unwrap().map_err(|error| error.code())
}

/// OAP-12: the OAuth provider revokes the grants of the user after this event.
#[test]
fn crd_6_oap_12_set_email_gives_the_listeners_one_event_after_the_sessions() {
    let (world, log) = listening();
    let user = world.user(1);
    let session = world.sign_in(user).id;
    assert_eq!(set_email(&world, user, "new@example.com"), Ok(()));
    assert_eq!(
        log.events(),
        [
            KernelEvent::SessionRevoked(session),
            KernelEvent::EmailChanged(user)
        ]
    );
}

#[test]
fn crd_6_oap_12_set_email_with_no_change_of_the_address_gives_the_listeners_no_event() {
    let (world, log) = listening();
    let user = world.user(1);
    world.user(2);
    for (id, email, expected) in [
        (user, "user1@example.com", Ok(())),
        (user, "USER2@example.com", Err(ErrorCode::AlreadyExists)),
        (user, "not an address", Err(ErrorCode::ValidationFailed)),
        (
            fixtures::user_id(9),
            "new@example.com",
            Err(ErrorCode::NotFound),
        ),
    ] {
        assert_eq!(set_email(&world, id, email), expected, "{email}");
        assert_eq!(log.events(), [], "{email}");
    }
}
