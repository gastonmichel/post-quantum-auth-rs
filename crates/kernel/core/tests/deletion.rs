//! The scenarios of the soft delete, the restore and the purge of a user (STO-19, CRD-10).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod world;

use core::time::Duration;

use pqauth_core::deletion::PLAN_LIFETIME;
use pqauth_core::events::{EventKind, Outcome};
use pqauth_core::hooks::{HookDecision, HookError, HookName, Hooks};
use pqauth_core::ports::BoxFuture;
use pqauth_core::user::{TableRows, User, UserStore as _};
use pqauth_core::{AuthError, ErrorCode};
use pqauth_testkit::{MemoryEventSink, fixtures, now_or_never};
use pqauth_types::{PrincipalId, UserId};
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
    assert_eq!(PLAN_LIFETIME, Duration::from_secs(5 * 60));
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
