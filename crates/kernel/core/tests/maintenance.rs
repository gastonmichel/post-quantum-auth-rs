//! The scenarios of the explicit maintenance call (STO-9).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod world;

use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

use pqauth_core::challenge::{Challenge, ChallengePurpose};
use pqauth_core::contracts::{Contracts, MaintenanceTask};
use pqauth_core::events::{Actor, AuditEvent, EventKind, Outcome, Principal};
use pqauth_core::feature::{Feature, FeatureId, RawInput, RawReply};
use pqauth_core::hooks::{HookDecision, HookError, HookName, Hooks, Refusal};
use pqauth_core::maintenance::MAINTENANCE_BATCH;
use pqauth_core::operation::OperationId;
use pqauth_core::ports::{BoxFuture, Clock as _};
use pqauth_core::route::Route;
use pqauth_core::session::{Session, SessionRows};
use pqauth_core::store::TokenDigest;
use pqauth_core::user::{User, UserStore as _};
use pqauth_core::{AuthError, Cx, ErrorCode};
use pqauth_testkit::conformance::ConformanceStore as _;
use pqauth_testkit::{FakeClock, MemoryEventSink, MemoryStore, TestPorts, now_or_never};
use pqauth_types::{ChallengeId, PrincipalId, SessionId, Timestamp, UserId};
use world::World;

/// Gives ten bytes that are different for each `n`.
fn random(n: u32) -> [u8; 10] {
    let mut bytes = [0; 10];
    bytes[..4].copy_from_slice(&n.to_be_bytes());
    bytes
}

/// Writes the session `n` of `user`, which ends at `ends_at`.
fn given_session(world: &World, user: UserId, n: u32, ends_at: Timestamp) {
    let now = world.now();
    let mut digest = [0; 32];
    digest[..4].copy_from_slice(&n.to_be_bytes());
    let session = Session {
        id: SessionId::new(now, random(n)).unwrap(),
        user_id: user,
        created_at: now,
        last_seen_at: now,
        idle_expires_at: ends_at,
        absolute_expires_at: ends_at,
        authenticated_at: now,
        assurance: 1,
        fresh_assurance: 1,
        classical: false,
        persistent: true,
        ip: None,
        user_agent: None,
    };
    let rows = SessionRows {
        session,
        token_digest: TokenDigest::from_bytes(digest),
        methods: Vec::new(),
    };
    now_or_never(world.auth.store().create_session(&rows))
        .unwrap()
        .unwrap();
}

/// Writes the challenge `n`, which expires at `expires_at`.
fn given_challenge(world: &World, n: u32, expires_at: Timestamp) -> ChallengeId {
    let challenge = Challenge {
        id: ChallengeId::new(world.now(), random(n)).unwrap(),
        purpose: ChallengePurpose::EmailVerification,
        user_id: None,
        secret_digest: None,
        attempts: 0,
        max_attempts: 1,
        created_at: world.now(),
        expires_at,
        consumed_at: None,
        denied_after_sign_in: None,
    };
    now_or_never(world.auth.store().create_challenge(&challenge))
        .unwrap()
        .unwrap();
    challenge.id
}

#[test]
fn sto_9_maintenance_deletes_the_expired_rows_in_bounded_batches_and_keeps_the_others() {
    let world = World::new();
    let user = world.user(1);
    let (now, later) = (
        world.now(),
        world.now_plus(core::time::Duration::from_secs(1)),
    );
    for n in 0..=MAINTENANCE_BATCH {
        given_session(&world, user, n, now);
    }
    given_session(&world, user, MAINTENANCE_BATCH + 1, later);
    given_challenge(&world, 1, now);
    let open = given_challenge(&world, 2, later);
    let store = &world.ports.store;
    now_or_never(store.insert_counter("ended", now)).unwrap();
    now_or_never(store.insert_counter("open", later)).unwrap();

    now_or_never(world.auth.maintenance()).unwrap().unwrap();

    assert_eq!(store.session_count(user), 1);
    let ids: Vec<ChallengeId> = store.challenges().into_iter().map(|c| c.id).collect();
    assert_eq!(ids, [open]);
    assert!(!now_or_never(store.counter_exists("ended")).unwrap());
    assert!(now_or_never(store.counter_exists("open")).unwrap());
}

/// The retention time of the purge scenarios: 30 days.
const RETENTION: core::time::Duration = core::time::Duration::from_hours(30 * 24);

/// Gives `true` if the user `user` was purged: no plan of a purge exists for it (STO-19).
fn is_purged(world: &World, user: UserId) -> bool {
    now_or_never(world.auth.users().plan_purge(user))
        .unwrap()
        .is_err_and(|error| error.code() == pqauth_core::ErrorCode::NotFound)
}

#[test]
fn sto_9_maintenance_purges_a_user_deleted_before_the_retention_time_and_keeps_a_later_one() {
    let world = World::with(|builder| builder.retention_time(RETENTION));
    let (early, late) = (world.user(1), world.user(2));
    now_or_never(world.auth.users().delete(early))
        .unwrap()
        .unwrap();
    world.advance(core::time::Duration::from_hours(10 * 24));
    now_or_never(world.auth.users().delete(late))
        .unwrap()
        .unwrap();
    world.advance(core::time::Duration::from_hours(21 * 24));

    now_or_never(world.auth.maintenance()).unwrap().unwrap();

    assert!(is_purged(&world, early));
    assert!(!is_purged(&world, late));
}

/// Writes the users `ns`, deletes them, and moves the clock past the retention time.
fn deleted_users_past_retention(world: &World, ns: &[u8]) -> Vec<UserId> {
    let users: Vec<UserId> = ns.iter().map(|n| world.user(*n)).collect();
    for user in &users {
        now_or_never(world.auth.users().delete(*user))
            .unwrap()
            .unwrap();
    }
    world.advance(RETENTION + core::time::Duration::from_secs(1));
    users
}

#[test]
fn sto_9_a_user_that_the_application_holds_stays_with_one_alert_and_the_purge_continues() {
    let sink = MemoryEventSink::new();
    let world = World::with(|builder| builder.retention_time(RETENTION).event_sink(sink.clone()));
    let users = deleted_users_past_retention(&world, &[1, 2]);
    world
        .ports
        .store
        .add_restricting_row(PrincipalId::from(users[0]));

    now_or_never(world.auth.maintenance()).unwrap().unwrap();

    assert!(!is_purged(&world, users[0]));
    assert!(is_purged(&world, users[1]));
    let alerts: Vec<AuditEvent> = sink
        .events()
        .into_iter()
        .filter(|event| event.kind == EventKind::PurgeBlocked)
        .collect();
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].subject, Some(users[0].into()));
    assert_eq!(alerts[0].outcome, Outcome::Failure);
}

#[test]
fn sto_9_maintenance_selects_each_held_user_one_time_also_past_one_batch() {
    let sink = MemoryEventSink::new();
    let world = World::with(|builder| builder.retention_time(RETENTION).event_sink(sink.clone()));
    let users: Vec<UserId> = (0..=MAINTENANCE_BATCH + 1)
        .map(|n| {
            let id = UserId::new(world.now(), random(n)).unwrap();
            world.ports.store.insert_user(User {
                id,
                email: None,
                email_verified_at: None,
                name: None,
            });
            now_or_never(world.auth.users().delete(id))
                .unwrap()
                .unwrap();
            id
        })
        .collect();
    let (held, free) = users.split_at(users.len() - 1);
    for user in held {
        world
            .ports
            .store
            .add_restricting_row(PrincipalId::from(*user));
    }
    world.advance(RETENTION + core::time::Duration::from_secs(1));

    now_or_never(world.auth.maintenance()).unwrap().unwrap();

    let alerts = sink
        .events()
        .into_iter()
        .filter(|event| event.kind == EventKind::PurgeBlocked)
        .count();
    assert_eq!(alerts, held.len());
    assert!(is_purged(&world, free[0]));
}

#[test]
fn sto_9_without_a_retention_time_maintenance_purges_no_user() {
    let world = World::new();
    let users = deleted_users_past_retention(&world, &[1]);
    world.advance(core::time::Duration::from_hours(10 * 365 * 24));

    now_or_never(world.auth.maintenance()).unwrap().unwrap();

    assert!(!is_purged(&world, users[0]));
}

#[test]
fn plt_2_the_events_of_the_maintenance_call_have_the_actor_system() {
    let sink = MemoryEventSink::new();
    let world = World::with(|builder| builder.retention_time(RETENTION).event_sink(sink.clone()));
    let users = deleted_users_past_retention(&world, &[1, 2]);
    world
        .ports
        .store
        .add_restricting_row(PrincipalId::from(users[0]));
    let earlier = sink.events().len();

    now_or_never(world.auth.maintenance()).unwrap().unwrap();

    let events = sink.events().split_off(earlier);
    let kinds: Vec<EventKind> = events.iter().map(|event| event.kind.clone()).collect();
    assert_eq!(kinds, [EventKind::PurgeBlocked, EventKind::UserPurged]);
    assert!(events.iter().all(|event| event.actor == Actor::System));
}

/// A `user_purging` hook that restores the user and deletes it again at the time now.
/// Thus the user has a new deletion between the list and the purge.
struct DeleteAgain {
    store: MemoryStore,
    clock: FakeClock,
}

impl Hooks for DeleteAgain {
    fn user_purging(&self, user: UserId) -> BoxFuture<'_, Result<HookDecision, HookError>> {
        let micros = i64::try_from(self.clock.now().as_micros()).unwrap();
        let now = Timestamp::from_unix_micros(micros).unwrap();
        assert!(
            now_or_never(self.store.restore_user(user))
                .unwrap()
                .unwrap()
        );
        assert!(
            now_or_never(self.store.delete_user(user, now))
                .unwrap()
                .unwrap()
        );
        Box::pin(async { Ok(HookDecision::Continue(())) })
    }
}

#[test]
fn sto_9_maintenance_does_not_purge_a_user_that_was_deleted_again_after_the_list() {
    let sink = MemoryEventSink::new();
    let ports = TestPorts::new();
    let hooks = DeleteAgain {
        store: ports.store.clone(),
        clock: ports.clock.clone(),
    };
    let world = World::with_ports(ports, |builder| {
        builder
            .retention_time(RETENTION)
            .event_sink(sink.clone())
            .hooks(hooks)
    });
    let users = deleted_users_past_retention(&world, &[1]);
    let earlier = sink.events().len();

    now_or_never(world.auth.maintenance()).unwrap().unwrap();

    assert!(!is_purged(&world, users[0]));
    assert_eq!(sink.events().split_off(earlier), []);
}

/// How the `user_purging` hook stops the purge of one user.
#[derive(Clone, Copy)]
enum Stop {
    /// The hook refuses with `conflict`, the code of a held user.
    Refuse,
    /// The hook fails.
    Fail,
    /// The hook does not answer.
    Silent,
}

/// A `user_purging` hook that stops the purge of `user` and lets the purge of each other
/// user continue.
struct StopOne {
    user: UserId,
    stop: Stop,
}

impl Hooks for StopOne {
    fn user_purging(&self, user: UserId) -> BoxFuture<'_, Result<HookDecision, HookError>> {
        if user != self.user {
            return Box::pin(async { Ok(HookDecision::Continue(())) });
        }
        match self.stop {
            Stop::Refuse => Box::pin(async {
                Ok(HookDecision::Refuse(Refusal::PermissionDenied(
                    "No purge.".into(),
                )))
            }),
            Stop::Fail => Box::pin(async { Err(HookError) }),
            Stop::Silent => Box::pin(core::future::pending()),
        }
    }
}

/// Gives the kind and the subject of each event after the first `earlier` events.
fn events_after(sink: &MemoryEventSink, earlier: usize) -> Vec<(EventKind, Option<Principal>)> {
    sink.events()
        .split_off(earlier)
        .into_iter()
        .map(|event| (event.kind, event.subject))
        .collect()
}

/// Makes a world with a retention time, the hook that stops the purge of the first user
/// with `stop`, and two deleted users past the retention time.
fn world_with_a_stopped_purge(stop: Stop) -> (World, MemoryEventSink, Vec<UserId>, usize) {
    let sink = MemoryEventSink::new();
    let world = World::with(|builder| {
        builder
            .retention_time(RETENTION)
            .event_sink(sink.clone())
            .hooks(StopOne {
                user: pqauth_testkit::fixtures::user_id(1),
                stop,
            })
    });
    let users = deleted_users_past_retention(&world, &[1, 2]);
    let earlier = sink.events().len();
    (world, sink, users, earlier)
}

#[test]
fn sto_9_a_user_purging_hook_that_refuses_keeps_the_user_with_one_alert_and_the_purge_continues() {
    let (world, sink, users, earlier) = world_with_a_stopped_purge(Stop::Refuse);

    now_or_never(world.auth.maintenance()).unwrap().unwrap();

    assert!(!is_purged(&world, users[0]));
    assert!(is_purged(&world, users[1]));
    assert_eq!(
        events_after(&sink, earlier),
        [
            (EventKind::PurgeRefused, Some(users[0].into())),
            (EventKind::UserPurged, Some(users[1].into()))
        ]
    );
}

#[test]
fn sto_9_a_user_purging_hook_that_fails_keeps_the_user_with_one_alert_and_the_purge_continues() {
    let (world, sink, users, earlier) = world_with_a_stopped_purge(Stop::Fail);

    now_or_never(world.auth.maintenance()).unwrap().unwrap();

    assert!(!is_purged(&world, users[0]));
    assert!(is_purged(&world, users[1]));
    assert_eq!(
        events_after(&sink, earlier),
        [
            (EventKind::HookFailed(HookName::UserPurging), None),
            (EventKind::PurgeRefused, Some(users[0].into())),
            (EventKind::UserPurged, Some(users[1].into()))
        ]
    );
}

/// Polls `future` one time.
fn poll_once<F: Future>(future: core::pin::Pin<&mut F>) -> core::task::Poll<F::Output> {
    future.poll(&mut core::task::Context::from_waker(
        core::task::Waker::noop(),
    ))
}

#[test]
fn sto_9_a_user_purging_hook_past_its_time_limit_keeps_the_user_and_the_purge_continues() {
    let (world, sink, users, earlier) = world_with_a_stopped_purge(Stop::Silent);
    let auth = world.auth.clone();
    let mut call = core::pin::pin!(auth.maintenance());

    assert!(poll_once(call.as_mut()).is_pending());
    world.advance(core::time::Duration::from_secs(2));
    let core::task::Poll::Ready(result) = poll_once(call.as_mut()) else {
        panic!("the maintenance call did not complete");
    };

    result.unwrap();
    assert!(!is_purged(&world, users[0]));
    assert!(is_purged(&world, users[1]));
    assert_eq!(
        events_after(&sink, earlier),
        [
            (EventKind::HookFailed(HookName::UserPurging), None),
            (EventKind::PurgeRefused, Some(users[0].into())),
            (EventKind::UserPurged, Some(users[1].into()))
        ]
    );
}

/// A `user_purging` hook that, at the purge of the first user, restores the second user
/// and purges the third user, as a different instance does.
struct ChangeTheOthers {
    store: MemoryStore,
    users: Vec<UserId>,
}

impl Hooks for ChangeTheOthers {
    fn user_purging(&self, user: UserId) -> BoxFuture<'_, Result<HookDecision, HookError>> {
        if user == self.users[0] {
            assert!(
                now_or_never(self.store.restore_user(self.users[1]))
                    .unwrap()
                    .unwrap()
            );
            assert!(
                now_or_never(self.store.purge_user(self.users[2]))
                    .unwrap()
                    .unwrap()
            );
        }
        Box::pin(async { Ok(HookDecision::Continue(())) })
    }
}

#[test]
fn sto_19_maintenance_ignores_a_user_that_was_restored_or_purged_after_the_list() {
    let sink = MemoryEventSink::new();
    let ports = TestPorts::new();
    let users: Vec<UserId> = (1..=3).map(pqauth_testkit::fixtures::user_id).collect();
    let hooks = ChangeTheOthers {
        store: ports.store.clone(),
        users: users.clone(),
    };
    let world = World::with_ports(ports, |builder| {
        builder
            .retention_time(RETENTION)
            .event_sink(sink.clone())
            .hooks(hooks)
    });
    assert_eq!(deleted_users_past_retention(&world, &[1, 2, 3]), users);
    let earlier = sink.events().len();

    now_or_never(world.auth.maintenance()).unwrap().unwrap();

    assert!(is_purged(&world, users[0]));
    assert!(
        now_or_never(world.auth.store().find_user(users[1]))
            .unwrap()
            .unwrap()
            .is_some()
    );
    assert!(is_purged(&world, users[2]));
    assert_eq!(
        events_after(&sink, earlier),
        [(EventKind::UserPurged, Some(users[0].into()))]
    );
}

#[test]
fn sto_9_a_store_error_in_the_purge_stops_the_maintenance_call() {
    let sink = MemoryEventSink::new();
    let world = World::with(|builder| builder.retention_time(RETENTION).event_sink(sink.clone()));
    let users = deleted_users_past_retention(&world, &[1, 2]);
    world
        .ports
        .store
        .add_unavailable_purge(PrincipalId::from(users[0]));
    let earlier = sink.events().len();

    let error = now_or_never(world.auth.maintenance()).unwrap().unwrap_err();

    assert_eq!(
        error.code(),
        AuthError::from(pqauth_core::store::StoreError::Unavailable).code()
    );
    assert!(!is_purged(&world, users[0]));
    assert!(!is_purged(&world, users[1]));
    assert_eq!(events_after(&sink, earlier), []);
}

/// A maintenance task that counts its calls. It fails if `fails` is `true`.
#[derive(Clone, Default)]
struct Task {
    fails: bool,
    calls: Arc<AtomicU32>,
}

impl MaintenanceTask for Task {
    fn run<'a>(&'a self, cx: &'a Cx<'a>) -> BoxFuture<'a, Result<(), AuthError>> {
        assert!(cx.is_system());
        self.calls.fetch_add(1, Ordering::Relaxed);
        Box::pin(async {
            if self.fails {
                return Err(AuthError::new(ErrorCode::Unavailable));
            }
            Ok(())
        })
    }
}

/// A feature that registers its tasks.
struct WithTasks(Vec<Task>);

impl Feature for WithTasks {
    fn id(&self) -> FeatureId {
        FeatureId::Tokens
    }

    fn routes(&self) -> &'static [Route] {
        &[]
    }

    fn contracts(&self, reg: &mut Contracts) {
        for task in &self.0 {
            reg.maintenance_task(Arc::new(task.clone()));
        }
    }

    fn call<'a>(
        &'a self,
        _cx: &'a Cx<'a>,
        _op: OperationId,
        _input: RawInput<'a>,
    ) -> BoxFuture<'a, Result<RawReply, AuthError>> {
        Box::pin(async { Err(AuthError::new(ErrorCode::NotFound)) })
    }
}

#[test]
fn sto_9_maintenance_runs_each_task_of_the_features_also_after_a_task_that_fails() {
    let (failing, good) = (
        Task {
            fails: true,
            ..Task::default()
        },
        Task::default(),
    );
    let feature = WithTasks(vec![failing.clone(), good.clone()]);
    let world = World::with(|builder| builder.feature(feature));
    let error = now_or_never(world.auth.maintenance()).unwrap().unwrap_err();
    assert_eq!(error.code(), ErrorCode::Unavailable);
    assert_eq!(failing.calls.load(Ordering::Relaxed), 1);
    assert_eq!(good.calls.load(Ordering::Relaxed), 1);
}
