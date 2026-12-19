//! The parts of the kernel that the admin feature uses: the context of an administrator, the
//! change of an address, the methods of a session and the checks of the builder
//! (ADM-1, TFA-8, CRD-6, PLT-2).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod world;

use pqauth_core::contracts::{Contracts, FactorKind, SecondFactorRemoval};
use pqauth_core::deletion::{
    CountedPlan, PLAN_LIFETIME, delete_user, purge_user, remove_factors, restore_user,
    set_email_with,
};
use pqauth_core::events::{
    Actor, Event, EventKind, GlobalRolesChange, Outcome, UserBan, UserChange, record,
};
use pqauth_core::feature::{Feature, FeatureId, RawInput, RawReply};
use pqauth_core::operation::OperationId;
use pqauth_core::ports::BoxFuture;
use pqauth_core::route::Route;
use pqauth_core::session::{AuthMethod, Strength};
use pqauth_core::sessions::session_methods;
use pqauth_core::user::{User, UserStore as _};
use pqauth_core::{AuthError, Caller, ConfigProblem, ConfigWarning, Cx, ErrorCode};
use pqauth_testkit::{MemoryEventSink, TestPorts, now_or_never};
use pqauth_types::{Email, Secret};
use serde_json::json;
use world::{TwoFactor, World};

type Done<T> = Result<T, AuthError>;

fn request(token: &str) -> Caller {
    Caller {
        credential: Some(Secret::new(token.to_owned())),
        client_address: Some("192.0.2.7".parse().unwrap()),
        user_agent: Some(String::from("Mozilla/5.0")),
        request_id: Some(String::from("req-1")),
        locale: Some(String::from("es")),
        ..Caller::default()
    }
}

#[test]
fn plt_2_an_event_of_an_administrator_has_the_administrator_and_the_request_data() {
    let sink = MemoryEventSink::new();
    let world = World::with(|builder| builder.event_sink(sink.clone()));
    let (admin, user) = (world.user(1), world.user(2));
    let issued = world.sign_in(admin);
    let cx = world
        .resolve(request(issued.token.expose_secret()))
        .unwrap();
    let action = Cx::administrator(&cx, admin);
    assert!(action.session().is_none());
    assert!(!action.is_system());
    let event = Event::new(EventKind::UserUnbanned, Outcome::Success).subject(user);
    now_or_never(record(&action, event)).unwrap();
    let last = sink.events().pop().unwrap();
    assert_eq!(last.actor, Actor::Administrator(admin));
    assert_eq!(last.subject, Some(user.into()));
    assert_eq!(last.client_address, cx.caller().client_address);
    assert_eq!(last.user_agent.as_deref(), Some("Mozilla/5.0"));
    assert_eq!(last.request_id.as_deref(), Some("req-1"));
}

#[test]
fn plt_2_the_events_of_the_admin_feature_have_their_stable_names() {
    let names = |role: &str| vec![role.to_owned()];
    let table = [
        (
            EventKind::GlobalRolesChanged(GlobalRolesChange {
                before: names("support"),
                after: names("admin"),
            }),
            json!({"global_roles_changed": {"before": ["support"], "after": ["admin"]}}),
        ),
        (
            EventKind::UserChanged(UserChange {
                fields: vec!["name"],
            }),
            json!({"user_changed": {"fields": ["name"]}}),
        ),
        (
            EventKind::UserBanned(UserBan { expires_at: None }),
            json!({"user_banned": {"expires_at": null}}),
        ),
        (EventKind::UserUnbanned, json!("user_unbanned")),
        (EventKind::PasswordResetSent, json!("password_reset_sent")),
        (
            EventKind::UserSessionsRevoked,
            json!("user_sessions_revoked"),
        ),
    ];
    for (kind, expected) in table {
        assert_eq!(serde_json::to_value(&kind).unwrap(), expected);
    }
}

#[test]
fn crd_6_adm_1_set_email_by_an_administrator_has_the_same_effects_and_a_different_actor() {
    let sink = MemoryEventSink::new();
    let world = World::with(|builder| builder.event_sink(sink.clone()));
    let (admin, user) = (world.user(1), world.user(2));
    let token = world.sign_in(admin).token.expose_secret().to_owned();
    let victim = world.sign_in(user);
    let cx = world.resolve(request(&token)).unwrap();
    let action = Cx::administrator(&cx, admin);
    let store = &world.ports.store;
    let change = set_email_with(
        &action,
        user,
        Email::new("New@example.com"),
        |email, at| async move { store.set_user_email(user, &email, at).await },
    );
    now_or_never(change).unwrap().unwrap();
    let found = now_or_never(store.find_user(user)).unwrap().unwrap();
    assert_eq!(found.unwrap().email, Some(Email::new("New@example.com")));
    assert_eq!(store.session_count(user), 0);
    let events = sink.events();
    let [.., revoked, changed] = events.as_slice() else {
        panic!("{events:?}");
    };
    assert_eq!(revoked.kind, EventKind::SessionRevoked(victim.id));
    assert_eq!(changed.kind, EventKind::EmailChanged);
    for event in [revoked, changed] {
        assert_eq!(event.actor, Actor::Administrator(admin));
    }
    world.ports.spawner.run_until_idle();
    let messages = world.ports.outbox.messages();
    assert_eq!(messages.len(), 2);
    let text = format!("{messages:?}");
    // The locale of the administrator is not the locale of the user.
    assert!(!text.contains("\"es\""), "{text}");
}

#[test]
fn crd_6_a_batch_that_writes_nothing_gives_not_found_and_sends_nothing() {
    let world = World::new();
    let user = world.user(1);
    let cx = Cx::system(&world.auth);
    let write = |_, _| async { Ok(None) };
    let change = set_email_with(&cx, user, Email::new("new@example.com"), write);
    let error = now_or_never(change).unwrap().unwrap_err();
    assert_eq!(error.code(), ErrorCode::NotFound);
    world.ports.spawner.run_until_idle();
    assert_eq!(world.ports.outbox.messages().len(), 0);
}

#[test]
fn ses_4_session_methods_gives_the_records_of_the_session_of_the_request() {
    let world = World::with(|builder| builder.feature(TwoFactor));
    let user = world.user(1);
    let token = world.signed_in_with_factor(user);
    world.signed_in_with_factor(user);
    let cx = world.cx_with_token(&token);
    let resolved = cx.session().unwrap();
    let records = now_or_never(session_methods(&cx, resolved))
        .unwrap()
        .unwrap();
    let methods: Vec<_> = records.iter().map(|r| (r.method, r.strength)).collect();
    assert_eq!(
        methods,
        [
            (AuthMethod::EmailLink, Strength::Symmetric),
            (AuthMethod::Totp, Strength::Symmetric)
        ]
    );
    assert!(records.iter().all(|record| record.at == world.now()));
    // The session is gone after the request started.
    now_or_never(pqauth_core::session::SessionStore::delete_session(
        &world.ports.store,
        user,
        resolved.session.id,
    ))
    .unwrap()
    .unwrap();
    let records = now_or_never(session_methods(&cx, resolved)).unwrap();
    assert_eq!(records.unwrap().len(), 0);
}

/// A feature that must have a verifier of TOTP codes.
struct NeedsTotp;

impl Feature for NeedsTotp {
    fn id(&self) -> FeatureId {
        FeatureId::Admin
    }

    fn routes(&self) -> &'static [Route] {
        &[]
    }

    fn contracts(&self, _reg: &mut Contracts) {}

    fn call<'a>(
        &'a self,
        _cx: &'a Cx<'a>,
        _op: OperationId,
        _input: RawInput<'a>,
    ) -> BoxFuture<'a, Result<RawReply, AuthError>> {
        Box::pin(async { Err(AuthError::new(ErrorCode::NotFound)) })
    }

    fn required_factors(&self) -> Vec<FactorKind> {
        vec![FactorKind::Totp]
    }
}

#[test]
fn tfa_8_arc_10_the_build_fails_if_no_feature_verifies_a_necessary_factor() {
    let ports = TestPorts::new();
    let builder = || pqauth_testkit::builder(&ports).unwrap();
    let error = builder().feature(NeedsTotp).build().err().unwrap();
    let problem = ConfigProblem::MissingFactor {
        feature: FeatureId::Admin,
        factor: FactorKind::Totp,
    };
    assert_eq!(error.problems(), std::slice::from_ref(&problem));
    let text = problem.to_string();
    assert!(text.contains("admin") && text.contains("totp"), "{text}");
    // The sequence of the features has no effect.
    assert!(
        builder()
            .feature(NeedsTotp)
            .feature(TwoFactor)
            .build()
            .is_ok()
    );
}

#[test]
fn tfa_8_each_warning_of_the_admin_feature_has_its_text() {
    let none = ConfigWarning::AdministratorsWithoutSecondFactor.to_string();
    let email = ConfigWarning::AdministratorEmailCode.to_string();
    assert!(none.contains("administrator"), "{none}");
    assert!(email.contains("email code"), "{email}");
}

/// A feature that removes the factors of each user.
struct Removes;

impl SecondFactorRemoval for Removes {
    fn remove_factors<'a>(
        &'a self,
        _cx: &'a Cx<'a>,
        _user: &'a User,
    ) -> BoxFuture<'a, Result<bool, AuthError>> {
        Box::pin(async { Ok(true) })
    }
}

impl Feature for Removes {
    fn id(&self) -> FeatureId {
        FeatureId::TwoFactor
    }

    fn routes(&self) -> &'static [Route] {
        &[]
    }

    fn contracts(&self, reg: &mut Contracts) {
        reg.second_factor_removal(std::sync::Arc::new(Self));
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

/// A feature with two removals: the first one removes the factors, and the second one fails.
struct RemovesOne;

impl SecondFactorRemoval for RemovesOne {
    fn remove_factors<'a>(
        &'a self,
        _cx: &'a Cx<'a>,
        _user: &'a User,
    ) -> BoxFuture<'a, Result<bool, AuthError>> {
        Box::pin(async { Err(AuthError::new(ErrorCode::Unavailable)) })
    }
}

impl Feature for RemovesOne {
    fn id(&self) -> FeatureId {
        FeatureId::TwoFactor
    }

    fn routes(&self) -> &'static [Route] {
        &[]
    }

    fn contracts(&self, reg: &mut Contracts) {
        reg.second_factor_removal(std::sync::Arc::new(Removes));
        reg.second_factor_removal(std::sync::Arc::new(Self));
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

/// The first removal is committed. Thus its event follows, also when the second removal fails.
#[test]
fn sto_3_tfa_4_a_removal_that_fails_after_a_committed_removal_does_not_stop_the_event() {
    let sink = MemoryEventSink::new();
    let world = World::with(|builder| builder.event_sink(sink.clone()).feature(RemovesOne));
    let user = world.user(1);
    let error = now_or_never(world.auth.users().remove_factors(user))
        .unwrap()
        .unwrap_err();
    assert_eq!(error.code(), ErrorCode::Unavailable);
    let kinds: Vec<_> = sink.events().into_iter().map(|event| event.kind).collect();
    assert_eq!(kinds, [EventKind::SecondFactorRemoved]);
}

fn plan(world: &World, user: pqauth_types::UserId) -> CountedPlan {
    let made = now_or_never(world.auth.users().plan_purge(user)).unwrap();
    CountedPlan::from(&made.unwrap())
}

fn purge(world: &World, user: pqauth_types::UserId, plan: &CountedPlan) -> Result<(), ErrorCode> {
    let cx = Cx::system(&world.auth);
    let purged: Done<()> = now_or_never(purge_user(&cx, user, plan)).unwrap();
    purged.map_err(|error| error.code())
}

#[test]
fn adm_4_plt_2_the_actions_of_an_administrator_on_a_user_have_the_administrator_as_the_actor() {
    let sink = MemoryEventSink::new();
    let world = World::with(|builder| builder.event_sink(sink.clone()).feature(Removes));
    let (admin, user) = (world.user(1), world.user(2));
    let token = world.sign_in(admin).token.expose_secret().to_owned();
    let cx = world.resolve(request(&token)).unwrap();
    let action = Cx::administrator(&cx, admin);
    let before = sink.events().len();
    now_or_never(remove_factors(&action, user))
        .unwrap()
        .unwrap();
    now_or_never(delete_user(&action, user)).unwrap().unwrap();
    now_or_never(restore_user(&action, user)).unwrap().unwrap();
    now_or_never(delete_user(&action, user)).unwrap().unwrap();
    let plan = plan(&world, user);
    now_or_never(purge_user(&action, user, &plan))
        .unwrap()
        .unwrap();
    let events = sink.events().split_off(before);
    let kinds: Vec<_> = events.iter().map(|event| event.kind.clone()).collect();
    let expected = [
        EventKind::SecondFactorRemoved,
        EventKind::UserDeleted,
        EventKind::UserRestored,
        EventKind::UserDeleted,
        EventKind::UserPurged,
    ];
    assert_eq!(kinds, expected);
    for event in events {
        assert_eq!(event.actor, Actor::Administrator(admin));
        assert_eq!(event.subject, Some(user.into()));
    }
}

#[test]
fn adm_4_sto_19_a_returned_plan_must_have_a_correct_time_and_the_same_numbers() {
    let world = World::new();
    let user = world.user(1);
    let active = CountedPlan {
        made_at: world.now(),
        rows: Vec::new(),
    };
    assert_eq!(purge(&world, user, &active), Err(ErrorCode::Conflict));
    let unknown = pqauth_testkit::fixtures::user_id(9);
    assert_eq!(purge(&world, unknown, &active), Err(ErrorCode::NotFound));
    now_or_never(world.auth.users().delete(user))
        .unwrap()
        .unwrap();
    let mut good = plan(&world, user);
    assert!(good.rows.iter().any(|(_, rows)| *rows > 0), "{good:?}");
    let refused = |change: &dyn Fn(&mut CountedPlan)| {
        let mut plan = good.clone();
        change(&mut plan);
        assert_eq!(purge(&world, user, &plan), Err(ErrorCode::Conflict));
    };
    refused(&|plan| plan.made_at = world.now_plus(core::time::Duration::from_micros(1)));
    refused(&|plan| plan.made_at = pqauth_types::Timestamp::from_unix_micros(0).unwrap());
    refused(&|plan| plan.rows[0].1 += 1);
    refused(&|plan| plan.rows[0].0.push('x'));
    refused(&|plan| drop(plan.rows.pop()));
    refused(&|plan| plan.rows.push(plan.rows[0].clone()));
    // The plan operates until its last moment, and the sequence of the rows has no effect.
    world.advance(PLAN_LIFETIME);
    good.rows.reverse();
    assert_eq!(purge(&world, user, &good), Ok(()));
    assert_eq!(purge(&world, user, &good), Err(ErrorCode::NotFound));
}

#[test]
fn adm_4_sto_19_a_returned_plan_stops_after_5_minutes() {
    let world = World::new();
    let user = world.user(1);
    now_or_never(world.auth.users().delete(user))
        .unwrap()
        .unwrap();
    let plan = plan(&world, user);
    world.advance(PLAN_LIFETIME + core::time::Duration::from_micros(1));
    assert_eq!(purge(&world, user, &plan), Err(ErrorCode::Conflict));
}
