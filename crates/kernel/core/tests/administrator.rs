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

use pqauth_core::contracts::{Contracts, FactorKind};
use pqauth_core::deletion::set_email_with;
use pqauth_core::events::{
    Actor, Event, EventKind, GlobalRolesChange, Outcome, UserBan, UserChange, record,
};
use pqauth_core::feature::{Feature, FeatureId, RawInput, RawReply};
use pqauth_core::operation::OperationId;
use pqauth_core::ports::BoxFuture;
use pqauth_core::route::Route;
use pqauth_core::session::{AuthMethod, Strength};
use pqauth_core::sessions::session_methods;
use pqauth_core::user::UserStore as _;
use pqauth_core::{AuthError, Caller, ConfigProblem, ConfigWarning, Cx, ErrorCode};
use pqauth_testkit::{MemoryEventSink, TestPorts, now_or_never};
use pqauth_types::{Email, Secret};
use serde_json::json;
use world::{TwoFactor, World};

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
