//! The scenarios of a disabled account: the session, the copy of a session and the step-up
//! (ADM-2, ARC-5).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod world;

use std::sync::{Arc, Mutex};

use pqauth_core::contracts::{AccountStatus, Authenticated, Contracts, Disabled, check_account};
use pqauth_core::events::{Actor, EventKind, Outcome};
use pqauth_core::feature::{Feature, FeatureId, RawInput, RawReply};
use pqauth_core::operation::OperationId;
use pqauth_core::ports::BoxFuture;
use pqauth_core::route::Route;
use pqauth_core::session::{AuthMethod, Strength};
use pqauth_core::sessions::{copy_session, step_up};
use pqauth_core::{AuthError, Caller, Cx, ErrorCode};
use pqauth_testkit::{MemoryEventSink, now_or_never};
use pqauth_types::{Timestamp, UserId};
use world::World;

type Answer = Result<Option<Disabled>, ErrorCode>;

/// A feature that gives the status of each account, and a test changes it.
#[derive(Clone)]
struct Status(Arc<Mutex<Answer>>);

impl Status {
    fn new(answer: Answer) -> Self {
        Self(Arc::new(Mutex::new(answer)))
    }

    fn set(&self, answer: Answer) {
        *self.0.lock().unwrap() = answer;
    }
}

impl AccountStatus for Status {
    fn disabled<'a>(
        &'a self,
        _cx: &'a Cx<'a>,
        _user: UserId,
    ) -> BoxFuture<'a, Result<Option<Disabled>, AuthError>> {
        let answer = self.0.lock().unwrap().map_err(AuthError::new);
        Box::pin(async { answer })
    }
}

impl Feature for Status {
    fn id(&self) -> FeatureId {
        FeatureId::Admin
    }

    fn routes(&self) -> &'static [Route] {
        &[]
    }

    fn contracts(&self, reg: &mut Contracts) {
        reg.account_status(Arc::new(self.clone()));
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

fn world(status: &Status, sink: &MemoryEventSink) -> World {
    World::with(|builder| builder.feature(status.clone()).event_sink(sink.clone()))
}

fn until() -> Timestamp {
    Timestamp::from_unix_micros(1_900_000_000_000_000).unwrap()
}

const FOR_EVER: Answer = Ok(Some(Disabled { until: None }));

fn attempt(user: UserId) -> Authenticated {
    Authenticated::new(user).method(AuthMethod::EmailLink, Strength::Symmetric)
}

#[test]
fn adm_2_a_session_of_a_disabled_account_does_not_stay() {
    let sink = MemoryEventSink::new();
    let status = Status::new(Ok(Some(Disabled {
        until: Some(until()),
    })));
    let world = world(&status, &sink);
    let user = world.user(1);
    let error = world
        .complete(&world.cx(Caller::default()), attempt(user))
        .unwrap_err();
    assert_eq!(error.code(), ErrorCode::AccountDisabled);
    assert_eq!(error.disabled_until(), Some(until()));
    assert_eq!(world.ports.store.session_count(user), 0);
    assert!(world.ports.store.devices(user).is_empty());
    let events = sink.events();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].kind, EventKind::SignIn);
    assert_eq!(events[0].outcome, Outcome::Failure);
    assert_eq!(events[0].actor, Actor::Anonymous);
    assert_eq!(events[0].subject, Some(user.into()));
    assert_eq!(events[0].method, Some(AuthMethod::EmailLink));
}

#[test]
fn adm_2_a_ban_that_the_server_cannot_read_refuses_the_sign_in() {
    let status = Status::new(Err(ErrorCode::Unavailable));
    let world = world(&status, &MemoryEventSink::new());
    let user = world.user(1);
    let error = world
        .complete(&world.cx(Caller::default()), attempt(user))
        .unwrap_err();
    assert_eq!(error.code(), ErrorCode::Unavailable);
    assert_eq!(world.ports.store.session_count(user), 0);
}

#[test]
fn adm_2_the_kernel_examines_the_account_again_at_each_sign_in() {
    let status = Status::new(FOR_EVER);
    let world = world(&status, &MemoryEventSink::new());
    let user = world.user(1);
    let sign_in = || world.complete(&world.cx(Caller::default()), attempt(user));
    let error = sign_in().unwrap_err();
    assert_eq!(error.code(), ErrorCode::AccountDisabled);
    assert_eq!(error.disabled_until(), None);
    status.set(Ok(None));
    assert!(sign_in().is_ok());
    assert_eq!(world.ports.store.session_count(user), 1);
}

#[test]
fn adm_2_a_step_up_of_a_disabled_account_gives_account_disabled_and_changes_nothing() {
    let status = Status::new(Ok(None));
    let world = world(&status, &MemoryEventSink::new());
    let user = world.user(1);
    let issued = world.sign_in(user);
    let token = issued.token.expose_secret();
    let cx = world.cx_with_token(token);
    for (answer, code) in [
        (FOR_EVER, ErrorCode::AccountDisabled),
        (Err(ErrorCode::Unavailable), ErrorCode::Unavailable),
    ] {
        status.set(answer);
        let step_up = step_up(&cx, AuthMethod::Password, Strength::Symmetric);
        assert_eq!(now_or_never(step_up).unwrap().unwrap_err().code(), code);
        assert!(world.cx_with_token(token).session().is_some());
    }
}

#[test]
fn adm_2_a_copy_of_a_session_of_a_disabled_account_gives_account_disabled() {
    let status = Status::new(Ok(None));
    let world = world(&status, &MemoryEventSink::new());
    let user = world.user(1);
    let issued = world.sign_in(user);
    let cx = world.cx_with_token(issued.token.expose_secret());
    let source = cx.session().unwrap().session.clone();
    let methods = world.ports.store.session_methods(source.id);
    let copy = || {
        let copied = now_or_never(copy_session(&cx, &source, &methods)).unwrap();
        copied.map(|_| ()).map_err(|error| error.code())
    };
    assert_eq!(copy(), Ok(()));
    status.set(FOR_EVER);
    assert_eq!(copy(), Err(ErrorCode::AccountDisabled));
}

#[test]
fn arc_5_with_no_feature_that_gives_the_status_no_account_is_disabled() {
    let world = World::new();
    let user = world.user(1);
    let cx = world.cx(Caller::default());
    assert!(now_or_never(check_account(&cx, user)).unwrap().is_ok());
}
