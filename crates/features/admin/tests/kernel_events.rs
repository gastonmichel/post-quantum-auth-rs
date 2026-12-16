//! The kernel events of the actions of an administrator on a user (CRD-6, ADM-4, OAP-12).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod world;

use std::sync::{Arc, Mutex};

use http::Method;
use pqauth_admin::AuthAdmin as _;
use pqauth_core::contracts::{Contracts, KernelEvent, Listener};
use pqauth_core::feature::{Feature, FeatureId, RawInput, RawReply};
use pqauth_core::operation::OperationId;
use pqauth_core::ports::BoxFuture;
use pqauth_core::route::Route;
use pqauth_core::{AuthError, Cx, ErrorCode};
use pqauth_testkit::{fixtures, now_or_never};
use pqauth_types::UserId;
use serde_json::json;
use world::{Answer, Browser, DONE, NOT_FOUND, Proof, World, user_path};

/// A feature that keeps each kernel event.
struct Listening(Arc<Mutex<Vec<KernelEvent>>>);

impl Listener for Listening {
    fn on<'a>(
        &'a self,
        _cx: &'a Cx<'a>,
        event: &'a KernelEvent,
    ) -> BoxFuture<'a, Result<(), AuthError>> {
        self.0.lock().unwrap().push(event.clone());
        Box::pin(async { Ok(()) })
    }
}

impl Feature for Listening {
    fn id(&self) -> FeatureId {
        FeatureId::Tokens
    }

    fn routes(&self) -> &'static [Route] {
        &[]
    }

    fn contracts(&self, reg: &mut Contracts) {
        reg.listener(Arc::new(Self(self.0.clone())));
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

/// A world with a log of the kernel events, an administrator and the user 2.
struct Log {
    world: World,
    admin: Browser,
    user: UserId,
    events: Arc<Mutex<Vec<KernelEvent>>>,
}

impl Log {
    fn new() -> Self {
        let events = Arc::new(Mutex::new(Vec::new()));
        let log = events.clone();
        let world = World::with_builder(move |builder| builder.feature(Listening(log)));
        let admin = world.administrator(1, &["admin"]);
        let user = world.user(2);
        events.lock().unwrap().clear();
        Self {
            world,
            admin,
            user,
            events,
        }
    }

    /// Gives the events after the last call.
    fn take(&self) -> Vec<KernelEvent> {
        core::mem::take(&mut *self.events.lock().unwrap())
    }

    fn end_sessions(&mut self, user: UserId) -> Answer {
        let path = format!("{}/sessions", user_path(user));
        self.admin
            .send(&self.world, &Method::DELETE, &path, &json!({}))
    }
}

/// The route uses the function of the kernel that `auth.users().set_email` uses.
#[test]
fn crd_6_oap_12_a_change_of_the_address_by_an_administrator_gives_the_listeners_one_event() {
    let mut log = Log::new();
    let user = log.user;
    for (body, changed) in [
        (json!({"name": "New"}), false),
        (json!({"email": "user2@example.com"}), false),
        (json!({"email": "new@example.com", "name": "Other"}), true),
        (json!({"email": "new@example.com"}), false),
    ] {
        let answer = log.admin.patch(&log.world, user, &body);
        assert_eq!(answer.code(), DONE, "{body}");
        let expected = changed.then_some(KernelEvent::EmailChanged(user));
        assert_eq!(log.take(), Vec::from_iter(expected), "{body}");
    }
}

/// A grant with `offline_access` has no session. Thus the event also occurs with no session.
#[test]
fn adm_4_oap_12_the_end_of_all_sessions_gives_the_listeners_one_event_after_the_sessions() {
    for sessions in [0, 2] {
        let mut log = Log::new();
        let user = log.user;
        for _ in 0..sessions {
            log.world.session(user, Proof::One);
        }
        assert_eq!(log.end_sessions(user).code(), DONE);
        let events = log.take();
        let (last, events) = events.split_last().expect("an event");
        assert_eq!(*last, KernelEvent::UserSessionsRevoked(user));
        assert_eq!(events.len(), sessions);
        let revoked = |event: &KernelEvent| matches!(event, KernelEvent::SessionRevoked(_));
        assert!(events.iter().all(revoked), "{events:?}");
    }
}

#[test]
fn adm_4_oap_12_the_api_of_the_application_gives_the_same_event() {
    let log = Log::new();
    let ended = now_or_never(log.world.auth.admin().revoke_sessions(log.user));
    ended.unwrap().unwrap();
    assert_eq!(log.take(), [KernelEvent::UserSessionsRevoked(log.user)]);
}

#[test]
fn adm_4_ses_6_oap_12_a_refused_request_and_the_own_sessions_of_a_user_give_no_event_for_the_user()
{
    let mut log = Log::new();
    let unknown = log.end_sessions(fixtures::user_id(99));
    assert_eq!(unknown.code(), NOT_FOUND);
    assert_eq!(log.take(), []);
    let mut browser = log.world.session(log.user, Proof::One);
    let answer = browser.post(&log.world, "/v1/sessions/revoke", &json!({}));
    assert_eq!(answer.code(), DONE);
    let events = log.take();
    assert!(
        matches!(events[..], [KernelEvent::SessionRevoked(_)]),
        "{events:?}"
    );
}
