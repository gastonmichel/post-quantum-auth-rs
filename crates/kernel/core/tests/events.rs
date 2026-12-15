//! The scenarios of the audit events and of the event sink (PLT-2).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod world;

use pqauth_core::contracts::{Authenticated, FactorKind};
use pqauth_core::events::{
    Actor, AuditEvent, Event, EventKind, EventSink, Outcome, SinkError, record,
};
use pqauth_core::feature::RawInput;
use pqauth_core::operation::SessionEffect;
use pqauth_core::ports::BoxFuture;
use pqauth_core::session::{AuthMethod, Strength};
use pqauth_core::sessions::{RevokeSessionsInput, revoke_sessions};
use pqauth_core::sign_in::{SignInOutcome, VerifyChallengeInput, verify_challenge};
use pqauth_core::{Caller, ConfigWarning};
use pqauth_crypto::token::TokenKind;
use pqauth_testkit::{MemoryEventSink, now_or_never};
use pqauth_types::{PrincipalId, PrincipalKind, UserId};
use world::{TwoFactor, World, caller_with_binding};

fn caller() -> Caller {
    Caller {
        client_address: Some("192.0.2.7".parse().unwrap()),
        user_agent: Some(String::from("Mozilla/5.0")),
        request_id: Some(String::from("req-1")),
        ..Caller::default()
    }
}

fn recorded(configure: impl FnOnce(&MemoryEventSink) -> World) -> (World, MemoryEventSink) {
    let sink = MemoryEventSink::new();
    (configure(&sink), sink)
}

fn kinds(sink: &MemoryEventSink) -> Vec<(EventKind, Outcome)> {
    sink.events()
        .into_iter()
        .map(|event| (event.kind, event.outcome))
        .collect()
}

fn sign_in_with_link(world: &World, user: UserId) -> SignInOutcome {
    let attempt = Authenticated::new(user).method(AuthMethod::EmailLink, Strength::Symmetric);
    world.complete(&world.cx(caller()), attempt).unwrap()
}

#[test]
fn plt_2_a_complete_sign_in_emits_the_sign_in_and_the_new_session_with_the_request_data() {
    let (world, sink) = recorded(|sink| World::with(|builder| builder.event_sink(sink.clone())));
    let user = world.user(1);
    let SignInOutcome::Complete(issued) = sign_in_with_link(&world, user) else {
        panic!("the sign-in did not complete");
    };
    let events = sink.events();
    assert_eq!(
        kinds(&sink),
        [
            (EventKind::SignIn, Outcome::Success),
            (EventKind::SessionCreated(issued.id), Outcome::Success),
        ]
    );
    let first = &events[0];
    assert_eq!(first.at, world.now());
    assert_eq!(first.actor, Actor::User(user));
    assert_eq!(first.subject, Some(user.into()));
    assert_eq!(first.method, Some(AuthMethod::EmailLink));
    assert_eq!(first.client_address, caller().client_address);
    assert_eq!(first.user_agent.as_deref(), Some("Mozilla/5.0"));
    assert_eq!(first.request_id.as_deref(), Some("req-1"));
}

fn verify(world: &World, binding: &str, id: pqauth_types::ChallengeId, code: &[u8]) -> bool {
    let cx = world.cx(caller_with_binding(binding));
    let input = VerifyChallengeInput {
        method: FactorKind::Totp,
        token: None,
        trust_device: false,
    };
    now_or_never(verify_challenge(&cx, id, &input, RawInput { body: code }))
        .unwrap()
        .is_ok()
}

#[test]
fn plt_2_a_challenge_emits_challenge_issued_and_a_wrong_answer_emits_challenge_failed() {
    let (world, sink) =
        recorded(|sink| World::with(|builder| builder.feature(TwoFactor).event_sink(sink.clone())));
    let user = world.user(1);
    let SignInOutcome::ChallengeRequired {
        challenge, binding, ..
    } = sign_in_with_link(&world, user)
    else {
        panic!("the sign-in did not ask for a challenge");
    };
    assert!(!verify(
        &world,
        binding.expose_secret(),
        challenge,
        b"000000"
    ));
    assert_eq!(
        kinds(&sink),
        [
            (EventKind::ChallengeIssued(challenge), Outcome::Success),
            (EventKind::ChallengeFailed(challenge), Outcome::Failure),
        ]
    );
    assert_eq!(sink.events()[1].subject, Some(user.into()));
}

#[test]
fn plt_2_a_refused_sign_in_emits_a_failed_sign_in() {
    let (world, sink) = recorded(|sink| {
        World::with(|builder| builder.feature(world::Banned).event_sink(sink.clone()))
    });
    let user = world.user(1);
    let attempt = Authenticated::new(user).method(AuthMethod::EmailLink, Strength::Symmetric);
    world.complete(&world.cx(caller()), attempt).unwrap_err();
    assert_eq!(kinds(&sink), [(EventKind::SignIn, Outcome::Failure)]);
}

#[test]
fn plt_2_a_revoked_session_emits_session_revoked() {
    let (world, sink) = recorded(|sink| World::with(|builder| builder.event_sink(sink.clone())));
    let user = world.user(1);
    let issued = world.sign_in(user);
    let cx = world.cx_with_token(issued.token.expose_secret());
    let input = RevokeSessionsInput {
        keep_current: false,
    };
    now_or_never(revoke_sessions(&cx, &input)).unwrap().unwrap();
    let last = sink.events().pop().unwrap();
    assert_eq!(last.kind, EventKind::SessionRevoked(issued.id));
    assert_eq!(last.actor, Actor::User(user));
}

/// A sink that cannot write.
struct Broken;

impl EventSink for Broken {
    fn record<'a>(&'a self, _event: &'a AuditEvent) -> BoxFuture<'a, Result<(), SinkError>> {
        Box::pin(async { Err(SinkError) })
    }
}

#[test]
fn plt_2_a_failed_sink_does_not_fail_the_request_and_the_kernel_counts_the_failure() {
    let world = World::with(|builder| builder.event_sink(Broken));
    let user = world.user(1);
    assert!(matches!(
        sign_in_with_link(&world, user),
        SignInOutcome::Complete(_)
    ));
    assert_eq!(world.auth.sink_failures(), 2);
}

struct Silent;

impl EventSink for Silent {
    fn record<'a>(&'a self, _event: &'a AuditEvent) -> BoxFuture<'a, Result<(), SinkError>> {
        Box::pin(core::future::pending())
    }
}

/// Polls `future` one time.
fn poll_once<F: Future>(future: core::pin::Pin<&mut F>) -> core::task::Poll<F::Output> {
    future.poll(&mut core::task::Context::from_waker(
        core::task::Waker::noop(),
    ))
}

#[test]
fn plt_2_a_sink_that_does_not_answer_in_2_seconds_counts_as_a_failure() {
    let world = World::with(|builder| builder.event_sink(Silent));
    let user = world.user(1);
    let cx = world.cx(caller());
    let attempt = Authenticated::new(user).method(AuthMethod::EmailLink, Strength::Symmetric);
    let mut future = core::pin::pin!(pqauth_core::sign_in::complete_sign_in(&cx, attempt));
    assert!(poll_once(future.as_mut()).is_pending());
    world.advance(core::time::Duration::from_millis(1_999));
    assert!(poll_once(future.as_mut()).is_pending());
    assert_eq!(world.auth.sink_failures(), 0);
    world.advance(core::time::Duration::from_millis(1));
    assert!(poll_once(future.as_mut()).is_pending());
    assert_eq!(world.auth.sink_failures(), 1);
    world.advance(core::time::Duration::from_secs(2));
    let core::task::Poll::Ready(Ok(SignInOutcome::Complete(_))) = poll_once(future.as_mut()) else {
        panic!("the sign-in did not complete");
    };
    assert_eq!(world.auth.sink_failures(), 2);
}

#[test]
fn plt_2_without_a_sink_the_builder_gives_a_warning() {
    let world = World::new();
    assert_eq!(world.auth.warnings(), [ConfigWarning::NoEventSink]);
    let (world, _sink) = recorded(|sink| World::with(|builder| builder.event_sink(sink.clone())));
    assert_eq!(world.auth.warnings(), []);
}

#[test]
fn plt_2_no_event_contains_a_secret() {
    let (world, sink) =
        recorded(|sink| World::with(|builder| builder.feature(TwoFactor).event_sink(sink.clone())));
    let user = world.user(1);
    let attempt = Authenticated::new(user);
    let SignInOutcome::ChallengeRequired { binding, .. } =
        world.complete(&world.cx(caller()), attempt).unwrap()
    else {
        panic!("the password sign-in did not ask for a device confirmation");
    };
    let token = world.signed_in_with_factor(user);
    let mut secrets = vec![binding.expose_secret().to_owned(), token.clone()];
    let cx = world.cx_with_token(&token);
    let reply = now_or_never(revoke_sessions(
        &cx,
        &RevokeSessionsInput {
            keep_current: false,
        },
    ))
    .unwrap()
    .unwrap();
    assert!(matches!(reply.effects.session, SessionEffect::Clear));
    let events = sink.events();
    assert!(events.len() >= 5);
    let json = serde_json::to_string(&events).unwrap();
    for kind in TokenKind::ALL {
        assert!(!json.contains(kind.prefix()), "{}", kind.prefix());
    }
    secrets.retain(|secret| json.contains(secret.as_str()));
    assert_eq!(secrets, Vec::<String>::new());
}

/// A listener that fails for each event.
struct FailingListener;

impl pqauth_core::contracts::Listener for FailingListener {
    fn on<'a>(
        &'a self,
        _cx: &'a pqauth_core::Cx<'a>,
        _event: &'a pqauth_core::contracts::KernelEvent,
    ) -> BoxFuture<'a, Result<(), pqauth_core::AuthError>> {
        Box::pin(async {
            Err(pqauth_core::AuthError::new(
                pqauth_core::ErrorCode::Internal,
            ))
        })
    }
}

/// A feature that registers a [`FailingListener`].
struct FailingFeature;

impl pqauth_core::feature::Feature for FailingFeature {
    fn id(&self) -> pqauth_core::feature::FeatureId {
        pqauth_core::feature::FeatureId::Credentials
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
        _input: RawInput<'a>,
    ) -> BoxFuture<'a, Result<pqauth_core::feature::RawReply, pqauth_core::AuthError>> {
        Box::pin(async {
            Err(pqauth_core::AuthError::new(
                pqauth_core::ErrorCode::NotFound,
            ))
        })
    }
}

#[test]
fn plt_2_a_failed_listener_does_not_remove_the_event_of_a_completed_action() {
    let (world, sink) = recorded(|sink| {
        World::with(|builder| builder.feature(FailingFeature).event_sink(sink.clone()))
    });
    let user = world.user(1);
    let issued = world.sign_in(user);
    let cx = world.cx_with_token(issued.token.expose_secret());
    now_or_never(pqauth_core::sessions::sign_out(&cx))
        .unwrap()
        .unwrap();
    assert_eq!(world.ports.store.session_count(user), 0);
    let kinds: Vec<EventKind> = sink.events().into_iter().map(|event| event.kind).collect();
    assert!(kinds.contains(&EventKind::SessionRevoked(issued.id)));
}

#[test]
fn arc_8_a_failed_listener_does_not_fail_the_request_and_the_other_listeners_run() {
    let log = std::sync::Arc::new(world::EventLog::default());
    let listening = world::Listening(log.clone());
    let (world, sink) = recorded(|sink| {
        World::with(|builder| {
            builder
                .feature(FailingFeature)
                .feature(listening)
                .event_sink(sink.clone())
        })
    });
    let user = world.user(1);
    let issued = world.sign_in(user);
    let cx = world.cx_with_token(issued.token.expose_secret());
    let reply = now_or_never(pqauth_core::sessions::sign_out(&cx))
        .unwrap()
        .unwrap();
    assert!(matches!(reply.effects.session, SessionEffect::Clear));
    assert_eq!(world.ports.store.session_count(user), 0);
    assert!(
        log.events()
            .contains(&pqauth_core::contracts::KernelEvent::SessionRevoked(
                issued.id
            ))
    );
    let events = sink.events();
    let [.., revoked, alert] = events.as_slice() else {
        panic!("the sink has less than two events: {events:?}");
    };
    assert_eq!(revoked.kind, EventKind::SessionRevoked(issued.id));
    assert_eq!(
        (alert.kind.clone(), alert.outcome),
        (EventKind::ListenerFailed, Outcome::Failure)
    );
}

#[test]
fn plt_2_a_denied_sign_in_emits_sign_in_denied_for_the_user() {
    use pqauth_core::contracts::KernelEvent;
    use pqauth_core::sessions::emit;

    let (world, sink) = recorded(|sink| World::with(|builder| builder.event_sink(sink.clone())));
    let user = world.user(1);
    now_or_never(emit(&world.cx(caller()), &KernelEvent::SignInDenied(user))).unwrap();
    let events = sink.events();
    let [event] = events.as_slice() else {
        panic!("the sink does not have one event: {events:?}");
    };
    assert_eq!(event.kind, EventKind::SignInDenied);
    assert_eq!(event.outcome, Outcome::Success);
    assert_eq!(event.subject, Some(user.into()));
}

#[test]
fn plt_2_the_subject_of_an_event_about_a_user_has_the_kind_and_the_identifier() {
    let (world, sink) = recorded(|sink| World::with(|builder| builder.event_sink(sink.clone())));
    let user = world.user(1);
    let event = Event::new(EventKind::EmailChanged, Outcome::Success).subject(user);
    now_or_never(record(&world.cx(caller()), event)).unwrap();
    let event = &sink.events()[0];
    let subject = event.subject.as_ref().unwrap();
    assert_eq!(subject.kind, PrincipalKind::USER);
    assert_eq!(subject.id, PrincipalId::from(user));
    assert_eq!(subject.user(), Some(user));
    let json = serde_json::to_value(event).unwrap();
    assert_eq!(
        json["subject"],
        serde_json::json!({ "kind": "user", "id": user })
    );
}
