//! Features for the tests of the kernel.
#![allow(dead_code, unreachable_pub)]

use std::sync::Arc;

use pqauth_core::contracts::{
    Authenticated, Contracts, GateDecision, KernelEvent, Listener, SignInGate,
};
use pqauth_core::feature::{Feature, FeatureId, RawInput, RawReply, RequiredPort};
use pqauth_core::operation::{Effects, Operation, OperationId};
use pqauth_core::ports::BoxFuture;
use pqauth_core::route::{InputSource, Method, OperationDoc, RateClass, Requirement, Route};
use pqauth_core::{AuthError, Cx, ErrorCode};

pub struct Ping;

impl Operation for Ping {
    const ID: OperationId = OperationId::new("credentials.ping");
    type Input = ();
    type Output = u64;
}

fn ping_doc() -> OperationDoc {
    OperationDoc::of::<Ping>("Gives a number.", &[])
}

fn no_doc() -> OperationDoc {
    OperationDoc::of::<Ping>("", &[])
}

const fn route(path: &'static str, describe: fn() -> OperationDoc) -> Route {
    Route {
        method: Method::Post,
        path,
        operation: Ping::ID,
        input: InputSource::None,
        requires: Requirement::Anonymous,
        rate_class: RateClass::Default,
        browser_only: false,
        describe,
    }
}

static PING_ROUTES: [Route; 1] = [route("/v1/ping", ping_doc)];
static UNDESCRIBED_ROUTES: [Route; 1] = [route("/v1/undescribed", no_doc)];

fn not_found<'a>() -> BoxFuture<'a, Result<RawReply, AuthError>> {
    Box::pin(async { Err(AuthError::new(ErrorCode::NotFound)) })
}

/// A feature that sends mail. Thus it must have a mailer.
pub struct MailFeature;

impl Feature for MailFeature {
    fn id(&self) -> FeatureId {
        FeatureId::Credentials
    }

    fn routes(&self) -> &'static [Route] {
        &PING_ROUTES
    }

    fn contracts(&self, _reg: &mut Contracts) {}

    fn call<'a>(
        &'a self,
        _cx: &'a Cx<'a>,
        op: OperationId,
        _input: RawInput<'a>,
    ) -> BoxFuture<'a, Result<RawReply, AuthError>> {
        if op == Ping::ID {
            Box::pin(async {
                Ok(RawReply {
                    body: b"7".to_vec(),
                    effects: Effects::default(),
                })
            })
        } else {
            not_found()
        }
    }

    fn required_ports(&self) -> &'static [RequiredPort] {
        &[RequiredPort::Mailer]
    }
}

/// A feature with a route that has no description.
pub struct NoDescriptionFeature;

impl Feature for NoDescriptionFeature {
    fn id(&self) -> FeatureId {
        FeatureId::Passwordless
    }

    fn routes(&self) -> &'static [Route] {
        &UNDESCRIBED_ROUTES
    }

    fn contracts(&self, _reg: &mut Contracts) {}

    fn call<'a>(
        &'a self,
        _cx: &'a Cx<'a>,
        _op: OperationId,
        _input: RawInput<'a>,
    ) -> BoxFuture<'a, Result<RawReply, AuthError>> {
        not_found()
    }
}

/// A gate that asks for one more factor.
pub struct ChallengeGate;

impl SignInGate for ChallengeGate {
    fn check<'a>(
        &'a self,
        _cx: &'a Cx<'a>,
        _attempt: &'a Authenticated,
    ) -> BoxFuture<'a, Result<GateDecision, AuthError>> {
        Box::pin(async {
            Ok(GateDecision::Challenge(vec![
                pqauth_core::contracts::FactorKind::Totp,
            ]))
        })
    }
}

/// A listener that keeps each event.
#[derive(Default)]
pub struct EventLog(pub std::sync::Mutex<Vec<KernelEvent>>);

impl Listener for EventLog {
    fn on<'a>(
        &'a self,
        _cx: &'a Cx<'a>,
        event: &'a KernelEvent,
    ) -> BoxFuture<'a, Result<(), AuthError>> {
        if let Ok(mut events) = self.0.lock() {
            events.push(event.clone());
        }
        Box::pin(async { Ok(()) })
    }
}

/// A feature that registers a gate and a listener (ARC-5).
pub struct GateFeature {
    pub log: Arc<EventLog>,
}

impl Feature for GateFeature {
    fn id(&self) -> FeatureId {
        FeatureId::TwoFactor
    }

    fn routes(&self) -> &'static [Route] {
        &[]
    }

    fn contracts(&self, reg: &mut Contracts) {
        reg.sign_in_gate(Arc::new(ChallengeGate));
        reg.listener(self.log.clone());
    }

    fn call<'a>(
        &'a self,
        _cx: &'a Cx<'a>,
        _op: OperationId,
        _input: RawInput<'a>,
    ) -> BoxFuture<'a, Result<RawReply, AuthError>> {
        not_found()
    }
}
