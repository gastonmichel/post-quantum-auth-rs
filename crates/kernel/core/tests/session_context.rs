//! The context that a feature attaches to a session (ARC-5, ORG-2).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod world;

use std::sync::{Arc, Mutex};

use pqauth_core::contracts::{Contracts, SessionContext, SessionEnricher};
use pqauth_core::feature::{Feature, FeatureId, RawInput, RawReply};
use pqauth_core::operation::OperationId;
use pqauth_core::ports::BoxFuture;
use pqauth_core::route::Route;
use pqauth_core::sessions::get_session;
use pqauth_core::{AuthError, Caller, Cx, ErrorCode};
use pqauth_testkit::now_or_never;
use pqauth_types::{OrganizationId, SessionId, Timestamp};
use world::{World, caller_with_token};

/// A feature that attaches its answer, and keeps the sessions that it got.
#[derive(Clone)]
struct Preferred {
    answer: Result<Option<OrganizationId>, ErrorCode>,
    seen: Arc<Mutex<Vec<SessionId>>>,
}

impl SessionEnricher for Preferred {
    fn enrich<'a>(
        &'a self,
        _cx: &'a Cx<'a>,
        session: SessionId,
        context: &'a mut SessionContext,
    ) -> BoxFuture<'a, Result<(), AuthError>> {
        self.seen.lock().unwrap().push(session);
        Box::pin(async move {
            context.preferred_organization = self.answer.map_err(AuthError::new)?;
            Ok(())
        })
    }
}

impl Feature for Preferred {
    fn id(&self) -> FeatureId {
        FeatureId::Organizations
    }

    fn routes(&self) -> &'static [Route] {
        &[]
    }

    fn contracts(&self, reg: &mut Contracts) {
        reg.session_enricher(Arc::new(self.clone()));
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

fn organization() -> OrganizationId {
    OrganizationId::new(Timestamp::from_unix_micros(0).unwrap(), [7; 10]).unwrap()
}

fn world(answer: Result<Option<OrganizationId>, ErrorCode>) -> (World, Preferred) {
    let seen = Arc::default();
    let feature = Preferred { answer, seen };
    let world = World::with(|builder| builder.feature(feature.clone()));
    (world, feature)
}

#[test]
fn arc_5_the_kernel_attaches_the_context_of_a_feature_to_the_session() {
    let (world, feature) = world(Ok(Some(organization())));
    let issued = world.sign_in(world.user(1));
    let cx = world.cx_with_token(issued.token.expose_secret());
    let context = &cx.session().unwrap().context;
    assert_eq!(context.preferred_organization, Some(organization()));
    assert_eq!(*feature.seen.lock().unwrap(), [issued.id]);
}

#[test]
fn arc_5_a_request_with_no_session_calls_no_enricher() {
    let (world, feature) = world(Ok(Some(organization())));
    assert!(world.cx(Caller::default()).session().is_none());
    assert!(world.cx_with_token("pqs_x").session().is_none());
    assert!(feature.seen.lock().unwrap().is_empty());
}

#[test]
fn org_2_the_session_read_gives_the_preferred_organization_only_if_there_is_one() {
    for answer in [Some(organization()), None] {
        let (world, _) = world(Ok(answer));
        let issued = world.sign_in(world.user(1));
        let cx = world.cx_with_token(issued.token.expose_secret());
        let reply = now_or_never(get_session(&cx)).unwrap().unwrap();
        let body = serde_json::to_value(&reply.body).unwrap();
        let shown = body.get("preferred_organization_id");
        let expected = answer.map(|id| serde_json::json!(id.to_string()));
        assert_eq!(shown, expected.as_ref());
    }
}

#[test]
fn arc_5_an_enricher_that_fails_refuses_the_request() {
    let (world, _) = world(Err(ErrorCode::Internal));
    let issued = world.sign_in(world.user(1));
    let caller = caller_with_token(issued.token.expose_secret());
    let error = world.resolve(caller).err().unwrap();
    assert_eq!(error.code(), ErrorCode::Internal);
}
