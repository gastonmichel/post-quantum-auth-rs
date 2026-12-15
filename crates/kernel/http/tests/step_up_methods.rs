//! The member `methods` of the `reauthentication_required` problem (SES-5, API-3).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod world;

use core::time::Duration;
use std::sync::Arc;

use http::Method;
use pqauth_codec::origin::TrustedOrigins;
use pqauth_core::contracts::{
    Contracts, FirstFactorStatus, SecondFactorStatus, StepUpMethod, StepUpOffer,
};
use pqauth_core::feature::{Feature, FeatureId, RawInput, RawReply};
use pqauth_core::operation::{Operation, OperationId};
use pqauth_core::ports::BoxFuture;
use pqauth_core::route::{
    InputSource, Method as RouteMethod, OperationDoc, RateClass, Requirement, Route,
};
use pqauth_core::{AuthError, Cx, ErrorCode};
use pqauth_http::{AuthService, ClientAddressSource};
use pqauth_testkit::{TestPorts, now_or_never};
use pqauth_types::UserId;
use serde_json::json;
use world::{TestFeature, World, json, text};

const NOT_FRESH: Duration = Duration::from_mins(16);

struct Protected;

impl Operation for Protected {
    const ID: OperationId = OperationId::new("test.protected");
    type Input = ();
    type Output = ();
}

static ROUTES: [Route; 2] = [
    protected("/v1/test/second-factor", Requirement::FreshSecondFactor),
    // The operation gives the error, and the route does not.
    protected("/v1/test/operation", Requirement::Session),
];

const fn protected(path: &'static str, requires: Requirement) -> Route {
    Route {
        method: RouteMethod::Post,
        path,
        operation: Protected::ID,
        input: InputSource::None,
        requires,
        rate_class: RateClass::Credential,
        browser_only: false,
        describe: || OperationDoc::of::<Protected>("A test route.", &[]),
    }
}

/// An account with a verified address, and with a second factor when `second_factor` is `true`.
#[derive(Clone, Copy)]
struct Account {
    second_factor: bool,
    broken: bool,
}

impl FirstFactorStatus for Account {
    fn feature(&self) -> FeatureId {
        FeatureId::Passwordless
    }

    fn has_first_factor<'a>(
        &'a self,
        _cx: &'a Cx<'a>,
        _user: UserId,
    ) -> BoxFuture<'a, Result<bool, AuthError>> {
        Box::pin(async { Ok(true) })
    }

    fn step_up<'a>(
        &'a self,
        _cx: &'a Cx<'a>,
        _user: UserId,
    ) -> BoxFuture<'a, Result<Option<StepUpOffer>, AuthError>> {
        Box::pin(async {
            if self.broken {
                return Err(AuthError::new(ErrorCode::Internal).with_detail("the store is down"));
            }
            Ok(Some(StepUpOffer {
                method: StepUpMethod::EmailLink,
                usable: true,
            }))
        })
    }
}

impl SecondFactorStatus for Account {
    fn has_second_factor<'a>(
        &'a self,
        _cx: &'a Cx<'a>,
        _user: UserId,
    ) -> BoxFuture<'a, Result<bool, AuthError>> {
        Box::pin(async { Ok(self.second_factor) })
    }
}

impl Feature for Account {
    fn id(&self) -> FeatureId {
        FeatureId::Passwordless
    }

    fn routes(&self) -> &'static [Route] {
        &ROUTES
    }

    fn contracts(&self, reg: &mut Contracts) {
        reg.first_factor_status(Arc::new(*self));
        reg.second_factor_status(Arc::new(*self));
    }

    fn call<'a>(
        &'a self,
        _cx: &'a Cx<'a>,
        _op: OperationId,
        _input: RawInput<'a>,
    ) -> BoxFuture<'a, Result<RawReply, AuthError>> {
        Box::pin(async { Err(AuthError::new(ErrorCode::ReauthenticationRequired)) })
    }
}

fn world(account: Account) -> World {
    let ports = TestPorts::new();
    let auth = pqauth_testkit::builder(&ports)
        .unwrap()
        .feature(TestFeature { two_factor: false })
        .feature(account)
        .build()
        .unwrap();
    let service = AuthService::builder(auth.clone())
        .client_address(ClientAddressSource::Socket)
        .bearer_transport(TrustedOrigins::default())
        .build()
        .unwrap();
    World {
        ports,
        auth,
        service,
    }
}

/// Gives the problem of a request to `path` with a session that is not fresh.
fn refused(account: Account, method: Method, path: &str) -> serde_json::Value {
    let world = world(account);
    let mut browser = world.signed_in(world.user(1));
    world.advance(NOT_FRESH);
    let response = browser.send(&world, method, path, "{}");
    assert_eq!(response.status(), 403, "{}", text(&response));
    let problem = json(&response);
    assert_eq!(problem["code"], "reauthentication_required");
    problem
}

const WEAK: Account = Account {
    second_factor: false,
    broken: false,
};

const FACTOR: Account = Account {
    second_factor: true,
    broken: false,
};

#[test]
fn ses_5_the_problem_of_a_fresh_session_route_has_the_methods_of_the_account() {
    let problem = refused(WEAK, Method::GET, "/v1/sessions");
    assert_eq!(problem["methods"], json!(["email_link"]));
    let problem = refused(FACTOR, Method::GET, "/v1/sessions");
    assert_eq!(problem["methods"], json!(["totp"]));
}

#[test]
fn ses_5_the_problem_of_a_second_factor_route_has_only_second_factors() {
    let problem = refused(WEAK, Method::POST, "/v1/test/second-factor");
    assert_eq!(problem["methods"], json!([]));
    let problem = refused(FACTOR, Method::POST, "/v1/test/second-factor");
    assert_eq!(problem["methods"], json!(["totp"]));
}

#[test]
fn ses_5_the_problem_of_an_operation_has_the_methods_too() {
    let problem = refused(WEAK, Method::POST, "/v1/test/operation");
    assert_eq!(problem["methods"], json!(["email_link"]));
}

#[test]
fn ses_5_a_list_that_cannot_be_read_keeps_the_403_problem_with_no_member_methods() {
    let broken = Account {
        broken: true,
        ..WEAK
    };
    let problem = refused(broken, Method::GET, "/v1/sessions");
    assert!(problem.get("methods").is_none(), "{problem}");
    assert!(problem.get("detail").is_none(), "{problem}");
}

#[test]
fn ses_5_a_different_problem_has_no_member_methods() {
    let world = world(WEAK);
    let response = world::Browser::default().send(&world, Method::GET, "/v1/sessions", "");
    assert_eq!(response.status(), 401);
    assert!(json(&response).get("methods").is_none());
}

#[test]
fn ses_5_adp_3_the_check_for_an_application_route_gives_the_methods_too() {
    let world = world(WEAK);
    let browser = world.signed_in(world.user(1));
    let caller = pqauth_core::Caller {
        credential: Some(pqauth_types::Secret::new(
            browser.cookie("__Host-pqauth.session").unwrap().to_owned(),
        )),
        ..pqauth_core::Caller::default()
    };
    let cx = now_or_never(Cx::resolve(&world.auth, caller))
        .unwrap()
        .unwrap();
    let session = cx.session().cloned();
    let check = |session| {
        let checked = world
            .service
            .require_with_methods(session, Requirement::FreshSession);
        now_or_never(checked).unwrap()
    };
    assert!(check(session.clone()).is_ok());
    world.advance(NOT_FRESH);
    let error = check(session).unwrap_err();
    assert_eq!(error.code(), ErrorCode::ReauthenticationRequired);
    assert_eq!(error.methods(), Some(&[StepUpMethod::EmailLink][..]));
    assert_eq!(check(None).unwrap_err().code(), ErrorCode::Unauthenticated);
}
