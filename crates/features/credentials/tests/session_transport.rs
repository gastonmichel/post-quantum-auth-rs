//! Each route that can issue a session gives the token to a client with the body transport
//! (API-4, API-10).
//!
//! The HTTP binding gives `500 internal` when an operation issues a session for the body
//! transport and its description does not declare `issues_session`. The table of this file
//! calls each route of the kernel and of the credentials feature that can issue a session.
//! Thus a missing declaration fails here.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod world;

use std::collections::BTreeSet;
use std::sync::Arc;

use http::header::{AUTHORIZATION, CONTENT_TYPE, COOKIE};
use http::{Method, Request, Response};
use pqauth_core::contracts::{
    Authenticated, Contracts, FactorKind, FactorVerifier, GateDecision, SignInGate,
};
use pqauth_core::feature::{Feature, FeatureId, RawInput, RawReply};
use pqauth_core::kernel_routes::KERNEL_ROUTES;
use pqauth_core::operation::OperationId;
use pqauth_core::ports::BoxFuture;
use pqauth_core::route::Route;
use pqauth_core::{AuthError, Cx, ErrorCode};
use pqauth_http::Buffered;
use pqauth_testkit::fixtures;
use pqauth_types::{ChallengeId, UserId};
use world::{World, json, text};

const GOOD: &str = "correct horse battery staple";
const NEW: &str = "a new password that is long";
const CODE: &str = "123456";

/// A feature that verifies the TOTP code [`CODE`], and asks for it at each sign-in of the
/// user 2.
struct SecondFactor;

impl FactorVerifier for SecondFactor {
    fn kind(&self) -> FactorKind {
        FactorKind::Totp
    }

    fn verify<'a>(
        &'a self,
        _cx: &'a Cx<'a>,
        _user: UserId,
        _challenge: Option<ChallengeId>,
        answer: RawInput<'a>,
    ) -> BoxFuture<'a, Result<(), AuthError>> {
        let correct = serde_json::from_slice::<serde_json::Value>(answer.body)
            .is_ok_and(|body| body["code"] == CODE);
        Box::pin(async move {
            if correct {
                Ok(())
            } else {
                Err(AuthError::new(ErrorCode::InvalidCredentials))
            }
        })
    }
}

impl SignInGate for SecondFactor {
    fn check<'a>(
        &'a self,
        _cx: &'a Cx<'a>,
        attempt: &'a Authenticated,
    ) -> BoxFuture<'a, Result<GateDecision, AuthError>> {
        let ask = attempt.user_id == fixtures::user_id(2);
        Box::pin(async move {
            Ok(if ask {
                GateDecision::Challenge(vec![FactorKind::Totp])
            } else {
                GateDecision::Permit
            })
        })
    }
}

impl Feature for SecondFactor {
    fn id(&self) -> FeatureId {
        FeatureId::Admin
    }

    fn routes(&self) -> &'static [Route] {
        &[]
    }

    fn contracts(&self, reg: &mut Contracts) {
        reg.factor_verifier(Arc::new(SecondFactor));
        reg.sign_in_gate(Arc::new(SecondFactor));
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

/// Sends a POST request of a client that is not a browser: no `Origin` and no fetch
/// metadata. `headers` are the other headers.
fn send(world: &World, path: &str, headers: &[(&str, String)], body: &str) -> Response<Buffered> {
    let mut request = Request::builder()
        .method(Method::POST)
        .uri(path)
        .header(CONTENT_TYPE, "application/json");
    for (name, value) in headers {
        request = request.header(*name, value);
    }
    world.send(
        request
            .body(Buffered::from(body.as_bytes().to_vec()))
            .unwrap(),
    )
}

/// Gives a `Cookie` header with the known-device token of `user`.
fn device_cookie(world: &World, user: UserId, n: u8) -> (&'static str, String) {
    let browser = world.known_browser(user, n);
    let token = browser.cookie("__Host-pqauth.device").unwrap();
    (COOKIE.as_str(), format!("__Host-pqauth.device={token}"))
}

/// Gives an `Authorization` header with the token of a fresh session of `user`.
fn bearer(world: &World, user: UserId, n: u8) -> (&'static str, String) {
    let browser = world.session_browser(user, n);
    let token = browser.cookie("__Host-pqauth.session").unwrap();
    (AUTHORIZATION.as_str(), format!("Bearer {token}"))
}

/// Signs in with the password of `email` from a known device, with the body transport.
///
/// A request with a cookie must pass the cross-site check (API-5). An unknown device gets
/// `handoff_required` with the body transport (SES-12).
fn sign_in(world: &World, user: UserId, email: &str) -> Response<Buffered> {
    let body = serde_json::json!({"email": email, "password": GOOD, "token_transport": "body"});
    let headers = [
        device_cookie(world, user, 1),
        ("sec-fetch-site", String::from("same-origin")),
    ];
    send(world, "/v1/sign-in/password", &headers, &body.to_string())
}

/// One row of the table: the operation of the route, and a call of the route that issues a
/// session with the body transport.
type Row = (&'static str, fn(&World) -> Response<Buffered>);

/// The routes of the kernel and of the credentials feature that can issue a session.
///
/// Add a row here for each new route whose handler can issue a session
/// (`SessionEffect::Issue`). `credentials.verify_email` has no row: it issues a session
/// only for the cookie transport (SES-11).
const ROUTES: [Row; 4] = [
    ("credentials.sign_in", |world| {
        let user = world.password_user(1, GOOD);
        sign_in(world, user, "user1@example.com")
    }),
    ("credentials.change_password", |world| {
        let user = world.password_user(1, GOOD);
        let body = serde_json::json!({
            "current_password": GOOD,
            "new_password": NEW,
            "token_transport": "body",
        });
        send(
            world,
            "/v1/password/change",
            &[bearer(world, user, 1)],
            &body.to_string(),
        )
    }),
    ("kernel.reauthenticate", |world| {
        let user = world.password_user(1, GOOD);
        let body = serde_json::json!({"method": "totp", "code": CODE, "token_transport": "body"});
        send(
            world,
            "/v1/reauthenticate",
            &[bearer(world, user, 1)],
            &body.to_string(),
        )
    }),
    ("kernel.verify_challenge", |world| {
        let user = world.password_user(2, GOOD);
        let response = sign_in(world, user, "user2@example.com");
        assert_eq!(response.status(), 200, "{}", text(&response));
        let challenge = &json(&response)["challenge"];
        let id = challenge["id"].as_str().unwrap();
        let binding = challenge["binding"].as_str().unwrap().to_owned();
        let body = serde_json::json!({"method": "totp", "code": CODE, "token_transport": "body"});
        send(
            world,
            &format!("/v1/challenges/{id}/verify"),
            &[("x-pqauth-challenge", binding)],
            &body.to_string(),
        )
    }),
];

#[test]
fn api_4_api_10_each_route_that_issues_a_session_gives_the_token_to_the_body_transport() {
    for (operation, call) in ROUTES {
        let world = World::with(|config| config, |builder| builder.feature(SecondFactor));
        let response = call(&world);
        assert_eq!(response.status(), 200, "{operation}: {}", text(&response));
        let token = json(&response)["session_token"]
            .as_str()
            .map(str::to_owned)
            .unwrap_or_default();
        assert!(
            token.starts_with("pqs_"),
            "{operation}: {}",
            text(&response)
        );
    }
}

#[test]
fn api_10_the_table_has_each_route_that_declares_a_session() {
    let world = World::new();
    let declared: BTreeSet<&str> = KERNEL_ROUTES
        .iter()
        .chain(world.auth.routes())
        .filter(|route| (route.describe)().issues_session)
        .map(|route| route.operation.as_str())
        .collect();
    let listed: BTreeSet<&str> = ROUTES.iter().map(|(operation, _)| *operation).collect();
    assert_eq!(declared, listed);
}
