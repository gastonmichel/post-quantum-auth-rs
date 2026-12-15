//! Each route that issues a session after an answer of this feature gives the token to a
//! client with the body transport (API-4, API-10).
//!
//! The HTTP binding gives `500 internal` when an operation issues a session for the body
//! transport and its description does not declare `issues_session`. The table of this file
//! calls each such route with the verifiers of this feature. Thus a missing declaration
//! fails here.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod world;

use std::collections::BTreeSet;

use http::header::{AUTHORIZATION, CONTENT_TYPE};
use http::{Method, Request, Response};
use pqauth_core::kernel_routes::KERNEL_ROUTES;
use pqauth_core::sign_in::SignInOutcome;
use pqauth_http::Buffered;
use pqauth_testkit::TestPorts;
use pqauth_two_factor::TwoFactorConfig;
use world::{SESSION_COOKIE, World, text};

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

/// Answers a new challenge of an enrolled user with the body transport. `answer` gives the
/// body from the TOTP secret and the recovery codes.
fn verify(
    world: &World,
    answer: fn(&World, &str, &[String]) -> serde_json::Value,
) -> Response<Buffered> {
    let user = world.user(1);
    let (secret, codes) = world.enrolled(user);
    let SignInOutcome::ChallengeRequired {
        challenge, binding, ..
    } = world.first_factor(user)
    else {
        panic!("the sign-in did not ask for a challenge");
    };
    let mut body = answer(world, &secret, &codes);
    body["token_transport"] = "body".into();
    send(
        world,
        &format!("/v1/challenges/{challenge}/verify"),
        &[("x-pqauth-challenge", binding.expose_secret().to_owned())],
        &body.to_string(),
    )
}

/// One row of the table: the operation of the route, and a call of the route that issues a
/// session with the body transport.
type Row = (&'static str, fn(&World) -> Response<Buffered>);

/// The routes that issue a session after an answer of this feature.
const ROUTES: [Row; 4] = [
    ("kernel.verify_challenge", |world| {
        verify(
            world,
            |world, secret, _| serde_json::json!({"method": "totp", "code": world.code(secret)}),
        )
    }),
    ("kernel.verify_challenge", |world| {
        verify(
            world,
            |_, _, codes| serde_json::json!({"method": "recovery_code", "code": codes[0]}),
        )
    }),
    // TFA-8: the rule applies to each user. The client has no cookie (API-7).
    ("two_factor.confirm_enrollment", |_| {
        let mut config = TwoFactorConfig::default();
        config.required_for_all = true;
        let ports = TestPorts::new();
        let world = &World::configured(ports, config, |ports| ports.store.clone(), |b| b);
        let SignInOutcome::ChallengeRequired {
            challenge, binding, ..
        } = world.first_factor(world.user(1))
        else {
            panic!("the sign-in did not ask for a challenge");
        };
        let path = format!("/v1/challenges/{challenge}/totp-enrollment");
        let binding = ("x-pqauth-challenge", binding.expose_secret().to_owned());
        let response = send(world, &path, std::slice::from_ref(&binding), "{}");
        assert_eq!(response.status(), 200, "{}", text(&response));
        let secret = world::json(&response)["secret"]
            .as_str()
            .unwrap()
            .to_owned();
        let body = serde_json::json!({"code": world.code(&secret), "token_transport": "body"});
        let response = send(
            world,
            &format!("{path}/confirm"),
            &[binding],
            &body.to_string(),
        );
        let json = world::json(&response);
        assert_eq!(json["recovery_codes"].as_array().map(Vec::len), Some(10));
        response
    }),
    ("kernel.reauthenticate", |world| {
        let user = world.user(1);
        let (secret, _) = world.enrolled(user);
        let browser = world.session_browser(user, 1);
        let token = browser.cookies[SESSION_COOKIE].clone();
        let body = serde_json::json!({
            "method": "totp",
            "code": world.code(&secret),
            "token_transport": "body",
        });
        send(
            world,
            "/v1/reauthenticate",
            &[(AUTHORIZATION.as_str(), format!("Bearer {token}"))],
            &body.to_string(),
        )
    }),
];

#[test]
fn api_4_api_10_each_answer_of_a_second_factor_gives_the_token_to_the_body_transport() {
    for (operation, call) in ROUTES {
        let world = World::new();
        let response = call(&world);
        assert_eq!(response.status(), 200, "{operation}: {}", text(&response));
        let body = world::json(&response);
        let token = body["session_token"].as_str().unwrap_or_default();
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
