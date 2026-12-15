//! Each route of the passwordless feature that can issue a session gives the token to a
//! client with the body transport (API-4, API-10).
//!
//! The HTTP binding gives `500 internal` when an operation issues a session for the body
//! transport and its description does not declare `issues_session`. The table of this file
//! calls each route of the passwordless feature that can issue a session. Thus a missing
//! declaration fails here. The table of the credentials feature covers the kernel routes.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod world;

use std::collections::BTreeSet;

use http::header::CONTENT_TYPE;
use http::{Method, Request, Response};
use pqauth_core::mail::OutboundEmail;
use pqauth_http::Buffered;
use world::{COMPLETE, REQUEST, World, json};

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

fn text(response: &Response<Buffered>) -> String {
    String::from_utf8_lossy(response.body().bytes()).into_owned()
}

/// One row of the table: the operation of the route, and a call of the route that issues a
/// session with the body transport.
type Row = (&'static str, fn(&World) -> Response<Buffered>);

/// The routes of the passwordless feature that can issue a session.
///
/// Add a row here for each new route whose handler can issue a session
/// (`SessionEffect::Issue`).
const ROUTES: [Row; 3] = [
    ("passwordless.complete_email_sign_in", email_sign_in),
    ("passwordless.exchange_handoff", handoff),
    ("passwordless.complete_email_step_up", step_up),
];

fn email_sign_in(world: &World) -> Response<Buffered> {
    world.user(1);
    let body = serde_json::json!({"email": "user1@example.com", "token_transport": "body"});
    let response = send(world, REQUEST, &[], &body.to_string());
    assert_eq!(response.status(), 202, "{}", text(&response));
    // PWL-2: a bearer client sends the binding secret in the header of the challenge.
    let binding = json(&response)["binding"].as_str().unwrap().to_owned();
    let body = serde_json::json!({"token": world.link_token(), "token_transport": "body"});
    send(
        world,
        COMPLETE,
        &[("x-pqauth-challenge", binding)],
        &body.to_string(),
    )
}

/// SES-5: the session of an email sign-in asks for a step-up link, and completes it.
fn step_up(world: &World) -> Response<Buffered> {
    let source = json(&email_sign_in(world));
    let token = source["session_token"].as_str().unwrap();
    let bearer = [("authorization", format!("Bearer {token}"))];
    let response = send(world, "/v1/reauthenticate/email", &bearer, "{}");
    assert_eq!(response.status(), 202, "{}", text(&response));
    let messages = world.messages();
    let Some(OutboundEmail::ReauthenticationLink(message)) = messages.last() else {
        panic!("the outbox has no ReauthenticationLink message");
    };
    let token = message.link.split_once("?token=").unwrap().1;
    let body = serde_json::json!({"token": token, "token_transport": "body"}).to_string();
    send(world, "/v1/reauthenticate/email/complete", &bearer, &body)
}

/// PWL-7: the session of an email sign-in asks for a code, and the client exchanges it.
fn handoff(world: &World) -> Response<Buffered> {
    let source = json(&email_sign_in(world));
    let token = source["session_token"].as_str().unwrap();
    // The verifier and the challenge of RFC 7636, appendix B.
    let body = serde_json::json!({"code_challenge": "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"});
    let bearer = [("authorization", format!("Bearer {token}"))];
    let response = send(world, "/v1/handoff", &bearer, &body.to_string());
    assert_eq!(response.status(), 200, "{}", text(&response));
    let body = serde_json::json!({
        "code": json(&response)["code"],
        "code_verifier": "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk",
        "token_transport": "body",
    });
    send(world, "/v1/handoff/exchange", &[], &body.to_string())
}

#[test]
fn api_4_api_10_each_passwordless_route_that_issues_a_session_gives_the_token_to_the_body_transport()
 {
    for (operation, call) in ROUTES {
        let world = World::new();
        let response = call(&world);
        assert_eq!(response.status(), 200, "{operation}: {}", text(&response));
        let token = json(&response)["session_token"]
            .as_str()
            .unwrap_or_default()
            .to_owned();
        assert!(
            token.starts_with("pqs_"),
            "{operation}: {}",
            text(&response)
        );
    }
}

#[test]
fn api_10_the_passwordless_table_has_each_route_that_declares_a_session() {
    let world = World::new();
    let declared: BTreeSet<&str> = world
        .auth
        .routes()
        .filter(|route| (route.describe)().issues_session)
        .map(|route| route.operation.as_str())
        .collect();
    let listed: BTreeSet<&str> = ROUTES.iter().map(|(operation, _)| *operation).collect();
    assert_eq!(declared, listed);
}
