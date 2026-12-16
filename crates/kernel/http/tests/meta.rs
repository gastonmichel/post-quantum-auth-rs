//! The routes that show data of the deployment: `GET /v1/health`, `GET /v1/openapi.json` and
//! `GET /v1/config` (API-9, API-10).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod world;

use core::time::Duration;

use http::{Method, Request};
use pqauth_http::Buffered;
use pqauth_testkit::now_or_never;
use world::{Browser, World, json as body, plain, problem, text};

const HEALTH: &str = "/v1/health";

#[test]
fn api_9_the_health_route_gives_only_the_status() {
    let world = World::new();
    let response = world.send(plain(Method::GET, HEALTH, ""));
    assert_eq!(response.status(), 200, "{}", text(&response));
    // The answer has no version of the software.
    assert_eq!(text(&response), r#"{"status":"ok"}"#);
    assert_eq!(response.headers()["content-type"], "application/json");
    assert_eq!(response.headers()["cache-control"], "no-store");
}

#[test]
fn api_9_the_health_route_reads_no_credential_and_no_session() {
    let world = World::new();
    let mut browser = world.signed_in(world.user(1));
    // SES-2: another route extends the session now, and it sends the cookie again.
    world.advance(Duration::from_mins(6));
    let response = browser.send(&world, Method::GET, HEALTH, "");
    assert_eq!(response.status(), 200);
    assert!(response.headers().get("set-cookie").is_none());
    let response = browser.send(&world, Method::GET, "/v1/session", "");
    assert!(response.headers().get("set-cookie").is_some());
    // A credential with an incorrect form does not change the answer.
    let mut request = plain(Method::GET, HEALTH, "");
    let value = "Bearer \u{7f}".as_bytes();
    let value = http::HeaderValue::from_bytes(value).unwrap_or(http::HeaderValue::from_static("x"));
    request.headers_mut().insert("authorization", value);
    assert_eq!(world.send(request).status(), 200);
}

#[test]
fn api_9_the_health_route_has_no_rate_limit_and_needs_no_client_address() {
    let world = World::new();
    for _ in 0..1_000 {
        assert_eq!(world.send(plain(Method::GET, HEALTH, "")).status(), 200);
    }
    let request: Request<Buffered> = plain(Method::GET, HEALTH, "");
    let response = now_or_never(world.service.handle(request)).unwrap();
    assert_eq!(response.status(), 200, "{}", text(&response));
}
