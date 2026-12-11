//! The items of the service that a framework adapter uses: the problem
//! response, the client address and the requirement of a session (ADP-3, ADP-8, SES-5).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod world;

use core::net::IpAddr;
use core::time::Duration;

use http::{Method, Request};
use pqauth_core::route::Requirement;
use pqauth_core::{AuthError, Caller, Cx, ErrorCode};
use pqauth_http::{Buffered, ClientAddressSource, PeerAddress, TrustedProxies};
use pqauth_testkit::now_or_never;
use pqauth_types::Secret;
use world::{TestFeature, World, plain};

const SESSION: &str = "__Host-pqauth.session";

fn with_request_id(id: &str) -> Request<Buffered> {
    let mut request = plain(Method::GET, "/v1/unknown", "");
    request
        .headers_mut()
        .insert("x-request-id", id.parse().unwrap());
    request
}

#[test]
fn adp_3_the_problem_of_an_adapter_is_the_problem_document_of_a_route() {
    let world = World::new();
    let route = world.send(with_request_id("req_adapter"));
    let (parts, _) = with_request_id("req_adapter").into_parts();
    let adapter = world
        .service
        .problem(&parts, &AuthError::new(ErrorCode::NotFound));
    assert_eq!(adapter.status(), route.status());
    assert_eq!(adapter.headers(), route.headers());
    assert_eq!(adapter.body(), route.body());
}

#[test]
fn adp_8_an_adapter_gets_the_client_address_from_the_configuration_of_the_service() {
    let proxies = TrustedProxies::new(["10.0.0.0/8"]).unwrap();
    let world = World::with(TestFeature { two_factor: false }, |builder| {
        builder.client_address(ClientAddressSource::Proxies(proxies))
    });
    let mut request = plain(Method::GET, "/", "");
    request
        .headers_mut()
        .insert("x-forwarded-for", "203.0.113.9".parse().unwrap());
    let (mut parts, _) = request.into_parts();
    assert_eq!(world.service.client_address(&parts), None);
    parts
        .extensions
        .insert(PeerAddress("10.0.0.1".parse().unwrap()));
    assert_eq!(
        world.service.client_address(&parts),
        Some("203.0.113.9".parse::<IpAddr>().unwrap())
    );
}

#[test]
fn ses_5_the_service_examines_the_requirement_for_a_resolved_session() {
    let world = World::new();
    let browser = world.signed_in(world.user(1));
    let caller = Caller {
        credential: Some(Secret::new(browser.cookie(SESSION).unwrap().to_owned())),
        ..Caller::default()
    };
    let cx = now_or_never(Cx::resolve(&world.auth, caller))
        .unwrap()
        .unwrap();
    let session = cx.session().unwrap();
    let code = |result: Result<(), AuthError>| result.unwrap_err().code();
    assert_eq!(
        code(world.service.require(None, Requirement::Session)),
        ErrorCode::Unauthenticated
    );
    assert!(
        world
            .service
            .require(Some(session), Requirement::Session)
            .is_ok()
    );
    assert!(
        world
            .service
            .require(Some(session), Requirement::FreshSession)
            .is_ok()
    );
    world.advance(Duration::from_secs(16 * 60));
    assert_eq!(
        code(
            world
                .service
                .require(Some(session), Requirement::FreshSession)
        ),
        ErrorCode::ReauthenticationRequired
    );
}
