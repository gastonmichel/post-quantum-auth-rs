//! The session layer: it finds the session for the routes of the application (ADP-1, SES-1, SES-2).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod world;

use core::convert::Infallible;
use core::future::{Ready, ready};
use core::task::{Context, Poll};
use core::time::Duration;
use std::sync::{Arc, Mutex};

use http::{Method, Request, Response};
use pqauth_core::session::ResolvedSession;
use pqauth_http::{AuthLayer, Buffered, OriginRefused, PeerAddress};
use pqauth_testkit::now_or_never;
use tower_layer::Layer as _;
use tower_service::Service as _;
use world::{Browser, World, plain, problem, set_cookie, text};

const SESSION: &str = "__Host-pqauth.session";

/// The route of the application: it keeps the session that it gets, and it answers `200`.
#[derive(Clone, Default)]
struct App {
    seen: Arc<Mutex<Vec<Option<ResolvedSession>>>>,
    /// For each call: `true` when the request has the marker of a failed cross-site check (ADP-1).
    refused: Arc<Mutex<Vec<bool>>>,
}

impl App {
    fn seen(&self) -> Vec<Option<ResolvedSession>> {
        self.seen.lock().unwrap().clone()
    }
}

impl tower_service::Service<Request<Buffered>> for App {
    type Response = Response<Buffered>;
    type Error = Infallible;
    type Future = Ready<Result<Response<Buffered>, Infallible>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Infallible>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, request: Request<Buffered>) -> Self::Future {
        let session = request.extensions().get::<ResolvedSession>().cloned();
        self.seen.lock().unwrap().push(session);
        let refused = request.extensions().get::<OriginRefused>().is_some();
        self.refused.lock().unwrap().push(refused);
        ready(Ok(Response::new(Buffered::from("app"))))
    }
}

/// Sends `request` through the layer to `app`.
fn send(world: &World, app: &App, request: Request<Buffered>) -> Response<Buffered> {
    let mut service = AuthLayer::new(&world.service).layer(app.clone());
    now_or_never(service.call(request)).unwrap().unwrap()
}

#[test]
fn adp_1_the_layer_stores_the_session_of_the_cookie_in_the_request_extensions() {
    let world = World::new();
    let user = world.user(1);
    let browser = world.signed_in(user);
    let app = App::default();
    let response = send(&world, &app, browser.request(Method::GET, "/api/me", ""));
    assert_eq!(response.status(), 200);
    let seen = app.seen();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].as_ref().unwrap().user.id, user);
}

#[test]
fn adp_1_with_no_credential_or_an_unknown_token_the_layer_stores_no_session_and_calls_the_route() {
    let world = World::new();
    let app = App::default();
    let anonymous = Browser::default();
    let response = send(&world, &app, anonymous.request(Method::GET, "/api/me", ""));
    assert_eq!(response.status(), 200);
    let mut unknown = Browser::default();
    unknown
        .cookies
        .insert(SESSION.to_owned(), String::from("pqs_unknown"));
    let response = send(&world, &app, unknown.request(Method::GET, "/api/me", ""));
    assert_eq!(response.status(), 200);
    let mut bearer = plain(Method::GET, "/api/me", "");
    bearer
        .headers_mut()
        .insert("authorization", "Bearer pqs_unknown".parse().unwrap());
    let response = send(&world, &app, bearer);
    assert_eq!(response.status(), 200);
    assert_eq!(app.seen().len(), 3);
    assert!(app.seen().iter().all(Option::is_none));
}

#[test]
fn adp_1_the_layer_stores_the_session_of_a_bearer_token() {
    let world = World::new();
    let user = world.user(1);
    let browser = world.signed_in(user);
    let mut request = plain(Method::GET, "/api/me", "");
    let bearer = format!("Bearer {}", browser.cookie(SESSION).unwrap());
    request
        .headers_mut()
        .insert("authorization", bearer.parse().unwrap());
    let app = App::default();
    let response = send(&world, &app, request);
    assert_eq!(response.status(), 200);
    assert_eq!(app.seen()[0].as_ref().unwrap().user.id, user);
}

#[test]
fn adp_1_a_failure_of_the_resolve_gives_the_problem_of_a_route_and_does_not_call_the_route() {
    let world = World::new();
    let browser = world.signed_in(world.user(1));
    // A clock after the last valid timestamp: the kernel cannot resolve the session.
    world.advance(Duration::from_hours(400 * 365 * 24 * 1000));
    let route = world.send(browser.request(Method::GET, "/v1/session", ""));
    let app = App::default();
    let response = send(&world, &app, browser.request(Method::GET, "/api/me", ""));
    assert_eq!(problem(&response), problem(&route));
    assert_eq!(problem(&response).0, 500);
    assert!(app.seen().is_empty());
}

#[test]
fn ses_2_the_layer_sets_the_cookie_of_an_extended_persistent_session_again() {
    let world = World::new();
    let browser = world.signed_in(world.user(1));
    let token = browser.cookie(SESSION).unwrap().to_owned();
    world.advance(Duration::from_mins(6));
    let app = App::default();
    let response = send(&world, &app, browser.request(Method::GET, "/api/me", ""));
    assert_eq!(text(&response), "app");
    let cookie = set_cookie(&response, SESSION).unwrap();
    assert_eq!(cookie.value, token);
    assert_eq!(cookie.max_age, Some(7 * 24 * 60 * 60));
}

#[test]
fn ses_2_the_layer_does_not_set_the_cookie_of_a_session_that_it_did_not_extend() {
    let world = World::new();
    let browser = world.signed_in(world.user(1));
    let app = App::default();
    let response = send(&world, &app, browser.request(Method::GET, "/api/me", ""));
    assert!(set_cookie(&response, SESSION).is_none());
}

#[test]
fn ses_1_the_layer_clears_a_session_cookie_that_gives_no_session() {
    let world = World::new();
    let mut browser = Browser::default();
    browser
        .cookies
        .insert(SESSION.to_owned(), String::from("pqs_unknown"));
    let app = App::default();
    let response = send(&world, &app, browser.request(Method::GET, "/api/me", ""));
    assert_eq!(text(&response), "app");
    assert_eq!(set_cookie(&response, SESSION).unwrap().max_age, Some(0));
}

/// Sends `request` from the browser through the layer to the auth routes, and keeps the cookies.
fn send_to_auth(world: &World, browser: &mut Browser, method: Method, path: &str, body: &str) {
    let mut request = browser.request(method, path, body);
    request
        .extensions_mut()
        .insert(PeerAddress(world::CLIENT.parse().unwrap()));
    let mut service = AuthLayer::new(&world.service).layer(world.service.clone());
    let response = now_or_never(service.call(request)).unwrap().unwrap();
    browser.apply(&response);
}

#[test]
fn ses_2_the_layer_does_not_change_the_session_cookie_that_an_auth_route_sets() {
    let world = World::new();
    let user = world.user(1);
    let mut stale = Browser::default();
    stale
        .cookies
        .insert(SESSION.to_owned(), String::from("pqs_unknown"));
    send_to_auth(
        &world,
        &mut stale,
        Method::POST,
        "/v1/sign-in/test",
        &world::sign_in_body(user),
    );
    let issued = stale.cookie(SESSION).unwrap();
    assert!(issued.starts_with("pqs_") && issued != "pqs_unknown");
    let mut extended = world.signed_in(user);
    world.advance(Duration::from_mins(6));
    send_to_auth(&world, &mut extended, Method::DELETE, "/v1/session", "");
    assert!(extended.cookie(SESSION).is_none());
}

#[test]
fn adp_1_a_cookie_header_that_is_not_valid_gives_no_session_and_the_layer_calls_the_route() {
    let world = World::new();
    let mut request = plain(Method::GET, "/api/me", "");
    request.headers_mut().insert(
        "cookie",
        "__Host-pqauth.session=a; __Host-pqauth.session=b"
            .parse()
            .unwrap(),
    );
    let app = App::default();
    let response = send(&world, &app, request);
    assert_eq!(text(&response), "app");
    assert_eq!(app.seen().len(), 1);
    assert!(app.seen()[0].is_none());
}

#[test]
fn adp_1_the_layer_applies_the_cross_site_check_of_the_auth_routes() {
    let world = World::new();
    let user = world.user(1);
    let browser = world.signed_in(user);
    let cross_site = || {
        let mut request = browser.request(Method::DELETE, "/v1/session", "");
        let headers = request.headers_mut();
        headers.insert("origin", "https://evil.example".parse().unwrap());
        headers.insert("sec-fetch-site", "cross-site".parse().unwrap());
        request
    };
    let route = world.send(cross_site());
    assert_eq!(problem(&route).0, 403);
    // A session that a resolve can extend: the refused request must not extend it.
    world.advance(Duration::from_mins(6));
    let app = App::default();
    let response = send(&world, &app, cross_site());
    assert_eq!(text(&response), "app");
    assert!(app.seen()[0].is_none());
    assert_eq!(*app.refused.lock().unwrap(), vec![true]);
    assert!(set_cookie(&response, SESSION).is_none());
    let response = send(&world, &app, browser.request(Method::GET, "/api/me", ""));
    assert_eq!(app.seen()[1].as_ref().unwrap().user.id, user);
    assert!(!app.refused.lock().unwrap()[1]);
    assert!(set_cookie(&response, SESSION).is_some());
}

#[test]
fn adp_1_api_5_the_layer_joins_two_fields_of_a_header_of_the_cross_site_check() {
    let world = World::new();
    let browser = world.signed_in(world.user(1));
    let origin = "https://app.example";
    for (name, first, second) in [
        ("origin", origin, "https://evil.example"),
        ("origin", "https://evil.example", origin),
        ("origin", origin, origin),
        ("sec-fetch-site", "same-origin", "cross-site"),
        ("sec-fetch-site", "cross-site", "same-origin"),
        ("sec-fetch-site", "same-origin", "same-origin"),
    ] {
        let mut request = browser.request(Method::POST, "/api/me", "{}");
        let headers = request.headers_mut();
        // The trusted origin decides. With `same-origin`, the check does not read the origin.
        headers.insert("sec-fetch-site", "cross-site".parse().unwrap());
        headers.insert(name, first.parse().unwrap());
        headers.append(name, second.parse().unwrap());
        let app = App::default();
        send(&world, &app, request);
        assert!(app.seen()[0].is_none(), "{name}: {first}, {second}");
        assert_eq!(*app.refused.lock().unwrap(), vec![true]);
    }
}

#[test]
fn adp_1_a_sec_fetch_site_that_is_not_text_fails_the_cross_site_check_of_the_layer() {
    let world = World::new();
    let browser = world.signed_in(world.user(1));
    let mut request = browser.request(Method::POST, "/api/me", "{}");
    let value = http::HeaderValue::from_bytes(b"\xe9").unwrap();
    request.headers_mut().insert("sec-fetch-site", value);
    let app = App::default();
    let response = send(&world, &app, request);
    assert_eq!(text(&response), "app");
    assert!(app.seen()[0].is_none());
    assert_eq!(*app.refused.lock().unwrap(), vec![true]);
}

#[test]
fn adp_1_a_sec_fetch_site_that_is_not_text_is_no_refused_origin_with_no_cross_site_check() {
    let world = World::new();
    let browser = world.signed_in(world.user(1));
    let value = http::HeaderValue::from_bytes(b"\xe9").unwrap();
    let mut bearer = plain(Method::POST, "/api/me", "{}");
    let token = format!("Bearer {}", browser.cookie(SESSION).unwrap());
    let headers = bearer.headers_mut();
    headers.insert("authorization", token.parse().unwrap());
    let safe = browser.request(Method::GET, "/api/me", "");
    let anonymous = plain(Method::POST, "/api/me", "{}");
    for mut request in [safe, bearer, anonymous] {
        request
            .headers_mut()
            .insert("sec-fetch-site", value.clone());
        let app = App::default();
        send(&world, &app, request);
        assert!(app.seen()[0].is_none());
        assert_eq!(*app.refused.lock().unwrap(), vec![false]);
    }
}

#[test]
fn adp_1_api_4_the_layer_joins_two_authorization_fields_and_stores_no_session() {
    let world = World::new();
    let browser = world.signed_in(world.user(1));
    let token = browser.cookie(SESSION).unwrap();
    let good = http::HeaderValue::from_str(&format!("Bearer {token}")).unwrap();
    let unknown = http::HeaderValue::from_static("Bearer pqs_unknown");
    let not_text = http::HeaderValue::from_bytes(b"\xe9").unwrap();
    // The session cookie is valid. It does not replace a bearer that is not valid.
    for request in [
        plain(Method::GET, "/api/me", ""),
        browser.request(Method::GET, "/api/me", ""),
    ] {
        for (first, second) in [
            (&good, &unknown),
            (&unknown, &good),
            (&good, &good),
            (&good, &not_text),
            (&not_text, &good),
        ] {
            let mut request = request.clone();
            let headers = request.headers_mut();
            headers.append("authorization", first.clone());
            headers.append("authorization", second.clone());
            let app = App::default();
            let response = send(&world, &app, request);
            assert_eq!(text(&response), "app");
            assert!(app.seen()[0].is_none(), "{first:?}, {second:?}");
        }
    }
}

#[test]
fn adp_1_a_safe_method_and_a_bearer_token_do_not_get_the_cross_site_check_of_the_layer() {
    let world = World::new();
    let user = world.user(1);
    let browser = world.signed_in(user);
    let from_evil = |request: &mut Request<Buffered>| {
        let headers = request.headers_mut();
        headers.insert("origin", "https://evil.example".parse().unwrap());
        headers.insert("sec-fetch-site", "cross-site".parse().unwrap());
    };
    let mut safe = browser.request(Method::GET, "/api/me", "");
    from_evil(&mut safe);
    let mut bearer = plain(Method::POST, "/api/me", "{}");
    let token = format!("Bearer {}", browser.cookie(SESSION).unwrap());
    bearer
        .headers_mut()
        .insert("authorization", token.parse().unwrap());
    from_evil(&mut bearer);
    let app = App::default();
    send(&world, &app, safe);
    send(&world, &app, bearer);
    assert!(
        app.seen()
            .iter()
            .all(|seen| seen.as_ref().unwrap().user.id == user)
    );
    assert_eq!(*app.refused.lock().unwrap(), vec![false, false]);
}

#[test]
fn cry_5_the_debug_form_of_a_response_of_the_layer_does_not_show_the_token() {
    let world = World::new();
    let browser = world.signed_in(world.user(1));
    let token = browser.cookie(SESSION).unwrap().to_owned();
    world.advance(Duration::from_mins(6));
    let request = browser.request(Method::GET, "/api/me", "");
    let response = send(&world, &App::default(), request);
    assert_eq!(set_cookie(&response, SESSION).unwrap().value, token);
    let text = format!("{response:?}");
    assert!(text.contains("set-cookie"), "{text}");
    assert!(!text.contains(&token), "{text}");
}

#[test]
fn cry_5_the_removal_of_a_stale_cookie_by_the_layer_is_a_sensitive_header() {
    let world = World::new();
    let mut browser = Browser::default();
    browser
        .cookies
        .insert(SESSION.to_owned(), String::from("pqs_unknown"));
    let request = browser.request(Method::GET, "/api/me", "");
    let response = send(&world, &App::default(), request);
    assert_eq!(set_cookie(&response, SESSION).unwrap().max_age, Some(0));
    assert!(response.headers()["set-cookie"].is_sensitive());
}
