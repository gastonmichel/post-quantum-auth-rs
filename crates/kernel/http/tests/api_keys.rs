//! An API key in the header `Authorization`: the header, the cookie, the cross-site check and
//! the session layer (AKY-1, API-4, API-5, ADP-1).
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
use std::sync::{Arc, Mutex};

use http::{Method, Request, Response};
use pqauth_core::contracts::{Bearer, Contracts, CredentialResolver, KeyOwner};
use pqauth_core::feature::{Feature, FeatureId, RawInput, RawReply};
use pqauth_core::operation::{Effects, Operation, OperationId};
use pqauth_core::ports::BoxFuture;
use pqauth_core::route::{
    InputSource, Method as RouteMethod, OperationDoc, RateClass, Requirement, Route,
};
use pqauth_core::session::ResolvedSession;
use pqauth_core::{AuthError, Cx, ErrorCode};
use pqauth_http::{AuthLayer, AuthService, Buffered, ClientAddressSource, PeerAddress};
use pqauth_testkit::{TestPorts, fixtures, now_or_never};
use pqauth_types::{ApiKeyId, Timestamp};
use tower_layer::Layer as _;
use tower_service::Service as _;
use world::{Browser, TestFeature, World, json, plain, problem, set_cookie, sign_in_body, text};

const SESSION: &str = "__Host-pqauth.session";
const GOOD: &str = "pqk_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
const LIMITED: &str = "pqk_limited";

struct Who;

impl Operation for Who {
    const ID: OperationId = OperationId::new("api_keys.who");
    type Input = ();
    type Output = String;
}

const fn route(method: RouteMethod, requires: Requirement) -> Route {
    Route {
        method,
        path: "/v1/who",
        operation: Who::ID,
        input: InputSource::None,
        requires,
        rate_class: RateClass::Default,
        browser_only: false,
        describe: || OperationDoc::of::<Who>("Gives the credential.", &[]),
    }
}

static ROUTES: [Route; 3] = [
    route(RouteMethod::Get, Requirement::Credential),
    route(RouteMethod::Post, Requirement::Credential),
    route(RouteMethod::Delete, Requirement::Session),
];

/// A feature that knows one key. It keeps each credential that it gets.
#[derive(Clone, Default)]
struct Keys(Arc<Mutex<Vec<String>>>);

impl CredentialResolver for Keys {
    fn resolve<'a>(
        &'a self,
        _cx: &'a Cx<'a>,
        credential: &'a str,
    ) -> BoxFuture<'a, Result<Option<Bearer>, AuthError>> {
        self.0.lock().unwrap().push(credential.to_owned());
        let created = Timestamp::from_unix_micros(0).unwrap();
        let answer = match credential {
            GOOD => Ok(Some(Bearer::ApiKey {
                key_id: ApiKeyId::new(created, [9; 10]).unwrap(),
                owner: KeyOwner::from(fixtures::user_id(1)),
                scopes: vec![String::from("project:read")],
            })),
            LIMITED => Err(AuthError::new(ErrorCode::RateLimited)),
            _ => Ok(None),
        };
        Box::pin(async { answer })
    }
}

impl Feature for Keys {
    fn id(&self) -> FeatureId {
        FeatureId::ApiKeys
    }

    fn routes(&self) -> &'static [Route] {
        &ROUTES
    }

    fn contracts(&self, reg: &mut Contracts) {
        reg.credential_resolver(Arc::new(self.clone()));
    }

    fn call<'a>(
        &'a self,
        cx: &'a Cx<'a>,
        _op: OperationId,
        _input: RawInput<'a>,
    ) -> BoxFuture<'a, Result<RawReply, AuthError>> {
        let who = match (cx.session(), cx.bearer()) {
            (Some(_), None) => "session",
            (None, Some(_)) => "key",
            _ => "other",
        };
        Box::pin(async move {
            Ok(RawReply {
                body: serde_json::to_vec(who).unwrap(),
                effects: Effects::default(),
            })
        })
    }
}

/// A world with the keys. The bearer transport of session tokens is off (API-4).
fn world() -> (World, Keys) {
    let keys = Keys::default();
    let ports = TestPorts::new();
    let auth = pqauth_testkit::builder(&ports)
        .unwrap()
        .feature(TestFeature { two_factor: false })
        .feature(keys.clone())
        .build()
        .unwrap();
    let service = AuthService::builder(auth.clone())
        .client_address(ClientAddressSource::Socket)
        .build()
        .unwrap();
    let world = World {
        ports,
        auth,
        service,
    };
    (world, keys)
}

fn with_key(mut request: Request<Buffered>, key: &str) -> Request<Buffered> {
    let value = format!("Bearer {key}").parse().unwrap();
    request.headers_mut().insert("authorization", value);
    request
}

#[test]
fn aky_1_a_key_authenticates_a_request_also_with_the_bearer_transport_off() {
    let (world, _) = world();
    let response = world.send(with_key(plain(Method::GET, "/v1/who", ""), GOOD));
    assert_eq!(text(&response), "\"key\"");
    let response = world.send(with_key(plain(Method::POST, "/v1/who", "{}"), GOOD));
    assert_eq!(text(&response), "\"key\"");
}

#[test]
fn aky_1_a_session_route_refuses_a_key_with_permission_denied() {
    let (world, _) = world();
    let refused = (403, String::from("permission_denied"));
    let browser = world.signed_in(world.user(2));
    for (method, path, body) in [
        (Method::DELETE, "/v1/who", ""),
        (Method::DELETE, "/v1/session", ""),
        (Method::GET, "/v1/sessions", ""),
        (Method::POST, "/v1/sessions/revoke", "{}"),
        (Method::GET, "/v1/devices", ""),
    ] {
        let response = world.send(with_key(plain(method.clone(), path, body), GOOD));
        assert_eq!(problem(&response), refused, "{path}");
        // Also with the session cookie of a different user, which is fresh.
        let response = world.send(with_key(browser.request(method, path, body), GOOD));
        assert_eq!(problem(&response), refused, "{path}");
        assert!(set_cookie(&response, SESSION).is_none());
    }
}

#[test]
fn aky_1_a_key_with_a_session_cookie_is_the_key_and_the_cookie_stays() {
    let (world, _) = world();
    let browser = world.signed_in(world.user(2));
    let response = world.send(with_key(browser.request(Method::GET, "/v1/who", ""), GOOD));
    assert_eq!(text(&response), "\"key\"");
    assert!(set_cookie(&response, SESSION).is_none());
    let request = browser.request(Method::GET, "/v1/session", "");
    let response = world.send(with_key(request, GOOD));
    assert!(json(&response)["session"].is_null());
    assert!(set_cookie(&response, SESSION).is_none());
}

#[test]
fn aky_1_a_key_that_is_not_valid_is_unauthenticated_also_with_a_session_cookie() {
    let (world, _) = world();
    let browser = world.signed_in(world.user(2));
    for key in ["pqk_", "pqk_unknown"] {
        for path in ["/v1/who", "/v1/sessions"] {
            let response = world.send(with_key(browser.request(Method::GET, path, ""), key));
            let refused = (401, String::from("unauthenticated"));
            assert_eq!(problem(&response), refused, "{key} {path}");
            assert!(set_cookie(&response, SESSION).is_none());
        }
    }
}

#[test]
fn aky_1_a_key_in_the_session_cookie_is_not_a_key() {
    let (world, keys) = world();
    let mut browser = Browser::default();
    browser.cookies.insert(SESSION.to_owned(), GOOD.to_owned());
    let response = world.send(browser.request(Method::GET, "/v1/who", ""));
    assert_eq!(problem(&response).0, 401);
    assert!(keys.0.lock().unwrap().is_empty());
}

#[test]
fn aky_1_an_error_of_the_resolver_is_the_answer() {
    let (world, _) = world();
    let response = world.send(with_key(plain(Method::GET, "/v1/who", ""), LIMITED));
    assert_eq!(problem(&response), (429, String::from("rate_limited")));
}

/// The request of a page of a different site.
fn cross_site(mut request: Request<Buffered>) -> Request<Buffered> {
    let headers = request.headers_mut();
    headers.insert("origin", "https://evil.example".parse().unwrap());
    headers.insert("sec-fetch-site", "cross-site".parse().unwrap());
    request
}

#[test]
fn api_5_a_request_with_a_key_does_not_get_the_check_on_a_route_with_a_requirement() {
    let (world, _) = world();
    let browser = world.signed_in(world.user(2));
    let request = cross_site(browser.request(Method::POST, "/v1/who", "{}"));
    let response = world.send(request);
    let refused = (403, String::from("origin_not_allowed"));
    assert_eq!(problem(&response), refused);
    let request = cross_site(browser.request(Method::POST, "/v1/who", "{}"));
    assert_eq!(text(&world.send(with_key(request, GOOD))), "\"key\"");
}

#[test]
fn api_5_a_key_does_not_stop_the_check_of_an_anonymous_route_that_can_set_a_cookie() {
    let (world, _) = world();
    let user = world.user(1);
    let browser = world.signed_in(world.user(2));
    let body = sign_in_body(user);
    let request = cross_site(browser.request(Method::POST, "/v1/sign-in/test", &body));
    let response = world.send(with_key(request, GOOD));
    let refused = (403, String::from("origin_not_allowed"));
    assert_eq!(problem(&response), refused);
    assert!(set_cookie(&response, SESSION).is_none());
}

/// What the layer stored: if there is a session, and the bearer.
type Stored = (bool, Option<Bearer>);

/// The route of the application: it keeps what the layer stored.
#[derive(Clone, Default)]
struct App(Arc<Mutex<Vec<Stored>>>);

impl tower_service::Service<Request<Buffered>> for App {
    type Response = Response<Buffered>;
    type Error = Infallible;
    type Future = Ready<Result<Response<Buffered>, Infallible>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Infallible>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, request: Request<Buffered>) -> Self::Future {
        let session = request.extensions().get::<ResolvedSession>().is_some();
        let bearer = request.extensions().get::<Bearer>().cloned();
        self.0.lock().unwrap().push((session, bearer));
        ready(Ok(Response::new(Buffered::from("app"))))
    }
}

#[test]
fn aky_1_adp_1_the_layer_stores_the_bearer_of_a_key_and_no_session() {
    let (world, _) = world();
    let browser = world.signed_in(world.user(2));
    let app = App::default();
    let mut service = AuthLayer::new(&world.service).layer(app.clone());
    let request = with_key(browser.request(Method::GET, "/api/me", ""), GOOD);
    let response = now_or_never(service.call(request)).unwrap().unwrap();
    assert!(set_cookie(&response, SESSION).is_none());
    let request = with_key(browser.request(Method::GET, "/api/me", ""), "pqk_unknown");
    now_or_never(service.call(request)).unwrap().unwrap();
    let request = with_key(browser.request(Method::GET, "/api/me", ""), LIMITED);
    let response = now_or_never(service.call(request)).unwrap().unwrap();
    assert_eq!(problem(&response).0, 429);
    let seen = app.0.lock().unwrap();
    assert_eq!(seen.len(), 2);
    assert!(!seen[0].0);
    assert!(matches!(seen[0].1, Some(Bearer::ApiKey { .. })));
    assert_eq!(seen[1], (false, None));
}

#[test]
fn adp_1_aky_1_two_authorization_fields_with_a_key_are_one_joined_value_and_give_no_credential() {
    let (world, _) = world();
    let browser = world.signed_in(world.user(2));
    let app = App::default();
    let mut service = AuthLayer::new(&world.service).layer(app.clone());
    let good = format!("Bearer {GOOD}");
    let refused = (401, String::from("unauthenticated"));
    let requests = |path| {
        [
            plain(Method::GET, path, ""),
            browser.request(Method::GET, path, ""),
        ]
    };
    for second in [good.as_str(), "Bearer pqk_unknown", "Basic YTpi"] {
        for request in requests("/v1/who") {
            let joined = with_key(request.clone(), &format!("{GOOD}, {second}"));
            assert_eq!(problem(&world.send(joined)), refused, "{second}");
            let mut two = with_key(request, GOOD);
            let headers = two.headers_mut();
            headers.append("authorization", second.parse().unwrap());
            assert_eq!(problem(&world.send(two)), refused, "{second}");
        }
        for request in requests("/api/me") {
            let mut two = with_key(request, GOOD);
            let headers = two.headers_mut();
            headers.append("authorization", second.parse().unwrap());
            now_or_never(service.call(two)).unwrap().unwrap();
        }
    }
    let nothing: Stored = (false, None);
    assert_eq!(*app.0.lock().unwrap(), vec![nothing; 6]);
}

#[test]
fn aky_1_adp_1_an_auth_route_under_the_layer_resolves_the_key_one_time() {
    let (world, keys) = world();
    let mut service = AuthLayer::new(&world.service).layer(world.service.clone());
    let mut request = with_key(plain(Method::GET, "/v1/who", ""), GOOD);
    let peer = PeerAddress(world::CLIENT.parse().unwrap());
    request.extensions_mut().insert(peer);
    let response = now_or_never(service.call(request)).unwrap().unwrap();
    assert_eq!(response.status(), 200);
    assert_eq!(keys.0.lock().unwrap().len(), 1);
}

#[test]
fn aky_1_adp_1_the_bearer_of_a_different_service_is_not_a_bearer() {
    let (outer, _) = world();
    let (inner, inner_keys) = world();
    let mut service = AuthLayer::new(&outer.service).layer(inner.service.clone());
    let mut request = with_key(plain(Method::GET, "/v1/who", ""), GOOD);
    let peer = PeerAddress(world::CLIENT.parse().unwrap());
    request.extensions_mut().insert(peer);
    now_or_never(service.call(request)).unwrap().unwrap();
    // The inner service asked its own feature.
    assert_eq!(inner_keys.0.lock().unwrap().len(), 1);
}

#[test]
fn aky_1_a_key_cannot_use_the_routes_of_the_current_user() {
    let (world, _) = world();
    world.user(1);
    for (method, path) in [
        (Method::GET, "/v1/user"),
        (Method::PATCH, "/v1/user"),
        (Method::GET, "/v1/user/sign-in-methods"),
    ] {
        let mut request = with_key(plain(method.clone(), path, "{}"), GOOD);
        let media_type = "application/json".parse().unwrap();
        request.headers_mut().insert("content-type", media_type);
        let response = world.send(request);
        assert_eq!(
            problem(&response),
            (403, String::from("permission_denied")),
            "{method} {path}"
        );
    }
}
