//! The actix-web adapter: the scope helper, the middleware, the extractors and their rejections (ADP-4, ADP-8).
//!
//! The tests use `actix_web::test`. They open no socket, and the fake ports of
//! `pqauth-testkit` give the clock and the entropy.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use core::net::SocketAddr;
use core::time::Duration;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use actix_web::dev::Service as _;
use actix_web::test::{self, TestRequest};
use actix_web::{App, HttpMessage as _, guard, web};
use pqauth_core::contracts::{Bearer, Contracts, CredentialResolver, KeyOwner};
use pqauth_core::feature::{Feature, FeatureId, RawInput, RawReply};
use pqauth_core::operation::{Effects, Operation, OperationId};
use pqauth_core::ports::BoxFuture;
use pqauth_core::route::{InputSource, OperationDoc, RateClass, Requirement, Route};
use pqauth_core::session::{
    ResolvedSession, Session as SessionRow, SessionRows, SessionStore as _,
};
use pqauth_core::user::User;
use pqauth_core::{Auth, AuthError, Caller, Cx, ErrorCode};
use pqauth_crypto::token::{self, SecretToken, TokenKind};
use pqauth_http::{AuthService, ClientAddressSource, PeerAddress, TrustedProxies};
use pqauth_testkit::{TestPorts, fixtures, now_or_never};
use pqauth_types::{ApiKeyId, Email, Secret, SessionId, Timestamp};

const CLIENT: &str = "192.0.2.10";
const TOKEN: &str = "pqs_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

struct World {
    ports: TestPorts,
    auth: Auth,
    service: AuthService,
}

impl World {
    fn new(source: ClientAddressSource) -> Self {
        let ports = TestPorts::new();
        let auth = pqauth_testkit::builder(&ports).unwrap().build().unwrap();
        let service = AuthService::builder(auth.clone())
            .client_address(source)
            .build()
            .unwrap();
        Self {
            ports,
            auth,
            service,
        }
    }

    fn start() -> Timestamp {
        Timestamp::from_unix_micros(i64::try_from(fixtures::START.as_micros()).unwrap()).unwrap()
    }

    /// Writes a user with a session for [`TOKEN`], and gives the session that the kernel resolves.
    fn session(&self) -> ResolvedSession {
        self.session_with(false)
    }

    /// Does the work of [`World::session`]. `persistent` tells if the session is persistent (SES-2).
    fn session_with(&self, persistent: bool) -> ResolvedSession {
        let now = Self::start();
        let user = fixtures::user_id(1);
        self.ports.store.insert_user(User {
            id: user,
            email: Some(Email::new("user1@example.com")),
            email_verified_at: Some(now),
            name: None,
        });
        let token = SecretToken::parse(TokenKind::Session, TOKEN).unwrap();
        let rows = SessionRows {
            session: SessionRow {
                id: SessionId::new(now, [1; 10]).unwrap(),
                user_id: user,
                created_at: now,
                last_seen_at: now,
                idle_expires_at: Timestamp::from_unix_micros(now.unix_micros() + 3_600_000_000)
                    .unwrap(),
                absolute_expires_at: Timestamp::from_unix_micros(now.unix_micros() + 7_200_000_000)
                    .unwrap(),
                authenticated_at: now,
                assurance: 1,
                fresh_assurance: 1,
                classical: false,
                persistent,
                ip: None,
                user_agent: None,
            },
            token_digest: token::digest(&token),
            methods: Vec::new(),
        };
        now_or_never(self.ports.store.create_session(&rows))
            .unwrap()
            .unwrap();
        let caller = Caller {
            credential: Some(Secret::new(TOKEN.to_owned())),
            ..Caller::default()
        };
        let cx = now_or_never(Cx::resolve(&self.auth, caller))
            .unwrap()
            .unwrap();
        cx.session().unwrap().clone()
    }

    fn advance(&self, by: Duration) {
        self.ports.clock.advance(by);
    }
}

/// Gives an `App` that puts `$value` in the extensions of each request.
///
/// The session middleware and the application use the request extensions in this way.
macro_rules! storing {
    ($value:expr) => {{
        let value = $value;
        App::new().wrap_fn(move |request, service| {
            request.extensions_mut().insert(value.clone());
            service.call(request)
        })
    }};
}

/// The status, the headers (sorted) and the body of a response.
type Reply = (u16, Vec<(String, String)>, Vec<u8>);

/// Sends `request` to the application `app` and gives the reply.
///
/// Each future is ready at the first poll: the fake ports answer at once.
macro_rules! send {
    ($app:expr, $request:expr) => {{
        let app = now_or_never(test::init_service($app)).unwrap();
        let response = now_or_never(test::call_service(&app, $request.to_request())).unwrap();
        let status = response.status().as_u16();
        let mut headers: Vec<(String, String)> = response
            .headers()
            .iter()
            .map(|(name, value)| (name.to_string(), value.to_str().unwrap().to_owned()))
            .collect();
        headers.sort();
        let body = now_or_never(test::read_body(response)).unwrap();
        let reply: Reply = (status, headers, body.to_vec());
        reply
    }};
}

fn peer(address: &str) -> SocketAddr {
    SocketAddr::new(address.parse().unwrap(), 50_000)
}

/// Gives a request for `path` from the peer [`CLIENT`].
fn request(path: &str) -> TestRequest {
    TestRequest::get()
        .uri(path)
        .insert_header(("x-request-id", "req_actix"))
        .peer_addr(peer(CLIENT))
}

/// Gives the reply of the route `path` of the service, with no adapter.
fn route(world: &World, path: &str) -> Reply {
    let mut request = http::Request::builder()
        .uri(path)
        .header("x-request-id", "req_actix")
        .body(pqauth_http::Buffered::empty())
        .unwrap();
    request
        .extensions_mut()
        .insert(pqauth_http::PeerAddress(CLIENT.parse().unwrap()));
    let response = now_or_never(world.service.handle(request)).unwrap();
    let (parts, body) = response.into_parts();
    let mut headers: Vec<(String, String)> = parts
        .headers
        .iter()
        .map(|(name, value)| (name.to_string(), value.to_str().unwrap().to_owned()))
        .collect();
    headers.sort();
    (parts.status.as_u16(), headers, body.bytes().to_vec())
}

fn code(body: &[u8]) -> String {
    let json: serde_json::Value = serde_json::from_slice(body).unwrap();
    json["code"].as_str().unwrap().to_owned()
}

#[test]
fn adp_4_the_scope_helper_mounts_the_routes_under_the_scope_path() {
    let world = World::new(ClientAddressSource::Socket);
    let app = App::new().service(pqauth_actix::scope("/auth", world.service.clone()));
    let mounted = send!(app, request("/auth/v1/devices"));
    assert_eq!(mounted.0, 401);
    assert_eq!(code(&mounted.2), "unauthenticated");
    assert_eq!(mounted, route(&world, "/v1/devices"));
}

/// Gives the routes of an application with the extractors, as ADP-4 shows them.
///
/// The extractors get the [`AuthService`] from the app data `web::Data<AuthService>`.
fn app(world: &World) -> impl FnOnce(&mut web::ServiceConfig) + use<> {
    async fn session(session: pqauth_actix::Session) -> String {
        session.0.user.id.to_string()
    }
    async fn optional(session: pqauth_actix::OptionalSession) -> String {
        session
            .0
            .map_or_else(String::new, |s| s.user.id.to_string())
    }
    async fn fresh(_: pqauth_actix::Fresh, session: pqauth_actix::Session) -> String {
        session.0.user.id.to_string()
    }
    async fn address(address: pqauth_actix::ClientAddress) -> String {
        address.0.map_or_else(String::new, |a| a.to_string())
    }
    let service = world.service.clone();
    move |config| {
        config
            .app_data(web::Data::new(service))
            .route("/session", web::get().to(session))
            .route("/optional", web::get().to(optional))
            .route("/fresh", web::get().to(fresh))
            .route("/address", web::get().to(address));
    }
}

#[test]
fn adp_4_a_rejection_of_an_extractor_is_the_problem_document_of_a_route() {
    let world = World::new(ClientAddressSource::Socket);
    let expected = route(&world, "/v1/devices");
    assert_eq!(code(&expected.2), "unauthenticated");
    assert_eq!(
        send!(App::new().configure(app(&world)), request("/session")),
        expected
    );
    assert_eq!(
        send!(App::new().configure(app(&world)), request("/fresh")),
        expected
    );
}

#[test]
fn adp_4_the_session_extractors_give_the_session_that_the_middleware_stored() {
    let world = World::new(ClientAddressSource::Socket);
    let user = fixtures::user_id(1).to_string();
    let session = world.session();
    let (status, _, body) = send!(
        storing!(session.clone()).configure(app(&world)),
        request("/session")
    );
    assert_eq!((status, body), (200, user.clone().into_bytes()));
    let (status, _, body) = send!(
        storing!(session).configure(app(&world)),
        request("/optional")
    );
    assert_eq!((status, body), (200, user.into_bytes()));
    let (status, _, body) = send!(App::new().configure(app(&world)), request("/optional"));
    assert_eq!((status, body), (200, Vec::new()));
}

#[test]
fn adp_4_fresh_rejects_a_session_that_is_not_fresh_with_the_problem_of_a_route() {
    let world = World::new(ClientAddressSource::Socket);
    let session = world.session();
    let (status, _, _) = send!(
        storing!(session.clone()).configure(app(&world)),
        request("/fresh")
    );
    assert_eq!(status, 200);
    world.advance(Duration::from_mins(16));
    let (status, headers, body) =
        send!(storing!(session).configure(app(&world)), request("/fresh"));
    assert_eq!(status, 403);
    assert_eq!(code(&body), "reauthentication_required");
    assert!(headers.contains(&(
        "content-type".to_owned(),
        "application/problem+json".to_owned()
    )));
}

/// Gives the text that the route `/address` of [`app`] returns for `request`.
fn address_of(world: &World, request: TestRequest) -> String {
    let (_, _, body) = send!(App::new().configure(app(world)), request);
    String::from_utf8(body).unwrap()
}

#[test]
fn adp_8_the_address_extractor_trusts_a_proxy_header_only_by_configuration() {
    let forwarded = |world: &World, from: &str| {
        let request = request("/address")
            .insert_header(("x-forwarded-for", "203.0.113.9"))
            .peer_addr(peer(from));
        address_of(world, request)
    };
    let socket = World::new(ClientAddressSource::Socket);
    assert_eq!(forwarded(&socket, "10.0.0.1"), "10.0.0.1");
    let proxies = TrustedProxies::new(["10.0.0.0/8"]).unwrap();
    let behind = World::new(ClientAddressSource::Proxies(proxies));
    assert_eq!(forwarded(&behind, "10.0.0.1"), "203.0.113.9");
    assert_eq!(forwarded(&behind, CLIENT), CLIENT);
}

/// Gives a request for `path` with no socket peer address.
fn no_peer(path: &str) -> TestRequest {
    TestRequest::get()
        .uri(path)
        .insert_header(("x-request-id", "req_actix"))
}

#[test]
fn adp_8_with_no_peer_address_the_adapter_reads_the_peer_address_of_the_application() {
    let world = World::new(ClientAddressSource::Socket);
    let set = PeerAddress("198.51.100.7".parse().unwrap());
    let (_, _, body) = send!(storing!(set).configure(app(&world)), no_peer("/address"));
    assert_eq!(String::from_utf8(body).unwrap(), "198.51.100.7");
    let scope = storing!(set).service(pqauth_actix::scope("/auth", world.service.clone()));
    let (status, _, body) = send!(scope, no_peer("/auth/v1/devices"));
    assert_eq!(status, 401);
    assert_eq!(code(&body), "unauthenticated");
}

#[test]
fn adp_8_with_no_peer_address_there_is_no_client_address() {
    let world = World::new(ClientAddressSource::Socket);
    assert_eq!(address_of(&world, no_peer("/address")), "");
    let scope = App::new().service(pqauth_actix::scope("/auth", world.service.clone()));
    let (status, _, body) = send!(scope, no_peer("/auth/v1/devices"));
    assert_eq!(status, 400);
    assert_eq!(code(&body), "validation_failed");
}

#[test]
fn adp_8_the_socket_peer_address_wins_over_a_peer_address_that_the_application_set() {
    let world = World::new(ClientAddressSource::Socket);
    let set = PeerAddress(CLIENT.parse().unwrap());
    let request = request("/address").peer_addr(peer("198.51.100.7"));
    let (_, _, body) = send!(storing!(set).configure(app(&world)), request);
    assert_eq!(String::from_utf8(body).unwrap(), "198.51.100.7");
}

/// Gives a request for `path` with the session cookie of [`TOKEN`].
fn with_cookie(path: &str) -> TestRequest {
    request(path).insert_header(("cookie", format!("__Host-pqauth.session={TOKEN}")))
}

/// Gives an `App` with the session middleware of `world`, as ADP-4 shows it.
fn with_middleware(
    world: &World,
) -> App<
    impl actix_web::dev::ServiceFactory<
        actix_web::dev::ServiceRequest,
        Config = (),
        Response = actix_web::dev::ServiceResponse<impl actix_web::body::MessageBody + use<>>,
        Error = actix_web::Error,
        InitError = (),
    > + use<>,
> {
    App::new()
        .wrap(pqauth_actix::middleware(world.service.clone()))
        .configure(app(world))
}

#[test]
fn adp_4_the_middleware_gives_the_session_of_the_cookie_to_the_session_extractor() {
    let world = World::new(ClientAddressSource::Socket);
    world.session();
    let (status, _, body) = send!(with_middleware(&world), with_cookie("/session"));
    let user = fixtures::user_id(1).to_string();
    assert_eq!((status, body), (200, user.into_bytes()));
}

#[test]
fn adp_4_with_the_middleware_and_no_cookie_the_session_extractor_gives_the_401_problem() {
    let world = World::new(ClientAddressSource::Socket);
    world.session();
    let expected = route(&world, "/v1/devices");
    assert_eq!(code(&expected.2), "unauthenticated");
    assert_eq!(
        send!(with_middleware(&world), request("/session")),
        expected
    );
}

#[test]
fn adp_4_with_the_middleware_fresh_rejects_an_old_session_with_the_403_problem() {
    let world = World::new(ClientAddressSource::Socket);
    world.session();
    let (status, _, _) = send!(with_middleware(&world), with_cookie("/fresh"));
    assert_eq!(status, 200);
    world.advance(Duration::from_mins(16));
    let (status, _, body) = send!(with_middleware(&world), with_cookie("/fresh"));
    assert_eq!(status, 403);
    assert_eq!(code(&body), "reauthentication_required");
}

/// Gives a cross-site `POST` request for `path` with the session cookie of [`TOKEN`] (API-5).
fn cross_site_post(path: &str) -> TestRequest {
    with_cookie(path)
        .method(actix_web::http::Method::POST)
        .insert_header(("origin", "https://evil.example"))
        .insert_header(("sec-fetch-site", "cross-site"))
}

#[test]
fn ses_5_adp_4_the_problem_of_the_fresh_extractor_has_the_methods_of_the_step_up() {
    async fn fresh(_: pqauth_actix::Fresh) -> &'static str {
        "fresh"
    }
    let world = World::new(ClientAddressSource::Socket);
    world.session();
    world
        .ports
        .clock
        .advance(core::time::Duration::from_mins(16));
    let app = App::new()
        .wrap(pqauth_actix::middleware(world.service.clone()))
        .app_data(web::Data::new(world.service.clone()))
        .route("/fresh", web::get().to(fresh));
    let (status, _, body) = send!(app, with_cookie("/fresh"));
    assert_eq!(status, 403);
    assert_eq!(code(&body), "reauthentication_required");
    let problem: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(problem["methods"], serde_json::json!([]));
}

#[test]
fn adp_1_after_a_failed_cross_site_check_the_session_extractors_give_origin_not_allowed() {
    async fn session(session: pqauth_actix::Session) -> String {
        session.0.user.id.to_string()
    }
    async fn optional(session: pqauth_actix::OptionalSession) -> String {
        session
            .0
            .map_or_else(String::new, |s| s.user.id.to_string())
    }
    async fn fresh(_: pqauth_actix::Fresh) -> &'static str {
        "fresh"
    }
    let world = World::new(ClientAddressSource::Socket);
    world.session();
    let app = || {
        App::new()
            .wrap(pqauth_actix::middleware(world.service.clone()))
            .app_data(web::Data::new(world.service.clone()))
            .route("/session", web::post().to(session))
            .route("/optional", web::post().to(optional))
            .route("/fresh", web::post().to(fresh))
    };
    let mut sign_out = http::Request::builder()
        .method("DELETE")
        .uri("/v1/session")
        .header("x-request-id", "req_actix")
        .header("cookie", format!("__Host-pqauth.session={TOKEN}"))
        .header("origin", "https://evil.example")
        .header("sec-fetch-site", "cross-site")
        .body(pqauth_http::Buffered::empty())
        .unwrap();
    sign_out
        .extensions_mut()
        .insert(PeerAddress(CLIENT.parse().unwrap()));
    let response = now_or_never(world.service.handle(sign_out)).unwrap();
    assert_eq!(response.status().as_u16(), 403);
    let expected = response.into_body().bytes().to_vec();
    assert_eq!(code(&expected), "origin_not_allowed");
    let (status, _, body) = send!(app(), cross_site_post("/session"));
    assert_eq!((status, body), (403, expected.clone()));
    let (status, _, body) = send!(app(), cross_site_post("/fresh"));
    assert_eq!((status, body), (403, expected));
    let (status, _, body) = send!(app(), cross_site_post("/optional"));
    assert_eq!((status, body), (200, Vec::new()));
}

/// Gives the `Set-Cookie` headers of `reply`.
fn set_cookies(reply: &Reply) -> Vec<&str> {
    reply
        .1
        .iter()
        .filter(|(name, _)| name == "set-cookie")
        .map(|(_, value)| value.as_str())
        .collect()
}

#[test]
fn ses_1_the_middleware_clears_a_session_cookie_that_gives_no_session() {
    let world = World::new(ClientAddressSource::Socket);
    let reply = send!(with_middleware(&world), with_cookie("/optional"));
    assert_eq!((reply.0, reply.2.clone()), (200, Vec::new()));
    let cookies = set_cookies(&reply);
    assert_eq!(cookies.len(), 1);
    assert!(cookies[0].starts_with("__Host-pqauth.session=;"));
    assert!(cookies[0].contains("Max-Age=0"));
}

#[test]
fn ses_2_the_middleware_does_not_change_the_session_cookie_that_a_route_sets() {
    async fn sets_cookie() -> actix_web::HttpResponse {
        actix_web::HttpResponse::Ok()
            .append_header(("set-cookie", "other=1; Path=/"))
            .append_header((
                "set-cookie",
                "__Host-pqauth.session=pqs_new; Path=/; Secure",
            ))
            .finish()
    }
    let world = World::new(ClientAddressSource::Socket);
    let app = App::new()
        .wrap(pqauth_actix::middleware(world.service.clone()))
        .route("/sign-in", web::get().to(sets_cookie));
    let reply = send!(app, with_cookie("/sign-in"));
    assert_eq!(reply.0, 200);
    assert_eq!(
        set_cookies(&reply),
        vec![
            "__Host-pqauth.session=pqs_new; Path=/; Secure",
            "other=1; Path=/"
        ]
    );
}

#[test]
fn adp_1_a_failure_of_the_resolve_gives_the_problem_of_a_route_and_does_not_call_the_route() {
    async fn not_called() -> actix_web::HttpResponse {
        panic!("the middleware called the route")
    }
    let world = World::new(ClientAddressSource::Socket);
    world.session();
    // A clock after the last valid timestamp: the kernel cannot resolve the session.
    world.advance(Duration::from_hours(400 * 365 * 24 * 1000));
    let app = App::new()
        .wrap(pqauth_actix::middleware(world.service.clone()))
        .route("/api/me", web::get().to(not_called));
    let (status, headers, body) = send!(app, with_cookie("/api/me"));
    assert_eq!(status, 500);
    assert_eq!(code(&body), "internal");
    assert!(headers.contains(&(
        "content-type".to_owned(),
        "application/problem+json".to_owned()
    )));
}

#[test]
fn adp_4_the_scope_stops_at_a_payload_that_is_larger_than_the_body_limit_of_the_service() {
    let world = World::new(ClientAddressSource::Socket);
    let limit = world.service.body_limit();
    let post = |size: usize| {
        request("/auth/v1/reauthenticate")
            .method(actix_web::http::Method::POST)
            .insert_header(("content-type", "application/json"))
            .set_payload(vec![b' '; size])
    };
    let scope = || App::new().service(pqauth_actix::scope("/auth", world.service.clone()));
    let (status, headers, body) = send!(scope(), post(limit + 1));
    assert_eq!(status, 413);
    assert_eq!(code(&body), "malformed_request");
    assert!(headers.contains(&(
        "content-type".to_owned(),
        "application/problem+json".to_owned()
    )));
    let (status, _, _) = send!(scope(), post(limit));
    assert_ne!(status, 413);
}

#[test]
fn arc_7_adp_4_the_body_limit_applies_after_the_match_of_the_route() {
    let world = World::new(ClientAddressSource::Socket);
    let limit = world.service.body_limit();
    let scope = || App::new().service(pqauth_actix::scope("/auth", world.service.clone()));
    let post = |path: &str, size: usize| {
        request(path)
            .method(actix_web::http::Method::POST)
            .insert_header(("content-type", "application/json"))
            // The length that the client declares has no effect on the reply.
            .insert_header(("content-length", size.to_string()))
            .set_payload(format!("{{{}}}", " ".repeat(size - 2)))
    };
    for (path, size, status, expected) in [
        ("/auth/v1/reauthenticate", limit, 401, "unauthenticated"),
        (
            "/auth/v1/reauthenticate",
            limit + 1,
            413,
            "malformed_request",
        ),
        ("/auth/v1/devices", limit + 1, 405, "not_found"),
        ("/auth/v1/none", limit + 1, 404, "not_found"),
    ] {
        let (found, _, body) = send!(scope(), post(path, size));
        assert_eq!((found, &*code(&body)), (status, expected), "{path} {size}");
    }
}

#[test]
fn adp_4_the_scope_gives_the_raw_path_and_the_raw_query_to_the_service() {
    let world = World::new(ClientAddressSource::Socket);
    let scope = || App::new().service(pqauth_actix::scope("/auth", world.service.clone()));
    for path in [
        "/v1/devices%3Fextra",
        "/v1/devices%23extra",
        "/v1/%64evices",
        "/v1/devices?extra=%3F",
    ] {
        let expected = route(&world, path);
        assert_eq!(
            send!(scope(), request(&format!("/auth{path}"))),
            expected,
            "{path}"
        );
    }
    assert_eq!(code(&route(&world, "/v1/%64evices").2), "not_found");
}

#[test]
fn adp_4_a_nested_scope_and_a_scope_at_the_root_give_the_raw_path_to_the_service() {
    let world = World::new(ClientAddressSource::Socket);
    let expected = route(&world, "/v1/%64evices");
    assert_eq!(code(&expected.2), "not_found");
    let nested = App::new()
        .service(web::scope("/api").service(pqauth_actix::scope("/auth", world.service.clone())));
    assert_eq!(send!(nested, request("/api/auth/v1/%64evices")), expected);
    let root = App::new().service(pqauth_actix::scope("", world.service.clone()));
    assert_eq!(send!(root, request("/v1/%64evices")), expected);
    let root = App::new().service(pqauth_actix::scope("", world.service.clone()));
    assert_eq!(
        send!(root, request("/v1/devices")),
        route(&world, "/v1/devices")
    );
}

/// The reply of the application to a path that is not below the mount point.
fn application() -> Reply {
    (200, Vec::new(), b"the application".to_vec())
}

/// Gives an `App` with the service `$scope` and one handler for each other path.
macro_rules! mounted {
    ($scope:expr) => {
        App::new()
            .service($scope)
            .default_service(web::to(|| async { "the application" }))
    };
}

#[test]
fn adp_1_adp_4_a_scope_prefix_with_an_escape_gives_the_request_to_the_application() {
    let world = World::new(ClientAddressSource::Socket);
    let scope = || mounted!(pqauth_actix::scope("/auth", world.service.clone()));
    // An escape in each position of the mount point, and more than one escape.
    for prefix in [
        "/%61uth",
        "/a%75th",
        "/au%74h",
        "/aut%68",
        "/%61%75%74%68",
        "/%61uth/auth",
        "/%c3%a9/auth",
    ] {
        for path in ["", "/", "/v1/devices", "/v1/none"] {
            let path = format!("{prefix}{path}");
            let (status, _, body) = send!(scope(), request(&path));
            assert_eq!((status, Vec::new(), body), application(), "{path}");
        }
    }
}

#[test]
fn adp_1_adp_4_the_letter_case_of_an_escape_in_the_scope_prefix_has_no_effect() {
    let world = World::new(ClientAddressSource::Socket);
    let scope = || mounted!(pqauth_actix::scope("/sign-in/oauth", world.service.clone()));
    for prefix in [
        "/sign%2din/oauth",
        "/sign%2Din/oauth",
        "/sign-in/%6fauth",
        "/sign-in/%6Fauth",
    ] {
        let path = format!("{prefix}/v1/devices");
        let (status, _, body) = send!(scope(), request(&path));
        assert_eq!((status, Vec::new(), body), application(), "{path}");
    }
}

#[test]
fn adp_1_adp_4_a_mount_point_with_more_than_one_segment_must_have_no_escape() {
    let world = World::new(ClientAddressSource::Socket);
    let auth = |path| pqauth_actix::scope(path, world.service.clone());
    let paths = ["/%61pi/auth", "/api/%61uth", "/%61pi/%61uth", "/ap%69/auth"];
    for path in paths.map(|prefix| format!("{prefix}/v1/devices")) {
        let (status, _, body) = send!(mounted!(auth("/api/auth")), request(&path));
        assert_eq!((status, Vec::new(), body), application(), "{path}");
        // The mount point is the path of the two scopes.
        let nested = web::scope("/api").service(auth("/auth"));
        let (status, _, body) = send!(mounted!(nested), request(&path));
        assert_eq!((status, Vec::new(), body), application(), "{path}");
        let captured = auth("/{tenant}/auth");
        let (status, _, body) = send!(mounted!(captured), request(&path));
        assert_eq!((status, Vec::new(), body), application(), "{path}");
    }
}

#[test]
fn adp_1_adp_4_an_escape_after_the_scope_prefix_goes_to_the_service() {
    let world = World::new(ClientAddressSource::Socket);
    let expected = route(&world, "/no-such-route");
    assert_eq!(code(&expected.2), "not_found");
    let auth = |path| pqauth_actix::scope(path, world.service.clone());
    for path in [
        "/v1/%64evices",
        "/%761/devices",
        "/%2e/v1/devices",
        "/%61uth/v1/devices",
    ] {
        let found = send!(mounted!(auth("/auth")), request(&format!("/auth{path}")));
        assert_eq!(found, expected, "{path}");
        let below = format!("/api/auth{path}");
        let found = send!(mounted!(auth("/api/auth")), request(&below));
        assert_eq!(found, expected, "{below}");
        let nested = web::scope("/api").service(auth("/auth"));
        assert_eq!(
            send!(mounted!(nested), request(&below)),
            expected,
            "{below}"
        );
        let captured = auth("/{tenant}/auth");
        assert_eq!(
            send!(mounted!(captured), request(&below)),
            expected,
            "{below}"
        );
    }
}

/// Each escape in one segment of the mount point. actix-web keeps `%2F`, `%25` and `%2B` in the path
/// that it matches, and it decodes `%61`.
const SEGMENTS: [&str; 13] = [
    "%2Fa", "a%2Fb", "a%2F", "%2f", "a%2fb", "%25", "a%25b", "a%2561", "%2B", "a%2bb", "%61",
    "a%61b", "a%61%2F",
];

#[test]
fn adp_1_adp_4_an_escape_that_actix_web_does_not_decode_is_also_not_in_a_mount_point() {
    let world = World::new(ClientAddressSource::Socket);
    let auth = |path| pqauth_actix::scope(path, world.service.clone());
    for segment in SEGMENTS {
        let layouts = [
            (auth("/{tenant}/auth"), format!("/{segment}/auth")),
            (auth("/{tenant}"), format!("/{segment}")),
            (auth("/api/{tenant}"), format!("/api/{segment}")),
            (auth("/{area}/{tenant}"), format!("/one/{segment}")),
            (auth("/{area}/{tenant}"), format!("/{segment}/one")),
            (auth("/auth"), format!("/{segment}")),
            (auth("/auth"), format!("/{segment}/auth")),
            (auth("/api/auth"), format!("/{segment}/auth")),
            (auth("/api/auth"), format!("/api/{segment}")),
            (auth("/api/auth"), "/api%2Fauth".to_owned()),
            (
                web::scope("/{tenant}").service(auth("/auth")),
                format!("/{segment}/auth"),
            ),
            (
                web::scope("/api").service(auth("/{tenant}/auth")),
                format!("/api/{segment}/auth"),
            ),
        ];
        for (scope, prefix) in layouts {
            let path = format!("{prefix}/v1/devices");
            let (status, _, body) = send!(mounted!(scope), request(&path));
            assert_eq!((status, Vec::new(), body), application(), "{path}");
        }
    }
}

/// The guard lets these requests pass. The service of the adapter then refuses them.
#[test]
fn adp_1_adp_4_an_escape_that_the_guard_cannot_find_does_not_reach_a_route() {
    let world = World::new(ClientAddressSource::Socket);
    let expected = route(&world, "/no-such-route");
    assert_eq!(code(&expected.2), "not_found");
    let scope =
        |outer, path| web::scope(outer).service(pqauth_actix::scope(path, world.service.clone()));
    for segment in SEGMENTS {
        for (outer, path, prefix) in [
            ("/{tenant}", "", format!("/{segment}")),
            ("/{area}/{tenant}", "", format!("/one/{segment}")),
            ("/{area}", "/{tenant}", format!("/one/{segment}")),
            ("/api", "/{tenant}", format!("/api/{segment}")),
            ("/auth/{tenant}", "/auth", format!("/auth/{segment}/auth")),
        ] {
            let path_of_request = format!("{prefix}/v1/devices");
            let found = send!(mounted!(scope(outer, path)), request(&path_of_request));
            assert_eq!(found, expected, "{outer} {path} {path_of_request}");
        }
    }
}

#[test]
fn adp_1_adp_4_a_dot_segment_or_an_empty_segment_in_the_mount_point_does_not_reach_a_route() {
    let world = World::new(ClientAddressSource::Socket);
    let expected = route(&world, "/no-such-route");
    assert_eq!(code(&expected.2), "not_found");
    let auth = |path| pqauth_actix::scope(path, world.service.clone());
    let nested = |outer, path| web::scope(outer).service(auth(path));
    let mut reached = Vec::new();
    for segment in [".", ".."] {
        for (scope, prefix) in [
            (auth("/{tenant}/auth"), format!("/{segment}/auth")),
            (auth("/{tenant}"), format!("/{segment}")),
            (nested("/{tenant}", "/auth"), format!("/{segment}/auth")),
            (nested("/{tenant}", ""), format!("/{segment}")),
            (
                nested("/api", "/{tenant}/auth"),
                format!("/api/{segment}/auth"),
            ),
            (auth("/{path:.+}/auth"), format!("/a/{segment}/b/auth")),
            (auth("/{path:.+}/auth"), "/a//b/auth".to_owned()),
            (auth("/auth/"), "/auth/".to_owned()),
        ] {
            let path = format!("{prefix}/v1/devices");
            let reply = send!(mounted!(scope), request(&path));
            if reply != expected {
                reached.push((path, reply.0, String::from_utf8(reply.2).unwrap()));
            }
        }
    }
    assert!(reached.is_empty(), "{reached:#?}");
}

/// The guard finds the escape, or the service of the adapter refuses the path. No auth route answers.
#[test]
fn adp_1_adp_4_an_escaped_dot_segment_in_the_mount_point_does_not_reach_a_route() {
    let world = World::new(ClientAddressSource::Socket);
    let expected = route(&world, "/no-such-route");
    let auth = |path| pqauth_actix::scope(path, world.service.clone());
    let nested = |outer, path| web::scope(outer).service(auth(path));
    for segment in ["%2e", "%2E", "%2e%2e", "%2E%2E", ".%2e", "%2E."] {
        for scope in [auth("/{tenant}/auth"), nested("/{tenant}", "/auth")] {
            let path = format!("/{segment}/auth/v1/devices");
            let (status, _, body) = send!(mounted!(scope), request(&path));
            assert_eq!((status, Vec::new(), body), application(), "{path}");
        }
        let path = format!("/{segment}/v1/devices");
        let found = send!(mounted!(nested("/{tenant}", "")), request(&path));
        assert_eq!(found, expected, "{path}");
    }
}

#[test]
fn adp_1_adp_4_a_mount_point_with_no_escape_reaches_its_route_in_each_layout() {
    let world = World::new(ClientAddressSource::Socket);
    let expected = route(&world, "/v1/devices");
    assert_eq!(code(&expected.2), "unauthenticated");
    let auth = |path| pqauth_actix::scope(path, world.service.clone());
    let nested = |outer, path| web::scope(outer).service(auth(path));
    for (scope, prefix) in [
        (auth(""), ""),
        (auth("/auth"), "/auth"),
        (auth("/api/auth"), "/api/auth"),
        (auth("/{tenant}/auth"), "/one/auth"),
        // A plus sign with no escape is a literal character.
        (auth("/{tenant}/auth"), "/a+b/auth"),
        (nested("/api", "/auth"), "/api/auth"),
        (nested("/api", ""), "/api"),
        (nested("/auth", "/auth"), "/auth/auth"),
        (nested("/{tenant}", "/auth"), "/one/auth"),
        (nested("/{tenant}", ""), "/one"),
        (nested("/{area}", "/{tenant}"), "/one/two"),
    ] {
        // An escape in the query has no effect.
        let path = format!("{prefix}/v1/devices?next=%2Fa%61");
        assert_eq!(send!(mounted!(scope), request(&path)), expected, "{path}");
    }
}

/// The guard of the scope does not know the path of an outer scope. If the path of the outer scope
/// contains the path of the scope, the adapter answers in place of the application.
#[test]
fn adp_4_an_escape_in_a_prefix_that_the_guard_cannot_find_does_not_reach_a_route() {
    let world = World::new(ClientAddressSource::Socket);
    let expected = route(&world, "/no-such-route");
    assert_eq!(code(&expected.2), "not_found");
    let scope = |path| pqauth_actix::scope(path, world.service.clone());
    let twice = web::scope("/auth").service(scope("/auth"));
    let found = send!(mounted!(twice), request("/auth/%61uth/v1/devices"));
    assert_eq!(found, expected);
    let empty = web::scope("/api").service(scope(""));
    let found = send!(mounted!(empty), request("/%61pi/v1/devices"));
    assert_eq!(found, expected);
}

/// The path of the scope is in the path of the outer scope, but not before the escape.
#[test]
fn adp_1_adp_4_an_escape_before_each_match_of_the_scope_gives_the_request_to_the_application() {
    let world = World::new(ClientAddressSource::Socket);
    let auth = |path| pqauth_actix::scope(path, world.service.clone());
    for (scope, prefix) in [
        (web::scope("/auth").service(auth("/auth")), "/%61uth/auth"),
        (web::scope("/auth").service(auth("/auth")), "/%61uth/%61uth"),
        (web::scope("/api").service(auth("/{tenant}")), "/%61pi/one"),
        // The full path in one scope is the correction for the layouts that give 404.
        (auth("/auth/auth"), "/auth/%61uth"),
        (auth("/api"), "/%61pi"),
        (auth("/api/{tenant}"), "/api/%61"),
    ] {
        let path = format!("{prefix}/v1/devices");
        let (status, _, body) = send!(mounted!(scope), request(&path));
        assert_eq!((status, Vec::new(), body), application(), "{path}");
    }
}

fn post_routes(world: &World) -> impl FnOnce(&mut web::ServiceConfig) + use<> {
    async fn session(session: pqauth_actix::Session) -> String {
        session.0.user.id.to_string()
    }
    async fn optional(session: pqauth_actix::OptionalSession) -> String {
        session
            .0
            .map_or_else(String::new, |s| s.user.id.to_string())
    }
    async fn fresh(_: pqauth_actix::Fresh) -> &'static str {
        "fresh"
    }
    let service = world.service.clone();
    move |config| {
        config
            .app_data(web::Data::new(service))
            .route("/session", web::post().to(session))
            .route("/optional", web::post().to(optional))
            .route("/fresh", web::post().to(fresh));
    }
}

#[test]
fn adp_1_the_middleware_removes_a_session_that_an_outer_middleware_stored() {
    let world = World::new(ClientAddressSource::Socket);
    let session = world.session();
    // The outer middleware of the application stores a session before the session middleware.
    let app = || {
        let session = session.clone();
        App::new()
            .wrap(pqauth_actix::middleware(world.service.clone()))
            .wrap_fn(move |request, service| {
                request.extensions_mut().insert(session.clone());
                service.call(request)
            })
            .configure(post_routes(&world))
    };
    let (status, _, body) = send!(app(), cross_site_post("/session"));
    assert_eq!(
        (status, code(&body)),
        (403, "origin_not_allowed".to_owned())
    );
    let (status, _, body) = send!(app(), cross_site_post("/fresh"));
    assert_eq!(
        (status, code(&body)),
        (403, "origin_not_allowed".to_owned())
    );
    let (status, _, body) = send!(app(), cross_site_post("/optional"));
    assert_eq!((status, body), (200, Vec::new()));
}

#[test]
fn adp_1_the_middleware_removes_an_origin_refusal_that_an_outer_middleware_stored() {
    let world = World::new(ClientAddressSource::Socket);
    world.session();
    // The outer session middleware refuses the cross-site request. Then the
    // application removes the credential and the headers of the cross-site check.
    let app = App::new()
        .wrap(pqauth_actix::middleware(world.service.clone()))
        .wrap_fn(|mut request, service| {
            for name in ["cookie", "origin", "sec-fetch-site"] {
                request.headers_mut().remove(name);
            }
            service.call(request)
        })
        .wrap(pqauth_actix::middleware(world.service.clone()))
        .configure(post_routes(&world));
    let (status, _, body) = send!(app, cross_site_post("/session"));
    assert_eq!((status, code(&body)), (401, "unauthenticated".to_owned()));
}

#[test]
fn adp_1_a_request_that_the_middleware_cannot_convert_gets_a_problem_and_does_not_reach_the_route()
{
    async fn not_called() -> actix_web::HttpResponse {
        panic!("the middleware called the route")
    }
    let world = World::new(ClientAddressSource::Socket);
    let app = App::new()
        .wrap(pqauth_actix::middleware(world.service.clone()))
        .route("/api/me", web::get().to(not_called));
    // The `http` types permit at most 32768 header names. actix-web has no such limit.
    let mut request = request("/api/me");
    for index in 0..40_000 {
        request = request.append_header((format!("x-many-{index}"), "1"));
    }
    let (status, headers, body) = send!(app, request);
    assert_eq!((status, code(&body)), (400, "malformed_request".to_owned()));
    assert!(headers.contains(&(
        "content-type".to_owned(),
        "application/problem+json".to_owned()
    )));
}

#[test]
fn adp_1_api_2_a_problem_of_the_middleware_for_two_request_id_fields_has_a_new_identifier() {
    // The entropy of each world is equal. Thus the new identifiers are also equal.
    let identifier = |values: &[&str]| {
        let world = World::new(ClientAddressSource::Socket);
        let app = App::new().wrap(pqauth_actix::middleware(world.service.clone()));
        let mut request = TestRequest::get().uri("/api/me").peer_addr(peer(CLIENT));
        for value in values {
            request = request.append_header(("x-request-id", *value));
        }
        // The `http` types cannot hold these header names. Thus the middleware gives the reply.
        for index in 0..40_000 {
            request = request.append_header((format!("x-many-{index}"), "1"));
        }
        let (status, headers, body) = send!(app, request);
        assert_eq!((status, code(&body)), (400, "malformed_request".to_owned()));
        let mut ids = headers
            .into_iter()
            .filter(|(name, _)| name == "x-request-id");
        ids.next().unwrap().1
    };
    let new = identifier(&[]);
    assert!(new.starts_with("req_"), "{new}");
    assert_eq!(identifier(&["abc-1"]), "abc-1");
    assert_eq!(identifier(&["abc-1", "abc-2"]), new);
    assert_eq!(identifier(&["abc-1", "abc-1"]), new);
}

/// A request that is ready, for the macro [`send!`].
struct Built<R>(R);

impl<R> Built<R> {
    #[expect(
        clippy::wrong_self_convention,
        reason = "the name of `TestRequest::to_request`, which the macro `send!` calls"
    )]
    fn to_request(self) -> R {
        self.0
    }
}

/// Gives an HTTP/1 payload with one chunk for each item of `chunks`.
fn chunked(chunks: &[web::Bytes]) -> actix_web::dev::Payload {
    let empty: actix_web::dev::Payload = web::Bytes::new().into();
    let actix_web::dev::Payload::H1 { mut payload } = empty else {
        panic!("an HTTP/1 payload is necessary")
    };
    // The payload reads the last chunk that it got back first.
    for chunk in chunks.iter().rev() {
        payload.unread_data(chunk.clone());
    }
    payload.into()
}

#[test]
fn adp_4_the_scope_stops_at_a_payload_of_many_chunks_that_is_larger_than_the_body_limit() {
    let world = World::new(ClientAddressSource::Socket);
    let limit = world.service.body_limit();
    let post = |chunks: &[web::Bytes]| {
        let request = request("/auth/v1/reauthenticate")
            .method(actix_web::http::Method::POST)
            .insert_header(("content-type", "application/json"))
            .to_request();
        Built(request.replace_payload(chunked(chunks)).0)
    };
    let scope = || App::new().service(pqauth_actix::scope("/auth", world.service.clone()));
    // Each chunk is smaller than the limit. All the chunks together are larger.
    let quarter = web::Bytes::from(vec![b' '; limit / 4 + 1]);
    let (status, headers, body) = send!(
        scope(),
        post(&[quarter.clone(), quarter.clone(), quarter.clone(), quarter])
    );
    assert_eq!(status, 413);
    assert_eq!(code(&body), "malformed_request");
    assert!(headers.contains(&(
        "content-type".to_owned(),
        "application/problem+json".to_owned()
    )));
    let half = web::Bytes::from(vec![b' '; limit / 2]);
    let rest = web::Bytes::from(vec![b' '; limit - limit / 2]);
    let (status, _, _) = send!(scope(), post(&[half, rest]));
    assert_ne!(status, 413);
}

#[test]
fn adp_8_a_header_with_more_than_one_value_reaches_the_service_with_all_values_in_sequence() {
    let proxies = TrustedProxies::new(["10.0.0.0/8"]).unwrap();
    let world = World::new(ClientAddressSource::Proxies(proxies));
    let forwarded = |values: [&str; 2]| {
        let mut request = request("/address").peer_addr(peer("10.0.0.1"));
        for value in values {
            request = request.append_header(("x-forwarded-for", value));
        }
        address_of(&world, request)
    };
    // The service reads the chain from the right and skips the trusted hops.
    // A lost first value gives 10.0.0.2.
    assert_eq!(forwarded(["203.0.113.9", "10.0.0.2"]), "203.0.113.9");
    // A lost second value, or values in the opposite sequence, give 198.51.100.1.
    assert_eq!(forwarded(["198.51.100.1", "203.0.113.9"]), "203.0.113.9");
}

#[test]
fn adp_4_with_no_auth_service_in_the_app_data_each_extractor_fails_closed() {
    async fn session(_: pqauth_actix::Session) -> &'static str {
        "session"
    }
    async fn fresh(_: pqauth_actix::Fresh) -> &'static str {
        "fresh"
    }
    async fn address(_: pqauth_actix::ClientAddress) -> &'static str {
        "address"
    }
    let world = World::new(ClientAddressSource::Socket);
    let stored = world.session();
    // The application has no `web::Data<AuthService>`.
    let routes = |config: &mut web::ServiceConfig| {
        config
            .route("/session", web::get().to(session))
            .route("/fresh", web::get().to(fresh))
            .route("/address", web::get().to(address));
    };
    let (status, _, body) = send!(App::new().configure(routes), request("/session"));
    assert_eq!((status, body), (500, Vec::new()));
    let (status, _, body) = send!(storing!(stored).configure(routes), request("/fresh"));
    assert_eq!((status, body), (500, Vec::new()));
    let (status, _, body) = send!(App::new().configure(routes), request("/address"));
    assert_eq!((status, body), (500, Vec::new()));
}

#[test]
fn adp_1_the_middleware_gives_the_error_of_the_inner_service_after_the_session_check() {
    let world = World::new(ClientAddressSource::Socket);
    let app = App::new()
        .wrap_fn(|_, _| {
            core::future::ready(Err::<actix_web::dev::ServiceResponse, _>(
                actix_web::error::ErrorServiceUnavailable("inner"),
            ))
        })
        .wrap(pqauth_actix::middleware(world.service.clone()));
    let app = now_or_never(test::init_service(app)).unwrap();
    // The cookie gives no session: the session check clears it in a response of the route.
    let result = now_or_never(test::try_call_service(
        &app,
        with_cookie("/optional").to_request(),
    ))
    .unwrap();
    let Err(error) = result else {
        panic!("the middleware changed the error of the inner service")
    };
    assert_eq!(error.as_response_error().status_code().as_u16(), 503);
}

/// Gives the status, the headers (sorted) and the body of an `Err` that reaches the top level of actix-web.
///
/// The HTTP/1 dispatcher of actix-web makes the response with the same conversion.
fn top_level(error: actix_web::Error) -> Reply {
    let response: actix_web::HttpResponse =
        actix_web::dev::Response::<actix_web::body::BoxBody>::from(error).into();
    let mut headers: Vec<(String, String)> = response
        .headers()
        .iter()
        .map(|(name, value)| (name.to_string(), value.to_str().unwrap().to_owned()))
        .collect();
    headers.sort();
    let status = response.status().as_u16();
    let body = now_or_never(actix_web::body::to_bytes(response.into_body()))
        .unwrap()
        .unwrap();
    (status, headers, body.to_vec())
}

/// Sends `request` through the session middleware to an inner service that gives `Err(error())`.
fn inner_error(
    world: &World,
    request: TestRequest,
    error: impl Fn() -> actix_web::Error + Clone + 'static,
) -> Reply {
    let app = App::new()
        .wrap_fn(move |_, _| {
            core::future::ready(Err::<actix_web::dev::ServiceResponse, _>(error()))
        })
        .wrap(pqauth_actix::middleware(world.service.clone()));
    let app = now_or_never(test::init_service(app)).unwrap();
    let result = now_or_never(test::try_call_service(&app, request.to_request())).unwrap();
    match result {
        Ok(_) => panic!("the inner service gives an error"),
        Err(error) => top_level(error),
    }
}

/// Removes the `Set-Cookie` headers of `reply`.
fn without_set_cookies(mut reply: Reply) -> Reply {
    reply.1.retain(|(name, _)| name != "set-cookie");
    reply
}

/// The error of the inner service in the tests of [`inner_error`].
fn unavailable() -> actix_web::Error {
    actix_web::error::ErrorServiceUnavailable("inner")
}

#[test]
fn ses_1_the_middleware_clears_a_stale_session_cookie_also_when_the_inner_service_gives_an_error() {
    let world = World::new(ClientAddressSource::Socket);
    // The cookie gives no session.
    let reply = inner_error(&world, with_cookie("/optional"), unavailable);
    assert_eq!((reply.0, reply.2.as_slice()), (503, b"inner".as_slice()));
    let cookies = set_cookies(&reply);
    assert_eq!(cookies.len(), 1, "{reply:?}");
    assert!(cookies[0].starts_with("__Host-pqauth.session=;"));
    assert!(cookies[0].contains("Max-Age=0"));
    assert_eq!(without_set_cookies(reply), top_level(unavailable()));
}

#[test]
fn ses_2_the_middleware_sets_the_cookie_of_an_extended_session_also_when_the_inner_service_gives_an_error()
 {
    // The touch interval is 5 minutes: after 6 minutes, a request extends the session.
    let extended = || {
        let world = World::new(ClientAddressSource::Socket);
        world.session_with(true);
        world.advance(Duration::from_mins(6));
        world
    };
    let normal = send!(with_middleware(&extended()), with_cookie("/optional"));
    let expected = set_cookies(&normal);
    assert_eq!((normal.0, expected.len()), (200, 1));
    assert!(expected[0].starts_with(&format!("__Host-pqauth.session={TOKEN};")));
    let reply = inner_error(&extended(), with_cookie("/optional"), unavailable);
    assert_eq!((reply.0, reply.2.as_slice()), (503, b"inner".as_slice()));
    assert_eq!(set_cookies(&reply), expected);
    assert_eq!(without_set_cookies(reply), top_level(unavailable()));
}

#[test]
fn ses_2_the_middleware_does_not_change_the_session_cookie_that_an_error_of_the_inner_service_sets()
{
    let error = || {
        let response = actix_web::HttpResponse::ServiceUnavailable()
            .append_header((
                "set-cookie",
                "__Host-pqauth.session=pqs_new; Path=/; Secure",
            ))
            .body("inner");
        actix_web::error::InternalError::from_response("inner", response).into()
    };
    let world = World::new(ClientAddressSource::Socket);
    let reply = inner_error(&world, with_cookie("/optional"), error);
    assert_eq!((reply.0, reply.2.as_slice()), (503, b"inner".as_slice()));
    assert_eq!(
        set_cookies(&reply),
        vec!["__Host-pqauth.session=pqs_new; Path=/; Secure"]
    );
}

#[test]
fn adp_1_with_no_cookie_of_the_layer_an_error_of_the_inner_service_gives_the_response_of_actix() {
    let world = World::new(ClientAddressSource::Socket);
    // The request has no session cookie: the layer gives no `Set-Cookie`.
    let reply = inner_error(&world, request("/optional"), unavailable);
    assert_eq!((reply.0, reply.2.as_slice()), (503, b"inner".as_slice()));
    assert_eq!(set_cookies(&reply), Vec::<&str>::new());
    assert_eq!(reply, top_level(unavailable()));
}

/// A feature that knows the key [`KEY`]. It counts the calls (AKY-1).
#[derive(Clone, Default)]
struct Keys(Arc<AtomicUsize>);

const KEY: &str = "pqk_known";

impl CredentialResolver for Keys {
    fn resolve<'a>(
        &'a self,
        _cx: &'a Cx<'a>,
        credential: &'a str,
    ) -> BoxFuture<'a, Result<Option<Bearer>, AuthError>> {
        self.0.fetch_add(1, Ordering::Relaxed);
        let bearer = (credential == KEY).then(|| Bearer::ApiKey {
            key_id: ApiKeyId::new(World::start(), [9; 10]).unwrap(),
            owner: KeyOwner::from(fixtures::user_id(1)),
            scopes: Vec::new(),
        });
        Box::pin(async { Ok(bearer) })
    }
}

impl Feature for Keys {
    fn id(&self) -> FeatureId {
        FeatureId::ApiKeys
    }

    fn routes(&self) -> &'static [Route] {
        &[]
    }

    fn contracts(&self, reg: &mut Contracts) {
        reg.credential_resolver(Arc::new(self.clone()));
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

/// A world with the feature of the keys.
fn world_with_keys() -> (World, Keys) {
    let keys = Keys::default();
    let ports = TestPorts::new();
    let builder = pqauth_testkit::builder(&ports).unwrap();
    let auth = builder.feature(keys.clone()).build().unwrap();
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

#[test]
fn aky_1_adp_4_a_key_gives_its_bearer_and_the_session_extractors_refuse_it() {
    async fn bearer(bearer: web::ReqData<Bearer>) -> String {
        let Bearer::ApiKey { owner, .. } = bearer.into_inner() else {
            return String::new();
        };
        owner.id.to_string()
    }
    let (world, keys) = world_with_keys();
    world.session();
    // The request also has the session cookie.
    let with_key = |path: &str| {
        request(path)
            .insert_header(("cookie", format!("__Host-pqauth.session={TOKEN}")))
            .insert_header(("authorization", format!("Bearer {KEY}")))
    };
    let app = || {
        App::new()
            .wrap(pqauth_actix::middleware(world.service.clone()))
            .configure(app(&world))
            .route("/bearer", web::get().to(bearer))
            .service(pqauth_actix::scope("/auth", world.service.clone()))
    };
    for path in ["/session", "/fresh"] {
        let (status, _, body) = send!(app(), with_key(path));
        assert_eq!(status, 403, "{path}");
        assert_eq!(code(&body), "permission_denied");
    }
    let (_, _, body) = send!(app(), with_key("/optional"));
    assert_eq!(body, b"");
    let (_, _, body) = send!(app(), with_key("/bearer"));
    assert_eq!(body, fixtures::user_id(1).to_string().into_bytes());
    assert_eq!(keys.0.load(Ordering::Relaxed), 4);
    // An auth route under the middleware resolves the key one time.
    let (status, _, body) = send!(app(), with_key("/auth/v1/devices"));
    assert_eq!(status, 403);
    assert_eq!(code(&body), "permission_denied");
    assert_eq!(keys.0.load(Ordering::Relaxed), 5);
}

#[test]
fn cry_5_adp_4_the_client_gets_the_session_cookie_and_the_debug_form_does_not_show_it() {
    let world = World::new(ClientAddressSource::Socket);
    world.session_with(true);
    // The touch interval is 5 minutes: after 6 minutes, a request extends the session.
    world.advance(Duration::from_mins(6));
    let app = now_or_never(test::init_service(with_middleware(&world))).unwrap();
    let request = with_cookie("/session").to_request();
    let response = now_or_never(test::call_service(&app, request)).unwrap();
    let cookie = response.headers().get("set-cookie").unwrap();
    let expected = format!("__Host-pqauth.session={TOKEN};");
    assert!(cookie.to_str().unwrap().starts_with(&expected));
    let text = format!("{:?}", response.headers());
    assert!(text.contains("set-cookie"), "{text}");
    assert!(!text.contains(TOKEN), "{text}");
}

/// A feature with the metadata route at the root of the host (OAP-13).
struct Metadata;

const METADATA: &str = "/.well-known/oauth-authorization-server/auth";

impl Operation for Metadata {
    const ID: OperationId = OperationId::new("test.metadata");
    type Input = ();
    type Output = ();
}

impl Feature for Metadata {
    fn id(&self) -> FeatureId {
        FeatureId::OAuthProvider
    }

    fn routes(&self) -> &'static [Route] {
        static ROUTES: [Route; 1] = [Route {
            method: pqauth_core::route::Method::Get,
            path: "/.well-known/oauth-authorization-server/{*issuer}",
            operation: Metadata::ID,
            input: InputSource::Path,
            requires: Requirement::Anonymous,
            rate_class: RateClass::Default,
            browser_only: false,
            describe: || OperationDoc::of::<Metadata>("A test route.", &[]),
        }];
        &ROUTES
    }

    fn contracts(&self, _reg: &mut Contracts) {}

    fn call<'a>(
        &'a self,
        _cx: &'a Cx<'a>,
        _op: OperationId,
        input: RawInput<'a>,
    ) -> BoxFuture<'a, Result<RawReply, AuthError>> {
        let body = input.body.to_vec();
        Box::pin(async {
            Ok(RawReply {
                body,
                effects: Effects::default(),
            })
        })
    }
}

/// The service of [`Metadata`], with no mount point.
fn metadata_service() -> AuthService {
    let builder = pqauth_testkit::builder(&TestPorts::new()).unwrap();
    let auth = builder.feature(Metadata).build().unwrap();
    AuthService::builder(auth)
        .client_address(ClientAddressSource::Socket)
        .build()
        .unwrap()
}

#[test]
fn oap_13_adp_4_the_application_sends_the_metadata_path_at_the_root_to_the_service() {
    let service = metadata_service();
    let app = || {
        let root = guard::fn_guard(|cx| cx.head().uri.path() == METADATA);
        App::new()
            .service(pqauth_actix::scope("", service.clone()).guard(root))
            .service(pqauth_actix::scope("/auth", service.clone()))
            .route("/api/me", web::get().to(|| async { "me" }))
    };
    let (status, _, body) = send!(app(), request(METADATA));
    assert_eq!(status, 200);
    assert_eq!(body, b"{\"issuer\":\"auth\"}");
    // The scope does not take a different path.
    let (status, _, body) = send!(app(), request("/api/me"));
    assert_eq!((status, body), (200, b"me".to_vec()));
    let (status, _, body) = send!(app(), request("/auth/v1/devices"));
    assert_eq!((status, code(&body).as_str()), (401, "unauthenticated"));
}

/// A feature with a route that has the OAuth error form (OAP-12).
struct Token;

impl Operation for Token {
    const ID: OperationId = OperationId::new("test.token");
    type Input = ();
    type Output = ();
}

impl Feature for Token {
    fn id(&self) -> FeatureId {
        FeatureId::OAuthProvider
    }

    fn routes(&self) -> &'static [Route] {
        static ROUTES: [Route; 1] = [Route {
            method: pqauth_core::route::Method::Post,
            path: "/token",
            operation: Token::ID,
            input: InputSource::Form,
            requires: Requirement::Anonymous,
            rate_class: RateClass::Token,
            browser_only: false,
            describe: || OperationDoc::of::<Token>("A test route.", &[]).oauth_errors(),
        }];
        &ROUTES
    }

    fn contracts(&self, _reg: &mut Contracts) {}

    fn accepts_each_site(&self, _op: OperationId) -> bool {
        true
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

/// The service of [`Token`], with no mount point.
fn token_service() -> AuthService {
    let builder = pqauth_testkit::builder(&TestPorts::new()).unwrap();
    let auth = builder.feature(Token).build().unwrap();
    AuthService::builder(auth)
        .client_address(ClientAddressSource::Socket)
        .build()
        .unwrap()
}

#[test]
fn adp_1_adp_4_oap_12_a_refused_path_that_ends_in_an_oauth_route_gives_the_404_problem() {
    let service = token_service();
    let auth = |path| pqauth_actix::scope(path, service.clone());
    let post = |path: &str| request(path).method(actix_web::http::Method::POST);
    // The route has the OAuth error form: the request has no media type.
    let (status, _, body) = send!(mounted!(auth("/auth")), post("/auth/token"));
    let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!((status, &body["error"]), (415, &"invalid_request".into()));
    let mut incorrect = Vec::new();
    for (scope, path) in [
        (auth("/{path:.+}/auth"), "/a//b/auth/token"),
        (auth("/{path:.+}/auth"), "/a/../b/auth/token"),
        (auth("/{tenant}/auth"), "/../auth/token"),
        (web::scope("/{tenant}").service(auth("")), "/%61/token"),
        (auth("/auth"), "/auth//token"),
        (auth("/auth"), "/auth/../token"),
        (auth("/auth"), "/auth/%2e/token"),
    ] {
        let (status, headers, body) = send!(mounted!(scope), post(path));
        let form = ("content-type".into(), "application/problem+json".into());
        let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
        if (status, &body["code"]) != (404, &"not_found".into()) || !headers.contains(&form) {
            incorrect.push((path, status, body));
        }
    }
    assert!(incorrect.is_empty(), "{incorrect:#?}");
}

#[test]
fn adp_4_oap_12_an_application_route_with_the_end_of_an_oauth_route_gives_the_problem() {
    async fn session(_: pqauth_actix::Session) -> &'static str {
        ""
    }
    let service = token_service();
    let app = || {
        App::new()
            .app_data(web::Data::new(service.clone()))
            .service(pqauth_actix::scope("/auth", service.clone()))
            .route("/api/token", web::post().to(session))
            .service(web::scope("/nested").route("/token", web::post().to(session)))
            .route("/token", web::post().to(session))
    };
    for path in ["/api/token", "/nested/token", "/token"] {
        let post = request(path).method(actix_web::http::Method::POST);
        let (status, headers, body) = send!(app(), post);
        let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            (status, &body["code"]),
            (401, &"unauthenticated".into()),
            "{path}: {body}"
        );
        let form = ("content-type".into(), "application/problem+json".into());
        assert!(headers.contains(&form), "{path}: {headers:?}");
    }
}
