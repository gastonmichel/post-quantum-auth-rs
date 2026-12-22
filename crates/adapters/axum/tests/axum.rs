//! The axum adapter: the service helper, the extractors and their rejections (ADP-3, ADP-8).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use core::net::{IpAddr, SocketAddr};
use core::time::Duration;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::extract::ConnectInfo;
use axum::http::{Method, Request, Response, StatusCode};
use axum::routing::{get, post};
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
use tower_service::Service as _;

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

fn send(router: &Router, request: Request<Body>) -> Response<Body> {
    let mut router = router.clone();
    now_or_never(router.call(request)).unwrap().unwrap()
}

fn request(path: &str) -> Request<Body> {
    let mut request = Request::builder()
        .uri(path)
        .header("x-request-id", "req_axum")
        .body(Body::empty())
        .unwrap();
    request
        .extensions_mut()
        .insert(PeerAddress(CLIENT.parse().unwrap()));
    request
}

fn bytes(response: Response<Body>) -> (StatusCode, Vec<(String, String)>, Vec<u8>) {
    let (parts, body) = response.into_parts();
    // axum adds `content-length` to the response of a handler. It is not a part of the document.
    let mut headers: Vec<(String, String)> = parts
        .headers
        .iter()
        .filter(|(name, _)| *name != "content-length")
        .map(|(name, value)| (name.to_string(), value.to_str().unwrap().to_owned()))
        .collect();
    headers.sort();
    let body = now_or_never(to_bytes(body, usize::MAX)).unwrap().unwrap();
    (parts.status, headers, body.to_vec())
}

/// Gives the response of the route `path` of the service, with no adapter.
fn route(world: &World, path: &str) -> (StatusCode, Vec<(String, String)>, Vec<u8>) {
    let response = now_or_never(world.service.handle(request(path))).unwrap();
    let (parts, body) = response.into_parts();
    bytes(Response::from_parts(
        parts,
        Body::from(body.bytes().to_vec()),
    ))
}

fn code(body: &[u8]) -> String {
    let json: serde_json::Value = serde_json::from_slice(body).unwrap();
    json["code"].as_str().unwrap().to_owned()
}

#[test]
fn adp_3_the_service_helper_mounts_the_routes_under_the_nest_path() {
    let world = World::new(ClientAddressSource::Socket);
    let router = Router::new().nest_service("/auth", pqauth_axum::service(world.service.clone()));
    let mounted = bytes(send(&router, request("/auth/v1/devices")));
    assert_eq!(mounted.0, StatusCode::UNAUTHORIZED);
    assert_eq!(code(&mounted.2), "unauthenticated");
    assert_eq!(mounted, route(&world, "/v1/devices"));
}

#[test]
fn adp_1_adp_3_an_empty_segment_after_the_nest_path_is_not_a_route() {
    let world = World::new(ClientAddressSource::Socket);
    let expected = route(&world, "/no-such-route");
    assert_eq!(code(&expected.2), "not_found");
    let service = || pqauth_axum::service(world.service.clone());
    let one = Router::new().nest_service("/auth", service());
    let slash = Router::new().nest_service("/auth/", service());
    let captured = Router::new().nest_service("/{tenant}/auth", service());
    let nested = Router::new().nest("/api", one.clone());
    let nested_service = Router::new().nest_service("/api", one.clone());
    for (router, path) in [
        // Immediately after the mount point.
        (&one, "/auth//v1/devices"),
        (&one, "/auth///v1/devices"),
        (&one, "/auth//v1/devices?a=1"),
        (&one, "https://app.example/auth//v1/devices"),
        (&slash, "/auth//v1/devices"),
        (&captured, "/one/auth//v1/devices"),
        (&nested, "/api/auth//v1/devices"),
        (&nested_service, "/api/auth//v1/devices"),
        (&nested_service, "/api//auth/v1/devices"),
        // Later in the path.
        (&one, "/auth/v1//devices"),
        // At the end of the path.
        (&one, "/auth/v1/devices//"),
        (&one, "/auth//"),
    ] {
        assert_eq!(bytes(send(router, request(path))), expected, "{path}");
    }
}

#[test]
fn adp_1_adp_3_a_path_with_no_empty_segment_reaches_its_route() {
    let world = World::new(ClientAddressSource::Socket);
    let expected = route(&world, "/v1/devices");
    assert_eq!(code(&expected.2), "unauthenticated");
    let service = || pqauth_axum::service(world.service.clone());
    let one = Router::new().nest_service("/auth", service());
    let slash = Router::new().nest_service("/auth/", service());
    let captured = Router::new().nest_service("/{tenant}/auth", service());
    let nested = Router::new().nest("/api", one.clone());
    let nested_service = Router::new().nest_service("/api", one.clone());
    for (router, path) in [
        (&one, "/auth/v1/devices"),
        // The rule is for the path only.
        (&one, "/auth/v1/devices?next=//v1/devices"),
        (&one, "https://app.example/auth/v1/devices"),
        (&slash, "/auth/v1/devices"),
        (&captured, "/one/auth/v1/devices"),
        (&nested, "/api/auth/v1/devices"),
        (&nested_service, "/api/auth/v1/devices"),
    ] {
        assert_eq!(bytes(send(router, request(path))), expected, "{path}");
    }
}

/// Gives each layout of a mount point with the path parameter `{tenant}`, and the end of its path.
fn captured_layouts(world: &World) -> [(&'static str, Router); 4] {
    let service = || pqauth_axum::service(world.service.clone());
    let one = || Router::new().nest_service("/auth", service());
    [
        (
            "/auth",
            Router::new().nest_service("/{tenant}/auth", service()),
        ),
        ("/auth", Router::new().nest("/{tenant}", one())),
        ("/auth", Router::new().nest_service("/{tenant}", one())),
        (
            "/api/auth",
            Router::new().nest("/{tenant}", Router::new().nest("/api", one())),
        ),
    ]
}

#[test]
fn adp_1_adp_3_an_escape_or_a_dot_segment_in_a_parameter_of_the_mount_point_is_not_a_route() {
    let world = World::new(ClientAddressSource::Socket);
    let expected = route(&world, "/no-such-route");
    assert_eq!(code(&expected.2), "not_found");
    let mut reached = Vec::new();
    for (layout, (end, router)) in captured_layouts(&world).iter().enumerate() {
        for tenant in [
            "a%2Fb", "a%2fb", "a%25b", "a%2Bb", "a%61b", "a%2eb", "%61", ".", "..", "%2e", "%2E",
            "%2e%2e", "%2E%2E", ".%2e", "%2E.",
        ] {
            let path = format!("/{tenant}{end}/v1/devices");
            let reply = bytes(send(router, request(&path)));
            if reply != expected {
                reached.push((layout, path, reply.0.as_u16(), code(&reply.2)));
            }
        }
    }
    assert!(reached.is_empty(), "{reached:#?}");
}

#[test]
fn adp_1_adp_3_a_parameter_of_the_mount_point_with_no_escape_reaches_its_route() {
    let world = World::new(ClientAddressSource::Socket);
    let expected = route(&world, "/v1/devices");
    assert_eq!(code(&expected.2), "unauthenticated");
    for (end, router) in &captured_layouts(&world) {
        // A dot in a longer segment is not a dot segment. The rule is for the path only.
        for (tenant, query) in [
            ("acme", ""),
            ("a.b", ""),
            ("...", ""),
            ("acme", "?a=%2F/../"),
        ] {
            let path = format!("/{tenant}{end}/v1/devices{query}");
            assert_eq!(bytes(send(router, request(&path))), expected, "{path}");
        }
    }
}

#[test]
fn adp_1_adp_3_a_refused_path_that_is_also_a_route_pattern_reaches_no_route() {
    let world = World::new(ClientAddressSource::Socket);
    let expected = route(&world, "/no-such-route");
    // The raw path has the pattern `/v1/challenges/{id}/verify`.
    let raw = "/v1/challenges/a%2Fb/verify";
    assert_ne!(route(&world, raw), expected);
    let service = pqauth_axum::service(world.service.clone());
    let router = Router::new().nest_service("/{one}/{two}/{three}", service);
    assert_eq!(bytes(send(&router, request(raw))), expected);
}

/// Gives a mount point with the path parameter `{tenant}` and a middleware that changes the path
/// after the nest. A path that ends in `/alias` becomes `/v1/devices`.
fn changed_path(world: &World) -> [Router; 2] {
    async fn change(mut request: Request<Body>) -> Request<Body> {
        if request.uri().path().ends_with("/alias") {
            *request.uri_mut() = "/v1/devices".parse().unwrap();
        }
        request
    }
    let service = pqauth_axum::service(world.service.clone());
    let changed = Router::new()
        .fallback_service(service)
        .layer(axum::middleware::map_request(change));
    [
        Router::new().nest_service("/{tenant}/auth", changed.clone()),
        Router::new().nest("/{tenant}", Router::new().nest_service("/auth", changed)),
    ]
}

#[test]
fn adp_1_adp_3_a_changed_path_does_not_hide_an_incorrect_mount_point() {
    let world = World::new(ClientAddressSource::Socket);
    let expected = route(&world, "/no-such-route");
    let mut reached = Vec::new();
    for (layout, router) in changed_path(&world).iter().enumerate() {
        for path in [
            "/%61/auth/alias",
            "/a%2Fb/auth/alias",
            "/./auth/alias",
            "/../auth/alias",
            "/%2e%2E/auth/alias",
            "/acme/auth//alias",
            // The adapter cannot know where the mount point ends. Thus it examines the full path.
            "/acme/auth/%61/alias",
            // The middleware does not change this path.
            "/%61/auth/v1/devices",
        ] {
            let reply = bytes(send(router, request(path)));
            if reply != expected {
                reached.push((layout, path, reply.0.as_u16(), code(&reply.2)));
            }
        }
    }
    assert!(reached.is_empty(), "{reached:#?}");
}

#[test]
fn adp_1_adp_3_a_changed_path_with_a_correct_original_path_reaches_its_route() {
    let world = World::new(ClientAddressSource::Socket);
    let expected = route(&world, "/v1/devices");
    assert_eq!(code(&expected.2), "unauthenticated");
    for router in &changed_path(&world) {
        for path in [
            "/acme/auth/alias",
            "/acme/auth/alias?a=%2F/../",
            "/acme/auth/v1/devices",
        ] {
            assert_eq!(bytes(send(router, request(path))), expected, "{path}");
        }
    }
}

fn app(world: &World) -> Router {
    async fn session(session: pqauth_axum::Session) -> String {
        session.0.user.id.to_string()
    }
    async fn optional(session: pqauth_axum::OptionalSession) -> String {
        session
            .0
            .map_or_else(String::new, |s| s.user.id.to_string())
    }
    async fn fresh(_: pqauth_axum::Fresh, session: pqauth_axum::Session) -> String {
        session.0.user.id.to_string()
    }
    async fn address(address: pqauth_axum::ClientAddress) -> String {
        address.0.map_or_else(String::new, |a| a.to_string())
    }
    Router::new()
        .route("/session", get(session))
        .route("/optional", get(optional))
        .route("/fresh", get(fresh))
        .route("/address", get(address))
        .with_state(world.service.clone())
}

#[test]
fn adp_3_a_rejection_of_an_extractor_is_the_problem_document_of_a_route() {
    let world = World::new(ClientAddressSource::Socket);
    let app = app(&world);
    let expected = route(&world, "/v1/devices");
    assert_eq!(code(&expected.2), "unauthenticated");
    assert_eq!(bytes(send(&app, request("/session"))), expected);
    assert_eq!(bytes(send(&app, request("/fresh"))), expected);
}

#[test]
fn adp_3_the_session_extractors_give_the_session_that_the_layer_stored() {
    let world = World::new(ClientAddressSource::Socket);
    let app = app(&world);
    let user = fixtures::user_id(1).to_string();
    let session = world.session();
    let with_session = || {
        let mut request = request("/session");
        request.extensions_mut().insert(session.clone());
        request
    };
    let (status, _, body) = bytes(send(&app, with_session()));
    assert_eq!((status, body), (StatusCode::OK, user.clone().into_bytes()));
    let mut optional = with_session();
    *optional.uri_mut() = "/optional".parse().unwrap();
    let (status, _, body) = bytes(send(&app, optional));
    assert_eq!((status, body), (StatusCode::OK, user.into_bytes()));
    let (status, _, body) = bytes(send(&app, request("/optional")));
    assert_eq!((status, body), (StatusCode::OK, Vec::new()));
}

#[test]
fn adp_3_fresh_rejects_a_session_that_is_not_fresh_with_the_problem_of_a_route() {
    let world = World::new(ClientAddressSource::Socket);
    let app = app(&world);
    let session = world.session();
    let fresh = || {
        let mut request = request("/fresh");
        request.extensions_mut().insert(session.clone());
        request
    };
    let (status, _, _) = bytes(send(&app, fresh()));
    assert_eq!(status, StatusCode::OK);
    world.advance(Duration::from_mins(16));
    let (status, headers, body) = bytes(send(&app, fresh()));
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(code(&body), "reauthentication_required");
    assert!(headers.contains(&(
        "content-type".to_owned(),
        "application/problem+json".to_owned()
    )));
}

#[test]
fn adp_8_the_address_extractor_trusts_a_proxy_header_only_by_configuration() {
    let forwarded = |world: &World, peer: &str| {
        let mut request = request("/address");
        request
            .headers_mut()
            .insert("x-forwarded-for", "203.0.113.9".parse().unwrap());
        request
            .extensions_mut()
            .insert(PeerAddress(peer.parse::<IpAddr>().unwrap()));
        let (_, _, body) = bytes(send(&app(world), request));
        String::from_utf8(body).unwrap()
    };
    let socket = World::new(ClientAddressSource::Socket);
    assert_eq!(forwarded(&socket, "10.0.0.1"), "10.0.0.1");
    let proxies = TrustedProxies::new(["10.0.0.0/8"]).unwrap();
    let behind = World::new(ClientAddressSource::Proxies(proxies));
    assert_eq!(forwarded(&behind, "10.0.0.1"), "203.0.113.9");
    assert_eq!(forwarded(&behind, CLIENT), CLIENT);
    let mut no_peer = request("/address");
    no_peer.extensions_mut().remove::<PeerAddress>();
    let (status, _, body) = bytes(send(&app(&socket), no_peer));
    assert_eq!((status, body), (StatusCode::OK, Vec::new()));
}

/// Gives the application of [`app`] with the session layer, as ADP-3 shows it.
fn app_with_layer(world: &World) -> Router {
    app(world).layer(pqauth_axum::layer(world.service.clone()))
}

/// Gives a request for `path` with the session cookie of [`TOKEN`].
fn with_cookie(path: &str) -> Request<Body> {
    let mut request = request(path);
    let cookie = format!("__Host-pqauth.session={TOKEN}");
    request
        .headers_mut()
        .insert("cookie", cookie.parse().unwrap());
    request
}

#[test]
fn adp_3_the_layer_gives_the_session_of_the_cookie_to_the_session_extractor() {
    let world = World::new(ClientAddressSource::Socket);
    world.session();
    let app = app_with_layer(&world);
    let (status, _, body) = bytes(send(&app, with_cookie("/session")));
    let user = fixtures::user_id(1).to_string();
    assert_eq!((status, body), (StatusCode::OK, user.into_bytes()));
}

#[test]
fn adp_3_with_the_layer_and_no_cookie_the_session_extractor_gives_the_401_problem() {
    let world = World::new(ClientAddressSource::Socket);
    world.session();
    let app = app_with_layer(&world);
    let expected = route(&world, "/v1/devices");
    assert_eq!(code(&expected.2), "unauthenticated");
    assert_eq!(bytes(send(&app, request("/session"))), expected);
}

#[test]
fn adp_3_with_the_layer_fresh_rejects_an_old_session_with_the_403_problem() {
    let world = World::new(ClientAddressSource::Socket);
    world.session();
    let app = app_with_layer(&world);
    let (status, _, _) = bytes(send(&app, with_cookie("/fresh")));
    assert_eq!(status, StatusCode::OK);
    world.advance(Duration::from_mins(16));
    let (status, _, body) = bytes(send(&app, with_cookie("/fresh")));
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(code(&body), "reauthentication_required");
}

/// Gives a request for `path` with the peer `peer` in `ConnectInfo`, and with no [`PeerAddress`].
///
/// `into_make_service_with_connect_info` puts the same extension in each request.
fn connected(path: &str, peer: &str) -> Request<Body> {
    let mut request = request(path);
    request.extensions_mut().remove::<PeerAddress>();
    let peer = SocketAddr::new(peer.parse().unwrap(), 50_000);
    request.extensions_mut().insert(ConnectInfo(peer));
    request
}

/// Gives the text that the route `/address` of [`app`] returns for `request`.
fn address_of(world: &World, request: Request<Body>) -> String {
    let (_, _, body) = bytes(send(&app(world), request));
    String::from_utf8(body).unwrap()
}

#[test]
fn adp_3_the_address_extractor_gives_the_address_of_connect_info() {
    let world = World::new(ClientAddressSource::Socket);
    let request = connected("/address", "198.51.100.7");
    assert_eq!(address_of(&world, request), "198.51.100.7");
}

#[test]
fn adp_3_a_mounted_route_gets_the_address_of_connect_info() {
    let world = World::new(ClientAddressSource::Socket);
    let router = Router::new().nest_service("/auth", pqauth_axum::service(world.service.clone()));
    let (status, _, body) = bytes(send(&router, connected("/auth/v1/devices", CLIENT)));
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(code(&body), "unauthenticated");
}

#[test]
fn adp_8_with_connect_info_the_address_extractor_trusts_only_a_configured_proxy() {
    let forwarded = |world: &World, peer: &str| {
        let mut request = connected("/address", peer);
        request
            .headers_mut()
            .insert("x-forwarded-for", "203.0.113.9".parse().unwrap());
        address_of(world, request)
    };
    let proxies = TrustedProxies::new(["10.0.0.0/8"]).unwrap();
    let behind = World::new(ClientAddressSource::Proxies(proxies));
    assert_eq!(forwarded(&behind, "10.0.0.1"), "203.0.113.9");
    assert_eq!(forwarded(&behind, CLIENT), CLIENT);
}

#[test]
fn adp_8_with_no_connect_info_and_no_peer_address_there_is_no_client_address() {
    let world = World::new(ClientAddressSource::Socket);
    let no_peer = |path: &str| {
        let mut request = request(path);
        request.extensions_mut().remove::<PeerAddress>();
        request
    };
    assert_eq!(address_of(&world, no_peer("/address")), "");
    let router = Router::new().nest_service("/auth", pqauth_axum::service(world.service.clone()));
    let (status, _, body) = bytes(send(&router, no_peer("/auth/v1/devices")));
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(code(&body), "validation_failed");
}

#[test]
fn adp_8_connect_info_wins_over_a_peer_address_that_the_application_set() {
    let world = World::new(ClientAddressSource::Socket);
    let mut request = connected("/address", "198.51.100.7");
    request
        .extensions_mut()
        .insert(PeerAddress(CLIENT.parse().unwrap()));
    assert_eq!(address_of(&world, request), "198.51.100.7");
}

/// Gives a cross-site `POST` request for `path` with the session cookie of [`TOKEN`] (API-5).
#[test]
fn ses_5_adp_3_the_problem_of_the_fresh_extractor_is_the_problem_of_a_fresh_route() {
    async fn fresh(_: pqauth_axum::Fresh) -> &'static str {
        "fresh"
    }
    let world = World::new(ClientAddressSource::Socket);
    world.session();
    world
        .ports
        .clock
        .advance(core::time::Duration::from_mins(16));
    let app = Router::new()
        .route("/fresh", get(fresh))
        .with_state(world.service.clone())
        .layer(pqauth_axum::layer(world.service.clone()));
    let response = now_or_never(world.service.handle(with_cookie("/v1/sessions"))).unwrap();
    let expected = response.into_body().bytes().to_vec();
    let (status, _, body) = bytes(send(&app, with_cookie("/fresh")));
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(code(&body), "reauthentication_required");
    let problem: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(problem["methods"], serde_json::json!([]));
    assert_eq!(body, expected);
}

fn cross_site_post(path: &str) -> Request<Body> {
    let mut request = with_cookie(path);
    *request.method_mut() = Method::POST;
    let headers = request.headers_mut();
    headers.insert("origin", "https://evil.example".parse().unwrap());
    headers.insert("sec-fetch-site", "cross-site".parse().unwrap());
    request
}

#[test]
fn adp_1_after_a_failed_cross_site_check_the_session_extractors_give_origin_not_allowed() {
    async fn session(session: pqauth_axum::Session) -> String {
        session.0.user.id.to_string()
    }
    async fn optional(session: pqauth_axum::OptionalSession) -> String {
        session
            .0
            .map_or_else(String::new, |s| s.user.id.to_string())
    }
    async fn fresh(_: pqauth_axum::Fresh) -> &'static str {
        "fresh"
    }
    let world = World::new(ClientAddressSource::Socket);
    world.session();
    let app = Router::new()
        .route("/session", post(session))
        .route("/optional", post(optional))
        .route("/fresh", post(fresh))
        .with_state(world.service.clone())
        .layer(pqauth_axum::layer(world.service.clone()));
    let mut sign_out = cross_site_post("/v1/session");
    *sign_out.method_mut() = Method::DELETE;
    let response = now_or_never(world.service.handle(sign_out)).unwrap();
    let (parts, body) = response.into_parts();
    let expected = bytes(Response::from_parts(
        parts,
        Body::from(body.bytes().to_vec()),
    ));
    assert_eq!(expected.0, StatusCode::FORBIDDEN);
    assert_eq!(code(&expected.2), "origin_not_allowed");
    assert_eq!(bytes(send(&app, cross_site_post("/session"))), expected);
    assert_eq!(bytes(send(&app, cross_site_post("/fresh"))), expected);
    let (status, _, body) = bytes(send(&app, cross_site_post("/optional")));
    assert_eq!((status, body), (StatusCode::OK, Vec::new()));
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
fn aky_1_adp_3_a_key_gives_its_bearer_and_the_session_extractors_refuse_it() {
    async fn bearer(bearer: axum::Extension<Bearer>) -> String {
        let Bearer::ApiKey { owner, .. } = bearer.0 else {
            return String::new();
        };
        owner.id.to_string()
    }
    let (world, keys) = world_with_keys();
    world.session();
    let app = app(&world)
        .route("/bearer", get(bearer))
        .layer(pqauth_axum::layer(world.service.clone()));
    // The request also has the session cookie.
    let with_key = |path: &str| {
        let mut request = with_cookie(path);
        let value = format!("Bearer {KEY}").parse().unwrap();
        request.headers_mut().insert("authorization", value);
        request
    };
    for path in ["/session", "/fresh"] {
        let (status, _, body) = bytes(send(&app, with_key(path)));
        assert_eq!(status, StatusCode::FORBIDDEN, "{path}");
        assert_eq!(code(&body), "permission_denied");
    }
    let (_, _, body) = bytes(send(&app, with_key("/optional")));
    assert_eq!(body, b"");
    let (_, _, body) = bytes(send(&app, with_key("/bearer")));
    assert_eq!(body, fixtures::user_id(1).to_string().into_bytes());
    assert_eq!(keys.0.load(Ordering::Relaxed), 4);
}

#[test]
fn cry_5_adp_3_the_client_gets_the_session_cookie_and_the_debug_form_does_not_show_it() {
    let world = World::new(ClientAddressSource::Socket);
    world.session_with(true);
    // The touch interval is 5 minutes: after 6 minutes, a request extends the session.
    world.advance(Duration::from_mins(6));
    let response = send(&app_with_layer(&world), with_cookie("/session"));
    let cookie = &response.headers()["set-cookie"];
    let expected = format!("__Host-pqauth.session={TOKEN};");
    assert!(cookie.to_str().unwrap().starts_with(&expected));
    let text = format!("{response:?}");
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
fn oap_13_adp_3_the_application_sends_the_metadata_path_at_the_root_to_the_service() {
    let service = metadata_service();
    let app = Router::new()
        .nest_service("/auth", pqauth_axum::service(service.clone()))
        .route_service(METADATA, pqauth_axum::service(service));
    let (status, _, body) = bytes(send(&app, request(METADATA)));
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, b"{\"issuer\":\"auth\"}");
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
fn adp_1_oap_12_a_refused_path_that_ends_in_an_oauth_route_gives_the_404_problem() {
    let service = || pqauth_axum::service(token_service());
    let one = Router::new().nest_service("/auth", service());
    let captured = Router::new().nest_service("/{tenant}/auth", service());
    let nested = Router::new().nest_service("/api", one.clone());
    let post = |path: &str| {
        let mut request = request(path);
        *request.method_mut() = Method::POST;
        request
    };
    // The route has the OAuth error form: the request has no media type.
    let (status, _, body) = bytes(send(&one, post("/auth/token")));
    let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(
        (status.as_u16(), &body["error"]),
        (415, &"invalid_request".into())
    );
    for (router, path) in [
        (&one, "/auth//token"),
        (&one, "/auth/../token"),
        (&one, "/auth/%2e/token"),
        (&captured, "/a%2Fb/auth/token"),
        (&captured, "/../auth/token"),
        (&captured, "/%2e%2e/auth/token"),
        (&nested, "/api//auth/token"),
    ] {
        let (status, headers, body) = bytes(send(router, post(path)));
        assert_eq!(
            (status.as_u16(), code(&body).as_str()),
            (404, "not_found"),
            "{path}"
        );
        let form = ("content-type".into(), "application/problem+json".into());
        assert!(headers.contains(&form), "{path}: {headers:?}");
    }
}

#[test]
fn adp_3_oap_12_an_application_route_with_the_end_of_an_oauth_route_gives_the_problem() {
    async fn session(_: pqauth_axum::Session) -> String {
        String::new()
    }
    let service = token_service();
    let routes = || Router::new().route("/token", post(session));
    let app = Router::new()
        .nest_service("/auth", pqauth_axum::service(service.clone()))
        .route("/api/token", post(session))
        .nest("/nested", routes())
        .merge(routes())
        .with_state(service)
        .layer(pqauth_axum::layer(token_service()));
    // The extractor sees the paths `/api/token`, `/token` and `/token`.
    for path in ["/api/token", "/nested/token", "/token"] {
        let mut request = request(path);
        *request.method_mut() = Method::POST;
        let (status, headers, body) = bytes(send(&app, request));
        let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            (status.as_u16(), &body["code"]),
            (401, &"unauthenticated".into()),
            "{path}: {body}"
        );
        let form = ("content-type".into(), "application/problem+json".into());
        assert!(headers.contains(&form), "{path}: {headers:?}");
    }
}
