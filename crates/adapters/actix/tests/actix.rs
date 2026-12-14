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

use actix_web::dev::Service as _;
use actix_web::test::{self, TestRequest};
use actix_web::{App, HttpMessage as _, web};
use pqauth_core::session::{
    ResolvedSession, Session as SessionRow, SessionRows, SessionStore as _,
};
use pqauth_core::user::User;
use pqauth_core::{Auth, Caller, Cx};
use pqauth_crypto::token::{self, SecretToken, TokenKind};
use pqauth_http::{AuthService, ClientAddressSource, PeerAddress, TrustedProxies};
use pqauth_testkit::{TestPorts, fixtures, now_or_never};
use pqauth_types::{Email, Secret, SessionId, Timestamp};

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
                persistent: false,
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
fn app(world: &World) -> impl FnOnce(&mut web::ServiceConfig) {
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
