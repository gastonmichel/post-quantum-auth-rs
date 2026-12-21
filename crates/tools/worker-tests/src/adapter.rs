//! The Workers adapter `pqauth-workers` (ADP-5). The cases of the function `serve` are the cases
//! of the axum adapter and of the actix adapter.
//!
//! Each request and each response goes through the types of the runtime, as in an application.
//! The ports of the service are the fakes of the testkit.

use core::time::Duration;
use std::sync::Arc;

use pqauth_core::contracts::{Contracts, CredentialLock};
use pqauth_core::feature::{Feature, FeatureId, RawInput, RawReply};
use pqauth_core::operation::{ClientState, Effects, Operation, OperationId};
use pqauth_core::ports::BoxFuture;
use pqauth_core::route::{self, InputSource, OperationDoc, RateClass, Requirement, Route};
use pqauth_core::session::{Session, SessionRows, SessionStore as _};
use pqauth_core::user::User;
use pqauth_core::{AuthError, Cx, ErrorCode};
use pqauth_crypto::token::{self, SecretToken, TokenKind};
use pqauth_http::{AuthLayer, AuthService, Buffered, ClientAddressSource, PeerAddress};
use pqauth_http::{OriginRefused, TrustedProxies};
use pqauth_oauth_provider::{
    AuthOAuthProvider as _, ClientAuthMethod, ClientCreation, OAuthProviderConfig,
    OAuthProviderFeature,
};
use pqauth_testkit::{TestPorts, fixtures};
use pqauth_tokens::{TokensConfig, TokensFeature};
use pqauth_types::{Email, SessionId, Timestamp, UserId};
use pqauth_workers::IntoHttpRequest;
use serde_json::{Value as Json, json};
use tower_layer::Layer as _;
use tower_service::Service as _;
use worker::{Headers, HttpRequest, HttpResponse, Method, Request, RequestInit, Response};

use crate::check::{Check, contains, equal};
use crate::database::message;
use crate::kernel_races::text;
use crate::serve::Context;
use crate::stub::{End, bytes, chunks, with_raw_url};

const CLIENT: &str = "192.0.2.10";
const TOKEN: &str = "pqs_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

/// A feature with the metadata route at the root of the host (OAP-13). Its output has the client
/// address, and it sets two cookies.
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
            method: route::Method::Get,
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
        cx: &'a Cx<'a>,
        _op: OperationId,
        input: RawInput<'a>,
    ) -> BoxFuture<'a, Result<RawReply, AuthError>> {
        let input: Option<Json> = serde_json::from_slice(input.body).ok();
        let address = cx
            .caller()
            .client_address
            .map(|address| address.to_string());
        let state = |name, value: Option<&str>| ClientState {
            name,
            value: value.map(str::to_owned),
            max_age: Duration::from_secs(60),
        };
        Box::pin(async move {
            Ok(RawReply {
                body: json!({"input": input, "address": address})
                    .to_string()
                    .into_bytes(),
                effects: Effects {
                    client_state: vec![state("first", Some("pqs_first")), state("second", None)],
                    ..Effects::default()
                },
            })
        })
    }
}

/// A lock with no action. The builder refuses a first factor with no lock (ARC-5).
struct NoLock;

impl CredentialLock for NoLock {
    fn lock<'a>(&'a self, _cx: &'a Cx<'a>, _user: UserId) -> BoxFuture<'a, Result<(), AuthError>> {
        Box::pin(async { Ok(()) })
    }
}

/// A feature that holds a first factor (WS-3).
pub(crate) struct SignIn;

impl Feature for SignIn {
    fn id(&self) -> FeatureId {
        FeatureId::Credentials
    }

    fn routes(&self) -> &'static [Route] {
        &[]
    }

    fn contracts(&self, reg: &mut Contracts) {
        reg.credential_lock(Arc::new(NoLock));
    }

    fn holds_first_factor(&self) -> bool {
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

struct World {
    ports: TestPorts,
    service: AuthService,
}

impl World {
    fn new(source: ClientAddressSource) -> Check<Self> {
        Self::at("/auth", source)
    }

    fn at(mount: &str, source: ClientAddressSource) -> Check<Self> {
        let ports = TestPorts::new();
        let builder = pqauth_testkit::builder(&ports).map_err(text)?;
        let auth = builder.feature(Metadata).build().map_err(text)?;
        let service = AuthService::builder(auth);
        let service = service.mount(mount).client_address(source);
        let service = service.build().map_err(text)?;
        Ok(Self { ports, service })
    }

    /// Writes a user with a persistent session for [`TOKEN`] (SES-2).
    async fn session(&self) -> Check {
        let now = time(0)?;
        let user = fixtures::user_id(1);
        self.ports.store.insert_user(User {
            id: user,
            email: Some(Email::new("user1@example.com")),
            email_verified_at: Some(now),
            name: None,
        });
        let token = SecretToken::parse(TokenKind::Session, TOKEN).map_err(text)?;
        let rows = SessionRows {
            session: Session {
                id: SessionId::new(now, [1; 10]).map_err(text)?,
                user_id: user,
                created_at: now,
                last_seen_at: now,
                idle_expires_at: time(1)?,
                absolute_expires_at: time(2)?,
                authenticated_at: now,
                assurance: 1,
                fresh_assurance: 1,
                classical: false,
                persistent: true,
                ip: None,
                user_agent: None,
            },
            token_digest: token::digest(&token),
            methods: Vec::new(),
        };
        self.ports.store.create_session(&rows).await.map_err(text)
    }

    /// Sends `request` to the adapter, and gives the reply that the client gets.
    async fn serve(&self, request: impl IntoHttpRequest) -> Check<Reply> {
        let response = pqauth_workers::serve(self.service.clone(), request).await;
        reply(response.map_err(message)?).await
    }

    /// Gives the reply of the service to the same request, with no adapter.
    async fn route(&self, path: &str) -> Check<Reply> {
        self.direct("GET", path, &[]).await
    }

    /// Gives the reply of the service to a request of [`CLIENT`], with no adapter. Each of
    /// `headers` is a separate header field.
    async fn direct(&self, method: &str, path: &str, headers: &[(&str, &str)]) -> Check<Reply> {
        let mut request = http::Request::builder()
            .method(method)
            .uri(path)
            .header("x-request-id", "req_workers");
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        let mut request = request.body(Buffered::empty()).map_err(text)?;
        let peer = PeerAddress(CLIENT.parse().map_err(text)?);
        request.extensions_mut().insert(peer);
        let (parts, body) = self.service.handle(request).await.into_parts();
        let headers = parts.headers.iter().map(|(name, value)| {
            let value = value.to_str().map_err(text)?;
            Ok((name.to_string(), value.to_owned()))
        });
        let mut headers = headers.collect::<Check<Vec<_>>>()?;
        headers.sort();
        Ok((parts.status.as_u16(), headers, body.bytes().to_vec()))
    }
}

/// Gives the time `hours` after the start time of the fake clock.
fn time(hours: u64) -> Check<Timestamp> {
    let time = fixtures::START + Duration::from_hours(hours);
    Timestamp::from_unix_micros(i64::try_from(time.as_micros()).map_err(text)?).map_err(text)
}

/// The status, the headers (sorted) and the body of a response.
type Reply = (u16, Vec<(String, String)>, Vec<u8>);

/// Converts `response` to the response of the runtime, and gives what the client gets.
async fn reply(response: HttpResponse) -> Check<Reply> {
    let mut response = Response::try_from(response).map_err(message)?;
    let mut headers: Vec<_> = response.headers().entries().collect();
    headers.sort();
    let status = response.status_code();
    let body = response.bytes().await.map_err(message)?;
    Ok((status, headers, body))
}

/// Makes a request of the runtime, and converts it as the fetch handler of an application does.
fn request(path: &str, method: Method, headers: &[(&str, &str)]) -> Check<HttpRequest> {
    with_body(path, method, headers, None)
}

fn with_body(
    path: &str,
    method: Method,
    headers: &[(&str, &str)],
    body: Option<worker::wasm_bindgen::JsValue>,
) -> Check<HttpRequest> {
    let request = raw(path, method, headers, body)?;
    HttpRequest::try_from(request).map_err(message)
}

/// Makes a request of the runtime. A fetch handler can also have this type.
fn raw(
    path: &str,
    method: Method,
    headers: &[(&str, &str)],
    body: Option<worker::wasm_bindgen::JsValue>,
) -> Check<Request> {
    let found = Headers::new();
    for (name, value) in [("x-request-id", "req_workers")].iter().chain(headers) {
        found.append(name, value).map_err(message)?;
    }
    let mut init = RequestInit::new();
    init.with_method(method).with_headers(found).with_body(body);
    let url = format!("https://app.example{path}");
    let request = Request::new_with_init(&url, &init).map_err(message)?;
    with_raw_url(request, &url)
}

/// Gives a `GET` request of the client [`CLIENT`].
fn get(path: &str) -> Check<HttpRequest> {
    request(path, Method::Get, &[("cf-connecting-ip", CLIENT)])
}

fn json_of(body: &[u8]) -> Check<Json> {
    serde_json::from_slice(body).map_err(text)
}

/// Gives the member `name` of `body`, or `null`.
fn field(body: &Json, name: &str) -> Json {
    body.get(name).cloned().unwrap_or_default()
}

fn code(reply: &Reply) -> Check<(u16, String)> {
    let code = field(&json_of(&reply.2)?, "code").to_string();
    Ok((reply.0, code.trim_matches('"').to_owned()))
}

fn problem(status: u16, code: &str) -> (u16, String) {
    (status, code.to_owned())
}

pub(crate) async fn adp_5_serve_gives_the_response_of_the_service_under_the_mount_point(
    _: Context,
) -> Check {
    let world = World::new(ClientAddressSource::Socket)?;
    let served = world.serve(get("/auth/v1/devices")?).await?;
    equal(&code(&served)?, &problem(401, "unauthenticated"))?;
    equal(&served, &world.route("/auth/v1/devices").await?)
}

pub(crate) async fn adp_5_serve_gives_the_raw_path_and_the_raw_query_to_the_service(
    _: Context,
) -> Check {
    let world = World::new(ClientAddressSource::Socket)?;
    for path in [
        "/auth/v1/devices%3Fextra",
        "/auth/v1/devices%23extra",
        "/auth/v1/%64evices",
        "/%61uth/v1/devices",
        "/auth/v1/devices?extra=%3F",
        "/no-such-route",
    ] {
        let served = world.serve(get(path)?).await?;
        equal(&(path, served), &(path, world.route(path).await?))?;
    }
    let escaped = world.serve(get("/auth/v1/%64evices")?).await?;
    equal(&code(&escaped)?, &problem(404, "not_found"))
}

pub(crate) async fn adp_5_serve_keeps_a_double_slash_in_the_path(_: Context) -> Check {
    let world = World::new(ClientAddressSource::Socket)?;
    for path in [
        "/auth//v1/devices",
        "//auth/v1/devices",
        "/auth/v1//devices",
        "/auth/v1/devices//",
    ] {
        let served = world.serve(get(path)?).await?;
        equal(&code(&served)?, &problem(404, "not_found"))?;
        equal(&(path, served), &(path, world.route(path).await?))?;
    }
    Ok(())
}

/// The two request types of `serve` give the same reply.
pub(crate) async fn adp_1_adp_5_a_path_with_a_dot_segment_is_not_a_route(_: Context) -> Check {
    let headers = [("cf-connecting-ip", CLIENT)];
    for mount in ["/auth", "/api/v1/auth"] {
        let world = World::at(mount, ClientAddressSource::Socket)?;
        for (path, expected) in [
            ("/v1/devices", problem(401, "unauthenticated")),
            ("/./v1/devices", problem(404, "not_found")),
            ("/../auth/v1/devices", problem(404, "not_found")),
            ("/%2e/v1/devices", problem(404, "not_found")),
            ("/%2E/v1/devices", problem(404, "not_found")),
            ("/%2e%2e/auth/v1/devices", problem(404, "not_found")),
            ("/%2E%2E/auth/v1/devices", problem(404, "not_found")),
        ] {
            let path = format!("{mount}{path}");
            let served = world
                .serve(raw(&path, Method::Get, &headers, None)?)
                .await?;
            equal(&(&path, code(&served)?), &(&path, expected))?;
            equal(&served, &world.route(&path).await?)?;
            equal(&world.serve(get(&path)?).await?, &served)?;
        }
    }
    Ok(())
}

pub(crate) async fn adp_5_serve_gives_the_response_of_the_service_to_a_head_request(
    _: Context,
) -> Check {
    let world = World::new(ClientAddressSource::Socket)?;
    let path = "/auth/v1/devices";
    let head = request(path, Method::Head, &[("cf-connecting-ip", CLIENT)])?;
    equal(&head.method().as_str(), &"HEAD")?;
    let served = world.serve(head).await?;
    equal(&served, &world.direct("HEAD", path, &[]).await?)?;
    equal(&served.0, &405)
}

pub(crate) async fn oap_13_adp_5_serve_answers_the_metadata_path_at_the_root(_: Context) -> Check {
    let world = World::new(ClientAddressSource::Socket)?;
    let (status, _, body) = world.serve(get(METADATA)?).await?;
    equal(&status, &200)?;
    equal(
        &field(&json_of(&body)?, "input"),
        &json!({"issuer": "auth"}),
    )
}

/// The text of the runtime has one character for each valid UTF-8 character of the field. The
/// kernel gets the same bytes as with the other adapters.
pub(crate) async fn adp_1_adp_5_a_header_value_that_is_not_ascii_arrives_as_its_utf_8_bytes(
    _: Context,
) -> Check {
    let world = World::new(ClientAddressSource::Socket)?;
    let path = "/auth/v1/devices";
    for (text, bytes) in [
        ("caf\u{e9}", b"caf\xc3\xa9".as_slice()),
        // The runtime gives U+FFFD for a byte that is not valid UTF-8.
        ("caf\u{fffd}", b"caf\xef\xbf\xbd"),
        ("a\tb", b"a\tb"),
    ] {
        let headers = [("cf-connecting-ip", CLIENT), ("user-agent", text)];
        let request = raw(path, Method::Get, &headers, None)?;
        let request = request
            .into_http_request()
            .map_err(crate::kernel_races::text)?;
        let found = request.headers().get("user-agent");
        equal(&found.map(http::HeaderValue::as_bytes), &Some(bytes))?;
        equal(&world.serve(request).await?, &world.route(path).await?)?;
    }
    Ok(())
}

/// Gives an error if `reply` is not the problem `malformed_request` with the identifier of the
/// request.
fn malformed(reply: &Reply) -> Check {
    equal(&code(reply)?, &problem(400, "malformed_request"))?;
    for (name, value) in [
        ("content-type", "application/problem+json"),
        ("x-request-id", "req_workers"),
    ] {
        let header = (name.to_owned(), value.to_owned());
        equal(&(name, reply.1.contains(&header)), &(name, true))?;
    }
    Ok(())
}

/// `http::HeaderValue` cannot have a control character. If the adapter leaves out the header, a
/// check of the service does not see it. For example, a request with no `Origin` can pass the
/// check of the origin. The servers of axum and actix-web also refuse such a request.
pub(crate) async fn adp_1_adp_5_a_header_value_that_the_adapter_cannot_read_gives_malformed_request(
    _: Context,
) -> Check {
    let world = World::new(ClientAddressSource::Socket)?;
    let json = ("content-type", "application/json");
    for (name, value) in [
        ("origin", "https://evil.example"),
        ("authorization", "Bearer pqs_a"),
        ("cookie", "a=b"),
        ("sec-fetch-site", "cross-site"),
        ("cf-connecting-ip", CLIENT),
        ("x-forwarded-for", "203.0.113.9"),
        ("accept", "text/html"),
    ] {
        for control in ["\u{1}", "\u{7f}"] {
            let value = format!("{value}{control}");
            let mut headers = vec![json, (name, value.as_str())];
            if name != "cf-connecting-ip" {
                headers.push(("cf-connecting-ip", CLIENT));
            }
            for (method, path) in [(Method::Get, METADATA), (Method::Post, CHALLENGE)] {
                let body = (method == Method::Post).then(|| bytes(b"{}"));
                let request = raw(path, method, &headers, body)?;
                let served = world.serve(request).await?;
                malformed(&served).map_err(|error| format!("{name} {path}: {error}"))?;
            }
        }
    }
    Ok(())
}

/// An application converts the request itself for its own routes. It must also not get a request
/// with a missing header.
pub(crate) async fn adp_1_adp_5_the_application_gets_an_error_for_a_request_that_is_not_readable(
    _: Context,
) -> Check {
    for (value, is_error) in [("a=b", false), ("a=b\u{1}", true)] {
        let request = raw("/app", Method::Get, &[("cookie", value)], None)?;
        equal(&request.into_http_request().is_err(), &is_error)?;
    }
    Ok(())
}

/// `http::Uri` holds a maximum of 65,534 bytes.
pub(crate) async fn adp_1_adp_5_a_url_that_the_adapter_cannot_read_gives_malformed_request(
    _: Context,
) -> Check {
    let world = World::new(ClientAddressSource::Socket)?;
    let headers = [("cf-connecting-ip", CLIENT)];
    let start = format!("{METADATA}?");
    let rest = 65_534 - "https://app.example".len() - start.len();
    let request = |length| {
        let path = format!("{start}{}", "a".repeat(length));
        raw(&path, Method::Get, &headers, None)
    };
    equal(&world.serve(request(rest)?).await?.0, &200)?;
    malformed(&world.serve(request(rest + 1)?).await?)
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
            method: route::Method::Post,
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

pub(crate) async fn adp_1_adp_5_oap_12_a_refused_path_that_ends_in_an_oauth_route_gives_not_found(
    _: Context,
) -> Check {
    let ports = TestPorts::new();
    let builder = pqauth_testkit::builder(&ports).map_err(text)?;
    let auth = builder.feature(Token).build().map_err(text)?;
    let service = AuthService::builder(auth).mount("/auth");
    let service = service.client_address(ClientAddressSource::Socket);
    let service = service.build().map_err(text)?;
    let world = World { ports, service };
    let post = |path| request(path, Method::Post, &[("cf-connecting-ip", CLIENT)]);
    // The route has the OAuth error form: the request has no media type.
    let reply = world.serve(post("/auth/token")?).await?;
    let error = field(&json_of(&reply.2)?, "error");
    equal(&(reply.0, error), &(415, json!("invalid_request")))?;
    for path in [
        "/auth/../token",
        "/auth/%2e/token",
        "/auth//token",
        "/../auth/token",
        "/%61uth/token",
        "/a/../auth/token",
    ] {
        let reply = world.serve(post(path)?).await?;
        equal(&(path, code(&reply)?), &(path, problem(404, "not_found")))?;
    }
    Ok(())
}

/// `http::HeaderName` holds a maximum of 65,535 bytes.
pub(crate) async fn adp_1_adp_5_a_header_name_that_is_too_long_gives_malformed_request(
    _: Context,
) -> Check {
    let world = World::new(ClientAddressSource::Socket)?;
    let request = |length| {
        let name = "a".repeat(length);
        let headers = [("cf-connecting-ip", CLIENT), (name.as_str(), "1")];
        raw(METADATA, Method::Get, &headers, None)
    };
    equal(&world.serve(request(65_535)?).await?.0, &200)?;
    malformed(&world.serve(request(65_536)?).await?)
}

/// The problem has a new identifier. It does not copy a value that the kernel does not accept.
pub(crate) async fn adp_1_api_2_a_problem_of_the_adapter_does_not_copy_an_incorrect_request_id(
    _: Context,
) -> Check {
    let long = "a".repeat(129);
    for id in ["req 1", "req_\u{e9}", "req_<b>", &long, "req_\u{1}"] {
        let world = World::new(ClientAddressSource::Socket)?;
        let request = raw(METADATA, Method::Get, &[("accept", "a\u{1}")], None)?;
        request.headers().set("x-request-id", id).map_err(message)?;
        let reply = world.serve(request).await?;
        equal(&code(&reply)?, &problem(400, "malformed_request"))?;
        let found = reply.1.iter().filter(|(name, _)| name == "x-request-id");
        let found: Vec<_> = found.map(|(_, value)| value.as_str()).collect();
        // The kernel makes an identifier from 16 bytes of the entropy source (API-2).
        let is_new = |found: &str| {
            found.strip_prefix("req_").is_some_and(|hex| {
                hex.len() == 32 && hex.bytes().all(|byte| byte.is_ascii_hexdigit())
            })
        };
        equal(
            &(id, found.len(), found.iter().all(|id| is_new(id))),
            &(id, 1, true),
        )?;
    }
    Ok(())
}

pub(crate) async fn adp_5_serve_accepts_a_request_of_the_runtime_with_a_body(_: Context) -> Check {
    let world = World::new(ClientAddressSource::Socket)?;
    let headers = [
        ("cf-connecting-ip", CLIENT),
        ("content-type", "application/json"),
    ];
    let limit = world.service.body_limit();
    for size in [limit, limit + 1] {
        let body = || Some(bytes(&vec![b' '; size]));
        let request = raw(CHALLENGE, Method::Post, &headers, body())?;
        let expected = with_body(CHALLENGE, Method::Post, &headers, body())?;
        let served = world.serve(request).await?;
        equal(&(served.0 == 413), &(size > limit))?;
        equal(&served, &world.serve(expected).await?)?;
    }
    Ok(())
}

/// A route that reads the body and that operates with no session.
const CHALLENGE: &str = "/auth/v1/challenges/chl_00000000000000000000000000/verify";

/// Makes a `POST` request with `body`.
fn post(body: worker::wasm_bindgen::JsValue) -> Check<HttpRequest> {
    let headers = [
        ("cf-connecting-ip", CLIENT),
        ("content-type", "application/json"),
    ];
    with_body(CHALLENGE, Method::Post, &headers, Some(body))
}

pub(crate) async fn adp_5_serve_stops_at_a_body_that_is_larger_than_the_body_limit(
    _: Context,
) -> Check {
    let world = World::new(ClientAddressSource::Socket)?;
    let limit = world.service.body_limit();
    let large = world.serve(post(bytes(&vec![b' '; limit + 1]))?).await?;
    equal(&code(&large)?, &problem(413, "malformed_request"))?;
    let at_limit = world.serve(post(bytes(&vec![b' '; limit]))?).await?;
    equal(&(at_limit.0 == 413), &false)
}

pub(crate) async fn adp_5_serve_does_not_read_all_of_a_body_of_many_chunks(_: Context) -> Check {
    let world = World::new(ClientAddressSource::Socket)?;
    let quarter = world.service.body_limit() / 4;
    // Each chunk is smaller than the limit. Five chunks together are larger.
    let many = chunks(100, quarter, End::Close)?;
    let large = world.serve(post(many.stream.clone())?).await?;
    equal(&code(&large)?, &problem(413, "malformed_request"))?;
    equal(&(many.count() < 10), &true)?;
    let four = chunks(4, quarter, End::Close)?;
    let at_limit = world.serve(post(four.stream.clone())?).await?;
    equal(&(at_limit.0 == 413), &false)?;
    equal(&four.count(), &4)
}

pub(crate) async fn adp_5_a_body_that_breaks_gives_the_problem_malformed_request(
    _: Context,
) -> Check {
    let world = World::new(ClientAddressSource::Socket)?;
    let broken = chunks(1, 10, End::Break)?;
    let reply = world.serve(post(broken.stream.clone())?).await?;
    equal(&code(&reply)?, &problem(400, "malformed_request"))
}

/// Gives the client address that an operation gets, or the code of the problem.
async fn address(world: &World, request: HttpRequest) -> Check<Json> {
    let (_, _, body) = world.serve(request).await?;
    let body = json_of(&body)?;
    Ok(body
        .get("address")
        .cloned()
        .unwrap_or_else(|| field(&body, "code")))
}

pub(crate) async fn adp_5_the_client_address_is_the_address_of_cf_connecting_ip(
    _: Context,
) -> Check {
    let world = World::new(ClientAddressSource::Socket)?;
    let headers = [
        ("cf-connecting-ip", CLIENT),
        ("x-forwarded-for", "203.0.113.9"),
        ("x-real-ip", "203.0.113.9"),
    ];
    let request = request(METADATA, Method::Get, &headers)?;
    equal(&address(&world, request).await?, &json!(CLIENT))
}

pub(crate) async fn adp_8_with_no_cf_connecting_ip_there_is_no_client_address(_: Context) -> Check {
    let world = World::new(ClientAddressSource::Socket)?;
    let none = request("/auth/v1/devices", Method::Get, &[])?;
    let reply = world.serve(none).await?;
    equal(&code(&reply)?, &problem(400, "validation_failed"))?;
    // An address that the application put in the request extensions is the address of the client.
    let mut set = request(METADATA, Method::Get, &[])?;
    let peer = PeerAddress("198.51.100.7".parse().map_err(text)?);
    set.extensions_mut().insert(peer);
    equal(&address(&world, set).await?, &json!("198.51.100.7"))
}

pub(crate) async fn adp_8_serve_trusts_a_proxy_header_only_by_configuration(_: Context) -> Check {
    let proxies = TrustedProxies::new(["10.0.0.0/8"]).map_err(text)?;
    let world = World::new(ClientAddressSource::Proxies(proxies))?;
    for (from, expected) in [("10.0.0.1", "203.0.113.9"), (CLIENT, CLIENT)] {
        let headers = [
            ("cf-connecting-ip", from),
            ("x-forwarded-for", "203.0.113.9"),
        ];
        let request = request(METADATA, Method::Get, &headers)?;
        equal(&address(&world, request).await?, &json!(expected))?;
    }
    Ok(())
}

/// Gives the `Set-Cookie` headers of `reply`.
fn set_cookies(reply: &Reply) -> Vec<&str> {
    let cookies = reply.1.iter().filter(|(name, _)| name == "set-cookie");
    cookies.map(|(_, value)| value.as_str()).collect()
}

pub(crate) async fn adp_5_each_set_cookie_of_the_service_is_a_separate_header(_: Context) -> Check {
    let world = World::new(ClientAddressSource::Socket)?;
    let reply = world.serve(get(METADATA)?).await?;
    let cookies = set_cookies(&reply);
    equal(&cookies.len(), &2)?;
    for (cookie, start) in cookies.iter().zip(["first=pqs_first; ", "second=; "]) {
        equal(&cookie.starts_with(start), &true)?;
    }
    equal(&reply, &world.route(METADATA).await?)
}

/// The cookie of the session of [`World::session`].
fn cookie() -> String {
    format!("__Host-pqauth.session={TOKEN}")
}

pub(crate) async fn cry_5_adp_5_the_client_gets_the_session_cookie_and_the_debug_form_does_not_show_it(
    _: Context,
) -> Check {
    let world = World::new(ClientAddressSource::Socket)?;
    world.session().await?;
    // The touch interval is 5 minutes: after 6 minutes, a request extends the session.
    world.ports.clock.advance(Duration::from_mins(6));
    let headers = [("cf-connecting-ip", CLIENT), ("cookie", &cookie())];
    let request = request("/auth/v1/devices", Method::Get, &headers)?;
    let response = pqauth_workers::serve(world.service.clone(), request).await;
    let response = response.map_err(message)?;
    let debug = format!("{response:?}");
    contains(&debug, "set-cookie")?;
    equal(&debug.contains(TOKEN), &false)?;
    let reply = reply(response).await?;
    equal(&reply.0, &200)?;
    let cookies = set_cookies(&reply);
    equal(&cookies.len(), &1)?;
    contains(&cookies.concat(), &format!("{};", cookie()))
}

pub(crate) async fn adp_5_a_response_with_no_content_stays_with_no_body(_: Context) -> Check {
    let world = World::new(ClientAddressSource::Socket)?;
    world.session().await?;
    let cookie = cookie();
    let headers = [
        ("cf-connecting-ip", CLIENT),
        ("cookie", cookie.as_str()),
        ("origin", fixtures::BASE_URL),
    ];
    let request = request("/auth/v1/session", Method::Delete, &headers)?;
    let response = pqauth_workers::serve(world.service.clone(), request).await;
    let response = Response::try_from(response.map_err(message)?).map_err(message)?;
    let response = worker::web_sys::Response::from(response);
    equal(&response.status(), &204)?;
    equal(&response.body().is_none(), &true)?;
    let reply = reply(HttpResponse::try_from(Response::from(response)).map_err(message)?).await?;
    equal(&reply.2, &Vec::new())?;
    // The service deletes the cookie of the session.
    equal(&set_cookies(&reply).is_empty(), &false)
}

/// The service accepts two `Cookie` header fields, and the axum and actix adapters give them to it.
/// The type `Headers` of the runtime joins the two values with a comma, which a cookie cannot have.
/// Thus the service refuses the request. It does not read a part of the cookies.
pub(crate) async fn adp_5_two_cookie_fields_of_the_runtime_fail_closed(_: Context) -> Check {
    let world = World::new(ClientAddressSource::Socket)?;
    world.session().await?;
    let cookie = cookie();
    let session = ("cookie", cookie.as_str());
    let other = ("cookie", "theme=dark");
    let path = "/auth/v1/devices";
    for fields in [[session, other], [other, session]] {
        equal(&world.direct("GET", path, &fields).await?.0, &200)?;
        let mut headers = vec![("cf-connecting-ip", CLIENT)];
        headers.extend(fields);
        let request = request(path, Method::Get, &headers)?;
        let joined = request.headers().get_all("cookie").iter();
        let joined: Vec<_> = joined.map(|value| value.to_str().map_err(text)).collect();
        equal(
            &joined,
            &vec![Ok(format!("{}, {}", fields[0].1, fields[1].1).as_str())],
        )?;
        let reply = world.serve(request).await?;
        equal(&code(&reply)?, &problem(400, "malformed_request"))?;
    }
    Ok(())
}

/// The runtime joins two `Authorization` fields with a comma. The reply is the reply of the axum and
/// actix adapters to two fields. The form of the request does not authenticate the client.
pub(crate) async fn oap_12_adp_1_adp_5_two_authorization_fields_give_invalid_request(
    _: Context,
) -> Check {
    let ports = TestPorts::new();
    let store = ports.store.clone();
    let mut tokens = TokensConfig::new([]);
    tokens.mount = String::from("/auth");
    let config = OAuthProviderConfig::new("/authorize");
    let auth = pqauth_testkit::builder(&ports)
        .map_err(text)?
        .feature(TokensFeature::new(tokens, store.clone()))
        .feature(OAuthProviderFeature::new(config, store))
        .build()
        .map_err(text)?;
    let mut creation = ClientCreation::new("Client", ClientAuthMethod::SecretPost);
    creation.redirect_uris = vec![String::from("https://client.example/callback")];
    let created = auth.oauth_provider().create_client(&creation).await;
    let created = created.map_err(text)?;
    let id = created.client.client_id;
    let secret = created.client_secret.ok_or("the client has no secret")?;
    let secret = secret.0.expose_secret();
    let form = format!("client_id={id}&client_secret={secret}&token=x");
    let service = AuthService::builder(auth).mount("/auth");
    let service = service.client_address(ClientAddressSource::Socket);
    let service = service.build().map_err(text)?;
    let world = World { ports, service };

    let bearer = ("authorization", "Bearer pqa_a");
    let basic = ("authorization", "Basic YTpi");
    for (fields, status, name, expected) in [
        (&[][..], 200, "active", json!(false)),
        (&[bearer, basic], 400, "error", json!("invalid_request")),
        (&[basic, bearer], 400, "error", json!("invalid_request")),
    ] {
        let mut headers = vec![
            ("cf-connecting-ip", CLIENT),
            ("content-type", "application/x-www-form-urlencoded"),
        ];
        headers.extend(fields);
        let body = Some(bytes(form.as_bytes()));
        let request = raw("/auth/oauth2/introspect", Method::Post, &headers, body)?;
        let reply = world.serve(request).await?;
        let found = (reply.0, field(&json_of(&reply.2)?, name));
        equal(&(fields, found), &(fields, (status, expected)))?;
    }
    Ok(())
}

/// A route of the application behind the [`AuthLayer`] (ADP-1). It gives what the layer stored.
#[derive(Clone)]
struct AppRoute;

impl tower_service::Service<HttpRequest> for AppRoute {
    type Response = http::Response<Buffered>;
    type Error = core::convert::Infallible;
    type Future = core::future::Ready<Result<Self::Response, Self::Error>>;

    fn poll_ready(
        &mut self,
        _: &mut core::task::Context<'_>,
    ) -> core::task::Poll<Result<(), Self::Error>> {
        core::task::Poll::Ready(Ok(()))
    }

    fn call(&mut self, request: HttpRequest) -> Self::Future {
        let extensions = request.extensions();
        let session = extensions.get::<pqauth_core::session::ResolvedSession>();
        let body = json!({
            "user": session.map(|session| session.user.id.to_string()),
            "refused": extensions.get::<OriginRefused>().is_some(),
        });
        let body = Buffered::from(body.to_string().into_bytes());
        core::future::ready(Ok(http::Response::new(body)))
    }
}

pub(crate) async fn adp_1_the_session_layer_operates_with_the_request_of_the_runtime(
    _: Context,
) -> Check {
    let world = World::new(ClientAddressSource::Socket)?;
    world.session().await?;
    let mut app = AuthLayer::new(&world.service).layer(AppRoute);
    let cookie = cookie();
    let own = [("cookie", cookie.as_str())];
    let cross_site = [
        ("cookie", cookie.as_str()),
        ("origin", "https://evil.example"),
        ("sec-fetch-site", "cross-site"),
    ];
    let user = fixtures::user_id(1).to_string();
    for (method, headers, expected) in [
        (
            Method::Get,
            &own[..],
            json!({"user": user, "refused": false}),
        ),
        (Method::Get, &[], json!({"user": null, "refused": false})),
        (
            Method::Post,
            &cross_site,
            json!({"user": null, "refused": true}),
        ),
    ] {
        let response = app.call(request("/api/me", method, headers)?).await;
        let response = response.map_err(text)?;
        equal(&json_of(response.body().bytes())?, &expected)?;
    }
    Ok(())
}
