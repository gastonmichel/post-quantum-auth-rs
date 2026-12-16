//! The preconfigured layers of tower-http (ADP-2, ADP-3, API-5).
#![cfg(feature = "tower-http")]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use axum::Router;
use axum::body::Body;
use axum::http::{Method, Request, Response, StatusCode};
use axum::routing::post;
use pqauth_codec::origin::{Origin, TrustedOrigins};
use pqauth_http::{AuthService, ClientAddressSource};
use pqauth_testkit::{TestPorts, now_or_never};
use tower_service::Service as _;

const TRUSTED: &str = "https://app.example";
const OTHER: &str = "https://evil.example";

fn service() -> AuthService {
    let ports = TestPorts::new();
    let auth = pqauth_testkit::builder(&ports).unwrap().build().unwrap();
    AuthService::builder(auth)
        .client_address(ClientAddressSource::Socket)
        .trusted_origins(TrustedOrigins::new([Origin::parse(TRUSTED).unwrap()]))
        .build()
        .unwrap()
}

fn send(router: &Router, request: Request<Body>) -> Response<Body> {
    let mut router = router.clone();
    now_or_never(router.call(request)).unwrap().unwrap()
}

/// The router of ADP-3, with the CORS layer of the auth routes.
fn cors_app(service: &AuthService) -> Router {
    Router::new()
        .route("/api/me", post(|| async { "me" }))
        .layer(pqauth_axum::cors(service))
}

fn preflight(origin: &str) -> Request<Body> {
    Request::builder()
        .method(Method::OPTIONS)
        .uri("/api/me")
        .header("origin", origin)
        .header("access-control-request-method", "POST")
        .header("access-control-request-headers", "content-type")
        .body(Body::empty())
        .unwrap()
}

fn header<'a>(response: &'a Response<Body>, name: &str) -> Option<&'a str> {
    response
        .headers()
        .get(name)
        .map(|value| value.to_str().unwrap())
}

#[test]
fn adp_2_the_cors_layer_permits_a_preflight_from_a_trusted_origin() {
    let app = cors_app(&service());
    let response = send(&app, preflight(TRUSTED));
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        header(&response, "access-control-allow-origin"),
        Some(TRUSTED)
    );
}

#[test]
fn adp_2_the_cors_layer_refuses_a_preflight_from_an_origin_that_is_not_trusted() {
    let app = cors_app(&service());
    let response = send(&app, preflight(OTHER));
    assert_eq!(header(&response, "access-control-allow-origin"), None);
    assert_eq!(header(&response, "access-control-allow-credentials"), None);
}

#[test]
fn adp_2_the_cors_layer_trusts_the_base_url() {
    let app = cors_app(&service());
    let base = pqauth_testkit::fixtures::BASE_URL;
    let response = send(&app, preflight(base));
    assert_eq!(header(&response, "access-control-allow-origin"), Some(base));
}

#[test]
fn adp_2_the_cors_layer_permits_credentials_for_a_trusted_origin() {
    let app = cors_app(&service());
    let response = send(&app, preflight(TRUSTED));
    assert_eq!(
        header(&response, "access-control-allow-credentials"),
        Some("true")
    );
}

/// Gives the comma-separated values of the header `name`, in lowercase.
fn list(response: &Response<Body>, name: &str) -> Vec<String> {
    header(response, name)
        .unwrap_or_default()
        .split(',')
        .map(|value| value.trim().to_ascii_lowercase())
        .filter(|value| !value.is_empty())
        .collect()
}

#[test]
fn adp_2_the_cors_layer_permits_the_methods_of_the_auth_routes() {
    let app = cors_app(&service());
    let response = send(&app, preflight(TRUSTED));
    assert_eq!(
        list(&response, "access-control-allow-methods"),
        ["get", "post", "put", "patch", "delete"]
    );
}

#[test]
fn adp_2_the_cors_layer_permits_the_request_headers_that_the_service_reads() {
    let app = cors_app(&service());
    let response = send(&app, preflight(TRUSTED));
    assert_eq!(
        list(&response, "access-control-allow-headers"),
        [
            "content-type",
            "authorization",
            "x-request-id",
            "x-pqauth-challenge"
        ]
    );
}

#[test]
fn api_3_the_cors_layer_exposes_only_the_header_retry_after() {
    let app = cors_app(&service());
    let request = Request::builder()
        .method(Method::POST)
        .uri("/api/me")
        .header("origin", TRUSTED)
        .body(Body::empty())
        .unwrap();
    let response = send(&app, request);
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        list(&response, "access-control-expose-headers"),
        ["retry-after"]
    );
}

#[test]
fn adp_3_an_application_adds_the_cors_layer_with_one_call() {
    let auth = service();
    let app = Router::new()
        .nest_service("/auth", pqauth_axum::service(auth.clone()))
        .route("/api/me", post(|| async { "me" }))
        .layer(pqauth_axum::layer(auth.clone()))
        .layer(pqauth_axum::cors(&auth));
    let mut request = Request::builder()
        .uri("/auth/v1/devices")
        .header("origin", TRUSTED)
        .body(Body::empty())
        .unwrap();
    request
        .extensions_mut()
        .insert(pqauth_http::PeerAddress("192.0.2.10".parse().unwrap()));
    let response = send(&app, request);
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        header(&response, "access-control-allow-origin"),
        Some(TRUSTED)
    );
}

fn upload(bytes: usize) -> Request<Body> {
    Request::builder()
        .method(Method::POST)
        .uri("/upload")
        .header("content-length", bytes)
        .body(Body::from(vec![b'a'; bytes]))
        .unwrap()
}

#[test]
fn adp_2_the_body_limit_layer_uses_the_limit_of_the_service() {
    let ports = TestPorts::new();
    let auth = pqauth_testkit::builder(&ports).unwrap().build().unwrap();
    let service = AuthService::builder(auth)
        .client_address(ClientAddressSource::Socket)
        .body_limit(16)
        .build()
        .unwrap();
    let app = Router::new()
        .route(
            "/upload",
            post(|body: axum::body::Bytes| async move { body.len().to_string() }),
        )
        .layer(pqauth_axum::body_limit(&service));
    assert_eq!(send(&app, upload(16)).status(), StatusCode::OK);
    assert_eq!(
        send(&app, upload(17)).status(),
        StatusCode::PAYLOAD_TOO_LARGE
    );
}

#[test]
fn adp_2_the_sensitive_headers_layer_marks_the_credentials() {
    async fn handler(request: Request<Body>) -> Response<Body> {
        let headers = request.headers();
        assert!(headers["authorization"].is_sensitive());
        assert!(headers["cookie"].is_sensitive());
        assert!(!headers["x-request-id"].is_sensitive());
        Response::builder()
            .header("set-cookie", "a=b")
            .body(Body::empty())
            .unwrap()
    }
    let app = Router::new()
        .route("/me", post(handler))
        .layer(pqauth_axum::sensitive_headers());
    let request = Request::builder()
        .method(Method::POST)
        .uri("/me")
        .header("authorization", "Bearer pqs_secret")
        .header("cookie", "a=b")
        .header("x-request-id", "req_1")
        .body(Body::empty())
        .unwrap();
    let response = send(&app, request);
    assert_eq!(response.status(), StatusCode::OK);
    assert!(response.headers()["set-cookie"].is_sensitive());
}

/// The service of ADP-3 with a body limit of 16 bytes.
fn limited_service() -> AuthService {
    let ports = TestPorts::new();
    let auth = pqauth_testkit::builder(&ports).unwrap().build().unwrap();
    AuthService::builder(auth)
        .client_address(ClientAddressSource::Socket)
        .body_limit(16)
        .build()
        .unwrap()
}

/// The router of ADP-3 with the auth routes, an application route and, if `outer` is `true`, the outer body limit layer.
fn limit_app(service: &AuthService, outer: bool) -> Router {
    let app = Router::new()
        .nest_service("/auth", pqauth_axum::service(service.clone()))
        .route(
            "/upload",
            post(|body: axum::body::Bytes| async move { body.len().to_string() }),
        );
    if outer {
        app.layer(pqauth_axum::body_limit(service))
    } else {
        app
    }
}

/// A POST request with a JSON body of `body`, the request id `req-413` and a peer address.
fn post_to(path: &str, body: Body) -> Request<Body> {
    let mut request = Request::builder()
        .method(Method::POST)
        .uri(path)
        .header("content-type", "application/json")
        .header("x-request-id", "req-413")
        .body(body)
        .unwrap();
    request
        .extensions_mut()
        .insert(pqauth_http::PeerAddress("192.0.2.10".parse().unwrap()));
    request
}

/// A POST request with a body of `bytes` bytes and its `Content-Length`.
fn post_with_length(path: &str, bytes: usize) -> Request<Body> {
    let mut request = post_to(path, Body::from(vec![b'a'; bytes]));
    request.headers_mut().insert("content-length", bytes.into());
    request
}

/// Gives the status, the content type and the body of `response`.
fn parts_of(response: Response<Body>) -> (StatusCode, Option<String>, String) {
    let status = response.status();
    let content_type = header(&response, "content-type").map(str::to_owned);
    let bytes = now_or_never(axum::body::to_bytes(response.into_body(), usize::MAX))
        .unwrap()
        .unwrap();
    (
        status,
        content_type,
        String::from_utf8(bytes.to_vec()).unwrap(),
    )
}

/// The response of the service, with no outer layer, to a body of 17 bytes.
fn service_problem(service: &AuthService) -> (StatusCode, Option<String>, String) {
    let app = limit_app(service, false);
    let response = send(&app, post_with_length("/auth/v1/sessions/revoke", 17));
    let problem = parts_of(response);
    assert_eq!(problem.0, StatusCode::PAYLOAD_TOO_LARGE, "{}", problem.2);
    assert_eq!(
        problem.1.as_deref(),
        Some("application/problem+json"),
        "{}",
        problem.2
    );
    problem
}

#[test]
fn adp_2_the_body_limit_layer_gives_the_problem_document_on_an_auth_route() {
    let service = limited_service();
    let app = limit_app(&service, true);
    let response = send(&app, post_with_length("/auth/v1/sessions/revoke", 17));
    assert_eq!(parts_of(response), service_problem(&service));
}

#[test]
fn adp_2_the_body_limit_layer_gives_the_problem_document_on_an_application_route() {
    let service = limited_service();
    let app = limit_app(&service, true);
    let response = send(&app, post_with_length("/upload", 17));
    assert_eq!(parts_of(response), service_problem(&service));
}

/// A request body with no known length: it gives each chunk in a separate frame.
struct Chunks(Vec<&'static [u8]>);

impl http_body::Body for Chunks {
    type Data = axum::body::Bytes;
    type Error = core::convert::Infallible;

    fn poll_frame(
        mut self: core::pin::Pin<&mut Self>,
        _cx: &mut core::task::Context<'_>,
    ) -> core::task::Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
        let chunk = (!self.0.is_empty()).then(|| self.0.remove(0));
        core::task::Poll::Ready(chunk.map(|chunk| Ok(http_body::Frame::data(chunk.into()))))
    }
}

#[test]
fn adp_2_the_body_limit_layer_gives_the_problem_document_for_a_body_with_no_length() {
    let service = limited_service();
    let app = limit_app(&service, true);
    let body = Body::new(Chunks(vec![b"123456789", b"12345678"]));
    let request = post_to("/auth/v1/sessions/revoke", body);
    assert_eq!(request.headers().get("content-length"), None);
    let response = send(&app, request);
    assert_eq!(parts_of(response), service_problem(&service));
    let body = Body::new(Chunks(vec![b"123456789", b"12345678"]));
    let request = post_to("/auth/v1/sessions/revoke", body);
    let no_layer = send(&limit_app(&service, false), request);
    assert_eq!(parts_of(no_layer), service_problem(&service));
}

/// A request body with no known length that gives an error after one chunk of 4 bytes.
struct Broken(bool);

impl http_body::Body for Broken {
    type Data = axum::body::Bytes;
    type Error = std::io::Error;

    fn poll_frame(
        mut self: core::pin::Pin<&mut Self>,
        _cx: &mut core::task::Context<'_>,
    ) -> core::task::Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
        let first = core::mem::replace(&mut self.0, false);
        core::task::Poll::Ready(Some(if first {
            Ok(http_body::Frame::data(axum::body::Bytes::from_static(
                b"1234",
            )))
        } else {
            Err(std::io::Error::other("the connection broke"))
        }))
    }
}

#[test]
fn adp_2_the_body_limit_layer_keeps_a_broken_body_apart_from_a_body_over_the_limit() {
    let service = limited_service();
    let app = limit_app(&service, true);
    let request = post_to("/auth/v1/sessions/revoke", Body::new(Broken(true)));
    let (status, _, body) = parts_of(send(&app, request));
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert!(body.contains("\"code\":\"malformed_request\""), "{body}");
}

#[test]
fn adp_2_the_sensitive_headers_layer_marks_the_challenge_binding() {
    async fn handler(request: Request<Body>) -> StatusCode {
        let value = &request.headers()[pqauth_http::CHALLENGE_BINDING];
        assert!(value.is_sensitive());
        StatusCode::OK
    }
    let app = Router::new()
        .route("/me", post(handler))
        .layer(pqauth_axum::sensitive_headers());
    let request = Request::builder()
        .method(Method::POST)
        .uri("/me")
        .header("x-pqauth-challenge", "binding")
        .body(Body::empty())
        .unwrap();
    assert_eq!(send(&app, request).status(), StatusCode::OK);
}

/// The `Origin` values that the CORS layer must refuse (ADP-2, API-5).
const REFUSED: [&[u8]; 5] = [
    b"null",
    b"https://app.example/path",
    b"https://app.example:8443",
    b"not an origin",
    b"https://app.\xffexample",
];

/// A preflight request, or an ordinary POST request, from the `Origin` value `origin`.
fn from_origin(origin: &[u8], preflight: bool) -> Request<Body> {
    let origin = axum::http::HeaderValue::from_bytes(origin).unwrap();
    let mut request = Request::builder().uri("/api/me").header("origin", origin);
    request = if preflight {
        request
            .method(Method::OPTIONS)
            .header("access-control-request-method", "POST")
    } else {
        request.method(Method::POST)
    };
    request.body(Body::empty()).unwrap()
}

#[test]
fn adp_2_the_cors_layer_refuses_each_origin_that_is_not_trusted() {
    let app = cors_app(&service());
    for origin in REFUSED {
        for preflight in [true, false] {
            let response = send(&app, from_origin(origin, preflight));
            let case = format!("{} preflight={preflight}", origin.escape_ascii());
            assert_eq!(
                header(&response, "access-control-allow-origin"),
                None,
                "{case}"
            );
            assert_eq!(
                header(&response, "access-control-allow-credentials"),
                None,
                "{case}"
            );
        }
    }
}

#[test]
fn api_5_the_cors_layer_gives_the_same_answer_as_the_service_for_case_and_default_port() {
    let service = service();
    let app = cors_app(&service);
    for origin in ["https://APP.example", "https://app.example:443", TRUSTED] {
        let trusted = service.trusts_origin(origin);
        for preflight in [true, false] {
            let response = send(&app, from_origin(origin.as_bytes(), preflight));
            let allowed = header(&response, "access-control-allow-origin");
            let credentials = header(&response, "access-control-allow-credentials");
            let case = format!("{origin} preflight={preflight}");
            assert_eq!(allowed, trusted.then_some(origin), "{case}");
            assert_eq!(credentials, trusted.then_some("true"), "{case}");
        }
    }
}

#[test]
fn adp_2_the_cors_layer_varies_on_the_origin() {
    let app = cors_app(&service());
    for origin in [TRUSTED, OTHER] {
        for preflight in [true, false] {
            let response = send(&app, from_origin(origin.as_bytes(), preflight));
            let vary: Vec<String> = response
                .headers()
                .get_all("vary")
                .iter()
                .flat_map(|value| value.to_str().unwrap().split(','))
                .map(|value| value.trim().to_ascii_lowercase())
                .collect();
            assert!(
                vary.iter().any(|value| value == "origin"),
                "{origin} preflight={preflight}: {vary:?}"
            );
        }
    }
}
