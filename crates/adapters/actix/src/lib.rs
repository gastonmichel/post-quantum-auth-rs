//! The actix-web adapter of pqauth (ADP-4).
//!
//! The crate contains the helper that mounts the service of `pqauth-http` in
//! an actix-web `App`, the session middleware, the extractors of the session
//! and of the client address, and their rejection type. A rejection is the
//! same problem document that the auth routes return.
//!
//! ```text
//! HttpServer::new(move || {
//!     App::new()
//!         .wrap(pqauth_actix::middleware(auth.clone()))
//!         .app_data(web::Data::new(auth.clone()))
//!         .service(pqauth_actix::scope("/auth", auth.clone()))
//!         .route("/api/me", web::get().to(me))
//! })
//!
//! async fn me(session: pqauth_actix::Session) -> impl Responder { … }
//! ```
//!
//! actix-web does not use tower, and it has its own HTTP types. Thus the
//! adapter converts the request to the `http` types, calls the same
//! [`AuthService`], and converts the response back.
//!
//! The extractors have the same names and the same semantics as the
//! extractors of the axum adapter. They get the [`AuthService`] from the app
//! data `web::Data<AuthService>`.
//!
//! The scope and the extractors get the socket peer address of the request
//! (ADP-4, ADP-8). If the request has no peer address, they read a
//! [`PeerAddress`] that the application put in the request extensions. If the
//! request has neither, the client address is unknown.
//!
//! The session extractors read the [`ResolvedSession`] that the session
//! middleware of [`middleware`] puts in the request extensions (ADP-1). If the
//! extensions contain no session, the request has no session. If the request
//! failed the cross-site check of the middleware, `Session` and `Fresh` give
//! the problem `origin_not_allowed`. `Session` and `OptionalSession` also give
//! the stored session if the app data has no `web::Data<AuthService>`, because
//! the middleware examined it.
//!
//! # The metadata of the OAuth provider
//!
//! RFC 8414 puts the metadata of an issuer with a path at the root of the host, not under the
//! mount point. If you use the OAuth provider, also send this one path to the service (OAP-13).
//! The last part of the path is the mount point. A scope with an empty path keeps the full path,
//! and the guard makes sure that the scope takes no other request:
//!
//! ```text
//! const METADATA: &str = "/.well-known/oauth-authorization-server/auth";
//!
//! let metadata = guard::fn_guard(|cx| cx.head().uri.path() == METADATA);
//! App::new()
//!     .service(pqauth_actix::scope("", auth.clone()).guard(metadata))
//!     .service(pqauth_actix::scope("/auth", auth.clone()))
//! ```
//!
//! If an OAuth resource is on the host of pqauth, let the guard also accept its path. RFC 9728
//! puts the metadata of the resource `/mcp` at `/.well-known/oauth-protected-resource/mcp`
//! (OAP-15).
//!
//! # The cookies
//!
//! The adapter writes and parses no cookie itself. `pqauth-http` writes the
//! `Set-Cookie` headers, and the adapter copies them (DEP-2).
#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )
)]

use core::convert::Infallible;
use core::future::{Future, Ready, ready};
use core::net::IpAddr;
use core::pin::Pin;
use core::task::{Context, Poll};
use std::rc::Rc;

use actix_web::body::{BodyStream, EitherBody, MessageBody};
use actix_web::dev::{Payload, ResourceDef, Service, ServiceRequest, ServiceResponse, Transform};
use actix_web::http::StatusCode;
use actix_web::http::header::{HeaderMap, HeaderName, HeaderValue, SET_COOKIE};
use actix_web::web::{self, Bytes};
use actix_web::{
    FromRequest, HttpMessage as _, HttpRequest, HttpResponse, ResponseError, Scope, guard,
};
use pqauth_core::contracts::Bearer;
use pqauth_core::route::Requirement;
use pqauth_core::session::ResolvedSession;
use pqauth_core::{AuthError, BoxError, ErrorCode};
use pqauth_http::{AuthBody, AuthLayer, AuthService, LayerBearer, OriginRefused, PeerAddress};

/// Gives the scope that mounts the auth routes under `path` (ADP-4).
///
/// Build the service with no mount point: the scope removes the prefix of
/// the path before the service gets the request.
///
/// A request that has an escape in the mount point is not a request of the
/// scope, for example `/%61uth/v1/devices` (ADP-1). The application gets it.
/// This rule also applies to a path parameter, for example `/{tenant}/auth`,
/// and to each escape, for example `%2F`.
///
/// A request that has a dot segment or an empty segment in the mount point gets
/// `404`, for example `/../auth/v1/devices` for `/{tenant}/auth` (ADP-1).
///
/// # A scope in an outer scope
///
/// The mount point is then the path of the outer scope and `path`. No auth
/// route answers a request that has an escape in one of the two. But actix-web
/// does not give the path of the outer scope to a guard. Thus this function
/// answers `404` in place of the application in these conditions:
///
/// - `path` is empty, for example in the outer scope `/api`.
/// - `path` also matches the raw path before the escape. Examples are `/auth`
///   in the outer scope `/auth`, and `/{tenant}` in the outer scope `/api`.
///
/// If the application must get each such request, mount the scope directly in
/// the `App`, with the full path.
///
/// Do not use a regular expression with alternatives in `path`, for example
/// `/{tenant:a|b}`. The guard reads the raw path, and actix-web reads a decoded
/// path. Thus the two can match a different prefix for a request with an escape.
/// No auth route answers such a request, but the application or pqauth can
/// answer it.
///
/// The service reads the payload as a stream, with its body limit. The scope puts
/// the socket peer address in a [`PeerAddress`] extension (ADP-8).
#[must_use]
pub fn scope(path: &str, service: AuthService) -> Scope {
    let prefix = ResourceDef::root_prefix(path);
    web::scope(path)
        .guard(guard::fn_guard(move |cx| {
            has_literal_prefix(&cx.head().uri, &prefix)
        }))
        .default_service(web::to(
            move |request: HttpRequest, payload: web::Payload| {
                let service = service.clone();
                async move { forward(&service, &request, BodyStream::new(payload)).await }
            },
        ))
}

/// Gives `false` if the mount point of the raw path in `uri` has an escape (ADP-1).
///
/// What the escape decodes to has no effect. The guard does not know the paths
/// of the outer scopes. Thus the function looks for `prefix` after each slash,
/// and the text before its end must have no escape. The result can be `true`
/// for a mount point with an escape. Then [`unprefixed`] refuses the path.
fn has_literal_prefix(uri: &actix_web::http::Uri, prefix: &ResourceDef) -> bool {
    let raw = uri.path();
    let Some(escape) = raw.find('%') else {
        return true;
    };
    raw.match_indices('/')
        .take_while(|(start, _)| *start < escape)
        .filter_map(|(start, _)| Some(start + prefix.find_match(raw.get(start..)?)?))
        .any(|end| end <= escape)
}

/// Answers one request of the scope with the service (ADP-4).
///
/// The service reads `body` itself, after the checks and the rate limit (ARC-7).
async fn forward(
    service: &AuthService,
    request: &HttpRequest,
    body: impl MessageBody<Error: Into<BoxError>> + Unpin,
) -> HttpResponse {
    let Some(path) = unprefixed(request) else {
        // The guard of the scope did not find the escape in the prefix, or the prefix has a
        // dot segment or an empty segment (ADP-1, ADP-4).
        // The end of the path can be a route with the OAuth error form. The path `/` is not a route.
        let parts = parts(request, "/");
        let error = AuthError::new(ErrorCode::NotFound);
        return parts.map_or_else(
            || HttpResponse::BadRequest().finish(),
            |parts| respond(service.problem(&parts, &error)),
        );
    };
    let Some(parts) = parts(request, path) else {
        return HttpResponse::BadRequest().finish();
    };
    let request = http::Request::from_parts(parts, Incoming(body));
    respond(service.handle(request).await)
}

/// The payload of actix-web as the body of an `http` request (ADP-1, ADP-4).
///
/// The service reads it with its body limit. The payload is not `Send`. This is
/// permitted, because each worker of actix-web has one thread and
/// [`AuthService::handle`] does not send the body to a different thread.
struct Incoming<B>(B);

impl<B: MessageBody + Unpin> http_body::Body for Incoming<B> {
    type Data = Bytes;
    type Error = B::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<http_body::Frame<Bytes>, B::Error>>> {
        let chunk = Pin::new(&mut self.0).poll_next(cx);
        chunk.map_ok(http_body::Frame::data)
    }
}

/// Gives the raw path of `request` after the prefix of the scope (ADP-4).
///
/// actix-web matches the scope on a path with decoded escapes. The kernel
/// matches its routes on the raw path, as with the axum adapter. Thus the
/// function removes the decoded prefix from the raw path. If the raw path does
/// not start with this literal prefix, the function gives `None`.
///
/// actix-web does not decode `%2F`, `%25` and `%2B`. Thus a prefix that has a
/// percent sign also gives `None`: a mount point has no escape (ADP-1). The
/// prefix is the full prefix, with the outer scopes and the path parameters. A
/// prefix with a dot segment or an empty segment also gives `None` (ADP-1).
fn unprefixed(request: &HttpRequest) -> Option<&str> {
    let info = request.match_info();
    let decoded = info.as_str();
    let prefix = decoded.get(..decoded.len().checked_sub(info.unprocessed().len())?)?;
    let refused = |segment: &str| segment.contains('%') || matches!(segment, "" | "." | "..");
    if prefix.split('/').skip(1).any(refused) {
        return None;
    }
    let rest = request.path().strip_prefix(prefix)?;
    (rest.is_empty() || rest.starts_with('/')).then_some(rest)
}

/// Converts the head of `request` to the `http` types, with the path `path` (ADP-4).
///
/// The parts get a [`PeerAddress`] extension with the socket peer address. If
/// the request has no peer address, they get the [`PeerAddress`] that the
/// application put in the request extensions (ADP-8).
fn parts(request: &HttpRequest, path: &str) -> Option<http::request::Parts> {
    let path = if path.is_empty() { "/" } else { path };
    let uri = match request.query_string() {
        "" => path.to_owned(),
        query => format!("{path}?{query}"),
    };
    let mut builder = http::Request::builder()
        .method(request.method().as_str())
        .uri(uri);
    for (name, value) in request.headers() {
        builder = builder.header(name.as_str(), value.as_bytes());
    }
    let (mut parts, ()) = builder.body(()).ok()?.into_parts();
    let peer = request
        .peer_addr()
        .map(|peer| PeerAddress(peer.ip()))
        .or_else(|| request.extensions().get::<PeerAddress>().copied());
    if let Some(peer) = peer {
        parts.extensions.insert(peer);
    }
    // AKY-1: an auth route under the middleware uses the bearer of the middleware again.
    if let Some(found) = request.extensions().get::<LayerBearer>() {
        parts.extensions.insert(found.clone());
    }
    Some(parts)
}

/// Converts a header value to the actix-web type. A sensitive value stays sensitive (CRY-5).
fn header_value(value: &http::HeaderValue) -> Option<HeaderValue> {
    let mut converted = HeaderValue::from_bytes(value.as_bytes()).ok()?;
    converted.set_sensitive(value.is_sensitive());
    Some(converted)
}

/// Converts a response of the service to the actix-web types (ADP-4).
fn respond(response: http::Response<AuthBody>) -> HttpResponse {
    Reply::from(response).to_response()
}

/// A response of the service, in the actix-web types (ADP-4).
///
/// Each header value stays a separate value. Thus each `Set-Cookie` stays a
/// separate header.
#[derive(Debug)]
struct Reply {
    status: StatusCode,
    headers: Vec<(HeaderName, HeaderValue)>,
    /// The body in the type of `pqauth-http`. Its `Debug` form shows no content.
    body: AuthBody,
}

impl From<http::Response<AuthBody>> for Reply {
    fn from(response: http::Response<AuthBody>) -> Self {
        let (parts, body) = response.into_parts();
        let status = StatusCode::from_u16(parts.status.as_u16())
            .unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        let headers = parts
            .headers
            .iter()
            .filter_map(|(name, value)| {
                Some((
                    HeaderName::from_bytes(name.as_str().as_bytes()).ok()?,
                    header_value(value)?,
                ))
            })
            .collect();
        Self {
            status,
            headers,
            body,
        }
    }
}

impl Reply {
    fn to_response(&self) -> HttpResponse {
        let mut builder = HttpResponse::build(self.status);
        for header in &self.headers {
            builder.append_header(header.clone());
        }
        builder.body(Bytes::copy_from_slice(self.body.bytes()))
    }
}

/// The rejection of an extractor: the problem document of the auth routes (ADP-4, API-3).
///
/// If the app data has no `web::Data<AuthService>`, the rejection is a `500`
/// response with no body.
#[derive(Debug)]
pub struct Rejection(Reply);

impl Rejection {
    /// Makes the problem of `error` for `request`, with the service of the app data.
    fn new(request: &HttpRequest, error: &AuthError) -> Self {
        let problem = service(request)
            .zip(parts(request, request.path()))
            .map(|(service, parts)| service.application_problem(&parts, error));
        Self(problem.map_or_else(
            || Reply {
                status: StatusCode::INTERNAL_SERVER_ERROR,
                headers: Vec::new(),
                body: AuthBody::empty(),
            },
            Reply::from,
        ))
    }
}

impl core::fmt::Display for Rejection {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "pqauth refused the request with status {}",
            self.0.status
        )
    }
}

impl ResponseError for Rejection {
    fn status_code(&self) -> StatusCode {
        self.0.status
    }

    fn error_response(&self) -> HttpResponse {
        self.0.to_response()
    }
}

/// Gives the service of the app data `web::Data<AuthService>` (ADP-4).
fn service(request: &HttpRequest) -> Option<&AuthService> {
    request
        .app_data::<web::Data<AuthService>>()
        .map(web::Data::get_ref)
}

/// The session of the request. With no session, the rejection is a `401` problem (ADP-4).
#[derive(Debug, Clone)]
pub struct Session(pub ResolvedSession);

impl FromRequest for Session {
    type Error = Rejection;
    type Future = Ready<Result<Self, Rejection>>;

    fn from_request(request: &HttpRequest, _: &mut Payload) -> Self::Future {
        let session = request.extensions().get::<ResolvedSession>().cloned();
        ready(
            session
                .map(Self)
                .ok_or_else(|| Rejection::new(request, &no_session(request))),
        )
    }
}

/// Gives the error of a request with no session (ADP-1, ADP-4).
///
/// A request that failed the cross-site check of the middleware gets
/// `origin_not_allowed`. A request with an API key gets `permission_denied`, as on an auth
/// route (AKY-1). Each other request gets `unauthenticated`.
fn no_session(request: &HttpRequest) -> AuthError {
    let code = if request.extensions().get::<OriginRefused>().is_some() {
        ErrorCode::OriginNotAllowed
    } else if request.extensions().get::<Bearer>().is_some() {
        ErrorCode::PermissionDenied
    } else {
        ErrorCode::Unauthenticated
    };
    AuthError::new(code)
}

/// The session of the request, or `None` for an anonymous request (ADP-4).
#[derive(Debug, Clone)]
pub struct OptionalSession(pub Option<ResolvedSession>);

impl FromRequest for OptionalSession {
    type Error = Infallible;
    type Future = Ready<Result<Self, Infallible>>;

    fn from_request(request: &HttpRequest, _: &mut Payload) -> Self::Future {
        ready(Ok(Self(
            request.extensions().get::<ResolvedSession>().cloned(),
        )))
    }
}

/// A fresh session (SES-5). A session that is not fresh gets a `403` problem, and no session gets a `401` problem (ADP-4).
#[derive(Debug, Clone, Copy)]
pub struct Fresh;

impl FromRequest for Fresh {
    type Error = Rejection;
    type Future = Pin<Box<dyn Future<Output = Result<Self, Rejection>>>>;

    fn from_request(request: &HttpRequest, _: &mut Payload) -> Self::Future {
        let request = request.clone();
        Box::pin(async move {
            let session = request.extensions().get::<ResolvedSession>().cloned();
            let anonymous = session.is_none();
            let checked = match service(&request) {
                Some(service) => {
                    service
                        .require_with_methods(session, Requirement::FreshSession)
                        .await
                }
                None => Err(AuthError::new(ErrorCode::Internal)),
            };
            checked.map(|()| Self).map_err(|error| {
                let error = if anonymous {
                    no_session(&request)
                } else {
                    error
                };
                Rejection::new(&request, &error)
            })
        })
    }
}

/// The client address of the request, or `None` if the service does not know it (ADP-8).
///
/// The address comes from the source of the configuration of the service. The
/// extractor trusts a forwarding header only from a configured proxy. If the
/// app data has no `web::Data<AuthService>`, the rejection is a `500` response.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClientAddress(pub Option<IpAddr>);

impl FromRequest for ClientAddress {
    type Error = Rejection;
    type Future = Ready<Result<Self, Rejection>>;

    fn from_request(request: &HttpRequest, _: &mut Payload) -> Self::Future {
        let address = service(request).map(|service| {
            Self(parts(request, request.path()).and_then(|parts| service.client_address(&parts)))
        });
        ready(address.ok_or_else(|| Rejection::new(request, &AuthError::new(ErrorCode::Internal))))
    }
}

/// Gives the session middleware to put on the `App` with `App::wrap` (ADP-1, ADP-4).
///
/// The middleware resolves the session one time for each request. The
/// session extractors then read the session that it stores in the request
/// extensions. The middleware uses the [`AuthLayer`] of `pqauth-http`. Thus
/// it has the same behavior as the layer of the axum adapter:
///
/// - It applies the cross-site check of the auth routes to an unsafe method
///   with a cookie credential. If the check fails, it stores no session.
/// - If a failure stops the resolve of the session, it gives the problem
///   document of a route, and it does not call the route.
/// - It sets the session cookie of an extended session again, or it clears a
///   stale session cookie. A session cookie that the route sets stays.
/// - If the inner service gives an error, the error stays the same. The
///   response that actix-web makes from it also gets this session cookie.
/// - It removes each session and each cross-site refusal that an outer
///   middleware put in the request extensions before it stores its result.
/// - If it cannot convert the request to the `http` types, it gives the
///   problem `malformed_request`, and it does not call the route.
#[must_use]
pub fn middleware(service: AuthService) -> Middleware {
    Middleware {
        layer: AuthLayer::new(&service),
        service,
    }
}

/// The session middleware that [`middleware`] gives (ADP-1, ADP-4).
#[derive(Debug, Clone)]
pub struct Middleware {
    layer: AuthLayer,
    service: AuthService,
}

impl<S, B> Transform<S, ServiceRequest> for Middleware
where
    S: Service<ServiceRequest, Response = ServiceResponse<B>, Error = actix_web::Error> + 'static,
    B: MessageBody + 'static,
{
    type Response = ServiceResponse<EitherBody<B>>;
    type Error = actix_web::Error;
    type Transform = MiddlewareService<S>;
    type InitError = ();
    type Future = Ready<Result<MiddlewareService<S>, ()>>;

    fn new_transform(&self, service: S) -> Self::Future {
        ready(Ok(MiddlewareService {
            layer: self.layer.clone(),
            service: self.service.clone(),
            inner: Rc::new(service),
        }))
    }
}

/// The service of the [`Middleware`] (ADP-1, ADP-4).
#[derive(Debug)]
pub struct MiddlewareService<S> {
    layer: AuthLayer,
    service: AuthService,
    inner: Rc<S>,
}

impl<S, B> Service<ServiceRequest> for MiddlewareService<S>
where
    S: Service<ServiceRequest, Response = ServiceResponse<B>, Error = actix_web::Error> + 'static,
    B: MessageBody + 'static,
{
    type Response = ServiceResponse<EitherBody<B>>;
    type Error = actix_web::Error;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, actix_web::Error>>>>;

    fn poll_ready(&self, cx: &mut Context<'_>) -> Poll<Result<(), actix_web::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&self, request: ServiceRequest) -> Self::Future {
        let mut probe = tower_layer::Layer::layer(&self.layer, Probe);
        let inner = Rc::clone(&self.inner);
        let service = self.service.clone();
        Box::pin(async move {
            let Some(parts) = parts(request.request(), request.path()) else {
                // The request fails closed: the middleware did not examine it (ADP-1).
                let reply = unreadable(&service, &request);
                let response = request.into_response(respond(reply));
                return Ok(response.map_into_right_body());
            };
            let probed =
                tower_service::Service::call(&mut probe, http::Request::from_parts(parts, ()));
            let reply = match probed.await {
                Ok(reply) => reply,
                Err(never) => match never {},
            };
            // A probe response that is not marked is the problem of the layer (ADP-1).
            if reply.extensions().get::<Passed>().is_none() {
                let response = request.into_response(respond(reply));
                return Ok(response.map_into_right_body());
            }
            let (head, _) = reply.into_parts();
            // Only the result of this probe stays in the extensions (ADP-1).
            request.extensions_mut().remove::<ResolvedSession>();
            request.extensions_mut().remove::<OriginRefused>();
            request.extensions_mut().remove::<Bearer>();
            request.extensions_mut().remove::<LayerBearer>();
            if let Some(found) = head.extensions.get::<LayerBearer>() {
                request.extensions_mut().insert(found.clone());
            }
            if let Some(bearer) = head.extensions.get::<Bearer>() {
                request.extensions_mut().insert(bearer.clone());
            }
            if let Some(session) = head.extensions.get::<ResolvedSession>() {
                request.extensions_mut().insert(session.clone());
            }
            if let Some(refused) = head.extensions.get::<OriginRefused>() {
                request.extensions_mut().insert(*refused);
            }
            match inner.call(request).await {
                Ok(mut response) => {
                    add_cookies(response.headers_mut(), &head.headers);
                    Ok(response.map_into_left_body())
                }
                Err(mut error) => {
                    // The error does not give the request back, and a clone of the request
                    // causes a panic in the router. Thus the error stays an error, and
                    // actix-web adds the cookies when it makes the response.
                    error.add_response_mapper(move |mut response| {
                        add_cookies(response.headers_mut(), &head.headers);
                        response
                    });
                    Err(error)
                }
            }
        })
    }
}

/// Gives the `400 malformed_request` problem of a request that the middleware cannot convert (ADP-1).
///
/// The problem has the request identifier of the request, if it has a valid one.
fn unreadable(service: &AuthService, request: &ServiceRequest) -> http::Response<AuthBody> {
    let mut builder = http::Request::builder();
    // The kernel examines all the fields together (ADP-1).
    for id in request.headers().get_all("x-request-id") {
        builder = builder.header("x-request-id", id.as_bytes());
    }
    let parts = builder.body(()).map_or_else(
        |_| http::Request::new(()).into_parts().0,
        |r| r.into_parts().0,
    );
    service.problem(&parts, &AuthError::new(ErrorCode::MalformedRequest))
}

/// Adds each `Set-Cookie` of the layer to the headers of the route (ADP-1).
///
/// The layer sets only the session cookie. If the route sets a cookie with
/// the same name, the cookie of the route stays the last one, and the
/// adapter does not add the cookie of the layer.
fn add_cookies(route: &mut HeaderMap, layer: &http::HeaderMap) {
    for cookie in layer.get_all(http::header::SET_COOKIE) {
        let bytes = cookie.as_bytes();
        let name = bytes
            .iter()
            .position(|byte| *byte == b'=')
            .and_then(|end| bytes.get(..=end))
            .unwrap_or(bytes);
        let route_sets_it = route
            .get_all(SET_COOKIE)
            .any(|header| header.as_bytes().starts_with(name));
        if !route_sets_it && let Some(value) = header_value(cookie) {
            route.append(SET_COOKIE, value);
        }
    }
}

/// The inner service of the [`AuthLayer`] in the [`Middleware`] (ADP-1, ADP-4).
///
/// The layer calls the probe in place of the route. The probe gives back the
/// request extensions that the layer set, in a response marked with
/// [`Passed`]. The middleware then calls the route of actix-web.
#[derive(Debug, Clone, Copy)]
struct Probe;

/// The mark of a response of the [`Probe`].
#[derive(Debug, Clone, Copy)]
struct Passed;

impl tower_service::Service<http::Request<()>> for Probe {
    type Response = http::Response<AuthBody>;
    type Error = Infallible;
    type Future = Ready<Result<http::Response<AuthBody>, Infallible>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Infallible>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, request: http::Request<()>) -> Self::Future {
        let (parts, ()) = request.into_parts();
        let mut response = http::Response::new(AuthBody::empty());
        *response.extensions_mut() = parts.extensions;
        response.extensions_mut().insert(Passed);
        ready(Ok(response))
    }
}

#[cfg(test)]
mod tests {
    use core::net::SocketAddr;
    use std::collections::VecDeque;

    use actix_web::body::BodySize;
    use actix_web::error::PayloadError;
    use actix_web::test::TestRequest;
    use pqauth_testkit::{TestPorts, now_or_never};

    use super::*;

    /// A body that the client sends in chunks, with no size before it. When there is no more
    /// chunk, a body that `stops` gives no end.
    struct Sent {
        chunks: VecDeque<Result<Bytes, PayloadError>>,
        stops: bool,
        /// The number of times that the service asked for a chunk.
        polls: Rc<core::cell::Cell<usize>>,
    }

    impl MessageBody for Sent {
        type Error = PayloadError;

        fn size(&self) -> BodySize {
            BodySize::Stream
        }

        fn poll_next(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
        ) -> Poll<Option<Result<Bytes, PayloadError>>> {
            self.polls.set(self.polls.get() + 1);
            match self.chunks.pop_front() {
                None if self.stops => Poll::Pending,
                chunk => Poll::Ready(chunk),
            }
        }
    }

    /// Sends a body to the POST route `/v1/reauthenticate` with `headers`. It gives the status and
    /// the code of the reply, and the number of polls of the body. With no reply, the service waits
    /// for the body.
    fn post(
        chunks: impl IntoIterator<Item = Result<Vec<u8>, PayloadError>>,
        stops: bool,
        headers: &[(&'static str, &'static str)],
    ) -> (Option<(u16, String)>, usize) {
        let auth = pqauth_testkit::builder(&TestPorts::new()).unwrap();
        let service = AuthService::builder(auth.build().unwrap())
            .client_address(pqauth_http::ClientAddressSource::Socket)
            .build()
            .unwrap();
        let mut request = TestRequest::post()
            .uri("/v1/reauthenticate")
            .insert_header(("content-type", "application/json"))
            .peer_addr(SocketAddr::from(([192, 0, 2, 10], 50_000)));
        for header in headers {
            request = request.insert_header(*header);
        }
        let polls = Rc::default();
        let body = Sent {
            chunks: chunks.into_iter().map(|c| c.map(Bytes::from)).collect(),
            stops,
            polls: Rc::clone(&polls),
        };
        let reply = now_or_never(forward(&service, &request.to_http_request(), body));
        let reply = reply.map(|reply| {
            let status = reply.status().as_u16();
            let body = reply.into_body().try_into_bytes().unwrap();
            let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
            (status, body["code"].as_str().unwrap().to_owned())
        });
        (reply, polls.get())
    }

    const LIMIT: usize = 64 * 1024;

    #[test]
    fn arc_7_adp_4_a_body_with_no_length_stops_at_the_first_chunk_above_the_limit() {
        // The two chunks have the size of the limit. The third poll finds the end of the body. The
        // service then examines the credential, before it parses the body.
        let half = || Ok(vec![b' '; LIMIT / 2]);
        let (reply, polls) = post([half(), half()], false, &[]);
        assert_eq!(
            (reply, polls),
            (Some((401, "unauthenticated".to_owned())), 3)
        );
        // One byte more. The service does not ask for the chunk after it.
        let one = || Ok(vec![b' ']);
        let (reply, polls) = post([half(), half(), one(), half()], false, &[]);
        assert_eq!(
            (reply, polls),
            (Some((413, "malformed_request".to_owned())), 3)
        );
    }

    #[test]
    fn arc_7_adp_4_a_refused_request_does_not_read_the_body() {
        let evil = ("origin", "https://evil.example");
        let (reply, polls) = post([Ok(vec![b' '; LIMIT + 1])], true, &[evil]);
        assert_eq!(
            (reply, polls),
            (Some((403, "origin_not_allowed".to_owned())), 0)
        );
    }

    #[test]
    fn adp_1_adp_4_a_client_that_stops_in_the_middle_of_the_body_gets_no_route() {
        // The connection closes: actix-web gives an error.
        let start = || Ok(b"{\"method\":".to_vec());
        let broken = Err(PayloadError::Incomplete(None));
        let (reply, polls) = post([start(), broken], false, &[]);
        assert_eq!(
            (reply, polls),
            (Some((400, "malformed_request".to_owned())), 2)
        );
        // The connection stays open: the service waits, and it does not use the first part.
        let (reply, polls) = post([start()], true, &[]);
        assert_eq!((reply, polls), (None, 2));
    }

    /// CRY-5: a log line can contain the `Debug` form of a rejection.
    #[test]
    fn cry_5_the_debug_form_of_a_reply_shows_no_content_of_the_body() {
        let body = AuthBody::from(r#"{"session_token":"pqs_secret"}"#);
        let reply = Reply::from(http::Response::new(body));
        let text = format!("{:?}", Rejection(reply));
        assert!(text.contains("[REDACTED] (30 bytes)"), "{text}");
        assert!(!text.contains("pqs_secret"), "{text}");
    }

    #[test]
    fn adp_4_an_auth_response_with_more_than_one_set_cookie_gives_each_as_a_separate_header() {
        let mut response = http::Response::new(AuthBody::empty());
        for cookie in [
            "__Host-pqauth.session=a; Path=/; Secure",
            "challenge=; Max-Age=0",
        ] {
            response.headers_mut().append(
                http::header::SET_COOKIE,
                http::HeaderValue::from_static(cookie),
            );
        }
        let converted = respond(response);
        let cookies: Vec<&[u8]> = converted
            .headers()
            .get_all(SET_COOKIE)
            .map(HeaderValue::as_bytes)
            .collect();
        assert_eq!(
            cookies,
            [
                b"__Host-pqauth.session=a; Path=/; Secure".as_slice(),
                b"challenge=; Max-Age=0".as_slice()
            ]
        );
    }

    #[test]
    fn cry_5_the_set_cookie_header_of_a_route_is_sensitive_and_the_client_gets_its_value() {
        let mut cookie = http::HeaderValue::from_static("__Host-pqauth.session=pqs_secret");
        cookie.set_sensitive(true);
        let mut response = http::Response::new(AuthBody::empty());
        let headers = response.headers_mut();
        headers.append(http::header::SET_COOKIE, cookie);
        headers.append("x-request-id", http::HeaderValue::from_static("req-1"));
        let reply = Reply::from(response);
        let text = format!("{reply:?}");
        assert!(!text.contains("pqs_secret"), "{text}");
        assert!(text.contains("req-1"), "{text}");
        let converted = reply.to_response();
        let cookie = converted.headers().get(SET_COOKIE).unwrap();
        assert!(cookie.is_sensitive());
        assert_eq!(cookie, "__Host-pqauth.session=pqs_secret");
    }
}
