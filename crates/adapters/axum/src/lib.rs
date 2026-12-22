//! The axum adapter of pqauth (ADP-3).
//!
//! The crate contains the helper that mounts the service of `pqauth-http` in
//! an axum `Router`, the extractors of the session and of the client address,
//! and their rejection type. A rejection is the same problem document that
//! the auth routes return.
//!
//! ```text
//! let app = Router::new()
//!     .nest_service("/auth", pqauth_axum::service(auth.clone()))
//!     .route("/api/me", get(me))
//!     .with_state(auth.clone())
//!     .layer(pqauth_axum::layer(auth));
//!
//! async fn me(session: pqauth_axum::Session) -> String { … }
//! ```
//!
//! The extractors get the [`AuthService`] from the state of the router, with
//! `FromRef`.
//!
//! The service and the address extractor get the socket peer address from
//! the `ConnectInfo<SocketAddr>` extension of the request (ADP-3, ADP-8).
//! Thus, serve the application with
//! `into_make_service_with_connect_info::<SocketAddr>()`. If the request has
//! no `ConnectInfo`, they read a [`PeerAddress`] that the application set.
//! If the request has neither, the client address is unknown.
//!
//! The session extractors read the [`ResolvedSession`] that the session layer
//! of [`layer`] puts in the request extensions (ADP-1). If the extensions
//! contain no session, the request has no session. If the request failed the
//! cross-site check of the layer, `Session` and `Fresh` give the problem
//! `origin_not_allowed`.
//!
//! # The metadata of the OAuth provider
//!
//! RFC 8414 puts the metadata of an issuer with a path at the root of the host, not under the
//! mount point. If you use the OAuth provider, also send this one path to the service (OAP-13).
//! The last part of the path is the mount point:
//!
//! ```text
//! let app = Router::new()
//!     .nest_service("/auth", pqauth_axum::service(auth.clone()))
//!     .route_service(
//!         "/.well-known/oauth-authorization-server/auth",
//!         pqauth_axum::service(auth),
//!     );
//! ```
//!
//! If an OAuth resource is on the host of pqauth, add its path in the same way. RFC 9728 puts the
//! metadata of the resource `/mcp` at `/.well-known/oauth-protected-resource/mcp` (OAP-15).
//!
//! # The `tower-http` feature
//!
//! The optional `tower-http` feature gives preconfigured layers of
//! tower-http (ADP-2). Add the CORS layer of the auth routes with one call:
//!
//! ```text
//! let app = Router::new()
//!     .nest_service("/auth", pqauth_axum::service(auth.clone()))
//!     .route("/api/me", get(me))
//!     .layer(pqauth_axum::layer(auth.clone()))
//!     .layer(pqauth_axum::cors(&auth));
//! ```
//!
//! - `cors(&auth)` permits only the trusted origins, with credentials.
//! - `body_limit(&auth)` is an outer body limit with the limit of the service.
//!   A request body that is larger than the limit gets status `413` with the
//!   problem document of the service. This rule also applies to a body with
//!   no `Content-Length`.
//! - `sensitive_headers()` marks `Authorization`, `Cookie`, `Set-Cookie` and
//!   `X-Pqauth-Challenge`.
//!
//! The application adds the request id and tracing layers of tower-http
//! itself. The service does its security checks also without these layers.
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
use core::future::{Future, ready};
use core::net::{IpAddr, SocketAddr};
use core::task::{Context, Poll};

use axum::extract::{ConnectInfo, FromRef, FromRequestParts, OriginalUri};
use axum::http::request::Parts;
use axum::http::{Extensions, Request, Uri};
use axum::response::{IntoResponse, Response};
use pqauth_core::contracts::Bearer;
use pqauth_core::route::Requirement;
use pqauth_core::session::ResolvedSession;
use pqauth_core::{AuthError, ErrorCode};
use pqauth_http::{AuthBody, AuthLayer, AuthService, OriginRefused, PeerAddress};

/// Gives the service to mount with `Router::nest_service` (ADP-3).
///
/// Build the service with no mount point: `nest_service` removes the prefix
/// of the path before the service gets the request.
///
/// The service copies the peer address of `ConnectInfo` into a
/// [`PeerAddress`] extension before the auth routes read the request.
///
/// A path with an empty segment after the mount point is not a route, for
/// example `/auth//v1/devices` (ADP-1).
///
/// The mount point can have a path parameter, for example `/{tenant}/auth`. A
/// request with an escape, a dot segment or an empty segment in the mount point
/// gets `404`, for example `/a%2Fb/auth/v1/devices` (ADP-1). Thus do not use a
/// mount point that has an escape.
///
/// # An application that changes the path
///
/// The adapter compares the path of the request with the [`OriginalUri`] that
/// the `Router` puts in the request extensions. If a middleware changes the path
/// after the `Router` gets the request, the adapter cannot know the mount point.
/// Then it applies the rule to the full original path. Thus an escape, a dot
/// segment or an empty segment after the mount point also gets `404`, and also a
/// slash at the end of the path (ADP-1).
///
/// Do not remove or change the [`OriginalUri`] extension. Without it, the adapter
/// cannot examine the mount point, and an auth route can answer an incorrect path.
/// A service that is not in a `Router` has no such extension. A middleware
/// around the `Router` can change the path before the `Router` gets it. The
/// adapter then examines only the changed path.
#[must_use]
pub fn service(service: AuthService) -> RouteService {
    RouteService(service)
}

/// The service that [`service`] gives: the [`AuthService`] that gets the peer address of `ConnectInfo` (ADP-3, ADP-8).
#[derive(Debug, Clone)]
pub struct RouteService(AuthService);

impl<B> tower_service::Service<Request<B>> for RouteService
where
    AuthService: tower_service::Service<Request<B>>,
{
    type Response = <AuthService as tower_service::Service<Request<B>>>::Response;
    type Error = <AuthService as tower_service::Service<Request<B>>>::Error;
    type Future = <AuthService as tower_service::Service<Request<B>>>::Future;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.0.poll_ready(cx)
    }

    fn call(&mut self, mut request: Request<B>) -> Self::Future {
        copy_peer(request.extensions_mut());
        refuse_mount_point(&mut request);
        self.0.call(request)
    }
}

/// Gives `request` the path `/` if the prefix that axum removed is not a mount point (ADP-1).
///
/// Such a prefix has an escape, a dot segment or an empty segment. For example,
/// `nest_service` removes the prefix and also the slash after it. From
/// `/auth//v1/devices` it makes `/v1/devices`, which is a route. The path `/`
/// is not a route, thus the service then gives the problem `not_found`. The raw
/// path can be a route, for example below the mount point `/{one}/{two}/{three}`.
///
/// If the path of `request` is not the end of the original path, the function examines the full
/// original path. A path starts with a slash, thus the end always starts at a segment border.
fn refuse_mount_point<B>(request: &mut Request<B>) {
    let Some(OriginalUri(raw)) = request.extensions().get() else {
        return;
    };
    let raw = raw.path();
    // With no match, the application changed the path. The removed prefix is then not known.
    let examined = raw.strip_suffix(request.uri().path()).unwrap_or(raw);
    let refused = |segment: &str| segment.contains('%') || matches!(segment, "" | "." | "..");
    if examined.split('/').skip(1).any(refused) {
        *request.uri_mut() = Uri::default();
    }
}

/// Gives the session layer to put on the `Router` with `Router::layer` (ADP-1, ADP-3).
///
/// The layer resolves the session one time for each request. The session
/// extractors then read the session that it stores.
#[must_use]
#[expect(
    clippy::needless_pass_by_value,
    reason = "the same argument as `service`, as ADP-3 shows it"
)]
pub fn layer(service: AuthService) -> AuthLayer {
    AuthLayer::new(&service)
}

/// The rejection of an extractor: the problem document of the auth routes (ADP-3, API-3).
#[derive(Debug)]
pub struct Rejection(axum::http::Response<AuthBody>);

impl Rejection {
    fn new(service: &AuthService, parts: &Parts, error: &AuthError) -> Self {
        Self(service.application_problem(parts, error))
    }
}

impl IntoResponse for Rejection {
    fn into_response(self) -> Response {
        self.0.into_response()
    }
}

/// The session of the request. With no session, the rejection is a `401` problem (ADP-3).
#[derive(Debug, Clone)]
pub struct Session(pub ResolvedSession);

impl<S> FromRequestParts<S> for Session
where
    AuthService: FromRef<S>,
    S: Send + Sync,
{
    type Rejection = Rejection;

    fn from_request_parts(
        parts: &mut Parts,
        state: &S,
    ) -> impl Future<Output = Result<Self, Rejection>> + Send {
        let session = parts.extensions.get::<ResolvedSession>().cloned();
        ready(session.map(Self).ok_or_else(|| {
            let error = no_session(parts);
            Rejection::new(&AuthService::from_ref(state), parts, &error)
        }))
    }
}

/// Gives the error of a request with no session (ADP-1, ADP-3).
///
/// A request that failed the cross-site check of the session layer gets
/// `origin_not_allowed` (decided on 2026-12-12). A request with an API key gets
/// `permission_denied`, as on an auth route (AKY-1). Each other request gets
/// `unauthenticated`.
fn no_session(parts: &Parts) -> AuthError {
    let code = if parts.extensions.get::<OriginRefused>().is_some() {
        ErrorCode::OriginNotAllowed
    } else if parts.extensions.get::<Bearer>().is_some() {
        ErrorCode::PermissionDenied
    } else {
        ErrorCode::Unauthenticated
    };
    AuthError::new(code)
}

/// The session of the request, or `None` for an anonymous request (ADP-3).
#[derive(Debug, Clone)]
pub struct OptionalSession(pub Option<ResolvedSession>);

impl<S: Send + Sync> FromRequestParts<S> for OptionalSession {
    type Rejection = Infallible;

    fn from_request_parts(
        parts: &mut Parts,
        _state: &S,
    ) -> impl Future<Output = Result<Self, Infallible>> + Send {
        ready(Ok(Self(parts.extensions.get::<ResolvedSession>().cloned())))
    }
}

/// A fresh session (SES-5). A session that is not fresh gets a `403` problem, and no session gets a `401` problem (ADP-3).
#[derive(Debug, Clone, Copy)]
pub struct Fresh;

impl<S> FromRequestParts<S> for Fresh
where
    AuthService: FromRef<S>,
    S: Send + Sync,
{
    type Rejection = Rejection;

    fn from_request_parts(
        parts: &mut Parts,
        state: &S,
    ) -> impl Future<Output = Result<Self, Rejection>> + Send {
        let service = AuthService::from_ref(state);
        let session = parts.extensions.get::<ResolvedSession>().cloned();
        async move {
            let anonymous = session.is_none();
            service
                .require_with_methods(session, Requirement::FreshSession)
                .await
                .map(|()| Self)
                .map_err(|error| {
                    let error = if anonymous { no_session(parts) } else { error };
                    Rejection::new(&service, parts, &error)
                })
        }
    }
}

/// The client address of the request, or `None` if the service does not know it (ADP-8).
///
/// The address comes from the source of the configuration of the service. The
/// extractor trusts a forwarding header only from a configured proxy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClientAddress(pub Option<IpAddr>);

impl<S> FromRequestParts<S> for ClientAddress
where
    AuthService: FromRef<S>,
    S: Send + Sync,
{
    type Rejection = Infallible;

    fn from_request_parts(
        parts: &mut Parts,
        state: &S,
    ) -> impl Future<Output = Result<Self, Infallible>> + Send {
        copy_peer(&mut parts.extensions);
        ready(Ok(Self(AuthService::from_ref(state).client_address(parts))))
    }
}

/// Copies the peer address of `ConnectInfo` into a [`PeerAddress`] extension (ADP-3, ADP-8).
///
/// If the extensions contain no `ConnectInfo`, this function does not change
/// them. Then a [`PeerAddress`] that the application set stays.
fn copy_peer(extensions: &mut Extensions) {
    if let Some(ConnectInfo(peer)) = extensions.get::<ConnectInfo<SocketAddr>>() {
        let peer = PeerAddress(peer.ip());
        extensions.insert(peer);
    }
}

/// Gives the CORS layer of the auth routes, to put on the `Router` with `Router::layer` (ADP-2, ADP-3).
///
/// The layer permits only the origins that `service` trusts (API-5), with
/// the exact origin in `Access-Control-Allow-Origin`. It permits credentials
/// only for these origins, because the browser sends the session cookie
/// (API-4). It permits the methods of the auth routes and the request
/// headers that the service reads. It exposes only the response header
/// `Retry-After` to the page (API-3).
#[cfg(feature = "tower-http")]
pub fn cors(service: &AuthService) -> tower_http::cors::CorsLayer {
    use axum::http::Method;
    use axum::http::header::{AUTHORIZATION, CONTENT_TYPE, RETRY_AFTER};
    use pqauth_http::{CHALLENGE_BINDING, REQUEST_ID};
    use tower_http::cors::{AllowCredentials, AllowOrigin, CorsLayer};

    let trusts = |service: AuthService| {
        move |origin: &axum::http::HeaderValue, _: &Parts| {
            origin
                .to_str()
                .is_ok_and(|origin| service.trusts_origin(origin))
        }
    };
    CorsLayer::new()
        .allow_origin(AllowOrigin::predicate(trusts(service.clone())))
        .allow_credentials(AllowCredentials::predicate(trusts(service.clone())))
        .allow_methods([
            Method::GET,
            Method::POST,
            Method::PUT,
            Method::PATCH,
            Method::DELETE,
        ])
        .allow_headers([CONTENT_TYPE, AUTHORIZATION, REQUEST_ID, CHALLENGE_BINDING])
        .expose_headers([RETRY_AFTER])
}

/// Gives the outer body limit layer, with the body limit of `service` (ADP-2).
///
/// The service reads a body with the same limit also when this layer is not
/// installed (ADP-1).
#[cfg(feature = "tower-http")]
#[must_use]
pub fn body_limit(service: &AuthService) -> BodyLimitLayer {
    BodyLimitLayer {
        service: service.clone(),
        limit: tower_http::limit::RequestBodyLimitLayer::new(service.body_limit()),
    }
}

/// The outer body limit layer that [`body_limit`] gives (ADP-2).
///
/// The layer contains the `RequestBodyLimitLayer` of tower-http. A request
/// body that is larger than the limit gets status `413` with the problem
/// document of the service, on each route.
#[cfg(feature = "tower-http")]
#[derive(Debug, Clone)]
pub struct BodyLimitLayer {
    service: AuthService,
    limit: tower_http::limit::RequestBodyLimitLayer,
}

#[cfg(feature = "tower-http")]
impl<S> tower_layer::Layer<S> for BodyLimitLayer {
    type Service = BodyLimit<S>;

    fn layer(&self, inner: S) -> BodyLimit<S> {
        BodyLimit {
            service: self.service.clone(),
            inner: self.limit.layer(inner),
        }
    }
}

/// The service of the [`BodyLimitLayer`] (ADP-2).
#[cfg(feature = "tower-http")]
#[derive(Debug, Clone)]
pub struct BodyLimit<S> {
    service: AuthService,
    inner: tower_http::limit::RequestBodyLimit<S>,
}

#[cfg(feature = "tower-http")]
impl<S> tower_service::Service<Request<axum::body::Body>> for BodyLimit<S>
where
    tower_http::limit::RequestBodyLimit<S>: tower_service::Service<Request<axum::body::Body>>,
    <tower_http::limit::RequestBodyLimit<S> as tower_service::Service<
        Request<axum::body::Body>,
    >>::Response: IntoResponse,
    <tower_http::limit::RequestBodyLimit<S> as tower_service::Service<
        Request<axum::body::Body>,
    >>::Future: Send + 'static,
{
    type Response = Response;
    type Error = <tower_http::limit::RequestBodyLimit<S> as tower_service::Service<
        Request<axum::body::Body>,
    >>::Error;
    type Future =
        core::pin::Pin<Box<dyn Future<Output = Result<Response, Self::Error>> + Send + 'static>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, request: Request<axum::body::Body>) -> Self::Future {
        use axum::http::header::CONTENT_LENGTH;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};

        let (parts, body) = request.into_parts();
        let limit = self.service.body_limit();
        // The same rule as `RequestBodyLimit`: a `Content-Length` over the limit.
        let declared = parts
            .headers
            .get(CONTENT_LENGTH)
            .and_then(|value| value.to_str().ok()?.parse::<usize>().ok())
            .is_some_and(|length| length > limit);
        let over = Arc::new(AtomicBool::new(declared));
        let service = self.service.clone();
        let problem_parts = parts.clone();
        let body = axum::body::Body::new(Counted {
            body,
            read: 0,
            limit,
            over: Arc::clone(&over),
        });
        let response = self.inner.call(Request::from_parts(parts, body));
        Box::pin(async move {
            let response = response.await?;
            // A body over the limit can come with no `Content-Length` (ADP-2).
            if over.load(Ordering::Relaxed) {
                return Ok(service.body_too_large(&problem_parts).into_response());
            }
            Ok(response.into_response())
        })
    }
}

/// A request body that records when it gives more bytes than the limit (ADP-2).
///
/// The `Limited` body of tower-http stops such a body with a frame error.
/// [`BodyLimit`] then knows that the error comes from the limit, and not
/// from a broken body.
#[cfg(feature = "tower-http")]
struct Counted {
    body: axum::body::Body,
    read: usize,
    limit: usize,
    over: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

#[cfg(feature = "tower-http")]
impl http_body::Body for Counted {
    type Data = axum::body::Bytes;
    type Error = axum::Error;

    fn poll_frame(
        mut self: core::pin::Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
        let frame = core::pin::Pin::new(&mut self.body).poll_frame(cx);
        if let Poll::Ready(Some(Ok(data))) = &frame
            && let Some(data) = data.data_ref()
        {
            self.read = self.read.saturating_add(data.len());
            if self.read > self.limit {
                self.over.store(true, std::sync::atomic::Ordering::Relaxed);
            }
        }
        frame
    }

    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }

    fn size_hint(&self) -> http_body::SizeHint {
        self.body.size_hint()
    }
}

/// Gives the layer that marks the credential headers as sensitive (ADP-2).
///
/// The layer marks `Authorization`, `Cookie` and `X-Pqauth-Challenge` in the
/// request and `Set-Cookie` in the response. A log or trace layer then hides
/// their values.
#[cfg(feature = "tower-http")]
#[must_use]
pub fn sensitive_headers() -> tower_http::sensitive_headers::SetSensitiveHeadersLayer {
    use axum::http::header::{AUTHORIZATION, COOKIE, SET_COOKIE};
    use pqauth_http::CHALLENGE_BINDING;

    tower_http::sensitive_headers::SetSensitiveHeadersLayer::new([
        AUTHORIZATION,
        COOKIE,
        SET_COOKIE,
        CHALLENGE_BINDING,
    ])
}
