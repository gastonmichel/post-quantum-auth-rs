//! The actix-web adapter of pqauth (ADP-4).
//!
//! The crate contains the helper that mounts the service of `pqauth-http` in
//! an actix-web `App`.
//!
//! ```text
//! HttpServer::new(move || {
//!     App::new()
//!         .service(pqauth_actix::scope("/auth", auth.clone()))
//! })
//! ```
//!
//! actix-web does not use tower, and it has its own HTTP types. Thus the
//! adapter converts the request to the `http` types, calls the same
//! [`AuthService`], and converts the response back.
#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )
)]

use actix_web::http::StatusCode;
use actix_web::http::header::{HeaderName, HeaderValue};
use actix_web::web::{self, Bytes};
use core::convert::Infallible;
use core::future::{Ready, ready};
use core::net::IpAddr;

use actix_web::dev::Payload;
use actix_web::{FromRequest, HttpMessage as _, HttpRequest, HttpResponse, ResponseError, Scope};
use pqauth_core::route::Requirement;
use pqauth_core::session::ResolvedSession;
use pqauth_core::{AuthError, ErrorCode};
use pqauth_http::{AuthBody, AuthService, Buffered, OriginRefused, PeerAddress};

/// Gives the scope that mounts the auth routes under `path` (ADP-4).
///
/// Build the service with no mount point: the scope removes the prefix of
/// the path before the service gets the request.
///
/// The scope reads the payload with the body limit of the service. It puts
/// the socket peer address in a [`PeerAddress`] extension (ADP-8).
#[must_use]
pub fn scope(path: &str, service: AuthService) -> Scope {
    web::scope(path).default_service(web::to(
        move |request: HttpRequest, payload: web::Payload| {
            let service = service.clone();
            async move { forward(&service, &request, payload).await }
        },
    ))
}

/// Answers one request of the scope with the service (ADP-4).
async fn forward(
    service: &AuthService,
    request: &HttpRequest,
    payload: web::Payload,
) -> HttpResponse {
    let Some(parts) = parts(request, request.match_info().unprocessed()) else {
        return HttpResponse::BadRequest().finish();
    };
    let body = match payload.to_bytes_limited(service.body_limit()).await {
        Ok(Ok(body)) => body,
        // The same problem as the service gives for a body stream that broke (ADP-1).
        Ok(Err(_)) => {
            let error = AuthError::new(ErrorCode::MalformedRequest);
            return respond(service.problem(&parts, &error));
        }
        Err(_) => return respond(service.body_too_large(&parts)),
    };
    let request = http::Request::from_parts(parts, Buffered::from(body));
    respond(service.handle(request).await)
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
    Some(parts)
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
    body: Bytes,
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
                    HeaderValue::from_bytes(value.as_bytes()).ok()?,
                ))
            })
            .collect();
        Self {
            status,
            headers,
            body: Bytes::copy_from_slice(body.bytes()),
        }
    }
}

impl Reply {
    fn to_response(&self) -> HttpResponse {
        let mut builder = HttpResponse::build(self.status);
        for header in &self.headers {
            builder.append_header(header.clone());
        }
        builder.body(self.body.clone())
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
            .map(|(service, parts)| service.problem(&parts, error));
        Self(problem.map_or_else(
            || Reply {
                status: StatusCode::INTERNAL_SERVER_ERROR,
                headers: Vec::new(),
                body: Bytes::new(),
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
/// `origin_not_allowed`. Each other request gets `unauthenticated`.
fn no_session(request: &HttpRequest) -> AuthError {
    let code = if request.extensions().get::<OriginRefused>().is_some() {
        ErrorCode::OriginNotAllowed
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
    type Future = Ready<Result<Self, Rejection>>;

    fn from_request(request: &HttpRequest, _: &mut Payload) -> Self::Future {
        let extensions = request.extensions();
        let session = extensions.get::<ResolvedSession>();
        let checked = service(request).map_or_else(
            || Err(AuthError::new(ErrorCode::Internal)),
            |service| service.require(session, Requirement::FreshSession),
        );
        let checked = checked.map_err(|error| {
            if session.is_none() {
                no_session(request)
            } else {
                error
            }
        });
        drop(extensions);
        ready(
            checked
                .map(|()| Self)
                .map_err(|error| Rejection::new(request, &error)),
        )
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
