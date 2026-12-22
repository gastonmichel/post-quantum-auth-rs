//! The `tower_service::Service` over the `http` types (ADP-1).

use core::convert::Infallible;
use core::fmt::Write as _;
use core::net::IpAddr;
use core::task::{Context, Poll};
use std::sync::Arc;

use http::header::{ALLOW, CONTENT_TYPE};
use http::request::Parts;
use http::{Request, Response};
use http_body::Body;
use pqauth_core::deployment::health;
use pqauth_core::kernel_routes::{GetHealth, GetOpenApi};
use pqauth_core::limits::limit_address;
use pqauth_core::operation::{Effects, Operation as _, SessionEffect};
use pqauth_core::ports::{BoxFuture, MaybeSend};
use pqauth_core::route::{InputSource, Method, Requirement, Route};
use pqauth_core::session::ResolvedSession;
use pqauth_core::sessions::require;
use pqauth_core::step_up::with_step_up_methods;
use pqauth_core::{Auth, AuthError, BoxError, Caller, Cx, ErrorCode, FieldError, Transport};
use pqauth_types::Secret;
use serde::Deserialize;

use crate::body::{AuthBody, ReadError, read};
use crate::caller::{self, Incoming, LayerBearer, joined_text};
use crate::config::{AuthServiceBuilder, Settings};
use crate::cross_site;
use crate::dispatch::{self, Matched};
use crate::headers::REQUEST_ID;
use crate::oauth::{self, Challenge};
use crate::reply::ReplyContext;

/// The HTTP service of pqauth (ADP-1).
///
/// The service is always ready, and it keeps no state for each connection.
/// Each failure is a problem response. Thus the error type is `Infallible`.
#[derive(Clone)]
pub struct AuthService {
    settings: Arc<Settings>,
}

impl core::fmt::Debug for AuthService {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("AuthService")
            .field("mount", &self.settings.mount)
            .finish_non_exhaustive()
    }
}

impl AuthService {
    /// Starts the configuration of the service for `auth`.
    pub fn builder(auth: Auth) -> AuthServiceBuilder {
        AuthServiceBuilder::new(auth)
    }

    pub(crate) fn from_settings(settings: Arc<Settings>) -> Self {
        Self { settings }
    }

    pub(crate) fn settings(&self) -> &Arc<Settings> {
        &self.settings
    }

    /// Answers one request. Use this function from an adapter that does not use tower.
    pub async fn handle<B>(&self, request: Request<B>) -> Response<AuthBody>
    where
        B: Body,
        B::Error: Into<BoxError>,
    {
        handle(&self.settings, request).await
    }

    /// Makes the problem response of `error` for the request `parts` (ADP-3).
    ///
    /// The document is the same as the document of a route: the same `type`
    /// base, the same request identifier and the same headers. For the
    /// rejection of an extractor, use [`AuthService::application_problem`].
    pub fn problem(&self, parts: &Parts, error: &AuthError) -> Response<AuthBody> {
        let request_id = request_id(&self.settings, parts);
        let reply = ReplyContext {
            settings: &self.settings,
            request_id: &request_id,
            transport: Transport::Cookie,
            cookie_credential: None,
            refresh_until: None,
            clear_stale: false,
            oauth: self.oauth_form(parts),
        };
        reply.problem(error)
    }

    /// Makes the problem response of `error` for a request to a route of the application (ADP-3, ADP-4).
    ///
    /// An extractor of an adapter uses it. The auth service does not handle such a request. Thus
    /// the response never has the OAuth error form, also if the path ends as an OAuth route does
    /// (OAP-12).
    pub fn application_problem(&self, parts: &Parts, error: &AuthError) -> Response<AuthBody> {
        let request_id = request_id(&self.settings, parts);
        let reply = ReplyContext {
            settings: &self.settings,
            request_id: &request_id,
            transport: Transport::Cookie,
            cookie_credential: None,
            refresh_until: None,
            clear_stale: false,
            oauth: None,
        };
        reply.problem(error)
    }

    /// Makes the `413` problem response of a request body that is larger than the limit (ADP-2, API-3).
    ///
    /// The document is the same as the document of a route that refuses the
    /// body. An adapter uses it for its outer body limit layer.
    pub fn body_too_large(&self, parts: &Parts) -> Response<AuthBody> {
        let request_id = request_id(&self.settings, parts);
        let reply = ReplyContext {
            settings: &self.settings,
            request_id: &request_id,
            transport: Transport::Cookie,
            cookie_credential: None,
            refresh_until: None,
            clear_stale: false,
            oauth: self.oauth_form(parts),
        };
        let error = AuthError::new(ErrorCode::MalformedRequest)
            .with_detail("The body is larger than the limit.");
        reply.problem_with_status(&error, http::StatusCode::PAYLOAD_TOO_LARGE)
    }

    /// Gives a value if the request goes to an operation with the OAuth error form (OAP-12).
    ///
    /// An outer layer of an adapter also sees the prefix of the path that the router removes
    /// later. Thus each end of the path can be the path of the route. A path with a dot segment
    /// is not a route (ADP-1).
    fn oauth_form(&self, parts: &Parts) -> Option<Challenge> {
        let path = parts.uri.path();
        if dispatch::has_dot_segment(path) {
            return None;
        }
        path.match_indices('/')
            .filter_map(|(start, _)| path.get(start..))
            .filter_map(|path| dispatch::find(&self.settings.auth, &parts.method, path).ok())
            .any(|matched| matched.has_oauth_errors())
            .then_some(Challenge::None)
    }

    /// Gives the client address of the request `parts`, with the source of the configuration (ADP-8).
    ///
    /// The adapter puts the socket peer address in a [`PeerAddress`](crate::PeerAddress)
    /// extension. The service reads a forwarding header only from a trusted proxy.
    #[must_use]
    pub fn client_address(&self, parts: &Parts) -> Option<IpAddr> {
        crate::address::client_address(&self.settings.client_address, parts)
    }

    /// Returns `true` if the service trusts the `Origin` header value `origin` (API-5, ADP-2).
    ///
    /// The service always trusts its base URL. An adapter uses this function
    /// for its CORS layer. A value that is not a valid origin is not trusted.
    #[must_use]
    pub fn trusts_origin(&self, origin: &str) -> bool {
        pqauth_codec::origin::Origin::parse(origin)
            .is_ok_and(|origin| self.settings.trusts(&origin))
    }

    /// Gives the hard limit of a request body, in bytes (ADP-1, ADP-2).
    ///
    /// An adapter uses this value for its outer body limit layer.
    #[must_use]
    pub fn body_limit(&self) -> usize {
        self.settings.body_limit
    }

    /// Examines `requirement` for a session that the binding resolved before (SES-5, ADP-3).
    ///
    /// # Errors
    ///
    /// Returns the same error as a route with this requirement: for example
    /// `unauthenticated` with no session, and `reauthentication_required` for
    /// a session that is not fresh.
    pub fn require(
        &self,
        session: Option<&ResolvedSession>,
        requirement: Requirement,
    ) -> Result<(), AuthError> {
        let cx = Cx::with_session(&self.settings.auth, Caller::default(), session.cloned());
        require(&cx, requirement)
    }

    /// Does the work of [`AuthService::require`], and adds the methods of the step-up to a
    /// `reauthentication_required` error, as a route does (SES-5).
    ///
    /// # Errors
    ///
    /// Returns the same error as [`AuthService::require`]. If the list of the methods cannot
    /// be read, the error has no list.
    pub async fn require_with_methods(
        &self,
        session: Option<ResolvedSession>,
        requirement: Requirement,
    ) -> Result<(), AuthError> {
        let cx = Cx::with_session(&self.settings.auth, Caller::default(), session);
        match require(&cx, requirement) {
            Ok(()) => Ok(()),
            Err(error) => Err(with_step_up_methods(&cx, error, requirement).await),
        }
    }
}

impl<B> tower_service::Service<Request<B>> for AuthService
where
    B: Body + MaybeSend + 'static,
    B::Data: MaybeSend,
    B::Error: Into<BoxError>,
{
    type Response = Response<AuthBody>;
    type Error = Infallible;
    type Future = BoxFuture<'static, Result<Self::Response, Infallible>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Infallible>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, request: Request<B>) -> Self::Future {
        let settings = Arc::clone(&self.settings);
        Box::pin(async move { Ok(handle(&settings, request).await) })
    }
}

/// The start of the path of RFC 8414, section 3.1, for an issuer with a path.
const ROOT_METADATA: &str = "/.well-known/oauth-authorization-server/";

/// The path of RFC 9728, section 3.1, for a resource with no path. The path of the resource can
/// follow it (OAP-15).
const RESOURCE_METADATA: &str = "/.well-known/oauth-protected-resource";

/// Gives `true` if `path` is the path of the metadata of a resource.
fn is_resource_metadata(path: &str) -> bool {
    let end = path.strip_prefix(RESOURCE_METADATA);
    end.is_some_and(|end| end.is_empty() || end.starts_with('/'))
}

/// The longest request identifier that the service uses again.
const REQUEST_ID_LEN: usize = 128;

/// Gives the request identifier: the `X-Request-Id` of the request, or a new identifier (API-2, ADP-2).
pub(crate) fn request_id(settings: &Settings, parts: &Parts) -> String {
    let sent = joined_text(&parts.headers, &REQUEST_ID)
        .ok()
        .flatten()
        .filter(|text| {
            (1..=REQUEST_ID_LEN).contains(&text.len())
                && text
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"-_.:".contains(&byte))
        });
    if let Some(sent) = sent {
        return sent;
    }
    let mut bytes = [0_u8; 16];
    if settings.auth.entropy().fill(&mut bytes).is_err() {
        return String::from("req_unknown");
    }
    let mut id = String::from("req_");
    for byte in bytes {
        let _ = write!(id, "{byte:02x}");
    }
    id
}

#[derive(Deserialize)]
struct TransportField {
    #[serde(default)]
    token_transport: Option<String>,
}

/// Gives the transport of the session token (API-4).
///
/// A bearer credential gives the body transport. Else a JSON body can ask
/// for it with `"token_transport": "body"`.
///
/// # Errors
///
/// Returns `validation_failed` for an unknown transport, or for the body
/// transport when the configuration does not enable it. Returns
/// `origin_not_allowed` when a browser `Origin` that the configuration does
/// not permit for the body transport asks for it.
fn transport(
    settings: &Settings,
    incoming: &Incoming,
    matched: &Matched<'_>,
    body: &[u8],
) -> Result<Transport, AuthError> {
    let invalid = || {
        AuthError::new(ErrorCode::ValidationFailed)
            .with_field(FieldError::new("token_transport", "invalid"))
    };
    let asked = if incoming.bearer {
        Transport::Body
    } else if matched.route.input == pqauth_core::route::InputSource::Json && !body.is_empty() {
        let field = serde_json::from_slice::<TransportField>(body)
            .map_or(None, |field| field.token_transport);
        match field.as_deref() {
            None | Some("cookie") => Transport::Cookie,
            Some("body") => Transport::Body,
            Some(_) => return Err(invalid()),
        }
    } else {
        Transport::Cookie
    };
    if asked == Transport::Body {
        let Some(permitted) = &settings.bearer_origins else {
            return Err(invalid());
        };
        if let Some(origin) = &incoming.caller.origin {
            if !permitted.contains(origin) {
                return Err(AuthError::new(ErrorCode::OriginNotAllowed));
            }
        } else if incoming.origin != crate::cross_site::OriginHeader::Absent {
            return Err(AuthError::new(ErrorCode::OriginNotAllowed));
        }
    }
    Ok(asked)
}

/// Examines the media type of a request with a body (ARC-7, decided on 2026-12-12).
///
/// A route with a JSON input or a form input, and each `POST`, must have the
/// media type of its input. A form input uses
/// `application/x-www-form-urlencoded`. Each other input uses
/// `application/json`. The media type can have parameters, for example
/// `; charset=utf-8`.
///
/// # Errors
///
/// Returns `malformed_request` for a missing or different media type. The service gives it with the status `415`.
fn media_type(parts: &Parts, route: &Route) -> Result<(), AuthError> {
    let expected = match route.input {
        InputSource::Form => "application/x-www-form-urlencoded",
        InputSource::Json => "application/json",
        _ if route.method == Method::Post => "application/json",
        _ => return Ok(()),
    };
    let sent = joined_text(&parts.headers, &CONTENT_TYPE).ok().flatten();
    let sent = sent
        .as_deref()
        .and_then(|text| text.split(';').next())
        .map(str::trim);
    if sent.is_some_and(|sent| sent.eq_ignore_ascii_case(expected)) {
        Ok(())
    } else {
        Err(AuthError::new(ErrorCode::MalformedRequest)
            .with_detail("The media type of the body is not permitted."))
    }
}

/// Returns `true` when the operation of `matched` issued a session for the body
/// transport, but its description does not declare a session (API-4, API-10).
///
/// The document shows `session_token` only for an operation that declares a
/// session. Thus the binding does not send the token for another operation.
fn undeclared_session(matched: &Matched<'_>, transport: Transport, effects: &Effects) -> bool {
    transport == Transport::Body
        && matches!(effects.session, SessionEffect::Issue(_))
        && !(matched.route.describe)().issues_session
}

/// Calls the operation of `matched` after the requirement of its route.
///
/// A `reauthentication_required` error gets the methods that complete a step-up (SES-5).
async fn call(
    cx: &Cx<'_>,
    matched: &Matched<'_>,
    body: &[u8],
    query: Option<&str>,
) -> Result<(Vec<u8>, Effects), AuthError> {
    let requirement = matched.route.requires;
    let called = match require(cx, requirement) {
        Ok(()) => dispatch::call(cx, matched, body, query).await,
        Err(error) => Err(error),
    };
    match called {
        Ok(reply) => Ok(reply),
        Err(error) => Err(with_step_up_methods(cx, error, requirement).await),
    }
}

/// Resolves the credential of `caller`. A bearer that the session layer of this service found
/// for the same request is used again (ADP-1, AKY-1).
async fn resolve<'a>(
    settings: &'a Settings,
    parts: &Parts,
    caller: Caller,
) -> Result<Cx<'a>, AuthError> {
    let found = LayerBearer::find(parts, settings);
    match found.filter(|_| caller.api_key.is_some()) {
        Some(bearer) => Ok(Cx::with_bearer(&settings.auth, caller, bearer)),
        None => Cx::resolve(&settings.auth, caller).await,
    }
}

// The sequence of the steps is the subject of this function.
#[allow(clippy::too_many_lines)]
async fn handle<B>(settings: &Settings, request: Request<B>) -> Response<AuthBody>
where
    B: Body,
    B::Error: Into<BoxError>,
{
    let (mut parts, body) = request.into_parts();
    let request_id = request_id(settings, &parts);
    let mut reply = ReplyContext {
        settings,
        request_id: &request_id,
        transport: Transport::Cookie,
        cookie_credential: None,
        refresh_until: None,
        clear_stale: false,
        oauth: None,
    };
    let path = parts.uri.path();
    // RFC 8414: the mount point is at the end of this path, not at its start (OAP-13).
    // RFC 9728: the path of a resource is at the end of its path (OAP-15).
    let at_root =
        || (path.starts_with(ROOT_METADATA) || is_resource_metadata(path)).then_some(path);
    // The mount point can be the start of this path, for example `/.well-known`.
    let mount = settings.mount.as_str();
    let end = path.strip_prefix(ROOT_METADATA);
    let is_document = end.is_some() && end == mount.strip_prefix('/')
        || is_resource_metadata(path) && !is_resource_metadata(mount);
    let relative = path.strip_prefix(mount).filter(|_| !is_document);
    let path = relative.or_else(at_root);
    let Some(path) = path.filter(|path| !dispatch::has_dot_segment(path)) else {
        return reply.problem(&AuthError::new(ErrorCode::NotFound));
    };
    let auth = &settings.auth;
    let matched = match dispatch::find(auth, &parts.method, path) {
        Ok(matched) => matched,
        // API-3: a known path with a different method gets 405 with `Allow` (decided on 2026-12-12).
        Err(error) => {
            let allowed = dispatch::allowed(auth, path);
            if allowed.is_empty() {
                return reply.problem(&error);
            }
            let status = http::StatusCode::METHOD_NOT_ALLOWED;
            let mut response = reply.problem_with_status(&error, status);
            if let Ok(value) = http::HeaderValue::from_str(&allowed.join(", ")) {
                response.headers_mut().insert(ALLOW, value);
            }
            return response;
        }
    };
    // API-9: the liveness route answers before the read of a credential, of the client address
    // and of a counter. Thus it never uses the database.
    if matched.route.operation == GetHealth::ID {
        return match serde_json::to_vec(&health()) {
            Ok(body) => reply.success(body, &Effects::default()),
            Err(_) => reply.problem(&AuthError::new(ErrorCode::Internal)),
        };
    }
    // OAP-12: the client of such a route authenticates in the request, and the route reads no cookie.
    let mut client_credentials = None;
    let mut access_token = None;
    if matched.has_access_token() {
        reply.oauth = Some(Challenge::Bearer);
        access_token = match oauth::take_credentials(&mut parts, "bearer") {
            Ok(token) => token,
            Err(error) => return reply.problem(&error),
        };
    } else if matched.has_oauth_errors() {
        reply.oauth = Some(Challenge::None);
        client_credentials = match oauth::take_credentials(&mut parts, "basic") {
            Ok(credentials) => credentials,
            Err(error) => return reply.problem(&error),
        };
        if client_credentials.is_some() {
            reply.oauth = Some(Challenge::Basic);
        }
    }
    // ARC-7: the media-type check comes after the route match (decided on 2026-12-12).
    // OAP-13: a POST with an access token in the header can have no body, and thus no media type.
    let has_no_form = matched.has_access_token() && !parts.headers.contains_key(CONTENT_TYPE);
    let media_type = media_type(&parts, matched.route);
    if let Err(error) = &media_type
        && !has_no_form
    {
        return reply.problem_with_status(error, http::StatusCode::UNSUPPORTED_MEDIA_TYPE);
    }
    let mut incoming = match caller::read(&parts, settings, &request_id) {
        Ok(incoming) => incoming,
        Err(error) => return reply.problem(&error),
    };
    let sec_fetch_site = match &incoming.sec_fetch_site {
        Ok(site) => site.clone(),
        Err(error) => return reply.problem(error),
    };
    incoming.caller.client_credentials = client_credentials;
    incoming.caller.access_token = access_token;
    // API-5: a browser does not add a key to a request. Thus a key is exempt, as a bearer token.
    // An anonymous route does not use the key, and it can set a cookie. It keeps the check.
    let keyed =
        incoming.caller.api_key.is_some() && matched.route.requires != Requirement::Anonymous;
    let each_site = incoming.drop_credentials(&matched);
    if !parts.method.is_safe() && !incoming.bearer && !keyed && !each_site {
        let checked = cross_site::check(
            sec_fetch_site.as_deref(),
            &incoming.origin,
            incoming.has_cookie,
            |origin| settings.trusts(origin) || matched.trusts(origin),
        );
        if let Err(error) = checked {
            return reply.problem(&error);
        }
    }
    // ARC-7: a request with no client address gets 400 validation_failed, and the kernel counts nothing.
    if incoming.caller.client_address.is_none() {
        let error = AuthError::new(ErrorCode::ValidationFailed)
            .with_detail("The server does not know the client address.");
        return reply.problem_with_status(&error, http::StatusCode::BAD_REQUEST);
    }
    // ARC-7: the limit by client address comes before the read of the body.
    let limit_cx = Cx::new(auth, incoming.limit_caller());
    if let Err(error) = limit_address(&limit_cx, matched.route.rate_class).await {
        return reply.problem(&error);
    }
    drop(limit_cx);
    let body = match read(body, settings.body_limit).await {
        Ok(body) => body,
        Err(ReadError::TooLarge) => {
            let error = AuthError::new(ErrorCode::MalformedRequest)
                .with_detail("The body is larger than the limit.");
            // API-3: the status is 413 (decided on 2026-12-12).
            return reply.problem_with_status(&error, http::StatusCode::PAYLOAD_TOO_LARGE);
        }
        Err(ReadError::Broken) => {
            return reply.problem(&AuthError::new(ErrorCode::MalformedRequest));
        }
    };
    // API-3: a body must have its media type.
    if let Err(error) = &media_type
        && !body.is_empty()
    {
        return reply.problem_with_status(error, http::StatusCode::UNSUPPORTED_MEDIA_TYPE);
    }
    incoming.caller.transport = match transport(settings, &incoming, &matched, &body) {
        Ok(transport) => transport,
        Err(error) => return reply.problem(&error),
    };
    reply.transport = incoming.caller.transport;
    let cookie_credential = incoming
        .cookie_credential
        .then_some(incoming.caller.credential.as_ref())
        .flatten()
        .map(|credential| Secret::new(credential.expose_secret().clone()));
    let cx = match resolve(settings, &parts, incoming.caller).await {
        Ok(cx) => cx,
        Err(error) => return reply.problem(&error),
    };
    reply.cookie_credential = cookie_credential.as_ref();
    reply.clear_stale = cookie_credential.is_some() && cx.session().is_none();
    reply.refresh_until = cx
        .session()
        .and_then(|session| session.refresh_cookie_until);
    // API-10: the binding makes the document, because the kernel does not know HTTP.
    if matched.route.operation == GetOpenApi::ID {
        return match settings.openapi() {
            Ok(document) => reply.success(document.as_bytes().to_vec(), &Effects::default()),
            Err(error) => reply.problem(&error),
        };
    }
    match call(&cx, &matched, &body, parts.uri.query()).await {
        Ok((_, effects)) if undeclared_session(&matched, reply.transport, &effects) => {
            reply.problem(&AuthError::new(ErrorCode::Internal))
        }
        Ok((body, effects)) => reply.success(body, &effects),
        Err(error) => reply.problem(&error),
    }
}
