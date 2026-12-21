//! The session layer for the routes of the application (ADP-1).

use core::task::{Context, Poll};
use std::sync::Arc;

use bytes::Bytes;
use http::header::SET_COOKIE;
use http::{Request, Response};
use pqauth_core::ports::{BoxFuture, MaybeSend};
use pqauth_core::session::SESSION_COOKIE;
use pqauth_core::{Cx, Transport};
use pqauth_types::Secret;

use crate::caller::{self, Incoming, LayerBearer};
use crate::config::Settings;
use crate::cookies;
use crate::cross_site;
use crate::reply::ReplyContext;
use crate::service::{AuthService, request_id};

/// The marker that [`AuthLayer`] stores in the request extensions when the
/// request fails the cross-site check (ADP-1, API-5, decided on 2026-12-12).
///
/// The layer applies the check of the auth routes to an unsafe method with a
/// cookie credential. When the check fails, the layer stores no session. An
/// extractor that must have a session then gives `origin_not_allowed`, not
/// `unauthenticated`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct OriginRefused;

/// The companion `tower::Layer` of [`AuthService`] (ADP-1).
///
/// The layer finds the session for the routes of the application and stores
/// the [`ResolvedSession`](pqauth_core::session::ResolvedSession) in the
/// request extensions. It reads the credential and resolves the session with
/// the same functions as the auth routes.
///
/// For a request with an API key, the layer stores the
/// [`Bearer`](pqauth_core::contracts::Bearer) and no session (AKY-1).
#[derive(Clone)]
pub struct AuthLayer {
    settings: Arc<Settings>,
}

impl core::fmt::Debug for AuthLayer {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("AuthLayer").finish_non_exhaustive()
    }
}

impl AuthLayer {
    /// Makes the layer of `service`.
    #[must_use]
    pub fn new(service: &AuthService) -> Self {
        Self {
            settings: Arc::clone(service.settings()),
        }
    }
}

impl<S> tower_layer::Layer<S> for AuthLayer {
    type Service = AuthMiddleware<S>;

    fn layer(&self, inner: S) -> AuthMiddleware<S> {
        AuthMiddleware {
            settings: Arc::clone(&self.settings),
            inner,
        }
    }
}

/// Gives `true` when an unsafe request with a cookie credential fails the cross-site check of the auth routes (ADP-1, API-5).
///
/// A safe method and a bearer token do not get the check. A `Sec-Fetch-Site`
/// header that is not text fails the check.
fn refused(settings: &Settings, method: &http::Method, incoming: &Incoming) -> bool {
    !method.is_safe()
        && incoming.cookie_credential
        && incoming.sec_fetch_site.as_ref().map_or(true, |site| {
            cross_site::check(
                site.as_deref(),
                &incoming.origin,
                incoming.has_cookie,
                |origin| settings.trusts(origin),
            )
            .is_err()
        })
}

/// The service that [`AuthLayer`] puts around the routes of the application (ADP-1).
#[derive(Clone)]
pub struct AuthMiddleware<S> {
    settings: Arc<Settings>,
    inner: S,
}

impl<S: core::fmt::Debug> core::fmt::Debug for AuthMiddleware<S> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("AuthMiddleware")
            .field("inner", &self.inner)
            .finish_non_exhaustive()
    }
}

impl<S, B, ResBody> tower_service::Service<Request<B>> for AuthMiddleware<S>
where
    S: tower_service::Service<Request<B>, Response = Response<ResBody>>
        + Clone
        + MaybeSend
        + 'static,
    S::Future: MaybeSend,
    S::Error: 'static,
    B: MaybeSend + 'static,
    ResBody: From<Bytes> + 'static,
{
    type Response = Response<ResBody>;
    type Error = S::Error;
    type Future = BoxFuture<'static, Result<Response<ResBody>, S::Error>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), S::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, request: Request<B>) -> Self::Future {
        let settings = Arc::clone(&self.settings);
        // The clone is ready only after `poll_ready`. Thus the call uses the service that is ready.
        let ready = self.inner.clone();
        let mut inner = core::mem::replace(&mut self.inner, ready);
        Box::pin(async move {
            let (mut parts, body) = request.into_parts();
            let request_id = request_id(&settings, &parts);
            let mut cookie_credential = None;
            let mut refresh_until = None;
            let mut clear_stale = false;
            let mut read = caller::read(&parts, &settings, &request_id).ok();
            // ADP-1: the layer applies the cross-site check of the auth routes (decided on 2026-12-12).
            // A refused request gets no session, and the layer does not resolve or extend the session.
            if read
                .as_ref()
                .is_some_and(|incoming| refused(&settings, &parts.method, incoming))
            {
                read = None;
                parts.extensions.insert(OriginRefused);
            }
            // With no check, a `Sec-Fetch-Site` header that is not text also gives no session.
            let read = read.filter(|incoming| incoming.sec_fetch_site.is_ok());
            if let Some(mut incoming) = read {
                if incoming.bearer {
                    incoming.caller.transport = Transport::Body;
                }
                cookie_credential = incoming
                    .cookie_credential
                    .then_some(incoming.caller.credential.as_ref())
                    .flatten()
                    .map(|credential| Secret::new(credential.expose_secret().clone()));
                match Cx::resolve(&settings.auth, incoming.caller).await {
                    Ok(cx) => {
                        clear_stale = cookie_credential.is_some() && cx.session().is_none();
                        if let Some(session) = cx.session() {
                            refresh_until = session.refresh_cookie_until;
                            parts.extensions.insert(session.clone());
                        }
                        if let Some(bearer) = cx.bearer() {
                            parts.extensions.insert(LayerBearer {
                                identity: Arc::clone(&settings.identity),
                                bearer: bearer.clone(),
                            });
                            parts.extensions.insert(bearer.clone());
                        }
                    }
                    // The same problem as an auth route: the request fails closed.
                    Err(error) => {
                        let reply = ReplyContext {
                            settings: &settings,
                            request_id: &request_id,
                            transport: Transport::Cookie,
                            cookie_credential: None,
                            refresh_until: None,
                            clear_stale: false,
                            oauth: None,
                        };
                        let problem = reply.problem(&error);
                        return Ok(
                            problem.map(|body| ResBody::from(Bytes::copy_from_slice(body.bytes())))
                        );
                    }
                }
            }
            let mut response = inner.call(Request::from_parts(parts, body)).await?;
            let reply = ReplyContext {
                settings: &settings,
                request_id: &request_id,
                transport: Transport::Cookie,
                cookie_credential: cookie_credential.as_ref(),
                refresh_until,
                clear_stale,
                oauth: None,
            };
            // An auth route behind the layer can set the session cookie. Its cookie stays the last one.
            let name = cookies::name(SESSION_COOKIE, settings.local);
            let route_sets_it = response.headers().get_all(SET_COOKIE).iter().any(|header| {
                header
                    .as_bytes()
                    .strip_prefix(name.as_bytes())
                    .is_some_and(|rest| rest.starts_with(b"="))
            });
            if !route_sets_it {
                reply.session_cookie(response.headers_mut());
            }
            Ok(response)
        })
    }
}
