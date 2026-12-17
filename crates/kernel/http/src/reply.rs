//! The response of an operation: the body, the cookies and the headers (API-2, API-4, ARC-2, SES-2).

use http::header::{CACHE_CONTROL, CONTENT_TYPE, LOCATION, SET_COOKIE};
use http::{HeaderMap, HeaderValue, Response, StatusCode};
use pqauth_core::device::DEVICE_COOKIE;
use pqauth_core::operation::{Effects, SessionEffect};
use pqauth_core::session::SESSION_COOKIE;
use pqauth_core::{AuthError, ErrorCode, Transport};
use pqauth_types::{Secret, Timestamp};

use crate::body::Buffered;
use crate::config::Settings;
use crate::cookies;
use crate::headers::REQUEST_ID;
use crate::oauth::{self, Challenge};
use crate::problem;

/// The name of the field that holds the session token for a bearer client (API-4).
pub(crate) const SESSION_TOKEN_FIELD: &str = "session_token";

/// The facts of the request that the response uses.
pub(crate) struct ReplyContext<'a> {
    pub(crate) settings: &'a Settings,
    pub(crate) request_id: &'a str,
    pub(crate) transport: Transport,
    /// The credential of the request, when it came from the session cookie.
    pub(crate) cookie_credential: Option<&'a Secret<String>>,
    /// The new expiry of the session cookie (SES-2).
    pub(crate) refresh_until: Option<Timestamp>,
    /// `true` when the session cookie of the request gave no session: the response clears the cookie (SES-1).
    pub(crate) clear_stale: bool,
    /// The operation has the OAuth error form (OAP-12). The value selects the header
    /// `WWW-Authenticate` of an error.
    pub(crate) oauth: Option<Challenge>,
}

impl ReplyContext<'_> {
    fn browser(&self) -> bool {
        self.transport == Transport::Cookie
    }

    /// Gives the seconds from now to `at`, or 0 for a time in the past.
    fn seconds_until(&self, at: Timestamp) -> u64 {
        let now = i64::try_from(self.settings.auth.clock().now().as_micros()).unwrap_or(i64::MAX);
        u64::try_from(at.unix_micros().saturating_sub(now) / 1_000_000).unwrap_or(0)
    }

    fn cookie(
        &self,
        headers: &mut HeaderMap,
        name: &str,
        value: Option<&str>,
        max_age: Option<u64>,
    ) {
        let local = self.settings.local;
        let sessions = self.settings.auth.session_config();
        let header = if name == DEVICE_COOKIE && sessions.confirm_provider_sign_in {
            cookies::set_lax(name, value, max_age, local)
        } else {
            cookies::set(name, value, max_age, local)
        };
        if let Some(header) = header {
            headers.append(SET_COOKIE, header);
        }
    }

    fn common(&self, headers: &mut HeaderMap) {
        headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
        if let Ok(value) = HeaderValue::from_str(self.request_id) {
            headers.insert(REQUEST_ID, value);
        }
    }

    /// Sets the cookie of an extended persistent session again, or clears a stale session cookie (SES-1, SES-2).
    ///
    /// The session layer uses this function for the response of a route of the application.
    pub(crate) fn session_cookie(&self, headers: &mut HeaderMap) {
        match (self.refresh_until, self.cookie_credential) {
            (Some(until), Some(token)) if self.browser() => {
                let max_age = self.seconds_until(until);
                self.cookie(
                    headers,
                    SESSION_COOKIE,
                    Some(token.expose_secret()),
                    Some(max_age),
                );
            }
            _ if self.clear_stale && self.browser() => {
                self.cookie(headers, SESSION_COOKIE, None, None);
            }
            _ => {}
        }
    }

    /// Makes the problem response of `error`. It also clears a stale session cookie,
    /// or it sets the cookie of an extended persistent session again (SES-2).
    pub(crate) fn problem(&self, error: &AuthError) -> Response<Buffered> {
        self.problem_with_status(error, problem::status(error.code()))
    }

    /// Makes the problem response of `error` with the status `status`.
    pub(crate) fn problem_with_status(
        &self,
        error: &AuthError,
        status: StatusCode,
    ) -> Response<Buffered> {
        let mut response =
            problem::with_status(error, status, &self.settings.problem_base, self.request_id);
        if let Some(challenge) = self.oauth {
            oauth::convert(&mut response, error, challenge);
        }
        match (self.refresh_until, self.cookie_credential) {
            (Some(until), Some(token)) if self.browser() => {
                let max_age = self.seconds_until(until);
                self.cookie(
                    response.headers_mut(),
                    SESSION_COOKIE,
                    Some(token.expose_secret()),
                    Some(max_age),
                );
            }
            _ if self.clear_stale && self.browser() => {
                self.cookie(response.headers_mut(), SESSION_COOKIE, None, None);
            }
            _ => {}
        }
        response
    }

    /// Makes the response of an operation: the JSON body and the effects (ARC-2).
    ///
    /// - A session that the operation issues goes in the session cookie for a
    ///   browser, with a `Max-Age` only for a persistent session (SES-2). A
    ///   bearer client gets the token in the field `session_token` (API-4).
    /// - A persistent session that the request extended gets its cookie again (SES-2).
    /// - Each client state value becomes a cookie (ARC-2).
    /// - A redirect target gives `303 See Other`. An empty output gives `204 No Content`.
    /// - An output that a public cache can keep gets its `Cache-Control` and no cookie (TOK-2).
    pub(crate) fn success(&self, body: Vec<u8>, effects: &Effects) -> Response<Buffered> {
        let mut response = self.with_effects(body, effects);
        if let (Some(time), StatusCode::OK) = (effects.cache_for, response.status()) {
            let value = format!("public, max-age={}", time.as_secs());
            if let Ok(value) = HeaderValue::from_str(&value) {
                response.headers_mut().remove(SET_COOKIE);
                response.headers_mut().insert(CACHE_CONTROL, value);
            }
        }
        response
    }

    fn with_effects(&self, body: Vec<u8>, effects: &Effects) -> Response<Buffered> {
        let mut headers = HeaderMap::new();
        let mut body = body;
        match &effects.session {
            SessionEffect::Issue(issued) if self.browser() => {
                let max_age = issued
                    .persistent
                    .then(|| self.seconds_until(issued.expires_at));
                self.cookie(
                    &mut headers,
                    SESSION_COOKIE,
                    Some(issued.token.expose_secret()),
                    max_age,
                );
            }
            SessionEffect::Issue(issued) => match add_token(&body, issued.token.expose_secret()) {
                Ok(with_token) => body = with_token,
                Err(error) => return self.problem(&error),
            },
            SessionEffect::Clear if self.browser() => {
                self.cookie(&mut headers, SESSION_COOKIE, None, None);
            }
            SessionEffect::Clear => {}
            SessionEffect::Keep => match (self.refresh_until, self.cookie_credential) {
                (Some(until), Some(token)) if self.browser() => {
                    let max_age = self.seconds_until(until);
                    self.cookie(
                        &mut headers,
                        SESSION_COOKIE,
                        Some(token.expose_secret()),
                        Some(max_age),
                    );
                }
                _ if self.clear_stale && self.browser() => {
                    self.cookie(&mut headers, SESSION_COOKIE, None, None);
                }
                _ => {}
            },
        }
        for state in &effects.client_state {
            self.cookie(
                &mut headers,
                state.name,
                state.value.as_deref(),
                Some(state.max_age.as_secs()),
            );
        }
        let mut response = if let Some(target) = &effects.redirect {
            let mut response = Response::new(Buffered::empty());
            *response.status_mut() = StatusCode::SEE_OTHER;
            match HeaderValue::from_str(target.as_str()) {
                Ok(location) => {
                    response.headers_mut().insert(LOCATION, location);
                }
                Err(_) => return self.problem(&AuthError::new(ErrorCode::Internal)),
            }
            response
        } else if body == b"null" {
            let mut response = Response::new(Buffered::empty());
            *response.status_mut() = StatusCode::NO_CONTENT;
            response
        } else {
            let mut response = Response::new(Buffered::from(body));
            response
                .headers_mut()
                .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
            if effects.accepted {
                *response.status_mut() = StatusCode::ACCEPTED;
            }
            response
        };
        self.common(&mut headers);
        response.headers_mut().extend(headers);
        response
    }
}

/// Adds the session token to the JSON object `body` for a bearer client (API-4).
fn add_token(body: &[u8], token: &str) -> Result<Vec<u8>, AuthError> {
    let internal = || AuthError::new(ErrorCode::Internal);
    let mut value: serde_json::Value = serde_json::from_slice(body).map_err(|_| internal())?;
    if value.is_null() {
        value = serde_json::Value::Object(serde_json::Map::new());
    }
    let object = value.as_object_mut().ok_or_else(internal)?;
    object.insert(SESSION_TOKEN_FIELD.to_owned(), token.into());
    serde_json::to_vec(&value).map_err(|_| internal())
}
