//! The error form of the OAuth endpoints and the credentials of their clients (RFC 6749, OAP-12).
//!
//! Only an operation that declares
//! [`oauth_errors`](pqauth_core::route::OperationDoc::oauth_errors) uses this module. Each other
//! operation gives a problem document (API-3).

use http::header::{AUTHORIZATION, CONTENT_TYPE, COOKIE, WWW_AUTHENTICATE};
use http::request::Parts;
use http::{HeaderValue, StatusCode};
use pqauth_core::{AuthError, ErrorCode, OAuthError};
use pqauth_types::Secret;
use serde::Serialize;

use crate::body::Buffered;
use crate::problem;

/// Takes the value of the header `Authorization` with the scheme `expected`, and removes each cookie and each
/// other credential from the request. Thus the operation cannot use a session, a key or a cookie.
///
/// # Errors
///
/// Returns `malformed_request` for two `Authorization` headers, because a client uses only one
/// method, for a value that has a comma, and for a header that is not visible ASCII.
pub(crate) fn take_credentials(
    parts: &mut Parts,
    expected: &str,
) -> Result<Option<Secret<String>>, AuthError> {
    parts.headers.remove(COOKIE);
    let malformed = || AuthError::new(ErrorCode::MalformedRequest);
    if parts.headers.get_all(AUTHORIZATION).iter().count() > 1 {
        return Err(malformed());
    }
    let Some(value) = parts.headers.remove(AUTHORIZATION) else {
        return Ok(None);
    };
    let text = value.to_str().map_err(|_| malformed())?;
    // ADP-1: the Workers runtime joins two headers with a comma. No correct value of the schemes
    // `Basic` and `Bearer` has a comma: the credentials are base64 (`pqauth_codec::base64`), and
    // the access token is a prefix and base64url (`SecretToken::parse`).
    if text.contains(',') {
        return Err(malformed());
    }
    // The scheme with no credentials is also an attempt to authenticate.
    let (scheme, credentials) = text.split_once(' ').unwrap_or((text, ""));
    Ok(scheme
        .eq_ignore_ascii_case(expected)
        .then(|| Secret::new(credentials.trim().to_owned())))
}

/// What the client used to authenticate. It selects the header `WWW-Authenticate` of an error.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Challenge {
    /// The client did not use the header `Authorization: Basic`.
    None,
    /// The client used the header `Authorization: Basic`.
    Basic,
    /// The operation accepts an access token (RFC 6750, OAP-13).
    Bearer,
}

#[derive(Serialize)]
struct OAuthProblem<'a> {
    error: &'static str,
    error_description: &'a str,
}

/// Gives the status and the code of `error`. `status` is the status of its problem document.
fn status_and_code(error: &AuthError, status: StatusCode) -> (StatusCode, &'static str) {
    if let Some(oauth) = error.oauth_error() {
        return (status, oauth.as_str());
    }
    match error.code() {
        ErrorCode::MalformedRequest => (status, OAuthError::InvalidRequest.as_str()),
        ErrorCode::ValidationFailed => {
            (StatusCode::BAD_REQUEST, OAuthError::InvalidRequest.as_str())
        }
        ErrorCode::RateLimited | ErrorCode::Unavailable | ErrorCode::HookUnavailable => {
            (status, "temporarily_unavailable")
        }
        _ => (StatusCode::INTERNAL_SERVER_ERROR, "server_error"),
    }
}

/// Gives the English text of an OAuth error. It never has a value of the request.
fn description(error: OAuthError) -> &'static str {
    match error {
        OAuthError::InvalidClient => "The authentication of the client failed.",
        OAuthError::InvalidGrant => "The code or the token is not valid for this request.",
        OAuthError::UnauthorizedClient => "The client cannot use this grant type.",
        OAuthError::UnsupportedGrantType => "The server does not know this grant type.",
        OAuthError::InvalidScope => "A scope is not permitted.",
        OAuthError::InvalidTarget => "The resource is not permitted.",
        OAuthError::InvalidToken => "The access token is not valid.",
        OAuthError::InsufficientScope => "The access token does not have the necessary scope.",
        OAuthError::UnsupportedTokenType => "The server cannot revoke a token of this type.",
        _ => "The request is not well formed.",
    }
}

/// Changes the problem response of `error` into the OAuth form. The other headers stay.
///
/// If the client sent the header `Authorization: Basic`, `invalid_client` asks for this scheme
/// (RFC 6749, section 5.2). An operation with an access token asks for the scheme `Bearer`
/// (RFC 6750, section 3).
pub(crate) fn convert(
    response: &mut http::Response<Buffered>,
    error: &AuthError,
    challenge: Challenge,
) {
    // RFC 6750, section 3.1: the answer to a request with no token has no code.
    if challenge == Challenge::Bearer
        && error.oauth_error().is_none()
        && error.code() == ErrorCode::Unauthenticated
    {
        *response.body_mut() = Buffered::empty();
        let headers = response.headers_mut();
        headers.remove(CONTENT_TYPE);
        let value = HeaderValue::from_static("Bearer realm=\"pqauth\"");
        headers.insert(WWW_AUTHENTICATE, value);
        return;
    }
    let (status, code) = status_and_code(error, response.status());
    let text = error.oauth_error().map(description);
    let text = text.or_else(|| error.detail());
    let problem = OAuthProblem {
        error: code,
        error_description: text.unwrap_or_else(|| problem::title(error.code())),
    };
    *response.body_mut() = Buffered::from(serde_json::to_vec(&problem).unwrap_or_default());
    *response.status_mut() = status;
    let headers = response.headers_mut();
    headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    let value = match (challenge, error.oauth_error()) {
        (Challenge::Basic, Some(OAuthError::InvalidClient)) => "Basic realm=\"pqauth\"",
        (Challenge::Bearer, Some(OAuthError::InvalidToken)) => {
            "Bearer realm=\"pqauth\", error=\"invalid_token\""
        }
        (Challenge::Bearer, Some(OAuthError::InsufficientScope)) => {
            "Bearer realm=\"pqauth\", error=\"insufficient_scope\""
        }
        _ => return,
    };
    headers.insert(WWW_AUTHENTICATE, HeaderValue::from_static(value));
}
