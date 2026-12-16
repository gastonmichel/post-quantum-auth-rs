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

/// Takes the credentials of the client from the header `Authorization: Basic`, and removes each
/// cookie and each other credential from the request. Thus the operation cannot use a session, a
/// key or a cookie.
///
/// # Errors
///
/// Returns `malformed_request` for two `Authorization` headers, because a client uses only one
/// method, and for a header that is not visible ASCII.
pub(crate) fn take_credentials(parts: &mut Parts) -> Result<Option<Secret<String>>, AuthError> {
    parts.headers.remove(COOKIE);
    let malformed = || AuthError::new(ErrorCode::MalformedRequest);
    if parts.headers.get_all(AUTHORIZATION).iter().count() > 1 {
        return Err(malformed());
    }
    let Some(value) = parts.headers.remove(AUTHORIZATION) else {
        return Ok(None);
    };
    let text = value.to_str().map_err(|_| malformed())?;
    // The scheme with no credentials is also an attempt to authenticate.
    let (scheme, credentials) = text.split_once(' ').unwrap_or((text, ""));
    Ok(scheme
        .eq_ignore_ascii_case("basic")
        .then(|| Secret::new(credentials.trim().to_owned())))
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
        _ => "The request is not well formed.",
    }
}

/// Changes the problem response of `error` into the OAuth form. The other headers stay.
///
/// `has_basic` is `true` if the client sent the header `Authorization: Basic`. Then
/// `invalid_client` asks for this scheme (RFC 6749, section 5.2).
pub(crate) fn convert(response: &mut http::Response<Buffered>, error: &AuthError, has_basic: bool) {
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
    if has_basic && error.oauth_error() == Some(OAuthError::InvalidClient) {
        let challenge = HeaderValue::from_static("Basic realm=\"pqauth\"");
        headers.insert(WWW_AUTHENTICATE, challenge);
    }
}
