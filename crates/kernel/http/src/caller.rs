//! The data of the caller, from the headers and the cookies of a request (API-4, API-7, SES-10).

use http::header::{AUTHORIZATION, COOKIE, ORIGIN, USER_AGENT};
use http::request::Parts;
use http::{HeaderMap, HeaderName};
use pqauth_codec::cookie::CookieHeader;
use pqauth_codec::origin::Origin;
use pqauth_core::device::DEVICE_COOKIE;
use pqauth_core::session::SESSION_COOKIE;
use pqauth_core::sign_in::{CHALLENGE_COOKIE, OAUTH_FLOW_COOKIE, OAUTH_FLOW_POST_COOKIE};
use pqauth_core::{AuthError, Caller, ErrorCode};
use pqauth_types::Secret;

use crate::address::client_address;
use crate::config::Settings;
use crate::cookies;
use crate::cross_site::OriginHeader;
use crate::headers::{CHALLENGE_BINDING, SEC_FETCH_SITE};

/// The caller and the facts of the request that the checks of the service use.
pub(crate) struct Incoming {
    /// The caller, with the cookie transport. The service sets the transport after it reads the body.
    pub(crate) caller: Caller,
    /// `true` when the credential came from an `Authorization: Bearer` header.
    pub(crate) bearer: bool,
    /// `true` when the credential came from the session cookie.
    pub(crate) cookie_credential: bool,
    /// `true` when the request has a `Cookie` header.
    pub(crate) has_cookie: bool,
    /// The `Origin` header.
    pub(crate) origin: OriginHeader,
    /// The `Sec-Fetch-Site` header.
    pub(crate) sec_fetch_site: Option<String>,
}

impl Incoming {
    /// Makes a caller with only the data that the rate limit and its events use.
    pub(crate) fn limit_caller(&self) -> Caller {
        Caller {
            client_address: self.caller.client_address,
            user_agent: self.caller.user_agent.clone(),
            origin: self.caller.origin.clone(),
            request_id: self.caller.request_id.clone(),
            ..Caller::default()
        }
    }
}

/// Gives the text of the header `name`.
fn header_text<'a>(
    headers: &'a HeaderMap,
    name: &HeaderName,
) -> Result<Option<&'a str>, AuthError> {
    headers
        .get(name)
        .map(|value| value.to_str().map_err(|_| malformed()))
        .transpose()
}

fn malformed() -> AuthError {
    AuthError::new(ErrorCode::MalformedRequest)
}

/// Reads the caller from the headers of a request.
///
/// The service reads the bearer header first, then the session cookie
/// (SES-1). It reads the header `X-Pqauth-Challenge` first, then the
/// challenge cookie (API-7). It reads the bearer header only when the bearer
/// transport is enabled (API-4).
///
/// # Errors
///
/// Returns `malformed_request` for a `Cookie` header that does not obey RFC
/// 6265, for two pqauth cookies with the same name, and for a header that is
/// not visible ASCII.
pub(crate) fn read(
    parts: &Parts,
    settings: &Settings,
    request_id: &str,
) -> Result<Incoming, AuthError> {
    let headers = &parts.headers;
    let mut jar_text = Vec::new();
    for value in headers.get_all(COOKIE) {
        jar_text.push(value.to_str().map_err(|_| malformed())?);
    }
    let has_cookie = !jar_text.is_empty();
    let jar = if has_cookie {
        CookieHeader::parse(&jar_text.join("; ")).map_err(|_| malformed())?
    } else {
        CookieHeader::default()
    };
    let cookie = |full: &str| -> Result<Option<Secret<String>>, AuthError> {
        let value = jar
            .get(cookies::name(full, settings.local))
            .map_err(|_| malformed())?;
        Ok(value
            .filter(|value| !value.is_empty())
            .map(|value| Secret::new(value.to_owned())))
    };
    let text = |name: &HeaderName| header_text(headers, name);
    let bearer = match text(&AUTHORIZATION)? {
        Some(value) if settings.bearer_origins.is_some() => value
            .split_once(' ')
            .filter(|(scheme, _)| scheme.eq_ignore_ascii_case("bearer"))
            .map(|(_, token)| Secret::new(token.trim().to_owned())),
        _ => None,
    };
    let session_cookie = cookie(SESSION_COOKIE)?;
    let cookie_credential = bearer.is_none() && session_cookie.is_some();
    let origin = match headers.get(ORIGIN) {
        None => OriginHeader::Absent,
        Some(value) => value
            .to_str()
            .ok()
            .and_then(|text| Origin::parse(text).ok())
            .map_or(OriginHeader::Other, OriginHeader::Valid),
    };
    let binding = text(&CHALLENGE_BINDING)?.map(|value| Secret::new(value.to_owned()));
    let caller = Caller {
        challenge_binding: binding.map_or_else(|| cookie(CHALLENGE_COOKIE), |b| Ok(Some(b)))?,
        known_device: cookie(DEVICE_COOKIE)?,
        oauth_flow: cookie(OAUTH_FLOW_COOKIE)?,
        oauth_flow_post: cookie(OAUTH_FLOW_POST_COOKIE)?,
        client_address: client_address(&settings.client_address, parts),
        user_agent: headers
            .get(USER_AGENT)
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned),
        origin: origin.origin().cloned(),
        request_id: Some(request_id.to_owned()),
        ..Caller::default()
    };
    Ok(Incoming {
        bearer: bearer.is_some(),
        caller: Caller {
            credential: bearer.or(session_cookie),
            ..caller
        },
        cookie_credential,
        has_cookie,
        origin,
        sec_fetch_site: text(&SEC_FETCH_SITE)?.map(str::to_owned),
    })
}
