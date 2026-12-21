//! The data of the caller, from the headers and the cookies of a request (API-4, API-7, SES-10).

use std::sync::Arc;

use http::header::{AUTHORIZATION, COOKIE, ORIGIN, ToStrError, USER_AGENT};
use http::request::Parts;
use http::{HeaderMap, HeaderName, HeaderValue};
use pqauth_codec::cookie::CookieHeader;
use pqauth_codec::origin::Origin;
use pqauth_core::contracts::{API_KEY_PREFIX, Bearer};
use pqauth_core::device::DEVICE_COOKIE;
use pqauth_core::session::SESSION_COOKIE;
use pqauth_core::sign_in::{
    CHALLENGE_COOKIE, OAUTH_AUTHORIZE_COOKIE, OAUTH_FLOW_COOKIE, OAUTH_FLOW_POST_COOKIE,
};
use pqauth_core::{AuthError, Caller, ErrorCode};
use pqauth_types::Secret;

use crate::address::client_address;
use crate::config::Settings;
use crate::cookies;
use crate::cross_site::OriginHeader;
use crate::dispatch::Matched;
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
    /// The `Sec-Fetch-Site` header, or `malformed_request` for a header that is not text (ADP-1).
    pub(crate) sec_fetch_site: Result<Option<String>, AuthError>,
}

impl Incoming {
    /// Removes each credential of the request if the route accepts a form from each site
    /// (API-5, OAP-7). Thus such a route reads no session, and it extends no session.
    ///
    /// Returns `true` if the route is such a route.
    pub(crate) fn drop_credentials(&mut self, matched: &Matched<'_>) -> bool {
        if !matched.accepts_each_site() {
            return false;
        }
        self.caller.credential = None;
        self.caller.api_key = None;
        self.bearer = false;
        self.cookie_credential = false;
        true
    }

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

/// The bearer that the session layer found for the API key of the request (ADP-1, AKY-1).
///
/// An auth route under the layer uses it again. Thus the limit of the key counts the request
/// one time. Only this crate can make the value. The actix-web adapter copies it between the
/// extensions of the two request types.
#[doc(hidden)]
#[derive(Clone)]
pub struct LayerBearer {
    /// The identity of the service of the layer. A different service does not use the bearer.
    /// The value does not hold the settings, because they are not `Send` on wasm32 (ARC-3).
    pub(crate) identity: Arc<()>,
    pub(crate) bearer: Bearer,
}

impl core::fmt::Debug for LayerBearer {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("LayerBearer")
            .field("bearer", &self.bearer)
            .finish_non_exhaustive()
    }
}

impl LayerBearer {
    /// Gives the bearer that the layer of the service with `settings` found.
    pub(crate) fn find(parts: &Parts, settings: &Settings) -> Option<Bearer> {
        let found = parts.extensions.get::<Self>()?;
        Arc::ptr_eq(&found.identity, &settings.identity).then(|| found.bearer.clone())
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

/// Gives the text of the header `name`, which has one value. If the request has more than one
/// field of the header, the text is all the fields, joined with a comma (ADP-1, decided on 2026-12-21).
pub(crate) fn joined_text(
    headers: &HeaderMap,
    name: &HeaderName,
) -> Result<Option<String>, ToStrError> {
    let fields = headers.get_all(name).iter().map(HeaderValue::to_str);
    let fields = fields.collect::<Result<Vec<_>, _>>()?;
    Ok((!fields.is_empty()).then(|| fields.join(", ")))
}

fn malformed() -> AuthError {
    AuthError::new(ErrorCode::MalformedRequest)
}

/// Reads the caller from the headers of a request.
///
/// The service reads the bearer header first, then the session cookie
/// (SES-1). It reads the header `X-Pqauth-Challenge` first, then the
/// challenge cookie (API-7). It reads the bearer header only when the bearer
/// transport is enabled (API-4). An API key in the same header has no such setting (AKY-1).
///
/// # Errors
///
/// Returns `malformed_request` for a `Cookie` header that does not obey RFC
/// 6265, for two pqauth cookies with the same name, and for a header that is
/// not visible ASCII. The error of the `Sec-Fetch-Site` header is in the
/// [`Incoming`], because the session layer refuses such a request (ADP-1).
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
    let token = text(&AUTHORIZATION)?
        .and_then(|value| value.split_once(' '))
        .filter(|(scheme, _)| scheme.eq_ignore_ascii_case("bearer"))
        .map(|(_, token)| token.trim());
    let secret = |token: &str| Secret::new(token.to_owned());
    // AKY-1: the prefix sends the credential to the resolver of the API keys. The setting of
    // the body transport is only for session tokens (API-4).
    let is_key = |token: &&str| token.starts_with(API_KEY_PREFIX);
    let api_key = token.filter(is_key).map(secret);
    let bearer = token
        .filter(|token| !is_key(token) && settings.bearer_origins.is_some())
        .map(secret);
    // A request with a key has no session, also if the browser sends a session cookie.
    let session_cookie = cookie(SESSION_COOKIE)?.filter(|_| api_key.is_none());
    let cookie_credential = bearer.is_none() && session_cookie.is_some();
    let origin = match joined_text(headers, &ORIGIN) {
        Ok(None) => OriginHeader::Absent,
        Ok(Some(text)) => Origin::parse(&text).map_or(OriginHeader::Other, OriginHeader::Valid),
        Err(_) => OriginHeader::Other,
    };
    let binding = text(&CHALLENGE_BINDING)?.map(|value| Secret::new(value.to_owned()));
    let caller = Caller {
        challenge_binding: binding.map_or_else(|| cookie(CHALLENGE_COOKIE), |b| Ok(Some(b)))?,
        known_device: cookie(DEVICE_COOKIE)?,
        oauth_flow: cookie(OAUTH_FLOW_COOKIE)?,
        oauth_flow_post: cookie(OAUTH_FLOW_POST_COOKIE)?,
        oauth_authorize: cookie(OAUTH_AUTHORIZE_COOKIE)?,
        client_address: client_address(&settings.client_address, parts),
        user_agent: joined_text(headers, &USER_AGENT).ok().flatten(),
        origin: origin.origin().cloned(),
        request_id: Some(request_id.to_owned()),
        ..Caller::default()
    };
    Ok(Incoming {
        bearer: bearer.is_some(),
        caller: Caller {
            api_key,
            credential: bearer.or(session_cookie),
            ..caller
        },
        cookie_credential,
        has_cookie,
        origin,
        sec_fetch_site: joined_text(headers, &SEC_FETCH_SITE).map_err(|_| malformed()),
    })
}
