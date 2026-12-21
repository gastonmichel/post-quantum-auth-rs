//! The route table and the call of the operation of a route (API-1, API-10).

use pqauth_codec::origin::Origin;
use pqauth_core::deployment::capabilities;
use pqauth_core::devices::{DenySignInInput, deny_sign_in, list_devices, revoke_device};
use pqauth_core::feature::{Feature, RawInput};
use pqauth_core::kernel_routes::{
    ChangeUser, DenySignIn, GetCapabilities, GetSession, GetSignInMethods, GetUser, ListDevices,
    ListSessions, Reauthenticate, RevokeDevice, RevokeSession, RevokeSessions, SignOut,
    VerifyChallenge,
};
use pqauth_core::operation::{Effects, Operation, Reply};
use pqauth_core::profile::{ChangeUserInput, change_user, get_user, sign_in_methods};
use pqauth_core::route::{InputSource, Method, Route};
use pqauth_core::sessions::{
    RevokeSessionsInput, StepUpInput, get_session, list_sessions, reauthenticate_with,
    revoke_session, revoke_sessions, sign_out,
};
use pqauth_core::sign_in::{VerifyChallengeInput, verify_challenge};
use pqauth_core::{Auth, AuthError, Cx, ErrorCode};
use serde::Serialize;
use serde::de::DeserializeOwned;

/// A route that matches a request, with the values of its path parameters.
pub(crate) struct Matched<'a> {
    pub(crate) route: &'static Route,
    /// The feature of the route, or `None` for a kernel route.
    pub(crate) feature: Option<&'a dyn Feature>,
    pub(crate) params: Vec<(&'static str, String)>,
}

impl Matched<'_> {
    fn param(&self, name: &str) -> Option<&str> {
        self.params
            .iter()
            .find(|(key, _)| *key == name)
            .map(|(_, value)| value.as_str())
    }

    /// Returns `true` if the feature of the route trusts `origin` for this operation (API-5).
    pub(crate) fn trusts(&self, origin: &Origin) -> bool {
        self.feature.is_some_and(|feature| {
            feature.trusts_origin(self.route.operation, &self.params, origin)
        })
    }
}

impl Matched<'_> {
    /// Returns `true` if the feature of the route accepts a request from each site for this
    /// operation (API-5, OAP-7).
    pub(crate) fn accepts_each_site(&self) -> bool {
        self.feature
            .is_some_and(|feature| feature.accepts_each_site(self.route.operation))
    }

    /// Returns `true` if each error of the operation has the OAuth form (OAP-12).
    pub(crate) fn has_oauth_errors(&self) -> bool {
        self.accepts_each_site() && (self.route.describe)().oauth_errors
    }

    /// Returns `true` if the client of the operation sends an access token (OAP-13).
    pub(crate) fn has_access_token(&self) -> bool {
        self.has_oauth_errors() && (self.route.describe)().access_token
    }
}

fn method_of(method: &http::Method) -> Option<Method> {
    Some(match *method {
        http::Method::GET => Method::Get,
        http::Method::POST => Method::Post,
        http::Method::PUT => Method::Put,
        http::Method::PATCH => Method::Patch,
        http::Method::DELETE => Method::Delete,
        _ => return None,
    })
}

/// Returns `true` if a segment of `path` is `.` or `..`, also with `%2e` for a dot (ADP-1).
///
/// Such a path is not a route. A proxy that removes the dot segments sees a different path.
pub(crate) fn has_dot_segment(path: &str) -> bool {
    path.split('/').any(|segment| {
        let segment = segment.to_ascii_lowercase().replace("%2e", ".");
        segment == "." || segment == ".."
    })
}

/// Compares the path of a request with the pattern of a route, and gives the path parameters.
///
/// A last parameter with a star, for example `{*issuer}`, takes the rest of the path (OAP-13).
fn matches(pattern: &'static str, path: &str) -> Option<Vec<(&'static str, String)>> {
    let mut params = Vec::new();
    if let Some((start, name)) = pattern.split_once("{*") {
        let rest = path.strip_prefix(start).filter(|rest| !rest.is_empty())?;
        return Some(vec![(name.strip_suffix('}')?, rest.to_owned())]);
    }
    let mut parts = path.split('/');
    for expected in pattern.split('/') {
        let part = parts.next()?;
        match expected
            .strip_prefix('{')
            .and_then(|rest| rest.strip_suffix('}'))
        {
            Some(name) if !part.is_empty() => params.push((name, part.to_owned())),
            None if expected == part => {}
            Some(_) | None => return None,
        }
    }
    parts.next().is_none().then_some(params)
}

/// Finds the route of `method` and `path`: first the kernel routes, then the routes of each feature.
///
/// # Errors
///
/// Returns `404 not_found` when no route has the method and the path.
pub(crate) fn find<'a>(
    auth: &'a Auth,
    method: &http::Method,
    path: &str,
) -> Result<Matched<'a>, AuthError> {
    let not_found = || AuthError::new(ErrorCode::NotFound);
    let method = method_of(method).ok_or_else(not_found)?;
    let kernel = auth.kernel_routes().map(|route| (route, None));
    let features = auth.features().flat_map(|feature| {
        feature
            .routes()
            .iter()
            .map(move |route| (route, Some(feature)))
    });
    kernel
        .chain(features)
        .filter(|(route, _)| route.method == method)
        .find_map(|(route, feature)| {
            matches(route.path, path).map(|params| Matched {
                route,
                feature,
                params,
            })
        })
        .ok_or_else(not_found)
}

/// Gives the methods of the routes that match `path`, for the `Allow` header (API-3, decided on 2026-12-12).
///
/// An empty result means that the path is unknown.
pub(crate) fn allowed(auth: &Auth, path: &str) -> Vec<&'static str> {
    let features = auth.features().flat_map(|feature| feature.routes().iter());
    auth.kernel_routes()
        .chain(features)
        .filter(|route| matches(route.path, path).is_some())
        .map(|route| match route.method {
            Method::Get => "GET",
            Method::Post => "POST",
            Method::Put => "PUT",
            Method::Patch => "PATCH",
            _ => "DELETE",
        })
        .collect()
}

/// Decodes a JSON input. An empty body is the empty object.
///
/// # Errors
///
/// Returns `malformed_request` for a body that is not JSON, and `validation_failed` for JSON of a different shape.
pub(crate) fn json<T: DeserializeOwned>(body: &[u8]) -> Result<T, AuthError> {
    let body = if body.is_empty() { b"{}" } else { body };
    serde_json::from_slice(body).map_err(|error| {
        let code = if error.is_data() {
            ErrorCode::ValidationFailed
        } else {
            ErrorCode::MalformedRequest
        };
        AuthError::new(code)
    })
}

fn encode<T: Serialize>(reply: Reply<T>) -> Result<(Vec<u8>, Effects), AuthError> {
    let body = serde_json::to_vec(&reply.body).map_err(|_| AuthError::new(ErrorCode::Internal))?;
    Ok((body, reply.effects))
}

/// Parses the path parameter `id`.
///
/// # Errors
///
/// Returns `malformed_request` for an identifier that is not a `UUIDv7` in its canonical form (API-2).
fn id<T: core::str::FromStr>(matched: &Matched<'_>) -> Result<T, AuthError> {
    matched
        .param("id")
        .and_then(|text| text.parse().ok())
        .ok_or_else(|| AuthError::new(ErrorCode::MalformedRequest))
}

/// Makes the object of a form or of a query.
///
/// A name that the client sends two times becomes a list. Thus a feature that reads a text
/// refuses it, and the last value does not replace the first value (OAC-1).
fn pairs(text: &[u8]) -> serde_json::Map<String, serde_json::Value> {
    use serde_json::Value;
    let mut object = serde_json::Map::new();
    for (key, value) in form_urlencoded::parse(text) {
        let value = Value::from(value.into_owned());
        match object.get_mut(key.as_ref()) {
            None => {
                object.insert(key.into_owned(), value);
            }
            Some(Value::Array(list)) => list.push(value),
            Some(first) => *first = Value::Array(vec![first.take(), value]),
        }
    }
    object
}

/// Makes the raw input of a feature operation from the part of the request that the route names.
///
/// The path parameters are always in the input, and they replace a client value with the same name.
fn raw_input(matched: &Matched<'_>, body: &[u8], query: Option<&str>) -> Vec<u8> {
    let mut object = match matched.route.input {
        InputSource::Json if body.is_empty() => return b"{}".to_vec(),
        InputSource::Json if matched.params.is_empty() => return body.to_vec(),
        // The feature gives the error of a body that is not an object.
        InputSource::Json => match serde_json::from_slice(body) {
            Ok(object) => object,
            Err(_) => return body.to_vec(),
        },
        InputSource::Form => pairs(body),
        InputSource::Query => pairs(query.unwrap_or_default().as_bytes()),
        InputSource::Path => serde_json::Map::new(),
        _ => return b"null".to_vec(),
    };
    for (key, value) in &matched.params {
        object.insert((*key).to_owned(), value.clone().into());
    }
    serde_json::Value::Object(object).to_string().into_bytes()
}

/// Calls the operation of the matched route, and gives the encoded output and the effects.
///
/// # Errors
///
/// Returns the error of the input decode or of the operation.
pub(crate) async fn call(
    cx: &Cx<'_>,
    matched: &Matched<'_>,
    body: &[u8],
    query: Option<&str>,
) -> Result<(Vec<u8>, Effects), AuthError> {
    // ARC-7: a JSON body is at least `{}`. An empty body is not JSON (decided on 2026-12-12).
    // This rule also applies to each `POST` with no input. A form route keeps its own rule.
    let json_body = matched.route.input == InputSource::Json
        || (matched.route.method == Method::Post && matched.route.input != InputSource::Form);
    if json_body && body.is_empty() {
        return Err(AuthError::new(ErrorCode::MalformedRequest));
    }
    // ARC-7: the body of a `POST` with no input must be a JSON object (confirmed on 2026-12-14).
    let no_input = !matches!(matched.route.input, InputSource::Json | InputSource::Form);
    if matched.route.method == Method::Post
        && no_input
        && serde_json::from_slice::<serde_json::Map<String, serde_json::Value>>(body).is_err()
    {
        return Err(AuthError::new(ErrorCode::MalformedRequest));
    }
    if let Some(feature) = matched.feature {
        let input = raw_input(matched, body, query);
        let reply = feature
            .call(cx, matched.route.operation, RawInput { body: &input })
            .await?;
        return Ok((reply.body, reply.effects));
    }
    let answer = RawInput { body };
    match matched.route.operation {
        GetSession::ID => encode(get_session(cx).await?),
        SignOut::ID => encode(sign_out(cx).await?),
        ListSessions::ID => encode(list_sessions(cx).await?),
        RevokeSession::ID => encode(revoke_session(cx, id(matched)?).await?),
        RevokeSessions::ID => {
            let input: RevokeSessionsInput = json(body)?;
            encode(revoke_sessions(cx, &input).await?)
        }
        ListDevices::ID => encode(list_devices(cx).await?),
        RevokeDevice::ID => encode(revoke_device(cx, id(matched)?).await?),
        Reauthenticate::ID => {
            let input: StepUpInput = json(body)?;
            encode(reauthenticate_with(cx, &input, answer).await?)
        }
        VerifyChallenge::ID => {
            let input: VerifyChallengeInput = json(body)?;
            encode(verify_challenge(cx, id(matched)?, &input, answer).await?)
        }
        DenySignIn::ID => {
            let input: DenySignInInput = json(body)?;
            encode(deny_sign_in(cx, id(matched)?, &input).await?)
        }
        GetCapabilities::ID => encode(Reply::new(capabilities(cx.auth()))),
        GetSignInMethods::ID => encode(sign_in_methods(cx).await?),
        GetUser::ID => encode(get_user(cx).await?),
        ChangeUser::ID => {
            let input: ChangeUserInput = json(body)?;
            encode(change_user(cx, input).await?)
        }
        _ => Err(AuthError::new(ErrorCode::NotFound)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn api_1_a_pattern_matches_a_path_with_the_same_segments_and_gives_the_parameters() {
        assert_eq!(
            matches("/v1/sessions/{id}", "/v1/sessions/abc"),
            Some(vec![("id", String::from("abc"))])
        );
        assert_eq!(matches("/v1/session", "/v1/session"), Some(vec![]));
        assert_eq!(matches("/v1/session", "/v1/sessions"), None);
        assert_eq!(matches("/v1/session", "/v1/session/"), None);
        assert_eq!(matches("/v1/sessions/{id}", "/v1/sessions/"), None);
        assert_eq!(matches("/v1/sessions/{id}", "/v1/sessions/a/b"), None);
        assert_eq!(matches("/v1/session", "/v2/session"), None);
    }

    #[test]
    fn oap_13_a_parameter_with_a_star_takes_the_rest_of_the_path() {
        let rest = |path| matches("/a/{*rest}", path);
        assert_eq!(rest("/a/b"), Some(vec![("rest", String::from("b"))]));
        assert_eq!(
            rest("/a/b/c%2F"),
            Some(vec![("rest", String::from("b/c%2F"))])
        );
        for path in ["/a", "/a/", "/b/c"] {
            assert_eq!(rest(path), None, "{path}");
        }
    }
}
