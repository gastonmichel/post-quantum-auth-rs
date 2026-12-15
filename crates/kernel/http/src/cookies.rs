//! The cookies of the service (API-4, API-7, SES-2, SES-10).

use http::HeaderValue;
use pqauth_codec::cookie::{SameSite, SetCookie};
use pqauth_core::sign_in::{OAUTH_FLOW_COOKIE, OAUTH_FLOW_POST_COOKIE};

/// Gives the name of the cookie `name` for the base URL: on plain-HTTP localhost, the name has no `__Host-` prefix (API-4).
pub(crate) fn name(name: &str, local: bool) -> &str {
    if local {
        name.strip_prefix("__Host-").unwrap_or(name)
    } else {
        name
    }
}

/// Makes the `Set-Cookie` header of the cookie `full_name`.
///
/// A value of `None` clears the cookie. Each cookie is `HttpOnly`,
/// `SameSite=Strict` and `Path=/`, and `Secure` except on plain-HTTP localhost (API-4).
/// Only the two flow cookies of a provider have a different `SameSite` value, because the
/// provider sends the browser back from a different site (OAC-1).
pub(crate) fn set(
    full_name: &str,
    value: Option<&str>,
    max_age: Option<u64>,
    local: bool,
) -> Option<HeaderValue> {
    let cookie = SetCookie {
        name: name(full_name, local).to_owned(),
        value: value.unwrap_or_default().to_owned(),
        path: Some(String::from("/")),
        domain: None,
        max_age: if value.is_some() { max_age } else { Some(0) },
        secure: !local,
        http_only: true,
        same_site: Some(match full_name {
            OAUTH_FLOW_COOKIE => SameSite::Lax,
            OAUTH_FLOW_POST_COOKIE => SameSite::None,
            _ => SameSite::Strict,
        }),
    };
    HeaderValue::from_str(&cookie.encode().ok()?).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn api_4_a_cookie_is_secure_http_only_strict_and_on_the_root_path() {
        let header = set("__Host-pqauth.session", Some("pqs_a"), Some(60), false).unwrap();
        assert_eq!(
            header,
            "__Host-pqauth.session=pqs_a; Path=/; Max-Age=60; Secure; HttpOnly; SameSite=Strict"
        );
    }

    #[test]
    fn api_4_on_plain_http_localhost_the_cookie_has_no_prefix_and_no_secure() {
        let header = set("__Host-pqauth.session", Some("pqs_a"), None, true).unwrap();
        assert_eq!(
            header,
            "pqauth.session=pqs_a; Path=/; HttpOnly; SameSite=Strict"
        );
    }

    #[test]
    fn api_4_a_cleared_cookie_has_an_empty_value_and_max_age_0() {
        let header = set("__Host-pqauth.challenge", None, Some(60), false).unwrap();
        assert_eq!(
            header,
            "__Host-pqauth.challenge=; Path=/; Max-Age=0; Secure; HttpOnly; SameSite=Strict"
        );
    }
}
