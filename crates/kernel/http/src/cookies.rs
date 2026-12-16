//! The cookies of the service (API-4, API-7, SES-2, SES-10).

use http::HeaderValue;
use pqauth_codec::cookie::{SameSite, SetCookie};
use pqauth_core::sign_in::{OAUTH_AUTHORIZE_COOKIE, OAUTH_FLOW_COOKIE, OAUTH_FLOW_POST_COOKIE};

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
/// provider sends the browser back from a different site (OAC-1). The cookie of an
/// authorization request is also `SameSite=Lax`, because a client sends the browser from a
/// different site (OAP-7). For the known-device cookie,
/// refer also to [`set_lax`].
pub(crate) fn set(
    full_name: &str,
    value: Option<&str>,
    max_age: Option<u64>,
    local: bool,
) -> Option<HeaderValue> {
    let same_site = match full_name {
        OAUTH_FLOW_COOKIE | OAUTH_AUTHORIZE_COOKIE => SameSite::Lax,
        OAUTH_FLOW_POST_COOKIE => SameSite::None,
        _ => SameSite::Strict,
    };
    encode(full_name, value, max_age, local, same_site)
}

/// Makes the `Set-Cookie` header of the known-device cookie with the setting
/// `confirm_provider_sign_in`: the callback of a provider must read this cookie, thus it is
/// `SameSite=Lax` (SES-12, API-4). Each other attribute is as in [`set`].
pub(crate) fn set_lax(
    full_name: &str,
    value: Option<&str>,
    max_age: Option<u64>,
    local: bool,
) -> Option<HeaderValue> {
    encode(full_name, value, max_age, local, SameSite::Lax)
}

fn encode(
    full_name: &str,
    value: Option<&str>,
    max_age: Option<u64>,
    local: bool,
    same_site: SameSite,
) -> Option<HeaderValue> {
    let cookie = SetCookie {
        name: name(full_name, local).to_owned(),
        value: value.unwrap_or_default().to_owned(),
        path: Some(String::from("/")),
        domain: None,
        max_age: if value.is_some() { max_age } else { Some(0) },
        secure: !local,
        http_only: true,
        same_site: Some(same_site),
    };
    let mut header = HeaderValue::from_str(&cookie.encode().ok()?).ok()?;
    // The `Debug` form of a response does not show a sensitive header (CRY-5).
    header.set_sensitive(true);
    Some(header)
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
    fn ses_12_api_4_the_lax_form_changes_only_the_same_site_value() {
        let name = "__Host-pqauth.device";
        let header = set_lax(name, Some("pqd_a"), Some(60), false).unwrap();
        assert_eq!(
            header,
            "__Host-pqauth.device=pqd_a; Path=/; Max-Age=60; Secure; HttpOnly; SameSite=Lax"
        );
        let header = set_lax(name, None, Some(60), false).unwrap();
        assert_eq!(
            header,
            "__Host-pqauth.device=; Path=/; Max-Age=0; Secure; HttpOnly; SameSite=Lax"
        );
        let header = set(name, None, None, false).unwrap();
        assert!(header.to_str().unwrap().ends_with("SameSite=Strict"));
    }

    #[test]
    fn api_4_a_cleared_cookie_has_an_empty_value_and_max_age_0() {
        let header = set("__Host-pqauth.challenge", None, Some(60), false).unwrap();
        assert_eq!(
            header,
            "__Host-pqauth.challenge=; Path=/; Max-Age=0; Secure; HttpOnly; SameSite=Strict"
        );
    }

    #[test]
    fn cry_5_each_cookie_and_the_removal_of_a_cookie_is_a_sensitive_header() {
        let name = "__Host-pqauth.session";
        for value in [Some("pqs_secret"), None] {
            for header in [
                set(name, value, Some(60), false).unwrap(),
                set_lax(name, value, Some(60), false).unwrap(),
            ] {
                assert!(header.is_sensitive());
                assert_eq!(format!("{header:?}"), "Sensitive");
            }
        }
    }
}
