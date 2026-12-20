//! The checks of an outbound request before `fetch` gets it (ADP-7).
//!
//! The rules are the rules of the native client `pqauth-http-hyper`, with one difference. `fetch`
//! does not give the address of the host. Thus the client cannot examine it, and it refuses each
//! URL from outside the configuration, unless the application trusts its host.

use http::Uri;
use http::header::{CONTENT_LENGTH, HOST, TRANSFER_ENCODING};
use http::uri::Scheme;
use pqauth_core::ports::{HttpClientError, OutboundRequest, UrlSource};

/// Refuses a request that does not obey the contract of the port. `trusted` is the list of the
/// hosts that the application trusts.
pub(crate) fn check(req: &OutboundRequest, trusted: &[String]) -> Result<(), HttpClientError> {
    let uri: Uri = req.url.parse().map_err(|_| HttpClientError::Transport)?;
    if uri.scheme() != Some(&Scheme::HTTPS) {
        return Err(HttpClientError::NotHttps);
    }
    if req.url_source != UrlSource::Configuration && !is_trusted(&uri, trusted) {
        return Err(HttpClientError::ForbiddenAddress);
    }
    let authority = uri.authority().ok_or(HttpClientError::Transport)?.as_str();
    if !is_valid_authority(authority) || !are_valid_headers(authority, &req.headers) {
        return Err(HttpClientError::Transport);
    }
    Ok(())
}

/// Gives `true` if the host of `uri` is exactly one of the hosts in `trusted`. A host name has no
/// regard to the case of its letters.
fn is_trusted(uri: &Uri, trusted: &[String]) -> bool {
    let Some(host) = uri.host() else {
        return false;
    };
    !is_address(host) && trusted.iter().any(|name| name.eq_ignore_ascii_case(host))
}

/// Gives `true` for an IP literal. `fetch` reads a host as an IPv4 address when its last label is
/// a number, also in the hexadecimal form. Thus `127.1` is an address.
fn is_address(host: &str) -> bool {
    let name = host.strip_suffix('.').unwrap_or(host);
    let last = name.rsplit('.').next().unwrap_or(name);
    let hexadecimal = last.strip_prefix("0x").or_else(|| last.strip_prefix("0X"));
    host.starts_with('[')
        || (!last.is_empty() && last.bytes().all(|byte| byte.is_ascii_digit()))
        || hexadecimal.is_some_and(|digits| digits.bytes().all(|byte| byte.is_ascii_hexdigit()))
}

/// Gives `false` for an authority with user information or with a port that is not valid. An
/// absent port is valid.
fn is_valid_authority(authority: &str) -> bool {
    // The colon of the port comes after the bracket that closes an IPv6 address.
    let after_host = authority.rsplit(']').next().unwrap_or(authority);
    let port = after_host.split_once(':').map(|(_, port)| port);
    !authority.contains('@')
        && port.is_none_or(|port| {
            port.bytes().all(|byte| byte.is_ascii_digit())
                && port.parse::<u16>().is_ok_and(|port| port != 0)
        })
}

/// Gives `false` if a header has the length or the encoding of the body, which the runtime makes.
/// A `Host` header must be the only one, and it must be equal to the authority of the URL.
fn are_valid_headers(authority: &str, headers: &[(String, String)]) -> bool {
    let has = |name: &str, expected: &str| name.eq_ignore_ascii_case(expected);
    let mut hosts = headers.iter().filter(|(name, _)| has(name, HOST.as_str()));
    hosts.next().is_none_or(|(_, value)| value == authority)
        && hosts.next().is_none()
        && !headers.iter().any(|(name, _)| {
            has(name, CONTENT_LENGTH.as_str()) || has(name, TRANSFER_ENCODING.as_str())
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use pqauth_core::ports::OutboundMethod;

    const URL: &str = "https://idp.example:8443/token";

    fn checked(url: &str, headers: &[(&str, &str)]) -> Result<(), HttpClientError> {
        let headers = headers.iter();
        let request = OutboundRequest {
            method: OutboundMethod::Post,
            url: url.to_owned(),
            headers: headers
                .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
                .collect(),
            body: Vec::new(),
            url_source: UrlSource::Configuration,
        };
        check(&request, &[])
    }

    /// Examines a URL from outside the configuration, with the list `trusted`.
    fn outside(url: &str, trusted: &[&str]) -> Result<(), HttpClientError> {
        let request = OutboundRequest {
            method: OutboundMethod::Get,
            url: url.to_owned(),
            headers: Vec::new(),
            body: Vec::new(),
            url_source: UrlSource::Outside,
        };
        let trusted: Vec<String> = trusted.iter().map(|host| (*host).to_owned()).collect();
        check(&request, &trusted)
    }

    const API: &[&str] = &["idp.example", "api.resend.com"];

    #[test]
    fn adp_7_the_fetch_client_refuses_a_url_that_is_not_https() {
        for url in ["http://idp.example/", "ftp://idp.example/", "/token"] {
            assert_eq!(checked(url, &[]), Err(HttpClientError::NotHttps), "{url}");
        }
        for url in ["", "https://", "https://idp.example/a b"] {
            assert_eq!(checked(url, &[]), Err(HttpClientError::Transport), "{url}");
        }
    }

    #[test]
    fn adp_7_the_fetch_client_refuses_user_information() {
        for url in ["https://user@idp.example/", "https://a:b@idp.example:443/"] {
            assert_eq!(checked(url, &[]), Err(HttpClientError::Transport), "{url}");
        }
    }

    #[test]
    fn adp_7_the_fetch_client_refuses_a_port_that_is_not_valid() {
        for authority in [
            "a.example:",
            "a.example:0",
            "a.example:65536",
            "[2001:db8::1]:0",
        ] {
            let url = format!("https://{authority}/");
            assert_eq!(checked(&url, &[]), Err(HttpClientError::Transport), "{url}");
        }
        for authority in [
            "a.example",
            "a.example:65535",
            "[2001:db8::1]",
            "[2001:db8::1]:443",
        ] {
            let url = format!("https://{authority}/");
            assert_eq!(checked(&url, &[]), Ok(()), "{url}");
        }
    }

    #[test]
    fn adp_7_the_fetch_client_refuses_the_length_and_the_encoding_of_the_body() {
        for name in ["Content-Length", "transfer-encoding"] {
            let result = checked(URL, &[(name, "1")]);
            assert_eq!(result, Err(HttpClientError::Transport), "{name}");
        }
    }

    #[test]
    fn adp_7_a_host_header_must_be_one_and_equal_to_the_authority() {
        let host = ("Host", "idp.example:8443");
        assert_eq!(checked(URL, &[host]), Ok(()));
        for headers in [
            &[("host", "idp.example")][..],
            &[("host", "IDP.example:8443")],
            &[host, ("host", "idp.example:8443")],
        ] {
            let result = checked(URL, headers);
            assert_eq!(result, Err(HttpClientError::Transport), "{headers:?}");
        }
    }

    #[test]
    fn adp_7_the_fetch_client_refuses_a_url_from_outside_the_configuration() {
        let request = OutboundRequest {
            method: OutboundMethod::Get,
            url: URL.to_owned(),
            headers: Vec::new(),
            body: Vec::new(),
            url_source: UrlSource::default(),
        };
        assert_eq!(check(&request, &[]), Err(HttpClientError::ForbiddenAddress));
    }

    #[test]
    fn adp_7_the_fetch_client_permits_an_outside_url_of_a_trusted_host() {
        for url in [
            "https://api.resend.com/emails",
            "https://API.Resend.com/emails",
            "https://api.resend.com:443/emails",
            "https://idp.example",
        ] {
            assert_eq!(outside(url, API), Ok(()), "{url}");
        }
        let url = "https://api.resend.com/emails";
        assert_eq!(outside(url, &["API.RESEND.COM"]), Ok(()));
        assert_eq!(outside(url, &[]), Err(HttpClientError::ForbiddenAddress));
    }

    #[test]
    fn adp_7_a_trusted_host_is_the_full_host_and_not_a_part_of_it() {
        for url in [
            "https://api.resend.com.evil.example/emails",
            "https://evilapi.resend.com/emails",
            "https://a.api.resend.com/emails",
            "https://resend.com/emails",
            "https://api.resend.com./emails",
            "https://evil.example/api.resend.com",
            "https://evil.example/?api.resend.com",
            "https://api.resend.com@evil.example/emails",
        ] {
            let result = outside(url, API);
            assert_eq!(result, Err(HttpClientError::ForbiddenAddress), "{url}");
        }
        for entry in [
            "*.resend.com",
            "*",
            ".resend.com",
            "",
            "https://api.resend.com",
        ] {
            let result = outside("https://api.resend.com/emails", &[entry]);
            assert_eq!(result, Err(HttpClientError::ForbiddenAddress), "{entry}");
        }
    }

    /// The parser of `fetch` reads a host as an IPv4 address when its last label is a number.
    #[test]
    fn adp_7_the_fetch_client_never_trusts_an_ip_literal() {
        for host in [
            "127.0.0.1",
            "192.0.2.10",
            "[2001:db8::1]",
            "[::1]",
            "2130706433",
            "127.1",
            "127.0.0.1.",
            "0x7f.1",
            "0x7f000001",
            "a.example.0X7f",
            "0x",
        ] {
            let url = format!("https://{host}/");
            let trusted = [host, host.trim_matches(['[', ']'])];
            let result = outside(&url, &trusted);
            assert_eq!(result, Err(HttpClientError::ForbiddenAddress), "{url}");
        }
    }

    #[test]
    fn adp_7_the_other_checks_apply_to_a_trusted_host() {
        for (url, expected) in [
            ("http://api.resend.com/emails", HttpClientError::NotHttps),
            ("https://user@api.resend.com/", HttpClientError::Transport),
            ("https://api.resend.com:0/", HttpClientError::Transport),
            ("https://api.resend.com:65536/", HttpClientError::Transport),
        ] {
            assert_eq!(outside(url, API), Err(expected), "{url}");
        }
    }
}
