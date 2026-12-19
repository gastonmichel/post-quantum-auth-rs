//! The checks of an outbound request before `fetch` gets it (ADP-7).
//!
//! The rules are the rules of the native client `pqauth-http-hyper`, with one difference. `fetch`
//! does not give the address of the host. Thus the client cannot examine it, and it refuses each
//! URL from outside the configuration.

use http::Uri;
use http::header::{CONTENT_LENGTH, HOST, TRANSFER_ENCODING};
use http::uri::Scheme;
use pqauth_core::ports::{HttpClientError, OutboundRequest, UrlSource};

/// Refuses a request that does not obey the contract of the port.
pub(crate) fn check(req: &OutboundRequest) -> Result<(), HttpClientError> {
    let uri: Uri = req.url.parse().map_err(|_| HttpClientError::Transport)?;
    if uri.scheme() != Some(&Scheme::HTTPS) {
        return Err(HttpClientError::NotHttps);
    }
    if req.url_source != UrlSource::Configuration {
        return Err(HttpClientError::ForbiddenAddress);
    }
    let authority = uri.authority().ok_or(HttpClientError::Transport)?.as_str();
    if !is_valid_authority(authority) || !are_valid_headers(authority, &req.headers) {
        return Err(HttpClientError::Transport);
    }
    Ok(())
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
        check(&OutboundRequest {
            method: OutboundMethod::Post,
            url: url.to_owned(),
            headers: headers
                .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
                .collect(),
            body: Vec::new(),
            url_source: UrlSource::Configuration,
        })
    }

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
        assert_eq!(check(&request), Err(HttpClientError::ForbiddenAddress));
    }
}
