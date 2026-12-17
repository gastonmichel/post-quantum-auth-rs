//! The URIs of a client and of a resource (OAP-11).
//!
//! The functions are pure. A URI must be in its canonical form: a lowercase scheme, a
//! lowercase host and no default port of `https`. Thus two parsers cannot read it in two ways.
//! The module is not part of the supported API.

use pqauth_codec::form::Form;
use pqauth_codec::origin::Origin;

/// The maximum count of bytes of a URI (OAP-11).
pub const MAX_URI_LEN: usize = 2_048;

/// The hosts for which an `http` URI is permitted (OAP-11, RFC 8252).
const LOOPBACK: [&str; 3] = ["127.0.0.1", "[::1]", "localhost"];

/// The form of a URI (OAP-11).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UriForm {
    /// An `https` URI.
    Https,
    /// An `http` URI with a loopback host.
    Loopback,
    /// A URI with a private-use scheme, for example `com.example.app:/callback`.
    PrivateUse,
}

/// The parts of a URI that obeys the rules of OAP-11.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParsedUri<'a> {
    form: UriForm,
    /// The host with no port. It is the scheme for a private-use URI.
    host: &'a str,
    /// The path and the query.
    rest: &'a str,
}

impl<'a> ParsedUri<'a> {
    /// Parses a URI. Gives `None` if it obeys the rules of no form.
    #[must_use]
    pub fn parse(text: &'a str) -> Option<Self> {
        if text.len() > MAX_URI_LEN {
            return None;
        }
        let (form, host, rest) = if let Some(after) = text.strip_prefix("https://") {
            let (authority, rest) = split_authority(after);
            // The origin parser refuses user information, a default port and each host that is
            // not in its canonical form.
            Origin::parse(text.get(..text.len().checked_sub(rest.len())?)?).ok()?;
            let host = host_of(authority);
            if !is_host(host) {
                return None;
            }
            (UriForm::Https, host, rest)
        } else if let Some(after) = text.strip_prefix("http://") {
            let (authority, rest) = split_authority(after);
            let host = LOOPBACK.into_iter().find_map(|host| {
                let port = authority.strip_prefix(host)?;
                (port.is_empty() || port.strip_prefix(':').is_some_and(is_port)).then_some(host)
            })?;
            (UriForm::Loopback, host, rest)
        } else {
            let (scheme, rest) = text.split_once(':')?;
            // RFC 8252: a private-use URI has no authority. Thus one slash follows the scheme.
            if !is_private_scheme(scheme) || !rest.starts_with('/') || rest.starts_with("//") {
                return None;
            }
            (UriForm::PrivateUse, scheme, rest)
        };
        is_path_and_query(rest).then_some(Self { form, host, rest })
    }

    /// Gives the form of the URI.
    #[must_use]
    pub fn form(&self) -> UriForm {
        self.form
    }

    /// Gives the host with no port. A private-use URI has no host.
    #[must_use]
    pub fn host(&self) -> Option<&'a str> {
        (self.form != UriForm::PrivateUse).then_some(self.host)
    }

    /// Gives `true` if the query has a parameter with one of the names (OAP-11).
    ///
    /// The function decodes each name as a name of a form. A parameter can have no `=`.
    #[must_use]
    pub fn has_parameter(&self, names: &[&str]) -> bool {
        let query = self.rest.split_once('?').map_or("", |(_, query)| query);
        query.split('&').any(|parameter| {
            let name = parameter.split('=').next().unwrap_or_default();
            // The form parser refuses a field with no `=`. Thus it gets only the name.
            let form = Form::parse(format!("{name}=").as_bytes());
            form.is_ok_and(|form| names.iter().any(|name| form.get(name).is_some()))
        })
    }
}

/// Gives `true` if the redirect URI `requested` of a request is the registered URI (OAP-11).
///
/// The two URIs must be equal. For a loopback host only, the port can be different, because a
/// native application gets a free port from its operating system (RFC 8252).
#[must_use]
pub fn redirect_matches(registered: &str, requested: &str) -> bool {
    match (ParsedUri::parse(registered), ParsedUri::parse(requested)) {
        // The host and the rest do not include the port.
        (Some(one), Some(other)) if one.form == UriForm::Loopback => one == other,
        (Some(_), Some(_)) => registered == requested,
        _ => false,
    }
}

/// Gives the sector of a pair-wise client: the one host of all its redirect URIs (OAP-11).
///
/// Gives `None` with no URI, with two different hosts, or with a URI that is not an `https` URI.
/// The port is not part of the sector.
#[must_use]
pub fn sector<'a>(redirect_uris: impl IntoIterator<Item = &'a str>) -> Option<&'a str> {
    let mut hosts = redirect_uris.into_iter().map(|uri| {
        ParsedUri::parse(uri)
            .filter(|uri| uri.form == UriForm::Https)
            .map(|uri| uri.host)
    });
    let first = hosts.next()??;
    hosts.all(|host| host == Some(first)).then_some(first)
}

/// Splits the text after `://` at the end of the authority.
fn split_authority(text: &str) -> (&str, &str) {
    text.split_at(text.find(['/', '?']).unwrap_or(text.len()))
}

/// Gives the host of an authority that the origin parser accepted.
fn host_of(authority: &str) -> &str {
    match authority.rsplit_once(':') {
        // A colon in the brackets of an IPv6 address does not start a port.
        Some((host, port)) if !port.ends_with(']') => host,
        _ => authority,
    }
}

/// Gives `true` for an IPv6 address in brackets, or for a name with labels that are not empty.
///
/// The origin parser accepts more characters, for example `*` and `"`.
fn is_host(host: &str) -> bool {
    let is_name_byte =
        |byte: u8| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-';
    host.starts_with('[')
        || host
            .split('.')
            .all(|label| !label.is_empty() && label.bytes().all(is_name_byte))
}

/// Gives `true` for a port from 1 to 65535 in its canonical form.
fn is_port(text: &str) -> bool {
    text.parse::<u16>()
        .is_ok_and(|port| port > 0 && port.to_string() == text)
}

/// Gives `true` for a lowercase scheme with a period between two labels (OAP-11).
fn is_private_scheme(scheme: &str) -> bool {
    let permitted =
        |byte: u8| byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"+-.".contains(&byte);
    scheme.contains('.')
        && scheme.split('.').all(|label| !label.is_empty())
        && scheme.bytes().all(permitted)
        && scheme.starts_with(|first: char| first.is_ascii_lowercase())
}

/// Gives `true` if each character is a character of a path or of a query in RFC 3986. The
/// asterisk is not permitted, because a URI has no wildcard (OAP-11).
fn is_path_and_query(text: &str) -> bool {
    let mut bytes = text.bytes();
    while let Some(byte) = bytes.next() {
        let permitted = match byte {
            b'%' => {
                let is_hex = |byte: Option<u8>| byte.is_some_and(|byte| byte.is_ascii_hexdigit());
                is_hex(bytes.next()) && is_hex(bytes.next())
            }
            _ => byte.is_ascii_alphanumeric() || b"-._~!$&'()+,;=:@/?".contains(&byte),
        };
        if !permitted {
            return false;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    const HTTPS: [&str; 10] = [
        "https://app.example.com",
        "https://app.example.com/",
        "https://app.example.com/callback",
        "https://app.example.com:8443/callback?tenant=1&x=%2F",
        "https://app.example.com?x=1",
        "https://xn--bcher-kva.example/cb",
        "https://192.0.2.7/cb",
        "https://[2001:db8::7]/cb",
        "https://[2001:db8::7]:8443/cb",
        "https://app.example.com/@user:1/it's(1)!$&+,;=~._-",
    ];
    const LOOPBACK_URIS: [&str; 9] = [
        "http://127.0.0.1/callback",
        "http://127.0.0.1:1/callback",
        "http://127.0.0.1:65535",
        "http://127.0.0.1:80/callback",
        "http://[::1]/callback",
        "http://[::1]:3000/callback",
        "http://localhost/callback",
        "http://localhost:3000/callback?a=b",
        "http://localhost?a=b",
    ];
    const PRIVATE: [&str; 4] = [
        "com.example.app:/callback",
        "com.example.app:/",
        "com.example-2.app:/oauth2/callback?x=1",
        "a.b:/c",
    ];
    /// No form permits these texts.
    const INCORRECT: &[&str] = &[
        // No URI, or no absolute URI.
        "",
        " ",
        "/callback",
        "//app.example.com/cb",
        "app.example.com/cb",
        "https",
        "https:",
        "https:/app.example.com/cb",
        "https:app.example.com",
        "https:///cb",
        "https://",
        "https://?x",
        "https://:443/cb",
        "http://",
        "http:///cb",
        // A scheme that is not permitted.
        "http://app.example.com/cb",
        "http://192.0.2.7/cb",
        "ftp://app.example.com/cb",
        "javascript:alert(1)",
        "data:text/html,x",
        "file:///etc/passwd",
        "myapp:/callback",
        "myapp://callback",
        "urn:ietf:wg:oauth:2.0:oob",
        // A host that only looks like a loopback host.
        "http://localhost.example.com/cb",
        "http://127.0.0.1.example.com/cb",
        "http://127.0.0.1:80@example.com/cb",
        "http://localhost@example.com/cb",
        "http://localhost:@example.com/cb",
        "http://localhostx/cb",
        "http://localhost./cb",
        "http://127.0.0.1./cb",
        "http://127.0.0.2/cb",
        "http://127.1/cb",
        "http://127.0.0.01/cb",
        "http://0x7f.0.0.1/cb",
        "http://0x7f000001/cb",
        "http://2130706433/cb",
        "http://0.0.0.0/cb",
        "http://[::1",
        "http://[::1]x/cb",
        "http://[::1].example.com/cb",
        "http://[::]/cb",
        "http://[0:0:0:0:0:0:0:1]/cb",
        "http://[0000::1]/cb",
        "http://[::0001]/cb",
        "http://[::ffff:127.0.0.1]/cb",
        "http://[::1%25lo]/cb",
        "http://::1/cb",
        // An incorrect port.
        "http://localhost:/cb",
        "http://localhost:0/cb",
        "http://localhost:080/cb",
        "http://localhost:65536/cb",
        "http://localhost:+80/cb",
        "http://localhost:80:80/cb",
        "http://localhost:99999999999999999999/cb",
        "http://localhost:x/cb",
        "https://app.example.com:/cb",
        "https://app.example.com:443/cb",
        "https://app.example.com:65536/cb",
        "https://app.example.com:08443/cb",
        // User information.
        "https://user@app.example.com/cb",
        "https://user:secret@app.example.com/cb",
        "https://@app.example.com/cb",
        "https://app.example.com@evil.example/cb",
        "http://user@localhost/cb",
        // A host that is not in its canonical form.
        "https://App.example.com/cb",
        "https://app.example.com./cb",
        "https://app%2eexample.com/cb",
        "https://%61pp.example.com/cb",
        "https://b\u{fc}cher.example/cb",
        "https://0xc0.0.2.7/cb",
        "https://[2001:DB8::7]/cb",
        "https://[2001:0db8::7]/cb",
        "https://[2001:db8::7/cb",
        "https://app..example.com/cb",
        "https://.example.com/cb",
        // An uppercase scheme.
        "HTTPS://app.example.com/cb",
        "Http://localhost/cb",
        "HTTP://LOCALHOST/cb",
        "http://LOCALHOST/cb",
        "Com.Example.App:/callback",
        // A wildcard.
        "https://*.example.com/cb",
        "https://*/cb",
        "https://app.example.com/*",
        "https://app.example.com/cb?x=*",
        "http://localhost:*/cb",
        "com.example.*:/cb",
        // A fragment.
        "https://app.example.com/cb#",
        "https://app.example.com/cb#top",
        "https://app.example.com#top",
        "http://localhost/cb#top",
        "com.example.app:/cb#top",
        // A character that two parsers can read in two ways.
        "https://app.example.com\\@evil.example/cb",
        "https:\\\\app.example.com/cb",
        "https://app.example.com/a\\b",
        "http://localhost\\.example.com/cb",
        " https://app.example.com/cb",
        "https://app.example.com/cb ",
        "https://app.example.com/a b",
        "https://app.example.com/\tcb",
        "https://app.example.com/cb\n",
        "ht\ntps://app.example.com/cb",
        "https://app.exam\tple.com/cb",
        "https://app.example.com/\0",
        "https://app.example.com/\u{7f}",
        "https://app.example.com/\u{e9}",
        "https://app.example.com/\u{202e}",
        "https://app.example.com/<x>",
        "https://app.example.com/\"x\"",
        "https://app.example.com/{x}",
        "https://app.example.com/a|b",
        "https://app.example.com/a^b",
        "https://app.example.com/a`b",
        "https://app.example.com/[x]",
        "https://app.example.com/%",
        "https://app.example.com/%2",
        "https://app.example.com/%zz",
        "https://app.example.com/%%41",
        // An incorrect private-use URI.
        "com.example.app:",
        "com.example.app:callback",
        "com.example.app://callback",
        "com.example.app:?x",
        ".com.example:/cb",
        "com.example.:/cb",
        "com..example:/cb",
        "1com.example:/cb",
        "com.example.app%3a:/cb",
        "com.ex_ample:/cb",
        "com.example.app:/a b",
    ];

    fn form(text: &str) -> Option<UriForm> {
        ParsedUri::parse(text).map(|uri| uri.form())
    }

    #[test]
    fn oap_11_a_uri_has_one_of_the_three_forms() {
        for text in HTTPS {
            assert_eq!(form(text), Some(UriForm::Https), "{text}");
        }
        for text in LOOPBACK_URIS {
            assert_eq!(form(text), Some(UriForm::Loopback), "{text}");
        }
        for text in PRIVATE {
            assert_eq!(form(text), Some(UriForm::PrivateUse), "{text}");
        }
    }

    #[test]
    fn oap_11_an_incorrect_uri_has_no_form() {
        for text in INCORRECT {
            assert_eq!(form(text), None, "{text:?}");
        }
    }

    /// The helper for a resource server has its own copy of the rules, because it has no dependency
    /// on this crate. This test shows that the two copies agree.
    #[test]
    fn oap_15_the_resource_server_helper_has_the_same_rules_for_an_identifier() {
        use pqauth_tokens::jose::resource::ResourceMetadata;
        let accepts = |text: &str| ResourceMetadata::new(text, "https://i.example", "API").is_ok();
        let long = format!("https://app.example.com/{}", "a".repeat(MAX_URI_LEN));
        let texts = HTTPS.iter().chain(&LOOPBACK_URIS).chain(&PRIVATE);
        for text in texts
            .chain(INCORRECT)
            .copied()
            .chain([&long[..MAX_URI_LEN], &long[..=MAX_URI_LEN]])
        {
            let is_identifier = matches!(form(text), Some(UriForm::Https | UriForm::Loopback));
            assert_eq!(accepts(text), is_identifier, "{text:?}");
        }
    }

    /// Puts each character that a URI cannot have in each position of a correct URI.
    #[test]
    fn oap_11_a_character_that_is_not_permitted_is_refused_in_each_position() {
        let characters = (0..=0x20_u8).chain(0x7f..=0xff).chain(*b"\\#*<>\"{}|^`@");
        let characters: Vec<char> = characters.map(char::from).collect();
        for text in [HTTPS[2], LOOPBACK_URIS[5], PRIVATE[0]] {
            let path = text.rfind('/').unwrap();
            for position in 0..=text.len() {
                for character in &characters {
                    if *character == '@' && position > path {
                        // The character is correct in a path.
                        continue;
                    }
                    let mut changed = text.to_owned();
                    changed.insert(position, *character);
                    assert_eq!(form(&changed), None, "{changed:?}");
                }
            }
        }
    }

    #[test]
    fn oap_11_a_uri_has_a_maximum_of_2048_bytes() {
        let uri = |len: usize| {
            let start = "https://app.example.com/";
            format!("{start}{}", "a".repeat(len - start.len()))
        };
        assert_eq!(form(&uri(MAX_URI_LEN)), Some(UriForm::Https));
        assert_eq!(form(&uri(MAX_URI_LEN + 1)), None);
    }

    #[test]
    fn oap_11_the_loopback_port_is_ignored() {
        let registered = [
            "http://127.0.0.1/callback?x=1",
            "http://127.0.0.1:3000/callback?x=1",
        ];
        for registered in registered {
            for requested in [
                "http://127.0.0.1/callback?x=1",
                "http://127.0.0.1:80/callback?x=1",
                "http://127.0.0.1:51234/callback?x=1",
            ] {
                assert!(redirect_matches(registered, requested), "{requested}");
            }
            for requested in [
                // The path and the query must be equal.
                "http://127.0.0.1:51234/callback",
                "http://127.0.0.1:51234/callback?x=2",
                "http://127.0.0.1:51234/callback/?x=1",
                "http://127.0.0.1:51234/Callback?x=1",
                "http://127.0.0.1:51234/%63allback?x=1",
                "http://127.0.0.1:51234/a/../callback?x=1",
                // One loopback host is not equal to a different one.
                "http://localhost:51234/callback?x=1",
                "http://[::1]:51234/callback?x=1",
                // Only http has a loopback form.
                "https://127.0.0.1:51234/callback?x=1",
                "http://127.0.0.1.example.com/callback?x=1",
                "http://127.0.0.1:80@example.com/callback?x=1",
                "http://127.0.0.1:0/callback?x=1",
                "http://127.0.0.1:51234/callback?x=1#y",
            ] {
                assert!(!redirect_matches(registered, requested), "{requested}");
            }
        }
        for host in LOOPBACK {
            let (a, b) = (format!("http://{host}/"), format!("http://{host}:9/"));
            assert!(redirect_matches(&a, &b) && redirect_matches(&b, &a));
        }
    }

    #[test]
    fn oap_11_a_uri_that_is_not_a_loopback_uri_matches_only_exactly() {
        for text in HTTPS.into_iter().chain(PRIVATE) {
            assert!(redirect_matches(text, text), "{text}");
            for end in ["/", "x", "?", "&a=b", "#"] {
                assert!(!redirect_matches(text, &format!("{text}{end}")), "{text}");
            }
        }
        for (registered, requested) in [
            (
                "https://app.example.com/cb",
                "https://app.example.com:8443/cb",
            ),
            (
                "https://app.example.com:8443/cb",
                "https://app.example.com/cb",
            ),
            ("https://app.example.com/cb", "https://APP.example.com/cb"),
            ("https://app.example.com/cb", "http://app.example.com/cb"),
            ("https://app.example.com", "https://app.example.com/"),
            ("com.example.app:/cb", "com.example.app:/cb2"),
        ] {
            assert!(!redirect_matches(registered, requested), "{requested}");
        }
        // A text that is not a correct URI matches nothing, also not itself.
        for text in INCORRECT {
            assert!(!redirect_matches(text, text), "{text:?}");
        }
    }

    #[test]
    fn oap_11_the_sector_is_the_one_host_of_the_https_redirect_uris() {
        let one = [
            "https://app.example.com/a",
            "https://app.example.com:8443/b",
        ];
        assert_eq!(sector(one), Some("app.example.com"));
        assert_eq!(sector(["https://[2001:db8::7]:1/"]), Some("[2001:db8::7]"));
        for other in [
            "https://other.example.com/a",
            "https://example.com/a",
            "http://localhost/a",
            "com.example.app:/a",
            "https://app.example.com/a#",
        ] {
            assert_eq!(sector([one[0], other]), None, "{other}");
            assert_eq!(sector([other, one[0]]), None, "{other}");
        }
        assert_eq!(sector([]), None);
        assert_eq!(sector(["http://localhost/a"]), None);
    }
}
