//! Origins, the list of trusted origins, and redirect targets (API-5).
//!
//! The `url` crate parses with the WHATWG URL standard, which browsers also use (DEP-2).
//! The rules in this module are stricter than that standard. They refuse each form that
//! different parsers can read in different ways.

use crate::CodecError;
use url::Url;

/// A web origin in its canonical ASCII form: `scheme://host` or `scheme://host:port`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Origin {
    text: String,
    url: Url,
}

impl Origin {
    /// Parses an origin, for example the value of an `Origin` header or of a configured origin.
    ///
    /// The scheme must be `https` or `http`. The text must be the canonical form that a browser
    /// sends: lowercase, the host in ASCII (punycode for an IDN host), no default port, no path,
    /// no slash at the end, and no user information.
    ///
    /// # Errors
    ///
    /// [`CodecError::MalformedOrigin`] if the text is not an origin in its canonical form.
    pub fn parse(text: &str) -> Result<Self, CodecError> {
        let url = Url::parse(text).map_err(|_| CodecError::MalformedOrigin)?;
        let canonical = url.origin().ascii_serialization();
        if !matches!(url.scheme(), "https" | "http") || canonical != text {
            return Err(CodecError::MalformedOrigin);
        }
        Ok(Self {
            text: canonical,
            url,
        })
    }

    /// Returns the canonical form of the origin.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.text
    }
}

/// The origins that the server trusts (API-5).
///
/// By default, an origin must match exactly. A pattern for subdomains is opt-in.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TrustedOrigins {
    exact: Vec<Origin>,
    subdomains_of: Vec<Origin>,
}

impl TrustedOrigins {
    /// Makes a list that trusts each origin in `origins`, and no other origin.
    pub fn new(origins: impl IntoIterator<Item = Origin>) -> Self {
        Self {
            exact: origins.into_iter().collect(),
            subdomains_of: Vec::new(),
        }
    }

    /// Also trusts each subdomain of `parent`, with the scheme and the port of `parent`.
    ///
    /// The pattern does not trust `parent` itself. Add `parent` to the exact list for that.
    #[must_use]
    pub fn with_subdomains_of(mut self, parent: Origin) -> Self {
        self.subdomains_of.push(parent);
        self
    }

    /// Returns `true` if the list trusts `origin`.
    #[must_use]
    pub fn contains(&self, origin: &Origin) -> bool {
        self.exact.contains(origin)
            || self
                .subdomains_of
                .iter()
                .any(|parent| is_subdomain(origin, parent))
    }
}

/// Returns `true` if `origin` is a subdomain of `parent`, with the same scheme and the same port.
fn is_subdomain(origin: &Origin, parent: &Origin) -> bool {
    let Some((scheme, host_and_port)) = parent.text.split_once("://") else {
        return false;
    };
    let labels = origin
        .text
        .strip_prefix(scheme)
        .and_then(|rest| rest.strip_prefix("://"))
        .and_then(|rest| rest.strip_suffix(host_and_port))
        .and_then(|rest| rest.strip_suffix('.'));
    labels.is_some_and(|labels| {
        labels.split('.').all(|label| {
            !label.is_empty()
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        })
    })
}

/// A redirect target that [`RedirectPolicy::validate`] accepted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RedirectTarget {
    url: String,
}

impl RedirectTarget {
    /// Makes the target from a URI that a client of the OAuth provider registered (OAP-7).
    ///
    /// The caller must compare the URI with the registered URIs before. This function does not
    /// examine the origin: such a URI is usually not on a trusted origin, and an application can
    /// register a private scheme. The text does not change.
    ///
    /// # Errors
    ///
    /// Returns [`CodecError::MalformedRedirectTarget`] for a text that is not visible ASCII,
    /// for a text without a scheme, and for a scheme that can contain a script.
    pub fn registered(uri: String) -> Result<Self, CodecError> {
        let scheme = uri.split_once(':').map_or("", |(scheme, _)| scheme);
        let is_scheme = scheme.starts_with(|first: char| first.is_ascii_lowercase())
            && scheme.bytes().all(|byte| {
                byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"+-.".contains(&byte)
            })
            && !matches!(scheme, "javascript" | "data" | "vbscript");
        let visible = uri
            .bytes()
            .all(|byte| byte.is_ascii_graphic() && byte != b'\\');
        if is_scheme && visible {
            Ok(Self { url: uri })
        } else {
            Err(CodecError::MalformedRedirectTarget)
        }
    }

    /// Returns the target as an absolute URL.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.url
    }
}

/// The rules for a redirect target that a client supplies (API-5).
#[derive(Debug, Clone)]
pub struct RedirectPolicy {
    base: Origin,
    trusted: TrustedOrigins,
}

impl RedirectPolicy {
    /// Makes a policy for the application at `base`, which also trusts the origins in `trusted`.
    #[must_use]
    pub fn new(base: Origin, trusted: TrustedOrigins) -> Self {
        Self { base, trusted }
    }

    /// Validates a redirect target.
    ///
    /// A target is accepted only in one of these two forms:
    ///
    /// - A relative path that starts with one `/`. It resolves against the base origin.
    /// - An absolute `https://` or `http://` URL. Its origin is the base origin or a trusted origin,
    ///   in the canonical form of [`Origin::parse`].
    ///
    /// These rules also apply:
    ///
    /// - Each character is visible ASCII. Spaces, control characters and other Unicode characters are refused.
    /// - A `\` is refused.
    /// - User information (`user@host`) is refused.
    /// - The path does not contain `%2F` or `%5C`, and the resolved path does not start with `//`.
    ///
    /// The accepted target is the absolute URL that the browser gets. It always resolves to the
    /// base origin or to a trusted origin.
    ///
    /// # Errors
    ///
    /// [`CodecError::MalformedRedirectTarget`] if the target does not obey these rules.
    /// [`CodecError::UntrustedRedirectTarget`] if the origin of the target is not trusted.
    pub fn validate(&self, target: &str) -> Result<RedirectTarget, CodecError> {
        let malformed = CodecError::MalformedRedirectTarget;
        let visible = target
            .bytes()
            .all(|byte| byte.is_ascii_graphic() && byte != b'\\');
        if target.is_empty() || !visible || target.starts_with("//") {
            return Err(malformed);
        }
        let url = if target.starts_with('/') {
            self.base.url.join(target).map_err(|_| malformed)?
        } else {
            let origin =
                Origin::parse(absolute_origin(target).ok_or(malformed)?).map_err(|_| malformed)?;
            if !self.is_trusted(&origin) {
                return Err(CodecError::UntrustedRedirectTarget);
            }
            Url::parse(target).map_err(|_| malformed)?
        };
        let path = url.path().to_ascii_lowercase();
        if path.starts_with("//") || path.contains("%2f") || path.contains("%5c") {
            return Err(malformed);
        }
        // A second check on the parsed URL. It stops a target where the text and the parser disagree.
        let resolved = Origin::parse(&url.origin().ascii_serialization())
            .map_err(|_| CodecError::UntrustedRedirectTarget)?;
        if !self.is_trusted(&resolved) {
            return Err(CodecError::UntrustedRedirectTarget);
        }
        Ok(RedirectTarget { url: url.into() })
    }

    /// Returns `true` if `origin` is the base origin or a trusted origin.
    fn is_trusted(&self, origin: &Origin) -> bool {
        *origin == self.base || self.trusted.contains(origin)
    }
}

/// Returns the text `scheme://authority` at the start of an absolute `https` or `http` URL.
///
/// Returns `None` for a different scheme, for a scheme that is not in lowercase, and for an
/// authority with user information.
fn absolute_origin(target: &str) -> Option<&str> {
    let rest = target
        .strip_prefix("https://")
        .or_else(|| target.strip_prefix("http://"))?;
    let authority_length = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let origin = target.get(..target.len() - rest.len() + authority_length)?;
    (!origin.contains('@')).then_some(origin)
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: &str = "https://app.example";
    const TRUSTED: &str = "https://trusted.example";

    fn origin(text: &str) -> Origin {
        Origin::parse(text).unwrap()
    }

    fn policy() -> RedirectPolicy {
        RedirectPolicy::new(
            origin(BASE),
            TrustedOrigins::new([
                origin(TRUSTED),
                origin("https://trusted.example:8443"),
                origin("https://[::1]"),
                origin("http://127.0.0.1:3000"),
                origin("https://xn--bcher-kva.example"),
            ]),
        )
    }

    /// The property of QA-2: the target that the browser resolves has a trusted origin.
    fn assert_resolves_to_a_trusted_origin(policy: &RedirectPolicy, target: &str) {
        let Ok(accepted) = policy.validate(target) else {
            return;
        };
        let base = Url::parse(BASE).unwrap();
        let from_input = base.join(target).unwrap().origin().ascii_serialization();
        let from_output = Url::parse(accepted.as_str())
            .unwrap()
            .origin()
            .ascii_serialization();
        assert_eq!(from_input, from_output, "{target:?}");
        let resolved = origin(&from_output);
        assert!(
            resolved == policy.base || policy.trusted.contains(&resolved),
            "{target:?} resolved to {from_output}"
        );
    }

    #[test]
    fn api_5_origin_parse_accepts_only_the_canonical_form() {
        for text in [
            "https://app.example",
            "http://localhost:3000",
            "https://[::1]:8443",
            "https://xn--bcher-kva.example",
            "https://127.0.0.1",
        ] {
            assert_eq!(Origin::parse(text).unwrap().as_str(), text);
        }
        for text in [
            "",
            "null",
            "app.example",
            "https://app.example/",
            "https://app.example/path",
            "https://App.example",
            "HTTPS://app.example",
            "https://app.example:443",
            "http://app.example:80",
            "https://user@app.example",
            "https://b\u{fc}cher.example",
            "https://[0:0::1]",
            "https://app.example?",
            "https://app.example#",
            "ftp://app.example",
            "javascript:alert(1)",
            "file:///etc/passwd",
            " https://app.example",
        ] {
            assert_eq!(
                Origin::parse(text),
                Err(CodecError::MalformedOrigin),
                "{text:?}"
            );
        }
    }

    #[test]
    fn api_5_a_trusted_origin_must_match_exactly() {
        let trusted = TrustedOrigins::new([origin(TRUSTED)]);
        assert!(trusted.contains(&origin(TRUSTED)));
        for other in [
            "http://trusted.example",
            "https://trusted.example:8443",
            "https://sub.trusted.example",
            "https://trusted.example.evil",
            "https://eviltrusted.example",
            "https://trusted.example.",
        ] {
            assert!(!trusted.contains(&origin(other)), "{other}");
        }
    }

    #[test]
    fn api_5_subdomain_patterns_are_opt_in() {
        let trusted = TrustedOrigins::new([]).with_subdomains_of(origin(TRUSTED));
        assert!(trusted.contains(&origin("https://a.trusted.example")));
        assert!(trusted.contains(&origin("https://a.b.trusted.example")));
        for other in [
            TRUSTED,
            "http://a.trusted.example",
            "https://a.trusted.example:8443",
            "https://atrusted.example",
            "https://a.trusted.example.evil",
            "https://trusted.example.",
        ] {
            assert!(!trusted.contains(&origin(other)), "{other}");
        }
    }

    #[test]
    fn api_5_a_relative_path_and_a_trusted_absolute_url_are_accepted() {
        let policy = policy();
        for (target, expected) in [
            ("/", "https://app.example/"),
            (
                "/dashboard?tab=1#top",
                "https://app.example/dashboard?tab=1#top",
            ),
            ("/a/../b", "https://app.example/b"),
            ("https://app.example/x", "https://app.example/x"),
            ("https://trusted.example", "https://trusted.example/"),
            (
                "https://trusted.example/cb?code=1",
                "https://trusted.example/cb?code=1",
            ),
            (
                "https://trusted.example:8443/x",
                "https://trusted.example:8443/x",
            ),
            ("https://[::1]/x", "https://[::1]/x"),
            ("http://127.0.0.1:3000/x", "http://127.0.0.1:3000/x"),
            (
                "https://xn--bcher-kva.example/",
                "https://xn--bcher-kva.example/",
            ),
        ] {
            assert_eq!(
                policy.validate(target).unwrap().as_str(),
                expected,
                "{target}"
            );
        }
    }

    #[test]
    fn api_5_known_redirect_attack_forms_are_refused() {
        let policy = policy();
        let malformed = CodecError::MalformedRedirectTarget;
        let untrusted = CodecError::UntrustedRedirectTarget;
        let cases = [
            ("", malformed),
            ("//evil.example", malformed),
            ("//evil.example/x", malformed),
            ("///evil.example", malformed),
            ("/\\evil.example", malformed),
            ("\\\\evil.example", malformed),
            ("\\/evil.example", malformed),
            ("/\\/evil.example", malformed),
            ("https:evil.example", malformed),
            ("https:/evil.example", malformed),
            ("https:\\\\evil.example", malformed),
            ("https://trusted.example\\@evil.example", malformed),
            ("https://trusted.example@evil.example", malformed),
            ("https://evil.example@trusted.example", malformed),
            ("https://user:pass@trusted.example/", malformed),
            ("https://trusted.example%40evil.example", malformed),
            ("/x\u{0}", malformed),
            ("/x\r\nLocation: https://evil.example", malformed),
            ("\u{1b}//evil.example", malformed),
            ("/ /evil.example", malformed),
            (" /x", malformed),
            ("ht\ttps://evil.example", malformed),
            ("ht\ntps://trusted.example", malformed),
            ("https\t://trusted.example", malformed),
            ("/\t/evil.example", malformed),
            ("/%2F/evil.example", malformed),
            ("/%2fevil.example", malformed),
            ("/%5C/evil.example", malformed),
            ("/%5cevil.example", malformed),
            ("https://trusted.example/%2F%2Fevil.example", malformed),
            ("/..//evil.example", malformed),
            ("/.//evil.example", malformed),
            ("HTTPS://trusted.example", malformed),
            ("Https://trusted.example", malformed),
            ("https://TRUSTED.example", malformed),
            ("javascript:alert(1)", malformed),
            ("JavaScript://trusted.example/%0aalert(1)", malformed),
            ("data:text/html,x", malformed),
            ("evil.example", malformed),
            ("?next=x", malformed),
            ("#x", malformed),
            ("https://trusted.example.", untrusted),
            ("https://trusted.example./x", untrusted),
            ("https://trusted.example:443/x", malformed),
            ("https://trusted.example:0443/x", malformed),
            ("https://trusted.example:9999/x", untrusted),
            ("https://[::2]/x", untrusted),
            ("https://[0:0::1]/x", malformed),
            ("https://[::ffff:127.0.0.1]/x", malformed),
            ("https://0x7f.0.0.1/x", malformed),
            ("http://127.0.0.1/x", untrusted),
            ("https://b\u{fc}cher.example/", malformed),
            ("https://xn--bcher-kva.example.evil/", untrusted),
            ("https://trusted.\u{0435}xample/", malformed),
            ("https://evil.example", untrusted),
            ("https://trusted.example.evil.example", untrusted),
            ("http://trusted.example", untrusted),
            ("https://sub.trusted.example", untrusted),
        ];
        for (target, expected) in cases {
            assert_eq!(policy.validate(target), Err(expected), "{target:?}");
            assert_resolves_to_a_trusted_origin(&policy, target);
        }
    }

    #[test]
    fn oap_7_a_registered_redirect_target_keeps_its_text() {
        for uri in [
            "https://client.example",
            "https://client.example/cb?x=%2F&code=a%2Bb",
            "http://127.0.0.1:51234/cb?state=s",
            "http://[::1]/cb",
            "com.example.app:/cb?code=pqc_a",
        ] {
            let target = RedirectTarget::registered(String::from(uri)).unwrap();
            assert_eq!(target.as_str(), uri);
        }
    }

    #[test]
    fn oap_7_a_registered_redirect_target_has_only_visible_ascii_and_a_scheme() {
        for uri in [
            "",
            "/cb",
            "//client.example/cb",
            "client.example/cb",
            ":/cb",
            "https://client.example/a b",
            "https://client.example/cb\r\nx: y",
            "https://client.example/\u{e9}",
            "https://client.example\\@evil.example",
            "javascript:alert(1)",
            "data:text/html,x",
        ] {
            assert_eq!(
                RedirectTarget::registered(String::from(uri)),
                Err(CodecError::MalformedRedirectTarget),
                "{uri:?}"
            );
        }
    }

    #[test]
    fn api_5_an_accepted_redirect_target_always_resolves_to_a_trusted_origin() {
        let policy = RedirectPolicy::new(
            origin(BASE),
            TrustedOrigins::new([origin(TRUSTED), origin("https://[::1]")])
                .with_subdomains_of(origin("https://wild.example")),
        );
        let starts = [
            "",
            "/",
            "//",
            "///",
            "\\",
            "/\\",
            "https:",
            "https://",
            "HTTPS://",
            "http://",
            "https:/",
            "javascript:",
            "\t",
            " ",
            "%2F",
            "/%2f",
            ".",
            "..",
        ];
        let middles = [
            "",
            "trusted.example",
            "evil.example",
            "app.example",
            "trusted.example.",
            "trusted.example@evil.example",
            "evil.example@trusted.example",
            "[::1]",
            "[::2]",
            "a.wild.example",
            "wild.example",
            "wild.example.evil",
            "TRUSTED.example",
            "trusted.example:443",
            "trusted.example:8443",
            "xn--bcher-kva.example",
            "%40",
            "evil.example\\@trusted.example",
            "trusted.example%2f@evil.example",
        ];
        let ends = [
            "",
            "/",
            "/x",
            "\\",
            "\\x",
            "?q=//evil.example",
            "#//evil.example",
            "/..//evil.example",
            "@evil.example",
            ":443",
            ".",
            "/%2F",
            "\r\n",
            "\u{0}",
        ];
        let mut accepted = 0;
        for start in starts {
            for middle in middles {
                for end in ends {
                    let target = format!("{start}{middle}{end}");
                    if policy.validate(&target).is_ok() {
                        accepted += 1;
                    }
                    assert_resolves_to_a_trusted_origin(&policy, &target);
                }
            }
        }
        assert!(accepted > 0);
    }
}
