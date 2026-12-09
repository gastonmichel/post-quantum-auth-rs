//! Strict `Cookie` and `Set-Cookie` headers (RFC 6265).
//!
//! This is first-party code, because the `cookie` crate does not obey DEP-1 (DEP-2).

use crate::CodecError;

/// The cookies of one `Cookie` request header, in the sequence of the header.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CookieHeader {
    pairs: Vec<(String, String)>,
}

impl CookieHeader {
    /// Parses the value of a `Cookie` header with the grammar of RFC 6265, section 4.2.1.
    ///
    /// These rules apply:
    ///
    /// - Each cookie has the form `name=value`. The name is a token, and it is not empty.
    /// - The value contains only cookie octets. Double quotes around the full value are permitted, and they stay in the value.
    /// - A `;` and one optional space separate two cookies. An empty cookie (`a=1;;b=2`) is an error.
    /// - Spaces and tabs at the start and at the end of the header are ignored.
    ///
    /// The parser keeps a duplicate name. [`CookieHeader::get`] refuses it.
    ///
    /// # Errors
    ///
    /// [`CodecError::MalformedCookieHeader`] if the header does not obey these rules.
    pub fn parse(header: &str) -> Result<Self, CodecError> {
        let mut pairs = Vec::new();
        for piece in pieces(header).ok_or(CodecError::MalformedCookieHeader)? {
            let (name, value) = cookie_pair(piece).ok_or(CodecError::MalformedCookieHeader)?;
            pairs.push((name.to_owned(), value.to_owned()));
        }
        Ok(Self { pairs })
    }

    /// Returns the value of the cookie `name`, if the header has this cookie.
    ///
    /// # Errors
    ///
    /// [`CodecError::DuplicateCookie`] if the header has two cookies with the name `name`.
    /// The server cannot know which of the two cookies it set.
    pub fn get(&self, name: &str) -> Result<Option<&str>, CodecError> {
        let mut found = None;
        for (pair_name, value) in &self.pairs {
            if pair_name == name {
                if found.is_some() {
                    return Err(CodecError::DuplicateCookie);
                }
                found = Some(value.as_str());
            }
        }
        Ok(found)
    }

    /// Returns all the cookies, in the sequence of the header.
    #[must_use]
    pub fn pairs(&self) -> &[(String, String)] {
        &self.pairs
    }
}

/// The value of the `SameSite` attribute.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SameSite {
    /// The browser sends the cookie only on a request that the same site started.
    Strict,
    /// The browser also sends the cookie on a top-level navigation from a different site.
    Lax,
    /// The browser sends the cookie on all requests. The cookie must be `Secure`.
    None,
}

/// One `Set-Cookie` response header.
///
/// [`SetCookie::encode`] and [`SetCookie::parse`] apply the same rules:
///
/// - The name is a token, and the value contains only cookie octets.
/// - The path starts with `/` and contains no control character and no `;`.
/// - The domain contains only lowercase letters, digits, `-` and `.`. It does not start or stop with a `.`.
/// - A name that starts with `__Host-` must have `Secure` and `Path=/`, and must not have a domain.
/// - A name that starts with `__Secure-` must have `Secure`.
/// - `SameSite=None` must have `Secure`.
///
/// The prefix check ignores the case of the prefix.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetCookie {
    /// The name of the cookie.
    pub name: String,
    /// The value of the cookie.
    pub value: String,
    /// The `Path` attribute.
    pub path: Option<String>,
    /// The `Domain` attribute.
    pub domain: Option<String>,
    /// The `Max-Age` attribute, in seconds.
    pub max_age: Option<u64>,
    /// The `Secure` attribute.
    pub secure: bool,
    /// The `HttpOnly` attribute.
    pub http_only: bool,
    /// The `SameSite` attribute.
    pub same_site: Option<SameSite>,
}

impl SetCookie {
    /// Parses the value of a `Set-Cookie` header.
    ///
    /// The parser accepts only the attributes that [`SetCookie`] has. It refuses an unknown attribute,
    /// a duplicate attribute, and an attribute with an incorrect value. The attribute names and the
    /// `SameSite` values are not case-sensitive.
    ///
    /// # Errors
    ///
    /// [`CodecError::MalformedSetCookie`] if the header does not obey the grammar.
    /// [`CodecError::InvalidCookieAttributes`] if the attributes do not obey the prefix rules.
    pub fn parse(header: &str) -> Result<Self, CodecError> {
        let pieces = pieces(header).ok_or(CodecError::MalformedSetCookie)?;
        let mut pieces = pieces.into_iter();
        let (name, value) = pieces
            .next()
            .and_then(cookie_pair)
            .ok_or(CodecError::MalformedSetCookie)?;
        let mut cookie = Self {
            name: name.to_owned(),
            value: value.to_owned(),
            path: None,
            domain: None,
            max_age: None,
            secure: false,
            http_only: false,
            same_site: None,
        };
        for piece in pieces {
            cookie.parse_attribute(piece)?;
        }
        cookie.validate()?;
        Ok(cookie)
    }

    /// Reads one attribute into `self`. A duplicate attribute is an error.
    fn parse_attribute(&mut self, piece: &str) -> Result<(), CodecError> {
        let malformed = CodecError::MalformedSetCookie;
        let (name, value) = match piece.split_once('=') {
            Some((name, value)) => (name, Some(value)),
            None => (piece, None),
        };
        match (name.to_ascii_lowercase().as_str(), value) {
            ("path", Some(value)) if self.path.is_none() => self.path = Some(value.to_owned()),
            ("domain", Some(value)) if self.domain.is_none() => {
                self.domain = Some(value.to_owned());
            }
            ("max-age", Some(value)) if self.max_age.is_none() => {
                if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
                    return Err(malformed);
                }
                self.max_age = Some(value.parse().map_err(|_| malformed)?);
            }
            ("samesite", Some(value)) if self.same_site.is_none() => {
                self.same_site = Some(match value.to_ascii_lowercase().as_str() {
                    "strict" => SameSite::Strict,
                    "lax" => SameSite::Lax,
                    "none" => SameSite::None,
                    _ => return Err(malformed),
                });
            }
            ("secure", None) if !self.secure => self.secure = true,
            ("httponly", None) if !self.http_only => self.http_only = true,
            _ => return Err(malformed),
        }
        Ok(())
    }

    /// Applies the rules of [`SetCookie`] to the fields.
    fn validate(&self) -> Result<(), CodecError> {
        let grammar = is_token(&self.name)
            && is_cookie_value(&self.value)
            && self.path.as_deref().is_none_or(is_path)
            && self.domain.as_deref().is_none_or(is_domain);
        if !grammar {
            return Err(CodecError::MalformedSetCookie);
        }
        let secure_needed = has_prefix(&self.name, "__Secure-")
            || has_prefix(&self.name, "__Host-")
            || self.same_site == Some(SameSite::None);
        let host_rules = !has_prefix(&self.name, "__Host-")
            || (self.path.as_deref() == Some("/") && self.domain.is_none());
        if (secure_needed && !self.secure) || !host_rules {
            return Err(CodecError::InvalidCookieAttributes);
        }
        Ok(())
    }

    /// Encodes the cookie as the value of a `Set-Cookie` header.
    ///
    /// The attributes come in this sequence: `Path`, `Domain`, `Max-Age`, `Secure`, `HttpOnly`, `SameSite`.
    ///
    /// # Errors
    ///
    /// [`CodecError::MalformedSetCookie`] if a field contains a character that the grammar does not permit.
    /// [`CodecError::InvalidCookieAttributes`] if the attributes do not obey the prefix rules.
    pub fn encode(&self) -> Result<String, CodecError> {
        self.validate()?;
        let mut header = format!("{}={}", self.name, self.value);
        if let Some(path) = &self.path {
            header.push_str("; Path=");
            header.push_str(path);
        }
        if let Some(domain) = &self.domain {
            header.push_str("; Domain=");
            header.push_str(domain);
        }
        if let Some(max_age) = self.max_age {
            header.push_str("; Max-Age=");
            header.push_str(&max_age.to_string());
        }
        if self.secure {
            header.push_str("; Secure");
        }
        if self.http_only {
            header.push_str("; HttpOnly");
        }
        if let Some(same_site) = self.same_site {
            header.push_str(match same_site {
                SameSite::Strict => "; SameSite=Strict",
                SameSite::Lax => "; SameSite=Lax",
                SameSite::None => "; SameSite=None",
            });
        }
        Ok(header)
    }
}

/// Splits a header at each `;`, and removes one optional space after each `;`.
///
/// Spaces and tabs at the start and at the end of the header are ignored.
/// Returns `None` if a piece is empty.
fn pieces(header: &str) -> Option<Vec<&str>> {
    let header = header.trim_matches([' ', '\t']);
    let mut pieces = Vec::new();
    for (index, piece) in header.split(';').enumerate() {
        let piece = if index == 0 {
            piece
        } else {
            piece.strip_prefix(' ').unwrap_or(piece)
        };
        if piece.is_empty() {
            return None;
        }
        pieces.push(piece);
    }
    Some(pieces)
}

/// Splits `name=value` and applies the grammar of RFC 6265 to the two parts.
fn cookie_pair(piece: &str) -> Option<(&str, &str)> {
    let (name, value) = piece.split_once('=')?;
    (is_token(name) && is_cookie_value(value)).then_some((name, value))
}

/// A token of RFC 9110, section 5.6.2. It is not empty.
fn is_token(text: &str) -> bool {
    !text.is_empty()
        && text
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte))
}

/// A cookie value of RFC 6265, section 4.1.1: cookie octets, with optional double quotes around them.
fn is_cookie_value(text: &str) -> bool {
    let inner = text
        .strip_prefix('"')
        .and_then(|rest| rest.strip_suffix('"'))
        .unwrap_or(text);
    inner
        .bytes()
        .all(|byte| matches!(byte, 0x21 | 0x23..=0x2B | 0x2D..=0x3A | 0x3C..=0x5B | 0x5D..=0x7E))
}

/// A path that starts with `/` and contains only visible ASCII characters other than `;`.
fn is_path(text: &str) -> bool {
    text.starts_with('/')
        && text
            .bytes()
            .all(|byte| byte.is_ascii_graphic() && byte != b';')
}

/// A lowercase host name with no empty label.
fn is_domain(text: &str) -> bool {
    !text.is_empty()
        && text.split('.').all(|label| {
            !label.is_empty()
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        })
}

/// Returns `true` if `name` starts with `prefix`. The case of the letters is ignored.
fn has_prefix(name: &str, prefix: &str) -> bool {
    name.get(..prefix.len())
        .is_some_and(|start| start.eq_ignore_ascii_case(prefix))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn session(value: &str) -> SetCookie {
        SetCookie {
            name: "__Host-pqauth.session".to_owned(),
            value: value.to_owned(),
            path: Some("/".to_owned()),
            domain: None,
            max_age: None,
            secure: true,
            http_only: true,
            same_site: Some(SameSite::Strict),
        }
    }

    #[test]
    fn dep_2_cookie_header_parse_reads_each_pair() {
        let header = CookieHeader::parse("a=1; __Host-pqauth.session=pqs_abc; c=\"q\"").unwrap();
        assert_eq!(header.get("__Host-pqauth.session"), Ok(Some("pqs_abc")));
        assert_eq!(header.get("a"), Ok(Some("1")));
        assert_eq!(header.get("c"), Ok(Some("\"q\"")));
        assert_eq!(header.get("missing"), Ok(None));
        assert_eq!(header.pairs().len(), 3);
        assert_eq!(
            CookieHeader::parse("a=1;b=").unwrap().get("b"),
            Ok(Some(""))
        );
        assert_eq!(
            CookieHeader::parse(" a=1 ").unwrap().get("a"),
            Ok(Some("1"))
        );
    }

    #[test]
    fn dep_2_cookie_header_parse_refuses_a_malformed_header() {
        for header in [
            "",
            "a",
            "=1",
            "a=1;",
            "a=1;;b=2",
            "a=1;  b=2",
            "a b=1",
            "a=1 2",
            "a=1,b=2",
            "a=x\\y",
            "a=\"x",
            "a=\"x\"y\"",
            "a=\u{e9}",
            "a=1\r\nb=2",
            "a=1\0",
            "(a)=1",
        ] {
            assert_eq!(
                CookieHeader::parse(header),
                Err(CodecError::MalformedCookieHeader),
                "{header:?}"
            );
        }
    }

    #[test]
    fn dep_2_cookie_header_get_refuses_a_duplicate_name() {
        let header = CookieHeader::parse("s=1; t=2; s=3").unwrap();
        assert_eq!(header.get("s"), Err(CodecError::DuplicateCookie));
        assert_eq!(header.get("t"), Ok(Some("2")));
    }

    #[test]
    fn api_4_the_session_cookie_encodes_with_its_attributes() {
        assert_eq!(
            session("pqs_abc").encode().unwrap(),
            "__Host-pqauth.session=pqs_abc; Path=/; Secure; HttpOnly; SameSite=Strict"
        );
        let mut shared = session("v");
        shared.name = "__Secure-pqauth.session".to_owned();
        shared.domain = Some("example.com".to_owned());
        shared.max_age = Some(0);
        shared.same_site = Some(SameSite::Lax);
        assert_eq!(
            shared.encode().unwrap(),
            "__Secure-pqauth.session=v; Path=/; Domain=example.com; Max-Age=0; Secure; HttpOnly; SameSite=Lax"
        );
    }

    #[test]
    fn api_4_a_host_cookie_must_be_secure_with_the_root_path_and_no_domain() {
        let mut insecure = session("v");
        insecure.secure = false;
        let mut deep = session("v");
        deep.path = Some("/auth".to_owned());
        let mut no_path = session("v");
        no_path.path = None;
        let mut domain = session("v");
        domain.domain = Some("example.com".to_owned());
        let mut lower = session("v");
        lower.name = "__host-x".to_owned();
        lower.secure = false;
        let mut secure_prefix = session("v");
        secure_prefix.name = "__Secure-x".to_owned();
        secure_prefix.secure = false;
        let mut none = session("v");
        none.name = "x".to_owned();
        none.secure = false;
        none.same_site = Some(SameSite::None);
        for cookie in [insecure, deep, no_path, domain, lower, secure_prefix, none] {
            assert_eq!(
                cookie.encode(),
                Err(CodecError::InvalidCookieAttributes),
                "{cookie:?}"
            );
        }
    }

    #[test]
    fn dep_2_set_cookie_encode_refuses_a_character_that_the_grammar_does_not_permit() {
        let mut cases = Vec::new();
        for value in ["a;b", "a b", "a,b", "a\"b", "a\\b", "\u{e9}", "a\nb"] {
            cases.push(session(value));
        }
        let mut empty_name = session("v");
        empty_name.name = String::new();
        let mut bad_name = session("v");
        bad_name.name = "a=b".to_owned();
        let mut bad_path = session("v");
        bad_path.name = "x".to_owned();
        bad_path.path = Some("/a;b".to_owned());
        let mut relative_path = session("v");
        relative_path.name = "x".to_owned();
        relative_path.path = Some("a".to_owned());
        cases.extend([empty_name, bad_name, bad_path, relative_path]);
        for domain in [
            "",
            ".example.com",
            "example.com.",
            "Example.com",
            "a..b",
            "a b",
            "a;b",
        ] {
            let mut cookie = session("v");
            cookie.name = "x".to_owned();
            cookie.domain = Some(domain.to_owned());
            cases.push(cookie);
        }
        for cookie in cases {
            assert_eq!(
                cookie.encode(),
                Err(CodecError::MalformedSetCookie),
                "{cookie:?}"
            );
        }
    }

    #[test]
    fn dep_2_set_cookie_parse_reads_the_attributes() {
        let parsed = SetCookie::parse(
            "__Host-pqauth.session=pqs_abc; path=/; secure; HTTPONLY; SameSite=strict",
        )
        .unwrap();
        assert_eq!(parsed, session("pqs_abc"));
        let parsed = SetCookie::parse("a=; Max-Age=60").unwrap();
        assert_eq!(parsed.value, "");
        assert_eq!(parsed.max_age, Some(60));
        assert!(!parsed.secure);
    }

    #[test]
    fn dep_2_set_cookie_parse_refuses_an_ambiguous_header() {
        for header in [
            "",
            "a",
            "=v",
            "a=v;",
            "a=v; Secure; Secure",
            "a=v; Path=/; Path=/b",
            "a=v; Expires=Wed, 21 Oct 2026 07:28:00 GMT",
            "a=v; Unknown",
            "a=v; Secure=1",
            "a=v; Max-Age=-1",
            "a=v; Max-Age=+1",
            "a=v; Max-Age=",
            "a=v; Max-Age=99999999999999999999999",
            "a=v; SameSite=Other",
            "a=v; SameSite",
            "a=v; Path=a",
            "a=v; Domain=.example.com",
            "a=v x",
            "a=v;; Secure",
        ] {
            assert_eq!(
                SetCookie::parse(header),
                Err(CodecError::MalformedSetCookie),
                "{header:?}"
            );
        }
        assert_eq!(
            SetCookie::parse("__Host-a=v; Path=/"),
            Err(CodecError::InvalidCookieAttributes)
        );
    }

    #[test]
    fn dep_2_set_cookie_encode_and_parse_give_the_same_cookie() {
        let mut cookie = session("pqs_abc");
        cookie.name = "__Secure-x".to_owned();
        cookie.path = Some("/auth/v1".to_owned());
        cookie.domain = Some("auth.example.com".to_owned());
        cookie.max_age = Some(600);
        cookie.same_site = Some(SameSite::None);
        assert_eq!(SetCookie::parse(&cookie.encode().unwrap()), Ok(cookie));
    }
}
