//! AWS Signature Version 4 for the header form (ADP-18, CRY-13).
//!
//! The KMS signer and the SES connector use this crate. The crate calculates
//! the headers that sign one HTTP request: `Authorization`, `x-amz-date`, and
//! `x-amz-content-sha256` and `x-amz-security-token` when they apply.
//!
//! The crate does not send the request, does not read the clock, and does not
//! find credentials. The caller gives the time and the credentials. The
//! caller also gives the signing name of the service, because the spec does
//! not confirm the signing name of SES (ADP-18).
//!
//! The canonical URI encodes the path one more time, as AWS does for each
//! service other than S3. The crate does not normalize the path. It refuses a
//! path that is not empty and does not start with `/`, and a path with a
//! segment `.`, a segment `..` or an empty segment (`//`).
#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )
)]

use core::fmt;
use core::fmt::Write as _;

use pqauth_crypto::digest::sha256;
use pqauth_crypto::mac::hmac_sha256;
use pqauth_types::{Secret, Timestamp};
use zeroize::{Zeroize, Zeroizing};

/// The name of the algorithm in the string to sign and in `Authorization`.
const ALGORITHM: &str = "AWS4-HMAC-SHA256";

/// The header of the session token.
const SECURITY_TOKEN: &str = "x-amz-security-token";

/// The headers that the signer adds. The caller cannot give them.
const RESERVED: [&str; 4] = [
    "authorization",
    "x-amz-date",
    "x-amz-content-sha256",
    SECURITY_TOKEN,
];

/// The AWS credentials that sign a request.
///
/// The `Debug` form shows only the access key identifier. The secret access
/// key and the session token stay in [`Secret`] values (POL-8).
pub struct Credentials {
    access_key_id: String,
    secret_access_key: Secret<String>,
    session_token: Option<Secret<String>>,
}

impl fmt::Debug for Credentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Credentials")
            .field("access_key_id", &self.access_key_id)
            .field("secret_access_key", &self.secret_access_key)
            .field("session_token", &self.session_token)
            .finish()
    }
}

impl Credentials {
    /// Makes credentials from an access key identifier and its secret access key.
    #[must_use]
    pub fn new(access_key_id: &str, secret_access_key: Secret<String>) -> Self {
        Self {
            access_key_id: access_key_id.to_owned(),
            secret_access_key,
            session_token: None,
        }
    }

    /// Adds the session token of temporary credentials. The crate then adds
    /// and signs the header `x-amz-security-token`.
    #[must_use]
    pub fn with_session_token(mut self, session_token: Secret<String>) -> Self {
        self.session_token = Some(session_token);
        self
    }
}

/// The body of the request, or the SHA-256 digest of the body.
#[derive(Clone, Copy, Debug)]
pub enum Payload<'a> {
    /// The bytes of the body. The crate calculates their digest.
    Bytes(&'a [u8]),
    /// The SHA-256 digest of the body, which the caller calculated.
    Sha256([u8; 32]),
}

/// The parts of an HTTP request that the signature covers.
#[derive(Clone, Copy, Debug)]
pub struct Request<'a> {
    /// The HTTP method, for example `POST`.
    pub method: &'a str,
    /// The path as it goes on the wire, for example `/v2/email/outbound-emails`.
    pub path: &'a str,
    /// The query as it goes on the wire, with no `?`. Give an empty string for no query.
    pub query: &'a str,
    /// The headers to sign. Each item is a name and a value. Include exactly
    /// one `host` header.
    pub headers: &'a [(&'a str, &'a str)],
    /// The body, or its digest.
    pub payload: Payload<'a>,
}

/// The values of the signature that do not come from the request.
#[derive(Clone, Copy, Debug)]
pub struct SigningParams<'a> {
    /// The AWS region, for example `us-east-1`.
    pub region: &'a str,
    /// The signing name of the service, for example `kms`.
    pub service: &'a str,
    /// The time of the signature. The caller reads it from the `Clock` port.
    pub time: Timestamp,
    /// If `true`, the crate adds and signs the header `x-amz-content-sha256`.
    pub content_sha256_header: bool,
}

/// The headers that the caller adds to the request.
///
/// The `Debug` form does not show the value of `x-amz-security-token`. The
/// values are zeroized on drop, because one value can be the session token.
pub struct SignedHeaders {
    headers: Vec<(&'static str, String)>,
}

impl SignedHeaders {
    /// Gives the value of a header. The name is in lowercase.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(own, _)| *own == name)
            .map(|(_, value)| value.as_str())
    }

    /// Gives each header as a lowercase name and a value.
    pub fn iter(&self) -> impl Iterator<Item = (&'static str, &str)> {
        self.headers
            .iter()
            .map(|(name, value)| (*name, value.as_str()))
    }
}

impl fmt::Debug for SignedHeaders {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_map()
            .entries(self.iter().map(|(name, value)| {
                if name == SECURITY_TOKEN {
                    (name, "[REDACTED]")
                } else {
                    (name, value)
                }
            }))
            .finish()
    }
}

impl Drop for SignedHeaders {
    fn drop(&mut self) {
        for (_, value) in &mut self.headers {
            value.zeroize();
        }
    }
}

/// The error of [`sign`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SigningError {
    /// The cryptographic backend refused a key.
    Crypto,
    /// The caller gave a header that the signer adds: `authorization`,
    /// `x-amz-date`, `x-amz-content-sha256` or `x-amz-security-token`.
    ReservedHeader,
    /// The query has a `%` that two hexadecimal digits do not follow.
    MalformedQuery,
    /// The request does not have exactly one `host` header with a value that
    /// is not empty. The name of the header can have any case.
    HostHeader,
    /// A header name is not an HTTP field name (RFC 9110), or a header value
    /// has a control character other than the horizontal tab.
    InvalidHeader,
    /// The path is not empty and does not start with `/`, or the path has a
    /// segment `.`, a segment `..` or an empty segment (`//`).
    InvalidPath,
}

/// Calculates the headers that sign `request` with Signature Version 4.
///
/// # Errors
///
/// Returns a [`SigningError`] if the request cannot be signed. The function
/// refuses a request that does not have exactly one `host` header, a header
/// name or value that is not valid, a header that the signer adds, a path that
/// is not absolute or not normalized, and a query that is not valid.
pub fn sign(
    request: &Request<'_>,
    params: &SigningParams<'_>,
    credentials: &Credentials,
) -> Result<SignedHeaders, SigningError> {
    if !is_normalized_path(request.path) {
        return Err(SigningError::InvalidPath);
    }
    let amz_date = amz_date(params.time);
    let date = amz_date.get(..8).unwrap_or_default();
    let payload_hash = hex(&match request.payload {
        Payload::Bytes(bytes) => sha256(bytes),
        Payload::Sha256(digest) => digest,
    });

    let mut headers: Vec<(String, String)> = Vec::new();
    let mut hosts = 0_usize;
    for (name, value) in request.headers {
        if !is_field_name(name) || !is_field_value(value) {
            return Err(SigningError::InvalidHeader);
        }
        let name = name.to_ascii_lowercase();
        if RESERVED.contains(&name.as_str()) {
            return Err(SigningError::ReservedHeader);
        }
        let value = trim_value(value);
        if name == "host" {
            if value.is_empty() {
                return Err(SigningError::HostHeader);
            }
            hosts += 1;
        }
        push_header(&mut headers, name, &value);
    }
    if hosts != 1 {
        return Err(SigningError::HostHeader);
    }
    headers.push(("x-amz-date".to_owned(), amz_date.clone()));
    if params.content_sha256_header {
        headers.push(("x-amz-content-sha256".to_owned(), payload_hash.clone()));
    }
    let token = credentials
        .session_token
        .as_ref()
        .map(|token| Zeroizing::new(token.expose_secret().clone()));
    if let Some(token) = &token {
        // `String::clone` allocates the exact length. Thus the copy does not
        // move, and the loop below zeroizes it.
        headers.push((SECURITY_TOKEN.to_owned(), String::clone(token)));
    }
    headers.sort_by(|a, b| a.0.cmp(&b.0));
    let signed_headers = headers
        .iter()
        .map(|(name, _)| name.as_str())
        .collect::<Vec<_>>()
        .join(";");
    // The values can contain the session token. Thus the function zeroizes them.
    // The function allocates each buffer that can contain the token one time,
    // with its full capacity. Thus no buffer with the token is freed early.
    let capacity = headers
        .iter()
        .map(|(name, value)| name.len() + value.len() + 2)
        .sum();
    let mut canonical_headers = Zeroizing::new(String::with_capacity(capacity));
    for (name, value) in &mut headers {
        let _ = writeln!(canonical_headers, "{name}:{value}");
        value.zeroize();
    }
    // If the length is not the capacity, the calculation is incorrect.
    debug_assert_eq!(canonical_headers.len(), capacity);

    let parts = [
        request.method,
        &canonical_uri(request.path),
        &canonical_query(request.query)?,
        canonical_headers.as_str(),
        &signed_headers,
        &payload_hash,
    ];
    let capacity = parts.iter().map(|part| part.len() + 1).sum();
    let mut canonical_request = Zeroizing::new(String::with_capacity(capacity));
    for (index, part) in parts.iter().enumerate() {
        if index > 0 {
            canonical_request.push('\n');
        }
        canonical_request.push_str(part);
    }
    // The capacity has one byte more than the length, because the first part
    // has no line break before it.
    debug_assert_eq!(canonical_request.len() + 1, capacity);
    let scope = format!("{date}/{}/{}/aws4_request", params.region, params.service);
    let string_to_sign = format!(
        "{ALGORITHM}\n{amz_date}\n{scope}\n{}",
        hex(&sha256(canonical_request.as_bytes()))
    );

    let key = signing_key(credentials, date, params)?;
    let signature = hmac_sha256(key.expose_secret(), string_to_sign.as_bytes())
        .map_err(|_| SigningError::Crypto)?;
    let authorization = format!(
        "{ALGORITHM} Credential={}/{scope}, SignedHeaders={signed_headers}, Signature={}",
        credentials.access_key_id,
        hex(&signature)
    );

    let mut out = vec![("x-amz-date", amz_date)];
    if params.content_sha256_header {
        out.push(("x-amz-content-sha256", payload_hash));
    }
    if let Some(mut token) = token {
        // The function moves the buffer of the token. It does not copy it.
        out.push((SECURITY_TOKEN, core::mem::take(&mut *token)));
    }
    out.push(("authorization", authorization));
    Ok(SignedHeaders { headers: out })
}

/// Adds a header. If the name is already there, the function adds the value
/// to the values of that name, with a comma, in the sequence of the request.
fn push_header(headers: &mut Vec<(String, String)>, name: String, value: &str) {
    if let Some((_, values)) = headers.iter_mut().find(|(own, _)| *own == name) {
        values.push(',');
        values.push_str(value);
    } else {
        headers.push((name, value.to_owned()));
    }
}

/// Gives `true` if `name` is an HTTP field name: a token of RFC 9110.
fn is_field_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte))
}

/// Gives `true` if `value` has no control character. A horizontal tab is
/// permitted. A byte of a UTF-8 sequence is permitted.
fn is_field_value(value: &str) -> bool {
    value
        .bytes()
        .all(|byte| byte == b'\t' || (byte >= 0x20 && byte != 0x7f))
}

/// Removes the spaces at the start and at the end of a header value, and
/// changes each sequence of spaces in the value to one space.
fn trim_value(value: &str) -> String {
    value.split_ascii_whitespace().collect::<Vec<_>>().join(" ")
}

/// Gives `true` if `path` is empty, or starts with `/` and has no segment
/// `.`, no segment `..` and no empty segment. The last segment can be empty.
fn is_normalized_path(path: &str) -> bool {
    if path.is_empty() {
        return true;
    }
    let Some(rest) = path.strip_prefix('/') else {
        return false;
    };
    let mut segments = rest.split('/').peekable();
    while let Some(segment) = segments.next() {
        let last = segments.peek().is_none();
        if segment == "." || segment == ".." || (segment.is_empty() && !last) {
            return false;
        }
    }
    true
}

/// Gives the canonical URI. The function encodes the path as it goes on the
/// wire one more time. Thus a `%` becomes `%25`. An empty path becomes `/`.
fn canonical_uri(path: &str) -> String {
    if path.is_empty() {
        "/".to_owned()
    } else {
        uri_encode(path.as_bytes(), false)
    }
}

/// Gives the canonical query. The crate decodes each name and each value,
/// encodes them again with the rules of Signature Version 4, and sorts the parameters by
/// name, then by value.
fn canonical_query(query: &str) -> Result<String, SigningError> {
    let mut pairs = query
        .split('&')
        .filter(|part| !part.is_empty())
        .map(|part| {
            let (name, value) = part.split_once('=').unwrap_or((part, ""));
            Ok((
                uri_encode(&percent_decode(name)?, true),
                uri_encode(&percent_decode(value)?, true),
            ))
        })
        .collect::<Result<Vec<_>, SigningError>>()?;
    pairs.sort_unstable();
    Ok(pairs
        .iter()
        .map(|(name, value)| format!("{name}={value}"))
        .collect::<Vec<_>>()
        .join("&"))
}

/// Encodes each byte that is not unreserved as `%XY`, with uppercase hexadecimal
/// digits. If `slash` is `true`, the function also encodes `/`.
fn uri_encode(bytes: &[u8], slash: bool) -> String {
    let mut out = String::with_capacity(bytes.len());
    for &byte in bytes {
        if byte.is_ascii_alphanumeric()
            || matches!(byte, b'-' | b'.' | b'_' | b'~')
            || (byte == b'/' && !slash)
        {
            out.push(char::from(byte));
        } else {
            let _ = write!(out, "%{byte:02X}");
        }
    }
    out
}

/// Decodes each `%XY` of `text`. The function does not change `+`.
fn percent_decode(text: &str) -> Result<Vec<u8>, SigningError> {
    let mut out = Vec::with_capacity(text.len());
    let mut bytes = text.bytes();
    while let Some(byte) = bytes.next() {
        if byte == b'%' {
            let high = bytes.next().and_then(hex_digit);
            let low = bytes.next().and_then(hex_digit);
            match (high, low) {
                (Some(high), Some(low)) => out.push(high << 4 | low),
                _ => return Err(SigningError::MalformedQuery),
            }
        } else {
            out.push(byte);
        }
    }
    Ok(out)
}

/// Gives the value of one hexadecimal digit.
fn hex_digit(byte: u8) -> Option<u8> {
    char::from(byte)
        .to_digit(16)
        .and_then(|digit| u8::try_from(digit).ok())
}

/// Derives the signing key: `AWS4` and the secret, then the date, the region,
/// the service and `aws4_request`.
fn signing_key(
    credentials: &Credentials,
    date: &str,
    params: &SigningParams<'_>,
) -> Result<Secret<[u8; 32]>, SigningError> {
    let secret = Secret::new(
        [
            b"AWS4".as_slice(),
            credentials.secret_access_key.expose_secret().as_bytes(),
        ]
        .concat(),
    );
    let mut key = step(secret.expose_secret(), date)?;
    for part in [params.region, params.service, "aws4_request"] {
        key = step(key.expose_secret(), part)?;
    }
    Ok(key)
}

/// One step of the key chain.
fn step(key: &[u8], data: &str) -> Result<Secret<[u8; 32]>, SigningError> {
    hmac_sha256(key, data.as_bytes())
        .map(Secret::new)
        .map_err(|_| SigningError::Crypto)
}

/// Gives the time in the form `YYYYMMDDTHHMMSSZ`.
fn amz_date(time: Timestamp) -> String {
    // The RFC 3339 form starts with `YYYY-MM-DDTHH:MM:SS` (API-2).
    let text = time.to_string();
    let mut out: String = text
        .chars()
        .take(19)
        .filter(|c| *c != '-' && *c != ':')
        .collect();
    out.push('Z');
    out
}

/// Encodes bytes as lowercase hexadecimal.
fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: &str = "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY";
    const TOKEN: &str = "session-token-value";

    fn credentials() -> Credentials {
        Credentials::new("AKIDEXAMPLE", Secret::new(SECRET.to_owned()))
    }

    fn params() -> SigningParams<'static> {
        SigningParams {
            region: "us-east-1",
            service: "service",
            time: "2015-08-30T12:36:00Z".parse().unwrap(),
            content_sha256_header: false,
        }
    }

    fn request<'a>(headers: &'a [(&'a str, &'a str)], payload: Payload<'a>) -> Request<'a> {
        Request {
            method: "POST",
            path: "/",
            query: "",
            headers,
            payload,
        }
    }

    #[test]
    fn adp_18_sigv4_a_path_with_a_space_and_a_percent_is_encoded_again() {
        assert_eq!(canonical_uri("/a b/%20/c"), "/a%20b/%2520/c");
        assert_eq!(canonical_uri(""), "/");
    }

    #[test]
    fn adp_18_sigv4_a_query_with_repeated_names_sorts_by_name_then_value() {
        assert_eq!(canonical_query("b=2&a=2&a=1&c").unwrap(), "a=1&a=2&b=2&c=");
    }

    #[test]
    fn adp_18_sigv4_a_query_value_is_decoded_and_encoded_again() {
        assert_eq!(
            canonical_query("x=a+b%20c&y=%2f%7E").unwrap(),
            "x=a%2Bb%20c&y=%2F~"
        );
    }

    #[test]
    fn adp_18_sigv4_a_malformed_percent_in_the_query_is_an_error() {
        for query in ["a=%", "a=%2", "a=%zz"] {
            assert_eq!(canonical_query(query), Err(SigningError::MalformedQuery));
        }
    }

    #[test]
    fn adp_18_sigv4_a_header_value_with_inner_spaces_becomes_one_space() {
        assert_eq!(trim_value("  a \t  b   c  "), "a b c");
    }

    #[test]
    fn adp_18_sigv4_the_amz_date_is_the_basic_iso_8601_form() {
        assert_eq!(
            amz_date("2026-01-02T03:04:05.123Z".parse().unwrap()),
            "20260102T030405Z"
        );
    }

    #[test]
    fn adp_18_sigv4_a_payload_digest_gives_the_same_signature_as_the_body() {
        let headers = [("Host", "example.amazonaws.com")];
        let body = b"{\"KeyId\":\"alias/x\"}";
        let from_bytes = sign(
            &request(&headers, Payload::Bytes(body)),
            &params(),
            &credentials(),
        );
        let from_digest = sign(
            &request(&headers, Payload::Sha256(sha256(body))),
            &params(),
            &credentials(),
        );
        assert_eq!(
            from_bytes.unwrap().get("authorization"),
            from_digest.unwrap().get("authorization")
        );
    }

    #[test]
    fn adp_18_sigv4_the_debug_form_of_credentials_shows_no_secret() {
        let credentials = credentials().with_session_token(Secret::new(TOKEN.to_owned()));
        let text = format!("{credentials:?}");
        assert!(text.contains("AKIDEXAMPLE"), "{text}");
        assert!(!text.contains(SECRET) && !text.contains(TOKEN), "{text}");
    }

    #[test]
    fn adp_18_sigv4_the_debug_form_of_signed_headers_shows_no_session_token() {
        let credentials = credentials().with_session_token(Secret::new(TOKEN.to_owned()));
        let headers = [("Host", "example.amazonaws.com")];
        let signed = sign(
            &request(&headers, Payload::Bytes(b"")),
            &params(),
            &credentials,
        )
        .unwrap();
        assert_eq!(signed.get("x-amz-security-token"), Some(TOKEN));
        let text = format!("{signed:?}");
        assert!(!text.contains(TOKEN), "{text}");
        assert!(text.contains("authorization"), "{text}");
    }

    #[test]
    fn adp_18_sigv4_a_request_without_exactly_one_host_header_is_refused() {
        let cases: [&[(&str, &str)]; 5] = [
            &[],
            &[("X-Test", "a")],
            &[("Host", "a.example"), ("host", "b.example")],
            &[("Host", "")],
            &[("HOST", "   ")],
        ];
        for headers in cases {
            assert_eq!(
                sign(
                    &request(headers, Payload::Bytes(b"")),
                    &params(),
                    &credentials()
                )
                .map(|_| ()),
                Err(SigningError::HostHeader),
                "{headers:?}"
            );
        }
    }

    #[test]
    fn adp_18_sigv4_one_host_header_with_any_case_is_accepted() {
        let headers = [("hOsT", "example.amazonaws.com")];
        assert!(
            sign(
                &request(&headers, Payload::Bytes(b"")),
                &params(),
                &credentials()
            )
            .is_ok()
        );
    }

    #[test]
    fn adp_18_sigv4_a_header_name_or_value_that_is_not_valid_is_refused() {
        for (name, value) in [
            ("X-Amz-Date ", "v"),
            ("", "v"),
            ("X Test", "v"),
            ("X-Test:", "v"),
            ("X-T\u{e9}st", "v"),
            ("X-Test", "a\r\nInjected: b"),
            ("X-Test", "a\nb"),
            ("X-Test", "a\rb"),
            ("X-Test", "a\0b"),
            ("X-Test", "a\u{1}b"),
            ("X-Test", "a\u{c}b"),
            ("X-Test", "a\u{7f}b"),
        ] {
            let headers = [("Host", "example.amazonaws.com"), (name, value)];
            assert_eq!(
                sign(
                    &request(&headers, Payload::Bytes(b"")),
                    &params(),
                    &credentials()
                )
                .map(|_| ()),
                Err(SigningError::InvalidHeader),
                "{name:?} {value:?}"
            );
        }
    }

    #[test]
    fn adp_18_sigv4_a_header_with_token_characters_a_tab_and_utf8_is_accepted() {
        let headers = [
            ("Host", "example.amazonaws.com"),
            ("X-!#$%&'*+-.^_`|~09az", "a\tb \u{1234}"),
        ];
        assert!(
            sign(
                &request(&headers, Payload::Bytes(b"")),
                &params(),
                &credentials()
            )
            .is_ok()
        );
    }

    #[test]
    fn adp_18_sigv4_a_path_that_is_not_absolute_or_not_normalized_is_refused() {
        for path in [
            "a", "a/b", "/.", "/..", "/./", "/../a", "/a/.", "/a/..", "//", "/a//b", "//a",
        ] {
            let headers = [("Host", "example.amazonaws.com")];
            let request = Request {
                path,
                ..request(&headers, Payload::Bytes(b""))
            };
            assert_eq!(
                sign(&request, &params(), &credentials()).map(|_| ()),
                Err(SigningError::InvalidPath),
                "{path}"
            );
        }
    }

    #[test]
    fn adp_18_sigv4_an_empty_path_and_a_trailing_slash_are_accepted() {
        for path in ["", "/", "/a/", "/a/b", "/a.b/..c/.d"] {
            let headers = [("Host", "example.amazonaws.com")];
            let request = Request {
                path,
                ..request(&headers, Payload::Bytes(b""))
            };
            assert!(sign(&request, &params(), &credentials()).is_ok(), "{path}");
        }
    }

    /// The expected value comes from an independent script with the Python
    /// modules `hashlib` and `hmac`. The long header comes after the session
    /// token in the canonical headers.
    #[test]
    fn adp_18_sigv4_a_session_token_and_a_long_later_header_give_the_expected_signature() {
        let credentials = credentials().with_session_token(Secret::new(TOKEN.to_owned()));
        let extra = "0123456789abcdef".repeat(256);
        let headers = [
            ("Host", "example.amazonaws.com"),
            ("Z-Extra", extra.as_str()),
        ];
        let signed = sign(
            &request(&headers, Payload::Bytes(b"")),
            &params(),
            &credentials,
        )
        .unwrap();
        assert_eq!(
            signed.get("authorization"),
            Some(
                "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, \
                 SignedHeaders=host;x-amz-date;x-amz-security-token;z-extra, \
                 Signature=2704e9e1be03ff02f476d80f2aa2f925b46fa5e20bed758e8afdcd48b77b502a"
            )
        );
    }

    #[test]
    fn adp_18_sigv4_a_header_that_the_signer_adds_is_refused_from_the_caller() {
        for name in [
            "X-Amz-Date",
            "authorization",
            "x-amz-security-token",
            "X-Amz-Content-Sha256",
        ] {
            let headers = [("Host", "example.amazonaws.com"), (name, "value")];
            assert_eq!(
                sign(
                    &request(&headers, Payload::Bytes(b"")),
                    &params(),
                    &credentials()
                )
                .map(|_| ()),
                Err(SigningError::ReservedHeader),
                "{name}"
            );
        }
    }
}
