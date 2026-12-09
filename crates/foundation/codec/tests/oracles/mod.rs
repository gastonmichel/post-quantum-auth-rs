//! The checks that the fuzz targets in `fuzz/` and the corpus test do on each input (QA-2).
//!
//! Each function accepts any bytes. It panics only when a parser does not obey its contract.
//! The fuzz targets include this file with a `#[path]` attribute. Thus the two uses have the same checks.
#![allow(
    dead_code,
    unreachable_pub,
    clippy::panic,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing
)]

use pqauth_codec::CodecError;
use pqauth_codec::cookie::{CookieHeader, SetCookie};
use pqauth_codec::form::{Form, encode_form};
use pqauth_codec::origin::{Origin, RedirectPolicy, TrustedOrigins};
use pqauth_codec::percent::percent_decode;

/// The base origin of the redirect policy of the fuzz target.
pub const BASE: &str = "https://app.example";
/// The exact trusted origins of the redirect policy of the fuzz target.
pub const TRUSTED: [&str; 3] = [
    "https://trusted.example",
    "https://[::1]",
    "http://127.0.0.1:3000",
];
/// The parent origin of the subdomain pattern of the redirect policy of the fuzz target.
pub const WILDCARD_PARENT: &str = "https://wild.example";

/// A parsed `Cookie` header gives the value of each name that occurs one time,
/// and `DuplicateCookie` for each name that occurs more than one time.
pub fn cookie_header(data: &[u8]) {
    let Ok(text) = core::str::from_utf8(data) else {
        return;
    };
    let Ok(header) = CookieHeader::parse(text) else {
        return;
    };
    for (name, value) in header.pairs() {
        assert_ne!(name, "");
        let count = header
            .pairs()
            .iter()
            .filter(|(other, _)| other == name)
            .count();
        if count > 1 {
            assert_eq!(header.get(name), Err(CodecError::DuplicateCookie), "{name}");
        } else {
            assert_eq!(header.get(name), Ok(Some(value.as_str())), "{name}");
        }
    }
}

/// A parsed `Set-Cookie` header encodes, and the encoded header parses to the same cookie.
pub fn set_cookie(data: &[u8]) {
    let Ok(text) = core::str::from_utf8(data) else {
        return;
    };
    let Ok(cookie) = SetCookie::parse(text) else {
        return;
    };
    let encoded = cookie.encode().expect("a parsed cookie must encode");
    assert_eq!(SetCookie::parse(&encoded), Ok(cookie));
}

/// A parsed form body encodes, and the encoded body parses to the same fields.
pub fn form_body(data: &[u8]) {
    let Ok(form) = Form::parse(data) else {
        return;
    };
    let fields = form
        .fields()
        .iter()
        .map(|(name, value)| (name.as_str(), value.as_str()));
    let encoded = encode_form(fields);
    assert_eq!(Form::parse(encoded.as_bytes()), Ok(form));
}

/// Percent-decoding does not panic, and it never makes the text longer.
pub fn percent(data: &[u8]) {
    let Ok(text) = core::str::from_utf8(data) else {
        return;
    };
    if let Ok(decoded) = percent_decode(text) {
        assert!(decoded.len() <= text.len());
    }
}

/// An accepted origin is the same text as the input.
pub fn origin(data: &[u8]) {
    let Ok(text) = core::str::from_utf8(data) else {
        return;
    };
    if let Ok(origin) = Origin::parse(text) {
        assert_eq!(origin.as_str(), text);
    }
}

/// The property of QA-2 and API-5: an accepted redirect target always resolves to a trusted origin.
pub fn redirect_target(data: &[u8]) {
    let Ok(target) = core::str::from_utf8(data) else {
        return;
    };
    let trusted = TrustedOrigins::new(TRUSTED.map(|text| Origin::parse(text).unwrap()))
        .with_subdomains_of(Origin::parse(WILDCARD_PARENT).unwrap());
    let policy = RedirectPolicy::new(Origin::parse(BASE).unwrap(), trusted);
    let Ok(accepted) = policy.validate(target) else {
        return;
    };
    let base = url::Url::parse(BASE).unwrap();
    let from_input = base
        .join(target)
        .expect("an accepted target must resolve")
        .origin()
        .ascii_serialization();
    let from_output = url::Url::parse(accepted.as_str())
        .expect("an accepted target must parse")
        .origin()
        .ascii_serialization();
    assert_eq!(from_input, from_output, "{target:?}");
    assert!(
        is_trusted(&from_output),
        "{target:?} resolved to {from_output}"
    );
}

/// The trust rule of the fuzz policy, written again without the code under test.
fn is_trusted(origin: &str) -> bool {
    if origin == BASE || TRUSTED.contains(&origin) {
        return true;
    }
    let Some(labels) = origin
        .strip_prefix("https://")
        .and_then(|host| host.strip_suffix(".wild.example"))
    else {
        return false;
    };
    labels.split('.').all(|label| {
        !label.is_empty()
            && label
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
    })
}
