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
    clippy::indexing_slicing,
    clippy::cast_possible_truncation
)]

use pqauth_codec::CodecError;
use pqauth_codec::cbor;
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

/// A CBOR value of the subset of PKY-5 that owns its data. Only the tests use it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Tree {
    /// An unsigned integer.
    Unsigned(u64),
    /// A negative integer, `-1 - n`.
    Negative(u64),
    /// A byte string.
    Bytes(Vec<u8>),
    /// A text string.
    Text(String),
    /// An array.
    Array(Vec<Tree>),
    /// A map.
    Map(Vec<(Tree, Tree)>),
}

/// Copies a decoded value into a [`Tree`]. The decoder limits the depth, thus the recursion is small.
pub fn tree(value: cbor::Value<'_>) -> Tree {
    match value {
        cbor::Value::Unsigned(n) => Tree::Unsigned(n),
        cbor::Value::Negative(n) => Tree::Negative(n),
        cbor::Value::Bytes(bytes) => Tree::Bytes(bytes.to_vec()),
        cbor::Value::Text(text) => Tree::Text(text.to_owned()),
        cbor::Value::Array(array) => {
            Tree::Array(array.items().map(|item| tree(item.value())).collect())
        }
        cbor::Value::Map(map) => Tree::Map(
            map.entries()
                .map(|(key, value)| (tree(key.value()), tree(value.value())))
                .collect(),
        ),
    }
}

/// Encodes a [`Tree`] in the canonical form of CTAP2. This encoder is separate from the decoder.
///
/// It sorts the entries of each map by the bytes of the encoded key. See [`canonical_order`].
pub fn encode(tree: &Tree) -> Vec<u8> {
    let mut out = Vec::new();
    match tree {
        Tree::Unsigned(n) => head(&mut out, 0, *n),
        Tree::Negative(n) => head(&mut out, 1, *n),
        Tree::Bytes(bytes) => {
            head(&mut out, 2, bytes.len() as u64);
            out.extend_from_slice(bytes);
        }
        Tree::Text(text) => {
            head(&mut out, 3, text.len() as u64);
            out.extend_from_slice(text.as_bytes());
        }
        Tree::Array(items) => {
            head(&mut out, 4, items.len() as u64);
            for item in items {
                out.extend(encode(item));
            }
        }
        Tree::Map(entries) => {
            head(&mut out, 5, entries.len() as u64);
            let mut encoded: Vec<(Vec<u8>, Vec<u8>)> = entries
                .iter()
                .map(|(key, value)| (encode(key), encode(value)))
                .collect();
            encoded.sort_by(|(a, _), (b, _)| canonical_order(a, b));
            for (key, value) in encoded {
                out.extend(key);
                out.extend(value);
            }
        }
    }
    out
}

/// Compares two keys in their canonical encoding in the order of CTAP2.
///
/// This comparison is independent of the decoder. The first bytes of a canonical key contain the major
/// type and the shortest length. Thus the order of CTAP2 is the plain order of the encoded bytes.
pub fn canonical_order(a: &[u8], b: &[u8]) -> core::cmp::Ordering {
    a.cmp(b)
}

/// Makes sure that the keys of each map in `tree`, also a nested map, strictly increase.
///
/// Thus a map with a duplicate key fails, because [`encode`] keeps the two entries.
pub fn assert_keys_increase(tree: &Tree) {
    match tree {
        Tree::Array(items) => items.iter().for_each(assert_keys_increase),
        Tree::Map(entries) => {
            let keys: Vec<Vec<u8>> = entries.iter().map(|(key, _)| encode(key)).collect();
            for pair in keys.windows(2) {
                assert!(
                    canonical_order(&pair[0], &pair[1]).is_lt(),
                    "{:02x?} is not before {:02x?}",
                    pair[0],
                    pair[1]
                );
            }
            for (key, value) in entries {
                assert_keys_increase(key);
                assert_keys_increase(value);
            }
        }
        _ => {}
    }
}

/// Writes the head of an item in its shortest form.
fn head(out: &mut Vec<u8>, major: u8, argument: u64) {
    let major = major << 5;
    match argument {
        0..=23 => out.push(major | argument as u8),
        24..=0xff => out.extend([major | 0x18, argument as u8]),
        0x100..=0xffff => {
            out.push(major | 0x19);
            out.extend((argument as u16).to_be_bytes());
        }
        0x1_0000..=0xffff_ffff => {
            out.push(major | 0x1a);
            out.extend((argument as u32).to_be_bytes());
        }
        _ => {
            out.push(major | 0x1b);
            out.extend(argument.to_be_bytes());
        }
    }
}

/// The property of QA-2 and PKY-5: an accepted CBOR input encodes again to the same bytes.
///
/// Thus the decoder accepts only the canonical form. A decoded prefix also gives its exact bytes and the
/// bytes after it.
pub fn cbor(data: &[u8]) {
    if let Ok(item) = cbor::decode(data) {
        assert_eq!(item.bytes(), data);
        assert_keys_increase(&tree(item.value()));
        assert_eq!(encode(&tree(item.value())), data, "{data:02x?}");
    }
    if let Ok((item, rest)) = cbor::decode_prefix(data) {
        assert_eq!([item.bytes(), rest].concat(), data);
        assert_keys_increase(&tree(item.value()));
        assert_eq!(encode(&tree(item.value())), item.bytes(), "{data:02x?}");
        assert_eq!(cbor::decode(item.bytes()), Ok(item));
    } else {
        assert!(cbor::decode(data).is_err());
    }
}
