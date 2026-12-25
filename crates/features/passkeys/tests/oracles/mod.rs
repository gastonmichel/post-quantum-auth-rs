//! The checks that the fuzz targets in `fuzz/` and the corpus test do on each input (QA-2).
//!
//! Each function accepts any bytes. It panics only when a parser does not obey its contract.
//! Each check reads the input again without the code under test. The fuzz targets include this
//! file with a `#[path]` attribute. Thus the two uses have the same checks.
#![allow(
    dead_code,
    unreachable_pub,
    clippy::panic,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::cast_possible_truncation
)]

use pqauth_codec::base64url;
use pqauth_codec::cbor::{self, Value};
use pqauth_crypto::digest::sha256;
use pqauth_passkeys::client_data::{self, Expected};
use pqauth_passkeys::store::{MAX_CREDENTIAL_ID_LEN, MIN_CREDENTIAL_ID_LEN};
use pqauth_passkeys::{Ceremony, attestation_object, authenticator_data, cose_key};

/// The relying-party id of the oracles. The W3C test vectors use it.
pub const RP_ID: &str = "example.org";
/// The permitted origins of the oracles.
pub const ORIGINS: [&str; 2] = ["https://example.org", "https://login.example.org"];
/// The challenge of the oracles: the challenge of the assertion of WebAuthn, section 16.2.
pub const CHALLENGE: [u8; 32] = [
    0x39, 0xc0, 0xe7, 0x52, 0x14, 0x17, 0xba, 0x54, 0xd4, 0x3e, 0x8d, 0xc9, 0x51, 0x74, 0xf4, 0x23,
    0xde, 0xe9, 0xbf, 0x3c, 0xd8, 0x04, 0xff, 0x6d, 0x65, 0xc8, 0x57, 0xc9, 0xab, 0xf4, 0xd4, 0x08,
];

/// Accepted client data is a JSON object with the expected members, and its digest is the
/// SHA-256 digest of the input (PKY-4). The JSON can start after one byte order mark, because
/// "UTF-8 decode" removes it (PKY-1).
pub fn client_data(data: &[u8]) {
    let json = match data {
        [0xef, 0xbb, 0xbf, rest @ ..] => rest,
        _ => data,
    };
    for (ceremony, kind) in [
        (Ceremony::Registration, "webauthn.create"),
        (Ceremony::Assertion, "webauthn.get"),
    ] {
        let expected = Expected {
            ceremony,
            challenge_digest: &sha256(&CHALLENGE),
            origins: &ORIGINS,
        };
        let Ok(parsed) = client_data::verify(data, &expected) else {
            continue;
        };
        assert_eq!(parsed.digest(), &sha256(data));
        let value: serde_json::Value =
            serde_json::from_slice(json).expect("accepted client data must be JSON");
        let object = value
            .as_object()
            .expect("accepted client data must be an object");
        assert_eq!(object["type"], kind);
        let challenge = object["challenge"].as_str().unwrap();
        assert_eq!(base64url::decode(challenge).unwrap(), CHALLENGE);
        assert!(ORIGINS.contains(&object["origin"].as_str().unwrap()));
        assert!(object.get("crossOrigin").is_none_or(|cross| cross == false));
        assert!(!object.contains_key("topOrigin"));
    }
}

/// Reads the fixed part again: the relying-party id hash, the flags and the counter.
fn fixed_part(data: &[u8], flags: authenticator_data::AuthenticatorData) -> u8 {
    assert!(data.len() >= 37);
    assert_eq!(data[..32], sha256(RP_ID.as_bytes()));
    let bits = data[32];
    assert_eq!(bits & 0x01, 0x01, "user presence");
    assert!(bits & 0x10 == 0 || bits & 0x08 != 0, "BS without BE");
    assert_eq!(flags.user_verified(), bits & 0x04 != 0);
    assert_eq!(flags.backup_eligible(), bits & 0x08 != 0);
    assert_eq!(flags.backed_up(), bits & 0x10 != 0);
    assert_eq!(
        flags.sign_count(),
        u32::from_be_bytes(data[33..37].try_into().unwrap())
    );
    bits
}

/// Accepted authenticator data obeys the layout of WebAuthn, section 6.1, and the flags agree
/// with the ceremony (PKY-1, PKY-4, PKY-5).
pub fn authenticator_data(data: &[u8]) {
    let assertion = authenticator_data::parse_assertion(data, RP_ID);
    let registration = authenticator_data::parse_registration(data, RP_ID);
    assert!(assertion.is_err() || registration.is_err());
    if let Ok(flags) = assertion {
        let bits = fixed_part(data, flags);
        assert_eq!(bits & 0x40, 0, "AT in an assertion");
        assert_eq!(
            bits & 0x80 != 0,
            data.len() > 37,
            "ED and the extension data"
        );
    }
    if let Ok((flags, credential)) = registration {
        let bits = fixed_part(data, flags);
        assert_eq!(bits & 0x40, 0x40, "AT in a registration");
        assert_eq!(credential.aaguid(), &data[37..53]);
        let len = usize::from(u16::from_be_bytes([data[53], data[54]]));
        assert!((MIN_CREDENTIAL_ID_LEN..=MAX_CREDENTIAL_ID_LEN).contains(&len));
        assert_eq!(credential.credential_id(), &data[55..55 + len]);
        let key = credential.public_key();
        let end = 55 + len + key.len();
        assert_eq!(key, &data[55 + len..end]);
        assert!(cbor::decode(key).is_ok());
        assert_eq!(
            bits & 0x80 != 0,
            data.len() > end,
            "ED and the extension data"
        );
    }
}

/// An accepted COSE key encodes again to the same bytes as `{1: 7, 3: alg, -1: pub}`, and the
/// length of `pub` is the length of FIPS 204 for the algorithm (PKY-1). The same input also goes
/// to the parser of the classical keys (PKY-14).
pub fn cose_key(data: &[u8]) {
    classical_cose_key(data);
    let Ok(key) = cose_key::parse(data) else {
        return;
    };
    let (alg, len) = match key.algorithm().cose_id() {
        -48 => (0x2f, 1312),
        -49 => (0x30, 1952),
        -50 => (0x31, 2592),
        other => panic!("not an ML-DSA algorithm: {other}"),
    };
    assert_eq!(key.public_key().len(), len);
    let mut encoded = vec![0xa3, 0x01, 0x07, 0x03, 0x38, alg, 0x20, 0x59];
    encoded.extend(u16::try_from(len).unwrap().to_be_bytes());
    encoded.extend(key.public_key());
    assert_eq!(encoded, data);
}

/// An accepted classical COSE key encodes again to the same bytes as
/// `{1: 2, 3: -7, -1: 1, -2: x, -3: y}` or `{1: 1, 3: -8, -1: 6, -2: x}` (PKY-14). The ML-DSA
/// parser refuses it.
pub fn classical_cose_key(data: &[u8]) {
    let Ok(key) = cose_key::parse_classical(data) else {
        return;
    };
    let encoded = match key {
        cose_key::ClassicalKey::Es256 { x, y } => {
            let mut encoded = vec![0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20];
            encoded.extend(x);
            encoded.extend([0x22, 0x58, 0x20]);
            encoded.extend(y);
            encoded
        }
        cose_key::ClassicalKey::Ed25519 { x } => {
            let mut encoded = vec![0xa4, 0x01, 0x01, 0x03, 0x27, 0x20, 0x06, 0x21, 0x58, 0x20];
            encoded.extend(x);
            encoded
        }
    };
    assert_eq!(encoded, data);
    assert!(cose_key::parse(data).is_err());
}

/// An accepted attestation object encodes again to the same bytes from its three members, and
/// its authenticator data passes the oracle of the authenticator data (PKY-1, PKY-5).
pub fn attestation_object(data: &[u8]) {
    let Ok(object) = attestation_object::parse(data) else {
        return;
    };
    let Value::Map(map) = cbor::decode(data).unwrap().value() else {
        panic!("an accepted attestation object must be a map");
    };
    assert_eq!(map.len(), 3);
    let (_, statement) = map.entries().nth(1).unwrap();
    assert!(matches!(statement.value(), Value::Map(_)));
    let mut encoded = vec![0xa3];
    encoded.extend(text(b"fmt"));
    encoded.extend(text(object.format().as_bytes()));
    encoded.extend(text(b"attStmt"));
    encoded.extend(statement.bytes());
    encoded.extend(text(b"authData"));
    encoded.extend(head(2, object.auth_data().len()));
    encoded.extend(object.auth_data());
    assert_eq!(encoded, data);
    authenticator_data(object.auth_data());
}

fn text(bytes: &[u8]) -> Vec<u8> {
    let mut out = head(3, bytes.len());
    out.extend(bytes);
    out
}

/// The head of an item in its shortest form, for a length that is less than 2^32.
fn head(major: u8, len: usize) -> Vec<u8> {
    let major = major << 5;
    let len = u32::try_from(len).unwrap();
    match len {
        0..=23 => vec![major | len as u8],
        24..=0xff => vec![major | 0x18, len as u8],
        0x100..=0xffff => [vec![major | 0x19], (len as u16).to_be_bytes().to_vec()].concat(),
        _ => [vec![major | 0x1a], len.to_be_bytes().to_vec()].concat(),
    }
}
