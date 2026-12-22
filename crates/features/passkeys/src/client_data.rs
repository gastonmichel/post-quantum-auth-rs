//! The client data of a ceremony: `clientDataJSON` (PKY-1, PKY-4).

use core::fmt;

use pqauth_codec::base64url;
use pqauth_crypto::ct_eq;
use pqauth_crypto::digest::sha256;
use serde::de::{Deserialize, Deserializer, MapAccess, Visitor};
use serde_json::Value as JsonValue;

use crate::{Ceremony, PasskeyError};

/// The values that the client data must contain. They come from the configuration and from the
/// challenge store, never from the request (PKY-4).
#[derive(Debug, Clone, Copy)]
pub struct Expected<'a> {
    /// The ceremony. It gives the member `type`.
    pub ceremony: Ceremony,
    /// The SHA-256 digest of the challenge bytes that the server sent. The server gives the
    /// digest that the challenge store found, never a value of the request (PKY-9).
    pub challenge_digest: &'a [u8; 32],
    /// The permitted origins, each in its serialized form, for example `https://example.org`.
    pub origins: &'a [&'a str],
}

/// The client data after the checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClientData {
    digest: [u8; 32],
}

impl ClientData {
    /// The SHA-256 digest of the exact bytes of the client data. The signature of an assertion
    /// covers it.
    #[must_use]
    pub fn digest(&self) -> &[u8; 32] {
        &self.digest
    }
}

/// The byte order mark of UTF-8.
const BYTE_ORDER_MARK: &[u8] = b"\xef\xbb\xbf";

/// Parses the exact bytes of `clientDataJSON` and checks them against `expected`.
///
/// The JSON parser gets the bytes without one leading byte order mark, because "UTF-8 decode"
/// removes it (WebAuthn, sections 7.1 and 7.2). The digest covers all the bytes.
///
/// # Errors
///
/// A [`PasskeyError`] for the first check that fails.
pub fn verify(bytes: &[u8], expected: &Expected<'_>) -> Result<ClientData, PasskeyError> {
    let json = bytes.strip_prefix(BYTE_ORDER_MARK).unwrap_or(bytes);
    let members: Members =
        serde_json::from_slice(json).map_err(|_| PasskeyError::MalformedClientData)?;
    if members.duplicate {
        return Err(PasskeyError::DuplicateClientDataMember);
    }
    let (Some(kind), Some(challenge), Some(origin)) =
        (members.kind, members.challenge, members.origin)
    else {
        return Err(PasskeyError::MalformedClientData);
    };
    let expected_kind = match expected.ceremony {
        Ceremony::Registration => "webauthn.create",
        Ceremony::Assertion => "webauthn.get",
    };
    if kind != expected_kind {
        return Err(PasskeyError::WrongClientDataType);
    }
    let challenge = base64url::decode(&challenge).map_err(|_| PasskeyError::MalformedChallenge)?;
    if !ct_eq(&sha256(&challenge), expected.challenge_digest) {
        return Err(PasskeyError::WrongChallenge);
    }
    if !expected.origins.contains(&origin.as_str()) {
        return Err(PasskeyError::OriginNotPermitted);
    }
    if members.cross_origin == Some(true) {
        return Err(PasskeyError::CrossOrigin);
    }
    if members.top_origin {
        return Err(PasskeyError::TopOrigin);
    }
    Ok(ClientData {
        digest: sha256(bytes),
    })
}

/// Reads only the challenge of the exact bytes of `clientDataJSON`, for the lookup of the
/// challenge.
///
/// The store keeps only the digest of a registration challenge (PKY-9). Thus the server finds
/// the challenge by the digest of these bytes. The result is not a check. The server gives the
/// digest of the challenge that the store found to [`verify`] as
/// [`Expected::challenge_digest`], and [`verify`] does all the checks.
///
/// # Errors
///
/// [`PasskeyError::MalformedClientData`], [`PasskeyError::DuplicateClientDataMember`] or
/// [`PasskeyError::MalformedChallenge`], as [`verify`] gives them.
pub fn challenge(bytes: &[u8]) -> Result<Vec<u8>, PasskeyError> {
    let json = bytes.strip_prefix(BYTE_ORDER_MARK).unwrap_or(bytes);
    let members: Members =
        serde_json::from_slice(json).map_err(|_| PasskeyError::MalformedClientData)?;
    if members.duplicate {
        return Err(PasskeyError::DuplicateClientDataMember);
    }
    let challenge = members.challenge.ok_or(PasskeyError::MalformedClientData)?;
    base64url::decode(&challenge).map_err(|_| PasskeyError::MalformedChallenge)
}

/// The known members of the client data. The parser ignores each other member.
#[derive(Default)]
struct Members {
    kind: Option<String>,
    challenge: Option<String>,
    origin: Option<String>,
    cross_origin: Option<bool>,
    /// True if the member `topOrigin` is present, with any value.
    top_origin: bool,
    /// True if a known member occurs two times.
    duplicate: bool,
}

impl<'de> Deserialize<'de> for Members {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_map(MembersVisitor)
    }
}

struct MembersVisitor;

impl<'de> Visitor<'de> for MembersVisitor {
    type Value = Members;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the client data of WebAuthn")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Members, A::Error> {
        let mut members = Members::default();
        while let Some(key) = map.next_key::<String>()? {
            let seen = match key.as_str() {
                "type" => members.kind.replace(map.next_value()?).is_some(),
                "challenge" => members.challenge.replace(map.next_value()?).is_some(),
                "origin" => members.origin.replace(map.next_value()?).is_some(),
                "crossOrigin" => members.cross_origin.replace(map.next_value()?).is_some(),
                "topOrigin" => {
                    map.next_value::<JsonValue>()?;
                    core::mem::replace(&mut members.top_origin, true)
                }
                // A Value examines each escape. IgnoredAny accepts an escape of a lone surrogate.
                _ => {
                    map.next_value::<JsonValue>()?;
                    false
                }
            };
            members.duplicate |= seen;
        }
        Ok(members)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CHALLENGE: [u8; 4] = [0xfb, 0xff, 0x00, 0x01];
    const ORIGINS: [&str; 2] = ["https://example.org", "https://login.example.org"];

    /// The digest of [`CHALLENGE`], as the store gives it.
    static DIGEST: std::sync::LazyLock<[u8; 32]> = std::sync::LazyLock::new(|| sha256(&CHALLENGE));

    fn expected(ceremony: Ceremony) -> Expected<'static> {
        Expected {
            ceremony,
            challenge_digest: &DIGEST,
            origins: &ORIGINS,
        }
    }

    fn get(json: &str) -> Result<ClientData, PasskeyError> {
        verify(json.as_bytes(), &expected(Ceremony::Assertion))
    }

    #[test]
    fn pky_4_correct_client_data_gives_the_sha_256_digest_of_the_exact_bytes() {
        let json = r#"{"type":"webauthn.get","challenge":"-_8AAQ","origin":"https://example.org"}"#;
        let data = get(json).unwrap();
        assert_eq!(
            data.digest(),
            &pqauth_crypto::digest::sha256(json.as_bytes())
        );
    }

    #[test]
    fn pky_1_one_leading_byte_order_mark_is_removed_and_the_digest_covers_it() {
        let json = r#"{"type":"webauthn.get","challenge":"-_8AAQ","origin":"https://example.org"}"#;
        let bytes = [b"\xef\xbb\xbf", json.as_bytes()].concat();
        let data = verify(&bytes, &expected(Ceremony::Assertion)).unwrap();
        assert_eq!(data.digest(), &pqauth_crypto::digest::sha256(&bytes));
    }

    #[test]
    fn pky_1_two_leading_byte_order_marks_are_refused() {
        let json = r#"{"type":"webauthn.get","challenge":"-_8AAQ","origin":"https://example.org"}"#;
        let bytes = [b"\xef\xbb\xbf\xef\xbb\xbf", json.as_bytes()].concat();
        assert_eq!(
            verify(&bytes, &expected(Ceremony::Assertion)),
            Err(PasskeyError::MalformedClientData)
        );
    }

    #[test]
    fn pky_4_the_type_must_be_the_type_of_the_ceremony() {
        let json =
            r#"{"type":"webauthn.create","challenge":"-_8AAQ","origin":"https://example.org"}"#;
        assert_eq!(get(json), Err(PasskeyError::WrongClientDataType));
        assert!(verify(json.as_bytes(), &expected(Ceremony::Registration)).is_ok());
        let json =
            r#"{"type":"webauthn.get ","challenge":"-_8AAQ","origin":"https://example.org"}"#;
        assert_eq!(get(json), Err(PasskeyError::WrongClientDataType));
    }

    #[test]
    fn pky_9_the_challenge_must_have_the_digest_that_the_store_gives() {
        let json = r#"{"type":"webauthn.get","challenge":"-_8AAQ","origin":"https://example.org"}"#;
        let stored = sha256(&CHALLENGE);
        let expected = Expected {
            ceremony: Ceremony::Assertion,
            challenge_digest: &stored,
            origins: &ORIGINS,
        };
        assert!(verify(json.as_bytes(), &expected).is_ok());
        let other = sha256(&[0xfb, 0xff, 0x00, 0x02]);
        let expected = Expected {
            challenge_digest: &other,
            ..expected
        };
        assert_eq!(
            verify(json.as_bytes(), &expected),
            Err(PasskeyError::WrongChallenge)
        );
    }

    #[test]
    fn pky_4_a_different_challenge_is_refused() {
        let json = r#"{"type":"webauthn.get","challenge":"-_8AAA","origin":"https://example.org"}"#;
        assert_eq!(get(json), Err(PasskeyError::WrongChallenge));
        let json = r#"{"type":"webauthn.get","challenge":"-_8A","origin":"https://example.org"}"#;
        assert_eq!(get(json), Err(PasskeyError::WrongChallenge));
    }

    #[test]
    fn pky_4_a_challenge_that_is_not_base64url_without_padding_is_refused() {
        for challenge in ["-_8AAQ==", "+/8AAQ", "-_8AAR", " -_8AAQ"] {
            let json = format!(
                r#"{{"type":"webauthn.get","challenge":"{challenge}","origin":"https://example.org"}}"#
            );
            assert_eq!(
                get(&json),
                Err(PasskeyError::MalformedChallenge),
                "{challenge}"
            );
        }
    }

    #[test]
    fn pky_4_the_origin_must_be_exactly_a_permitted_origin() {
        let json =
            r#"{"type":"webauthn.get","challenge":"-_8AAQ","origin":"https://login.example.org"}"#;
        assert!(get(json).is_ok());
        for origin in [
            "https://example.org/",
            "https://EXAMPLE.org",
            "https://example.org:443",
            "http://example.org",
            "https://evil.example.org",
            "",
        ] {
            let json =
                format!(r#"{{"type":"webauthn.get","challenge":"-_8AAQ","origin":"{origin}"}}"#);
            assert_eq!(
                get(&json),
                Err(PasskeyError::OriginNotPermitted),
                "{origin}"
            );
        }
    }

    #[test]
    fn pky_4_a_cross_origin_ceremony_is_refused() {
        let json = r#"{"type":"webauthn.get","challenge":"-_8AAQ","origin":"https://example.org","crossOrigin":false}"#;
        assert!(get(json).is_ok());
        let json = r#"{"type":"webauthn.get","challenge":"-_8AAQ","origin":"https://example.org","crossOrigin":true}"#;
        assert_eq!(get(json), Err(PasskeyError::CrossOrigin));
        let json = r#"{"type":"webauthn.get","challenge":"-_8AAQ","origin":"https://example.org","crossOrigin":null}"#;
        assert_eq!(get(json), Err(PasskeyError::MalformedClientData));
        let json = r#"{"type":"webauthn.get","challenge":"-_8AAQ","origin":"https://example.org","crossOrigin":"false"}"#;
        assert_eq!(get(json), Err(PasskeyError::MalformedClientData));
    }

    #[test]
    fn pky_4_client_data_with_a_top_origin_is_refused() {
        for top in [r#""https://example.org""#, "null", r#""""#, "false"] {
            let json = format!(
                r#"{{"type":"webauthn.get","challenge":"-_8AAQ","origin":"https://example.org","topOrigin":{top}}}"#
            );
            assert_eq!(get(&json), Err(PasskeyError::TopOrigin), "{top}");
        }
    }

    #[test]
    fn pky_9_the_challenge_reads_back_from_the_client_data() {
        let json = r#"{"type":"webauthn.create","challenge":"-_8AAQ","origin":"https://x.test"}"#;
        assert_eq!(challenge(json.as_bytes()), Ok(CHALLENGE.to_vec()));
        let bytes = [b"\xef\xbb\xbf", json.as_bytes()].concat();
        assert_eq!(challenge(&bytes), Ok(CHALLENGE.to_vec()));
        for (json, error) in [
            (
                r#"{"type":"webauthn.create"}"#,
                PasskeyError::MalformedClientData,
            ),
            (
                r#"{"challenge":"-_8AAQ=="}"#,
                PasskeyError::MalformedChallenge,
            ),
            (
                r#"{"challenge":"-_8AAQ","challenge":"-_8AAQ"}"#,
                PasskeyError::DuplicateClientDataMember,
            ),
            ("[]", PasskeyError::MalformedClientData),
        ] {
            assert_eq!(challenge(json.as_bytes()), Err(error), "{json}");
        }
    }

    #[test]
    fn pky_1_unknown_members_are_ignored() {
        let json = r#"{"type":"webauthn.get","challenge":"-_8AAQ","origin":"https://example.org","other_keys_can_be_added_here":"x","tokenBinding":{"status":"present"},"n":[1,2,{"a":null}]}"#;
        assert!(get(json).is_ok());
    }

    #[test]
    fn pky_1_an_unknown_member_must_also_be_valid_json() {
        for value in [
            r#""\ud800""#,
            r#""\udc00\ud800""#,
            r#"["\ud800x"]"#,
            r#"{"\ud800":1}"#,
        ] {
            let json = format!(
                r#"{{"type":"webauthn.get","challenge":"-_8AAQ","origin":"https://example.org","x":{value}}}"#
            );
            assert_eq!(
                get(&json),
                Err(PasskeyError::MalformedClientData),
                "{value}"
            );
        }
        let json = r#"{"type":"webauthn.get","challenge":"-_8AAQ","origin":"https://example.org","\ud800":1}"#;
        assert_eq!(get(json), Err(PasskeyError::MalformedClientData));
    }

    #[test]
    fn pky_1_a_duplicate_known_member_is_refused() {
        for json in [
            r#"{"type":"webauthn.get","type":"webauthn.get","challenge":"-_8AAQ","origin":"https://example.org"}"#,
            r#"{"type":"webauthn.get","challenge":"-_8AAQ","challenge":"-_8AAQ","origin":"https://example.org"}"#,
            r#"{"type":"webauthn.get","challenge":"-_8AAQ","origin":"https://example.org","origin":"https://example.org"}"#,
            r#"{"type":"webauthn.get","challenge":"-_8AAQ","origin":"https://example.org","crossOrigin":false,"crossOrigin":false}"#,
            r#"{"type":"webauthn.get","challenge":"-_8AAQ","origin":"https://example.org","t\u0079pe":"webauthn.get"}"#,
        ] {
            assert_eq!(
                get(json),
                Err(PasskeyError::DuplicateClientDataMember),
                "{json}"
            );
        }
    }

    #[test]
    fn pky_1_client_data_that_is_not_a_json_object_with_the_members_is_refused() {
        for json in [
            "",
            "[]",
            "null",
            r#"{"type":"webauthn.get","challenge":"-_8AAQ"}"#,
            r#"{"type":"webauthn.get","origin":"https://example.org"}"#,
            r#"{"challenge":"-_8AAQ","origin":"https://example.org"}"#,
            r#"{"type":1,"challenge":"-_8AAQ","origin":"https://example.org"}"#,
            r#"{"type":"webauthn.get","challenge":"-_8AAQ","origin":"https://example.org"} "x""#,
            r#"{"type":"webauthn.get","challenge":"-_8AAQ","origin":"https://example.org""#,
        ] {
            assert_eq!(get(json), Err(PasskeyError::MalformedClientData), "{json}");
        }
        assert_eq!(
            verify(
                b"{\"type\":\"webauthn.get\xff\"}",
                &expected(Ceremony::Assertion)
            ),
            Err(PasskeyError::MalformedClientData)
        );
    }
}
