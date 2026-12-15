//! Compact JWS with ML-DSA-65 (RFC 7515, RFC 9964, CRY-8).

use pqauth_codec::base64url;
use pqauth_crypto::sig::{self, SigContext, Signature, SigningKey};
use pqauth_rt::{Entropy, EntropyError};
use serde_json::{Map, Value};

use crate::json::parse_object;
use crate::jwk::json_string;
use crate::{Alg, JoseError, KeySet};

/// The maximum length of a token, in bytes (TOK-3).
pub const MAX_TOKEN_LEN: usize = 16 * 1024;

/// The header members that the verifier refuses.
///
/// - `crit`: the verifier knows no extension. Thus each `crit` lists an
///   extension that it does not understand (RFC 7515 section 4.1.11).
/// - `b64`: an unencoded payload (RFC 7797) is not supported.
/// - `jku`, `jwk`, `x5u`, `x5c`: the key comes only from the key set of the
///   caller, never from the token (TOK-3).
/// - `zip`: compression is a JWE parameter (RFC 7516).
const REFUSED_MEMBERS: [&str; 7] = ["crit", "b64", "jku", "jwk", "x5u", "x5c", "zip"];

/// The protected header of a verified JWS.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Header {
    alg: Alg,
    kid: String,
    typ: Option<String>,
}

impl Header {
    /// Gives the algorithm.
    #[must_use]
    pub fn alg(&self) -> Alg {
        self.alg
    }

    /// Gives the `kid`.
    #[must_use]
    pub fn kid(&self) -> &str {
        &self.kid
    }

    /// Gives the `typ`, if the header has one.
    #[must_use]
    pub fn typ(&self) -> Option<&str> {
        self.typ.as_deref()
    }
}

/// A JWS with a correct signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verified {
    header: Header,
    payload: Vec<u8>,
}

impl Verified {
    /// Gives the protected header.
    #[must_use]
    pub fn header(&self) -> &Header {
        &self.header
    }

    /// Gives the payload.
    #[must_use]
    pub fn payload(&self) -> &[u8] {
        &self.payload
    }
}

/// Signs `payload` and gives the compact JWS (CRY-8).
///
/// The header is `{"alg":"ML-DSA-65","kid":"…","typ":"…"}`. The header has
/// no `typ` if `typ` is `None`. The signature is pure ML-DSA-65 with the
/// empty context string, and it is hedged with 32 bytes from `entropy`.
///
/// # Errors
///
/// Returns `EntropyError` if the entropy source fails. Then no token is made.
pub fn sign_compact(
    key: &SigningKey,
    kid: &str,
    typ: Option<&str>,
    payload: &[u8],
    entropy: &dyn Entropy,
) -> Result<String, EntropyError> {
    let unsigned = Unsigned::new(kid, typ, payload);
    let signature = sig::sign(key, SigContext::Jws, unsigned.signing_input(), entropy)?;
    Ok(unsigned.finish(&signature))
}

/// A JWS before its signature, for a key that is not in this process (CRY-13).
///
/// The caller gets the signature of [`Unsigned::signing_input`] from its signer, for example
/// from a KMS. [`Unsigned::finish`] then gives the compact JWS.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unsigned(String);

impl Unsigned {
    /// Makes the protected header `{"alg":"ML-DSA-65","kid":"…","typ":"…"}` and the signing
    /// input (CRY-8). The header has no `typ` if `typ` is `None`.
    #[must_use]
    pub fn new(kid: &str, typ: Option<&str>, payload: &[u8]) -> Self {
        let mut header = format!(
            r#"{{"alg":{},"kid":{}"#,
            json_string(Alg::MlDsa65.name()),
            json_string(kid)
        );
        if let Some(typ) = typ {
            header.push_str(r#","typ":"#);
            header.push_str(&json_string(typ));
        }
        header.push('}');
        Self(format!(
            "{}.{}",
            base64url::encode(header.as_bytes()),
            base64url::encode(payload)
        ))
    }

    /// Gives the bytes to sign: the header and the payload in base64url, with a dot between
    /// them (RFC 7515 section 5.1). The signature is pure ML-DSA-65 with the context
    /// [`SigContext::Jws`].
    #[must_use]
    pub fn signing_input(&self) -> &[u8] {
        self.0.as_bytes()
    }

    /// Gives the compact JWS with `signature`. This function does not verify the signature.
    #[must_use]
    pub fn finish(self, signature: &Signature) -> String {
        format!("{}.{}", self.0, base64url::encode(signature.as_bytes()))
    }
}

/// Verifies a compact JWS with a key of `keys`.
///
/// The function does these steps in this sequence:
///
/// 1. It refuses a token that is longer than `MAX_TOKEN_LEN`.
/// 2. It parses the three parts and the header. The algorithm must be
///    `ML-DSA-65`, before any key is used.
/// 3. It selects the key by `kid`. The algorithm of the key must be the
///    algorithm of the header.
/// 4. It verifies the signature.
///
/// # Errors
///
/// Returns the `JoseError` of the first step that fails.
pub fn verify_compact(token: &str, keys: &KeySet) -> Result<Verified, JoseError> {
    if token.len() > MAX_TOKEN_LEN {
        return Err(JoseError::TooLarge);
    }
    let mut parts = token.split('.');
    let (Some(header_text), Some(payload_text), Some(signature_text), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(JoseError::Malformed);
    };
    let header_bytes = base64url::decode(header_text).map_err(|_| JoseError::Malformed)?;
    let payload = base64url::decode(payload_text).map_err(|_| JoseError::Malformed)?;
    let signature = base64url::decode(signature_text).map_err(|_| JoseError::Malformed)?;
    let header = parse_header(&parse_object(&header_bytes)?)?;

    let key = keys.get(&header.kid).ok_or(JoseError::UnknownKid)?;
    if key.alg() != header.alg {
        return Err(JoseError::AlgMismatch);
    }
    // The signing input is the first two parts of the token, with the dot.
    let signing_input = token
        .get(..header_text.len() + 1 + payload_text.len())
        .ok_or(JoseError::Malformed)?;
    sig::verify(
        key.key(),
        SigContext::Jws,
        signing_input.as_bytes(),
        &Signature::from_bytes(&signature),
    )
    .map_err(|_| JoseError::InvalidSignature)?;
    Ok(Verified { header, payload })
}

/// Reads the members of a protected header. The `alg` check comes first.
fn parse_header(object: &Map<String, Value>) -> Result<Header, JoseError> {
    let alg = object
        .get("alg")
        .and_then(Value::as_str)
        .and_then(Alg::from_name)
        .ok_or(JoseError::UnsupportedAlg)?;
    if REFUSED_MEMBERS
        .iter()
        .any(|name| object.contains_key(*name))
    {
        return Err(JoseError::UnsupportedHeader);
    }
    let kid = match object.get("kid") {
        None => return Err(JoseError::MissingKid),
        Some(Value::String(kid)) => kid.clone(),
        Some(_) => return Err(JoseError::Malformed),
    };
    let typ = match object.get("typ") {
        None => None,
        Some(Value::String(typ)) => Some(typ.clone()),
        Some(_) => return Err(JoseError::Malformed),
    };
    Ok(Header { alg, kid, typ })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::PublicJwk;
    use crate::test_support::{FakeEntropy, signing_key};

    fn keys() -> KeySet {
        KeySet::new(vec![
            PublicJwk::new("k1", signing_key(1).verifying_key()).unwrap(),
            PublicJwk::new("k2", signing_key(2).verifying_key()).unwrap(),
        ])
        .unwrap()
    }

    fn token(typ: Option<&str>, payload: &[u8]) -> String {
        sign_compact(&signing_key(1), "k1", typ, payload, &FakeEntropy::new(9)).unwrap()
    }

    /// Makes a token with a header that the caller gives, signed with key `k1`.
    fn token_with_header(header: &str) -> String {
        let signing_input = format!(
            "{}.{}",
            base64url::encode(header.as_bytes()),
            base64url::encode(b"{}")
        );
        let signature = sig::sign(
            &signing_key(1),
            SigContext::Jws,
            signing_input.as_bytes(),
            &FakeEntropy::new(9),
        )
        .unwrap();
        format!(
            "{signing_input}.{}",
            base64url::encode(signature.as_bytes())
        )
    }

    fn header_of(token: &str) -> String {
        let part = token.split('.').next().unwrap();
        String::from_utf8(base64url::decode(part).unwrap()).unwrap()
    }

    #[test]
    fn cry_8_the_header_has_the_members_and_the_sequence_of_the_record() {
        assert_eq!(
            header_of(&token(Some("at+jwt"), b"{}")),
            r#"{"alg":"ML-DSA-65","kid":"k1","typ":"at+jwt"}"#
        );
        assert_eq!(
            header_of(&token(None, b"{}")),
            r#"{"alg":"ML-DSA-65","kid":"k1"}"#
        );
    }

    #[test]
    fn cry_8_a_signed_token_verifies_and_gives_the_header_and_the_payload() {
        let verified = verify_compact(&token(Some("at+jwt"), b"payload"), &keys()).unwrap();
        assert_eq!(verified.header().alg(), Alg::MlDsa65);
        assert_eq!(verified.header().kid(), "k1");
        assert_eq!(verified.header().typ(), Some("at+jwt"));
        assert_eq!(verified.payload(), b"payload");
    }

    #[test]
    fn cry_13_a_signature_of_a_different_signer_gives_a_token_that_verifies() {
        let unsigned = Unsigned::new("k1", Some("at+jwt"), b"payload");
        let entropy = FakeEntropy::new(9);
        let signature = sig::sign(
            &signing_key(1),
            SigContext::Jws,
            unsigned.signing_input(),
            &entropy,
        );
        let token = unsigned.finish(&signature.unwrap());
        let verified = verify_compact(&token, &keys()).unwrap();
        assert_eq!(verified.header().typ(), Some("at+jwt"));
        assert_eq!(verified.payload(), b"payload");
    }

    #[test]
    fn cry_8_the_signature_has_3309_bytes() {
        let token = token(None, b"{}");
        let signature = base64url::decode(token.split('.').nth(2).unwrap()).unwrap();
        assert_eq!(signature.len(), 3309);
    }

    #[test]
    fn cry_8_a_changed_payload_or_signature_is_refused() {
        let token = token(None, b"{}");
        let parts: Vec<&str> = token.split('.').collect();
        let changed_payload = format!("{}.{}.{}", parts[0], base64url::encode(b"{ }"), parts[2]);
        assert_eq!(
            verify_compact(&changed_payload, &keys()),
            Err(JoseError::InvalidSignature)
        );
        let mut signature = base64url::decode(parts[2]).unwrap();
        signature[0] ^= 1;
        let changed_signature = format!(
            "{}.{}.{}",
            parts[0],
            parts[1],
            base64url::encode(&signature)
        );
        assert_eq!(
            verify_compact(&changed_signature, &keys()),
            Err(JoseError::InvalidSignature)
        );
    }

    #[test]
    fn cry_8_a_token_signed_by_an_other_key_with_the_same_kid_is_refused() {
        let other = sign_compact(&signing_key(2), "k1", None, b"{}", &FakeEntropy::new(9)).unwrap();
        assert_eq!(
            verify_compact(&other, &keys()),
            Err(JoseError::InvalidSignature)
        );
    }

    #[test]
    fn tok_3_the_key_comes_from_the_key_set_by_kid() {
        let token = token_with_header(r#"{"alg":"ML-DSA-65","kid":"k9"}"#);
        assert_eq!(verify_compact(&token, &keys()), Err(JoseError::UnknownKid));
        let token = token_with_header(r#"{"alg":"ML-DSA-65"}"#);
        assert_eq!(verify_compact(&token, &keys()), Err(JoseError::MissingKid));
        let token = token_with_header(r#"{"alg":"ML-DSA-65","kid":1}"#);
        assert_eq!(verify_compact(&token, &keys()), Err(JoseError::Malformed));
    }

    #[test]
    fn cry_8_the_verifier_refuses_none_hs_rs_ps_es_and_eddsa() {
        for alg in [
            "none",
            "HS256",
            "HS384",
            "HS512",
            "RS256",
            "RS384",
            "RS512",
            "PS256",
            "PS384",
            "PS512",
            "ES256",
            "ES384",
            "ES512",
            "ES256K",
            "EdDSA",
            "Ed25519",
            "ML-DSA-44",
            "ML-DSA-87",
            "ml-dsa-65",
        ] {
            let token = token_with_header(&format!(r#"{{"alg":"{alg}","kid":"k1"}}"#));
            assert_eq!(
                verify_compact(&token, &keys()),
                Err(JoseError::UnsupportedAlg),
                "{alg}"
            );
        }
    }

    #[test]
    fn cry_8_the_verifier_refuses_an_unsigned_token_with_alg_none() {
        let header = base64url::encode(br#"{"alg":"none","kid":"k1"}"#);
        let payload = base64url::encode(b"{}");
        assert_eq!(
            verify_compact(&format!("{header}.{payload}."), &keys()),
            Err(JoseError::UnsupportedAlg)
        );
    }

    #[test]
    fn cry_8_a_missing_alg_or_an_alg_that_is_not_a_string_is_refused() {
        for header in [
            r#"{"kid":"k1"}"#,
            r#"{"alg":null,"kid":"k1"}"#,
            r#"{"alg":["ML-DSA-65"],"kid":"k1"}"#,
        ] {
            let token = token_with_header(header);
            assert_eq!(
                verify_compact(&token, &keys()),
                Err(JoseError::UnsupportedAlg),
                "{header}"
            );
        }
    }

    #[test]
    fn tok_3_header_members_that_carry_a_key_or_an_extension_are_refused() {
        for member in REFUSED_MEMBERS {
            let header = format!(r#"{{"alg":"ML-DSA-65","kid":"k1","{member}":[]}}"#);
            let token = token_with_header(&header);
            assert_eq!(
                verify_compact(&token, &keys()),
                Err(JoseError::UnsupportedHeader),
                "{member}"
            );
        }
        let token =
            token_with_header(r#"{"alg":"ML-DSA-65","kid":"k1","b64":false,"crit":["b64"]}"#);
        assert_eq!(
            verify_compact(&token, &keys()),
            Err(JoseError::UnsupportedHeader)
        );
    }

    #[test]
    fn cry_8_other_header_members_are_ignored() {
        let token = token_with_header(r#"{"alg":"ML-DSA-65","kid":"k1","cty":"x","x5t":"y"}"#);
        assert!(verify_compact(&token, &keys()).is_ok());
    }

    #[test]
    fn cry_8_a_typ_that_is_not_a_string_is_refused() {
        let token = token_with_header(r#"{"alg":"ML-DSA-65","kid":"k1","typ":1}"#);
        assert_eq!(verify_compact(&token, &keys()), Err(JoseError::Malformed));
    }

    #[test]
    fn cry_8_a_header_with_a_duplicate_member_is_refused() {
        let token = token_with_header(r#"{"alg":"ML-DSA-65","kid":"k1","alg":"ML-DSA-65"}"#);
        assert_eq!(
            verify_compact(&token, &keys()),
            Err(JoseError::MalformedJson)
        );
    }

    #[test]
    fn cry_8_a_header_that_is_not_a_json_object_is_refused() {
        for header in [
            "[]",
            "\"ML-DSA-65\"",
            "",
            "{\"alg\":\"ML-DSA-65\",\"kid\":\"k1\"",
        ] {
            let token = token_with_header(header);
            assert_eq!(
                verify_compact(&token, &keys()),
                Err(JoseError::MalformedJson),
                "{header}"
            );
        }
    }

    #[test]
    fn cry_8_a_token_must_have_exactly_three_parts() {
        let token = token(None, b"{}");
        let parts: Vec<&str> = token.split('.').collect();
        for text in [
            String::new(),
            parts[0].to_owned(),
            format!("{}.{}", parts[0], parts[1]),
            format!("{token}."),
            format!("{token}.{}", parts[2]),
            format!(".{token}"),
        ] {
            assert_eq!(
                verify_compact(&text, &keys()),
                Err(JoseError::Malformed),
                "{text:.40}"
            );
        }
    }

    #[test]
    fn cry_8_each_part_must_be_base64url_without_padding() {
        let token = token(None, b"{}");
        let parts: Vec<&str> = token.split('.').collect();
        for text in [
            format!("{}=.{}.{}", parts[0], parts[1], parts[2]),
            format!("{}.{}=.{}", parts[0], parts[1], parts[2]),
            format!("{}.{}.{}=", parts[0], parts[1], parts[2]),
            format!(" {}.{}.{}", parts[0], parts[1], parts[2]),
            format!("{}.{}.{}\n", parts[0], parts[1], parts[2]),
            format!("{}.{}.{}", parts[0].replace('J', "+"), parts[1], parts[2]),
            format!(
                "{}.{}.{}",
                parts[0],
                parts[1],
                parts[2].replacen(|c: char| c.is_ascii_alphanumeric(), "/", 1)
            ),
        ] {
            assert_eq!(
                verify_compact(&text, &keys()),
                Err(JoseError::Malformed),
                "{text:.40}"
            );
        }
    }

    #[test]
    fn tok_3_a_token_longer_than_16_kib_is_refused_before_the_parser() {
        let long = "a".repeat(MAX_TOKEN_LEN + 1);
        assert_eq!(verify_compact(&long, &keys()), Err(JoseError::TooLarge));
        let at_limit = "a".repeat(MAX_TOKEN_LEN);
        assert_eq!(
            verify_compact(&at_limit, &keys()),
            Err(JoseError::Malformed)
        );
    }
}
