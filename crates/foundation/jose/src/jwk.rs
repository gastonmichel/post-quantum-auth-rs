//! Public AKP keys (RFC 9964) and key sets (RFC 7517).

use pqauth_codec::base64url;
use pqauth_crypto::digest;
use pqauth_crypto::sig::VerifyingKey;
use serde_json::{Map, Value};

use crate::json::parse_object;
use crate::{Alg, JoseError};

/// A public AKP key for ML-DSA-65, with its `kid` (CRY-8).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicJwk {
    kid: String,
    alg: Alg,
    key: VerifyingKey,
}

impl PublicJwk {
    /// Makes the public JWK of an ML-DSA-65 key with the `kid` that the caller
    /// gives (CRY-8).
    ///
    /// # Errors
    ///
    /// Returns `JoseError::InvalidKey` if the `kid` is empty. `from_json` and
    /// `KeySet::new` refuse the same `kid`. Thus each key that `to_json` writes
    /// can be read again.
    pub fn new(kid: impl Into<String>, key: VerifyingKey) -> Result<Self, JoseError> {
        let kid = kid.into();
        if kid.is_empty() {
            return Err(JoseError::InvalidKey);
        }
        Ok(Self {
            kid,
            alg: Alg::MlDsa65,
            key,
        })
    }

    /// Makes the public JWK of an ML-DSA-65 key with its RFC 9964 thumbprint as the `kid`
    /// (CRY-4).
    #[must_use]
    pub fn with_thumbprint(key: VerifyingKey) -> Self {
        let mut jwk = Self {
            kid: String::new(),
            alg: Alg::MlDsa65,
            key,
        };
        jwk.kid = base64url::encode(&digest::sha256(jwk.thumbprint_input().as_bytes()));
        jwk
    }

    /// Gives the `kid` of the key.
    #[must_use]
    pub fn kid(&self) -> &str {
        &self.kid
    }

    /// Gives the algorithm of the key. The verifier uses this algorithm, never
    /// the algorithm of the token (TOK-3).
    #[must_use]
    pub fn alg(&self) -> Alg {
        self.alg
    }

    /// Gives the public key.
    #[must_use]
    pub fn key(&self) -> &VerifyingKey {
        &self.key
    }

    /// Gives the input of the JWK thumbprint (RFC 7638, RFC 9964 section 6):
    /// the members `alg`, `kty` and `pub` in this sequence, with no white space.
    ///
    /// The SHA-256 digest of these bytes, in base64url, is the thumbprint.
    #[must_use]
    pub fn thumbprint_input(&self) -> String {
        format!(
            r#"{{"alg":{},"kty":"AKP","pub":{}}}"#,
            json_string(self.alg.name()),
            json_string(&base64url::encode(self.key.as_bytes()))
        )
    }

    /// Encodes the key as a JSON object (CRY-8):
    /// `{"kty":"AKP","alg":"ML-DSA-65","pub":"…","kid":"…","use":"sig"}`.
    #[must_use]
    pub fn to_json(&self) -> String {
        format!(
            r#"{{"kty":"AKP","alg":{},"pub":{},"kid":{},"use":"sig"}}"#,
            json_string(self.alg.name()),
            json_string(&base64url::encode(self.key.as_bytes())),
            json_string(&self.kid)
        )
    }

    /// Reads a public AKP key from a JSON object.
    ///
    /// # Errors
    ///
    /// Returns `JoseError::MalformedJson` if the text is not one JSON object
    /// with no duplicate member name. Returns `JoseError::InvalidKey` if the
    /// object is not a public AKP key for `ML-DSA-65` with a `kid`.
    pub fn from_json(text: &str) -> Result<Self, JoseError> {
        Self::from_object(&parse_object(text.as_bytes())?)
    }

    /// Reads a public AKP key from a parsed JSON object.
    ///
    /// Other members are ignored (RFC 7517 section 4), but a public key must
    /// not have `priv` (RFC 9964 section 3).
    fn from_object(object: &Map<String, Value>) -> Result<Self, JoseError> {
        let text = |name: &str| object.get(name).and_then(Value::as_str);
        if text("kty") != Some("AKP") || object.contains_key("priv") {
            return Err(JoseError::InvalidKey);
        }
        if object.contains_key("use") && text("use") != Some("sig") {
            return Err(JoseError::InvalidKey);
        }
        let alg = text("alg")
            .and_then(Alg::from_name)
            .ok_or(JoseError::InvalidKey)?;
        let kid = text("kid")
            .filter(|kid| !kid.is_empty())
            .ok_or(JoseError::InvalidKey)?;
        let bytes = text("pub")
            .and_then(|pub_text| base64url::decode(pub_text).ok())
            .ok_or(JoseError::InvalidKey)?;
        let key = VerifyingKey::from_bytes(&bytes).map_err(|_| JoseError::InvalidKey)?;
        Ok(Self {
            kid: kid.to_owned(),
            alg,
            key,
        })
    }
}

/// A set of public keys, each with a different `kid` (RFC 7517 section 5).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KeySet {
    keys: Vec<PublicJwk>,
}

impl KeySet {
    /// Makes a key set.
    ///
    /// # Errors
    ///
    /// Returns `JoseError::InvalidKey` if a key has an empty `kid`, or if two
    /// keys have the same `kid`. `from_json` refuses the same sets. Thus each
    /// set that `to_json` writes can be read again.
    pub fn new(keys: Vec<PublicJwk>) -> Result<Self, JoseError> {
        for (index, key) in keys.iter().enumerate() {
            if key.kid.is_empty()
                || keys
                    .iter()
                    .skip(index + 1)
                    .any(|other| other.kid == key.kid)
            {
                return Err(JoseError::InvalidKey);
            }
        }
        Ok(Self { keys })
    }

    /// Gives the key with the `kid`, if the set has one.
    #[must_use]
    pub fn get(&self, kid: &str) -> Option<&PublicJwk> {
        self.keys.iter().find(|key| key.kid == kid)
    }

    /// Gives the keys of the set.
    #[must_use]
    pub fn keys(&self) -> &[PublicJwk] {
        &self.keys
    }

    /// Encodes the set as a JSON object: `{"keys":[…]}`.
    #[must_use]
    pub fn to_json(&self) -> String {
        let keys: Vec<String> = self.keys.iter().map(PublicJwk::to_json).collect();
        format!(r#"{{"keys":[{}]}}"#, keys.join(","))
    }

    /// Reads a key set from a JSON object.
    ///
    /// The set must contain only public AKP keys for `ML-DSA-65` (TOK-2).
    ///
    /// # Errors
    ///
    /// Returns `JoseError::MalformedJson` if the text is not one JSON object
    /// with no duplicate member name. Returns `JoseError::InvalidKey` if the
    /// object has no `keys` array, if a key is not valid, or if two keys have
    /// the same `kid`.
    pub fn from_json(text: &str) -> Result<Self, JoseError> {
        let object = parse_object(text.as_bytes())?;
        let items = object
            .get("keys")
            .and_then(Value::as_array)
            .ok_or(JoseError::InvalidKey)?;
        let keys = items
            .iter()
            .map(|item| {
                item.as_object()
                    .ok_or(JoseError::InvalidKey)
                    .and_then(PublicJwk::from_object)
            })
            .collect::<Result<Vec<_>, _>>()?;
        Self::new(keys)
    }
}

/// Encodes a text as a JSON string, with the JSON escapes.
pub(crate) fn json_string(text: &str) -> String {
    Value::String(text.to_owned()).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::signing_key;

    fn jwk(kid: &str, seed: u8) -> PublicJwk {
        PublicJwk::new(kid, signing_key(seed).verifying_key()).unwrap()
    }

    #[test]
    fn cry_8_a_public_key_has_the_members_and_the_sequence_of_the_record() {
        let key = jwk("k1", 1);
        let pub_text = base64url::encode(key.key().as_bytes());
        assert_eq!(
            key.to_json(),
            format!(
                r#"{{"kty":"AKP","alg":"ML-DSA-65","pub":"{pub_text}","kid":"k1","use":"sig"}}"#
            )
        );
    }

    #[test]
    fn cry_8_the_pub_member_has_2603_characters() {
        let key = jwk("k1", 1);
        let object = parse_object(key.to_json().as_bytes()).unwrap();
        assert_eq!(object["pub"].as_str().unwrap().len(), 2603);
    }

    #[test]
    fn cry_8_the_thumbprint_input_has_the_members_of_rfc_9964_in_lexicographic_order() {
        let key = jwk("k1", 1);
        let pub_text = base64url::encode(key.key().as_bytes());
        assert_eq!(
            key.thumbprint_input(),
            format!(r#"{{"alg":"ML-DSA-65","kty":"AKP","pub":"{pub_text}"}}"#)
        );
    }

    #[test]
    fn cry_8_a_public_key_round_trips() {
        let key = jwk("k\"1\\", 1);
        assert_eq!(PublicJwk::from_json(&key.to_json()).unwrap(), key);
    }

    #[test]
    fn cry_8_a_public_jwk_refuses_an_empty_kid() {
        assert_eq!(
            PublicJwk::new("", signing_key(1).verifying_key()),
            Err(JoseError::InvalidKey)
        );
    }

    #[test]
    fn cry_8_each_public_jwk_that_new_accepts_round_trips() {
        for kid in [
            "k1",
            " ",
            "k\"1\\",
            "\u{0}\n\t",
            "/é€😀",
            "pqauth-interop-1",
        ] {
            let key = PublicJwk::new(kid, signing_key(1).verifying_key()).unwrap();
            assert_eq!(PublicJwk::from_json(&key.to_json()), Ok(key), "{kid:?}");
        }
    }

    fn with_member(key: &PublicJwk, name: &str, value: Value) -> String {
        let mut object = parse_object(key.to_json().as_bytes()).unwrap();
        object.insert(name.to_owned(), value);
        Value::Object(object).to_string()
    }

    fn without_member(key: &PublicJwk, name: &str) -> String {
        let mut object = parse_object(key.to_json().as_bytes()).unwrap();
        object.remove(name);
        Value::Object(object).to_string()
    }

    #[test]
    fn cry_8_a_key_with_other_members_is_accepted() {
        let key = jwk("k1", 1);
        let text = with_member(&key, "key_ops", serde_json::json!(["verify"]));
        assert_eq!(PublicJwk::from_json(&text).unwrap(), key);
        let text = without_member(&key, "use");
        assert_eq!(PublicJwk::from_json(&text).unwrap(), key);
    }

    #[test]
    fn cry_8_a_key_that_is_not_a_public_akp_key_for_ml_dsa_65_is_refused() {
        let key = jwk("k1", 1);
        let cases = [
            with_member(&key, "kty", "OKP".into()),
            with_member(&key, "kty", "akp".into()),
            with_member(&key, "alg", "ML-DSA-44".into()),
            with_member(&key, "alg", "EdDSA".into()),
            with_member(&key, "alg", 1.into()),
            with_member(&key, "pub", "AAAA".into()),
            with_member(&key, "pub", "not base64url".into()),
            with_member(&key, "pub", Value::Null),
            with_member(&key, "priv", base64url::encode(&[0; 32]).into()),
            with_member(&key, "use", "enc".into()),
            with_member(&key, "kid", "".into()),
            with_member(&key, "kid", 7.into()),
            without_member(&key, "kty"),
            without_member(&key, "alg"),
            without_member(&key, "pub"),
            without_member(&key, "kid"),
        ];
        for text in cases {
            assert_eq!(
                PublicJwk::from_json(&text),
                Err(JoseError::InvalidKey),
                "{text}"
            );
        }
    }

    #[test]
    fn cry_8_a_key_with_a_duplicate_member_is_refused() {
        let key = jwk("k1", 1);
        let text = key
            .to_json()
            .replace(r#""kid":"k1""#, r#""kid":"k1","kid":"k2""#);
        assert_eq!(PublicJwk::from_json(&text), Err(JoseError::MalformedJson));
    }

    #[test]
    fn tok_2_a_key_set_round_trips_and_selects_by_kid() {
        let set = KeySet::new(vec![jwk("a", 1), jwk("b", 2)]).unwrap();
        let text = set.to_json();
        assert!(text.starts_with(r#"{"keys":[{"kty":"AKP""#));
        let read = KeySet::from_json(&text).unwrap();
        assert_eq!(read, set);
        assert_eq!(read.get("b"), Some(&jwk("b", 2)));
        assert_eq!(read.get("c"), None);
    }

    #[test]
    fn tok_2_a_key_set_gives_its_keys_in_the_sequence_of_the_json() {
        let text = KeySet::new(vec![jwk("a", 1), jwk("b", 2)])
            .unwrap()
            .to_json();
        let read = KeySet::from_json(&text).unwrap();
        assert_eq!(read.keys(), &[jwk("a", 1), jwk("b", 2)]);
    }

    #[test]
    fn tok_2_a_key_set_with_two_keys_with_the_same_kid_is_refused() {
        assert_eq!(
            KeySet::new(vec![jwk("a", 1), jwk("a", 2)]),
            Err(JoseError::InvalidKey)
        );
        let text = format!(
            r#"{{"keys":[{},{}]}}"#,
            jwk("a", 1).to_json(),
            jwk("a", 2).to_json()
        );
        assert_eq!(KeySet::from_json(&text), Err(JoseError::InvalidKey));
    }

    #[test]
    fn tok_2_a_key_set_refuses_a_key_with_an_empty_kid() {
        let key = PublicJwk {
            kid: String::new(),
            ..jwk("k1", 1)
        };
        assert_eq!(KeySet::new(vec![key]), Err(JoseError::InvalidKey));
    }

    #[test]
    fn tok_2_a_key_set_with_a_key_that_is_not_ml_dsa_is_refused() {
        let ec = r#"{"kty":"EC","crv":"P-256","x":"AAAA","y":"AAAA","kid":"e"}"#;
        let text = format!(r#"{{"keys":[{},{ec}]}}"#, jwk("a", 1).to_json());
        assert_eq!(KeySet::from_json(&text), Err(JoseError::InvalidKey));
    }

    #[test]
    fn tok_2_a_key_set_without_a_keys_array_is_refused() {
        for text in [r"{}", r#"{"keys":{}}"#, r#"{"keys":[1]}"#] {
            assert_eq!(
                KeySet::from_json(text),
                Err(JoseError::InvalidKey),
                "{text}"
            );
        }
    }
}
