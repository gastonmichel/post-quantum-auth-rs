//! The examples of RFC 9964, Appendix A.1 (QA-1, CRY-8).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use pqauth_codec::base64url;
use pqauth_crypto::sig;
use pqauth_jose::jws::verify_compact;
use pqauth_jose::{JoseError, KeySet, PublicJwk};
use pqauth_rt::{Entropy, EntropyError};
use serde_json::Value;

const VECTORS: &str = include_str!("vectors/rfc9964_appendix_a1.json");

/// The payload of each example JWS of the RFC.
const PAYLOAD: &str = "It\u{2019}s a dangerous business, Frodo, going out your door.";

fn example(alg: &str) -> Value {
    let vectors: Value = serde_json::from_str(VECTORS).unwrap();
    vectors[alg].clone()
}

/// Gives the JWK of the example without its `priv` member.
fn public_jwk_text(example: &Value) -> String {
    let mut jwk = example["jwk"].clone();
    jwk.as_object_mut().unwrap().remove("priv");
    jwk.to_string()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut text, byte| {
        use std::fmt::Write;
        write!(text, "{byte:02x}").unwrap();
        text
    })
}

/// An entropy source that gives only zero bytes: the seed of the examples.
struct ZeroSeed;

impl Entropy for ZeroSeed {
    fn fill(&self, dest: &mut [u8]) -> Result<(), EntropyError> {
        dest.fill(0);
        Ok(())
    }
}

#[test]
fn cry_8_rfc_9964_the_ml_dsa_65_jws_example_verifies() {
    let example = example("ML-DSA-65");
    let jwk = PublicJwk::from_json(&public_jwk_text(&example)).unwrap();
    assert_eq!(jwk.kid(), example["jwk"]["kid"]);
    let keys = KeySet::new(vec![jwk]).unwrap();

    let verified = verify_compact(example["jws"].as_str().unwrap(), &keys).unwrap();
    assert_eq!(verified.payload(), PAYLOAD.as_bytes());
    assert_eq!(verified.header().kid(), example["jwk"]["kid"]);
    assert_eq!(verified.header().typ(), None);
}

#[test]
fn cry_8_rfc_9964_the_raw_values_agree_with_the_encoded_values() {
    let example = example("ML-DSA-65");
    let jws = example["jws"].as_str().unwrap();
    let parts: Vec<&str> = jws.split('.').collect();
    let signing_input = format!("{}.{}", parts[0], parts[1]);
    assert_eq!(hex(signing_input.as_bytes()), example["raw_to_be_signed"]);
    assert_eq!(
        hex(&base64url::decode(parts[2]).unwrap()),
        example["raw_signature"]
    );
    let public = base64url::decode(example["jwk"]["pub"].as_str().unwrap()).unwrap();
    assert_eq!(hex(&public), example["raw_public_key"]);
}

#[test]
fn cry_8_rfc_9964_the_priv_seed_gives_the_pub_of_the_example() {
    let example = example("ML-DSA-65");
    assert_eq!(example["jwk"]["priv"], base64url::encode(&[0; 32]));
    let key = sig::generate(&ZeroSeed).unwrap().verifying_key();
    assert_eq!(base64url::encode(key.as_bytes()), example["jwk"]["pub"]);
}

#[test]
fn cry_8_rfc_9964_the_thumbprint_input_of_the_example_key() {
    let example = example("ML-DSA-65");
    let jwk = PublicJwk::from_json(&public_jwk_text(&example)).unwrap();
    let expected = format!(
        r#"{{"alg":"ML-DSA-65","kty":"AKP","pub":"{}"}}"#,
        example["jwk"]["pub"].as_str().unwrap()
    );
    assert_eq!(jwk.thumbprint_input(), expected);
}

/// CRY-4: the example of the RFC uses its thumbprint as its `kid`.
#[test]
fn cry_4_rfc_9964_the_kid_of_a_signing_key_is_the_thumbprint_of_its_jwk() {
    let example = example("ML-DSA-65");
    let jwk = PublicJwk::from_json(&public_jwk_text(&example)).unwrap();
    let made = PublicJwk::with_thumbprint(jwk.key().clone());
    assert_eq!(made.kid(), example["jwk"]["kid"].as_str().unwrap());
    assert_eq!(made, jwk);
}

#[test]
fn cry_8_rfc_9964_a_jwk_with_priv_is_not_a_public_key() {
    let example = example("ML-DSA-65");
    assert_eq!(
        PublicJwk::from_json(&example["jwk"].to_string()),
        Err(JoseError::InvalidKey)
    );
}

#[test]
fn cry_8_rfc_9964_a_changed_payload_of_the_example_is_refused() {
    let example = example("ML-DSA-65");
    let keys = KeySet::new(vec![
        PublicJwk::from_json(&public_jwk_text(&example)).unwrap(),
    ])
    .unwrap();
    let jws = example["jws"].as_str().unwrap();
    let parts: Vec<&str> = jws.split('.').collect();
    let changed = format!("{}.{}.{}", parts[0], base64url::encode(b"x"), parts[2]);
    assert_eq!(
        verify_compact(&changed, &keys),
        Err(JoseError::InvalidSignature)
    );
}

#[test]
fn cry_8_rfc_9964_the_ml_dsa_44_and_ml_dsa_87_examples_are_refused() {
    let keys = KeySet::new(Vec::new()).unwrap();
    for alg in ["ML-DSA-44", "ML-DSA-87"] {
        let example = example(alg);
        assert_eq!(
            verify_compact(example["jws"].as_str().unwrap(), &keys),
            Err(JoseError::UnsupportedAlg),
            "{alg}"
        );
        assert_eq!(
            PublicJwk::from_json(&public_jwk_text(&example)),
            Err(JoseError::InvalidKey),
            "{alg}"
        );
    }
}
