//! Fixed assertions of ML-DSA-44 and ML-DSA-87 passkeys (PKY-1, PKY-2).
//!
//! pqauth never signs with ML-DSA-44 or ML-DSA-87 (CRY-2). Thus a test authenticator of the
//! workspace cannot make these assertions. `vectors/README.md` tells how we made them.
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use pqauth_crypto::digest::sha256;
use pqauth_passkeys::client_data::{self, Expected};
use pqauth_passkeys::cose_key::{Algorithm, PublicKey};
use pqauth_passkeys::{Ceremony, PasskeyError, assertion, authenticator_data, cose_key};
use serde_json::Value;

const RP_ID: &str = "example.org";
const ORIGIN: &str = "https://example.org";
const CHALLENGE: [u8; 32] = [0x02; 32];

fn vectors() -> Vec<Value> {
    let file: Value =
        serde_json::from_str(include_str!("vectors/ml_dsa_44_87_assertions.json")).unwrap();
    let assertions = file["assertions"].as_array().unwrap().clone();
    // One assertion of ML-DSA-44 and one of ML-DSA-87. A `zip` stops at the shorter list, thus a
    // file with fewer assertions must not pass.
    assert_eq!(assertions.len(), 2);
    assertions
}

fn hex(vector: &Value, field: &str) -> Vec<u8> {
    let text = vector[field].as_str().unwrap();
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

/// The COSE key `{1: 7, 3: alg, -1: pub}` of a vector.
fn cose_key_of(vector: &Value) -> Vec<u8> {
    let alg = -1 - vector["coseAlgorithm"].as_i64().unwrap();
    let public_key = hex(vector, "publicKey");
    let mut key = vec![
        0xa3,
        0x01,
        0x07,
        0x03,
        0x38,
        u8::try_from(alg).unwrap(),
        0x20,
        0x59,
    ];
    key.extend(u16::try_from(public_key.len()).unwrap().to_be_bytes());
    key.extend(public_key);
    key
}

fn client_data(vector: &Value) -> Vec<u8> {
    vector["clientDataJSON"]
        .as_str()
        .unwrap()
        .as_bytes()
        .to_vec()
}

#[test]
fn pky_2_an_ml_dsa_44_or_ml_dsa_87_assertion_verifies() {
    let vectors = vectors();
    for (vector, algorithm) in vectors.iter().zip([Algorithm::MlDsa44, Algorithm::MlDsa87]) {
        let cose = cose_key_of(vector);
        let key = cose_key::parse(&cose).unwrap();
        assert_eq!(key.algorithm(), algorithm);
        let json = client_data(vector);
        let expected = Expected {
            ceremony: Ceremony::Assertion,
            challenge_digest: &sha256(&CHALLENGE),
            origins: &[ORIGIN],
        };
        let client = client_data::verify(&json, &expected).unwrap();
        let auth_data = hex(vector, "authenticatorData");
        let flags = authenticator_data::parse_assertion(&auth_data, RP_ID).unwrap();
        assert_eq!(flags.sign_count(), 2);
        assert_eq!(
            assertion::verify(&key, &auth_data, client.digest(), &hex(vector, "signature")),
            Ok(()),
            "{algorithm:?}"
        );
    }
}

#[test]
fn pky_2_a_changed_ml_dsa_44_or_ml_dsa_87_assertion_is_refused() {
    let vectors = vectors();
    let keys: Vec<Vec<u8>> = vectors.iter().map(cose_key_of).collect();
    let keys: Vec<PublicKey<'_>> = keys.iter().map(|k| cose_key::parse(k).unwrap()).collect();
    for (index, vector) in vectors.iter().enumerate() {
        let key = &keys[index];
        let auth_data = hex(vector, "authenticatorData");
        let digest = sha256(&client_data(vector));
        let signature = hex(vector, "signature");

        let mut data = auth_data.clone();
        data[32] ^= 0x04;
        let mut changed_digest = digest;
        changed_digest[0] ^= 1;
        let mut changed = signature.clone();
        changed[100] ^= 1;
        let refused = [
            assertion::verify(key, &data, &digest, &signature),
            assertion::verify(key, &auth_data, &changed_digest, &signature),
            assertion::verify(key, &auth_data, &digest, &changed),
            assertion::verify(key, &auth_data, &digest, &signature[1..]),
            assertion::verify(
                key,
                &auth_data,
                &digest,
                &[signature.clone(), vec![0]].concat(),
            ),
            assertion::verify(key, &auth_data, &digest, &[]),
            // The key of the other parameter set.
            assertion::verify(&keys[1 - index], &auth_data, &digest, &signature),
        ];
        for (case, result) in refused.into_iter().enumerate() {
            assert_eq!(
                result,
                Err(PasskeyError::InvalidSignature),
                "{} case {case}",
                vector["algorithm"]
            );
        }
    }
}
