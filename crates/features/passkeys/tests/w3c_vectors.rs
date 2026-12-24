//! The test vectors of WebAuthn Level 3, section 16 (PKY-1, PKY-4, PKY-8).
//!
//! The vectors use ES256 and other classical algorithms. pqauth parses the client data, the
//! attestation object and the authenticator data of each vector. The COSE key of each vector
//! gives the error for an algorithm that is not ML-DSA.
#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

use pqauth_crypto::digest::sha256;
use pqauth_passkeys::client_data::{self, Expected};
use pqauth_passkeys::{Ceremony, PasskeyError, attestation_object, authenticator_data, cose_key};
use serde_json::Value;

const RP_ID: &str = "example.org";
const ORIGINS: [&str; 1] = ["https://example.org"];

fn vectors() -> Vec<Value> {
    let file: Value =
        serde_json::from_str(include_str!("vectors/webauthn3_section16.json")).unwrap();
    file["vectors"].as_array().unwrap().clone()
}

fn hex(vector: &Value, field: &str) -> Vec<u8> {
    let text = vector[field].as_str().unwrap();
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

fn section(vector: &Value) -> &str {
    vector["section"].as_str().unwrap()
}

/// The attestation statement format of each section.
fn format(section: &str) -> &'static str {
    match section {
        "16.2" | "16.4" | "16.5" | "16.6" => "none",
        "16.13" => "tpm",
        "16.14" => "android-key",
        "16.15" => "apple",
        "16.16" => "fido-u2f",
        _ => "packed",
    }
}

#[test]
fn pky_1_each_w3c_attestation_object_gives_the_credential_and_a_classical_key() {
    let vectors = vectors();
    assert_eq!(vectors.len(), 15);
    for vector in &vectors {
        let section = section(vector);
        let bytes = hex(vector, "Registration.attestationObject");
        let object = attestation_object::parse(&bytes).unwrap_or_else(|e| panic!("{section}: {e}"));
        assert_eq!(object.format(), format(section), "{section}");

        let (_, credential) = authenticator_data::parse_registration(object.auth_data(), RP_ID)
            .unwrap_or_else(|e| panic!("{section}: {e}"));
        assert_eq!(
            credential.aaguid().as_slice(),
            hex(vector, "Registration.aaguid"),
            "{section}"
        );
        assert_eq!(
            credential.credential_id(),
            hex(vector, "Registration.credential_id"),
            "{section}"
        );
        assert_eq!(
            cose_key::parse(credential.public_key()),
            Err(PasskeyError::UnsupportedAlgorithm),
            "{section}"
        );
    }
}

#[test]
fn pky_1_the_w3c_vector_with_a_credential_id_of_1023_bytes_parses() {
    let vector = vectors()
        .into_iter()
        .find(|v| section(v) == "16.6")
        .unwrap();
    let bytes = hex(&vector, "Registration.attestationObject");
    let object = attestation_object::parse(&bytes).unwrap();
    let (_, credential) =
        authenticator_data::parse_registration(object.auth_data(), RP_ID).unwrap();
    assert_eq!(credential.credential_id().len(), 1023);
}

#[test]
fn pky_4_each_w3c_assertion_gives_the_flags_and_a_zero_counter() {
    for vector in vectors() {
        let section = section(&vector);
        let bytes = hex(&vector, "Authentication.authenticatorData");
        let data = authenticator_data::parse_assertion(&bytes, RP_ID)
            .unwrap_or_else(|e| panic!("{section}: {e}"));
        assert_eq!(data.sign_count(), 0, "{section}");
        assert_eq!(data.user_verified(), bytes[32] & 0x04 != 0, "{section}");
        assert_eq!(
            authenticator_data::parse_assertion(&bytes, "example.com"),
            Err(PasskeyError::WrongRpIdHash),
            "{section}"
        );
        // The authenticator data of an assertion is not the data of a registration.
        assert_eq!(
            authenticator_data::parse_registration(&bytes, RP_ID),
            Err(PasskeyError::MissingAttestedCredential),
            "{section}"
        );
    }
}

/// The client data of each ceremony of each vector, with its challenge.
fn client_data(vector: &Value) -> [(Ceremony, Vec<u8>, Vec<u8>); 2] {
    [
        (
            Ceremony::Registration,
            hex(vector, "Registration.clientDataJSON"),
            hex(vector, "Registration.challenge"),
        ),
        (
            Ceremony::Assertion,
            hex(vector, "Authentication.clientDataJSON"),
            hex(vector, "Authentication.challenge"),
        ),
    ]
}

#[test]
fn pky_4_each_w3c_client_data_passes_with_its_challenge_and_its_origin() {
    for vector in vectors() {
        let section = section(&vector);
        for (ceremony, json, challenge) in client_data(&vector) {
            let expected = Expected {
                ceremony,
                challenge_digest: &sha256(&challenge),
                origins: &ORIGINS,
            };
            let result = client_data::verify(&json, &expected);
            match section {
                // "crossOrigin": true. The vector of 16.5 also has a topOrigin.
                "16.4" | "16.5" => {
                    assert_eq!(result, Err(PasskeyError::CrossOrigin), "{section}");
                }
                _ => {
                    let data = result.unwrap_or_else(|e| panic!("{section} {ceremony:?}: {e}"));
                    assert_eq!(data.digest(), &pqauth_crypto::digest::sha256(&json));
                }
            }
        }
    }
}

#[test]
fn pky_4_a_w3c_client_data_is_refused_for_the_other_ceremony_and_a_different_challenge() {
    for vector in vectors() {
        let section = section(&vector);
        if matches!(section, "16.4" | "16.5") {
            continue;
        }
        let [(_, create, create_challenge), (_, get, get_challenge)] = client_data(&vector);
        let create_digest = sha256(&create_challenge);
        let expected = |ceremony, challenge_digest| Expected {
            ceremony,
            challenge_digest,
            origins: &ORIGINS,
        };
        assert_eq!(
            client_data::verify(&create, &expected(Ceremony::Assertion, &create_digest)),
            Err(PasskeyError::WrongClientDataType),
            "{section}"
        );
        assert_eq!(
            client_data::verify(&get, &expected(Ceremony::Assertion, &create_digest)),
            Err(PasskeyError::WrongChallenge),
            "{section}"
        );
        let other = Expected {
            ceremony: Ceremony::Assertion,
            challenge_digest: &sha256(&get_challenge),
            origins: &["https://example.com"],
        };
        assert_eq!(
            client_data::verify(&get, &other),
            Err(PasskeyError::OriginNotPermitted),
            "{section}"
        );
    }
}

#[test]
fn pky_14_each_w3c_es256_and_ed25519_key_is_a_classical_key() {
    for vector in &vectors() {
        let section = section(vector);
        let bytes = hex(vector, "Registration.attestationObject");
        let object = attestation_object::parse(&bytes).unwrap();
        let (_, credential) =
            authenticator_data::parse_registration(object.auth_data(), RP_ID).unwrap();
        let parsed = cose_key::parse_classical(credential.public_key());
        let expected = match section {
            // ES384, ES512, RS256 and Ed448 (-53): pqauth does not accept them (PKY-2).
            "16.8" | "16.9" | "16.10" | "16.12" => Err(PasskeyError::UnsupportedAlgorithm),
            "16.11" => Ok(-8),
            _ => Ok(-7),
        };
        assert_eq!(parsed.map(|key| key.cose_id()), expected, "{section}");
    }
}
