//! A test authenticator that creates an ML-DSA-65 credential and signs an assertion (PKY-1,
//! PKY-2, PKY-4).
//!
//! No WebAuthn test vector uses ML-DSA. Thus this test makes the items of the two ceremonies
//! with the signing code of the workspace and fixed seeds. Then it gives them to the parsers.
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use pqauth_codec::base64url;
use pqauth_crypto::digest::sha256;
use pqauth_crypto::sig::{self, SigContext, SigningKey};
use pqauth_passkeys::client_data::{self, Expected};
use pqauth_passkeys::cose_key::Algorithm;
use pqauth_passkeys::{
    Ceremony, PasskeyError, assertion, attestation_object, authenticator_data, cose_key,
};
use pqauth_testkit::FakeEntropy;

const RP_ID: &str = "example.org";
const ORIGIN: &str = "https://example.org";
const AAGUID: [u8; 16] = [0x1a; 16];
const CREDENTIAL_ID: [u8; 16] = [0xc7; 16];
const UP_UV_BE_BS: u8 = 0x1d;
const AT: u8 = 0x40;

struct Authenticator {
    key: SigningKey,
    count: u32,
}

impl Authenticator {
    fn new() -> Self {
        Self {
            key: sig::generate(&FakeEntropy::with_seed(0x5eed)).unwrap(),
            count: 0,
        }
    }

    /// The COSE key `{1: 7, 3: -49, -1: pub}`.
    fn cose_key(&self) -> Vec<u8> {
        let mut key = vec![0xa3, 0x01, 0x07, 0x03, 0x38, 0x30, 0x20, 0x59, 0x07, 0xa0];
        key.extend(self.key.verifying_key().as_bytes());
        key
    }

    fn head(&mut self, flags: u8) -> Vec<u8> {
        self.count += 1;
        let mut data = sha256(RP_ID.as_bytes()).to_vec();
        data.push(flags);
        data.extend(self.count.to_be_bytes());
        data
    }

    /// The attestation object `{"fmt": "none", "attStmt": {}, "authData": ...}`.
    fn create(&mut self) -> Vec<u8> {
        let mut auth_data = self.head(UP_UV_BE_BS | AT);
        auth_data.extend(AAGUID);
        auth_data.extend(u16::try_from(CREDENTIAL_ID.len()).unwrap().to_be_bytes());
        auth_data.extend(CREDENTIAL_ID);
        auth_data.extend(self.cose_key());
        let mut object = vec![0xa3, 0x63];
        object.extend(b"fmt");
        object.push(0x64);
        object.extend(b"none");
        object.push(0x67);
        object.extend(b"attStmt");
        object.push(0xa0);
        object.push(0x68);
        object.extend(b"authData");
        object.push(0x59);
        object.extend(u16::try_from(auth_data.len()).unwrap().to_be_bytes());
        object.extend(auth_data);
        object
    }

    /// The authenticator data and the signature of an assertion.
    fn get(&mut self, client_data: &[u8]) -> (Vec<u8>, Vec<u8>) {
        let auth_data = self.head(UP_UV_BE_BS);
        let message = [auth_data.as_slice(), &sha256(client_data)].concat();
        let signature = sig::sign(
            &self.key,
            SigContext::WebAuthn,
            &message,
            &FakeEntropy::with_seed(u64::from(self.count)),
        )
        .unwrap();
        (auth_data, signature.as_bytes().to_vec())
    }
}

fn client_data_json(kind: &str, challenge: &[u8]) -> Vec<u8> {
    format!(
        r#"{{"type":"{kind}","challenge":"{}","origin":"{ORIGIN}","crossOrigin":false}}"#,
        base64url::encode(challenge)
    )
    .into_bytes()
}

#[test]
fn pky_2_a_test_authenticator_registers_an_ml_dsa_65_credential_and_signs_an_assertion() {
    let mut authenticator = Authenticator::new();

    // Registration.
    let challenge = [0x01; 32];
    let json = client_data_json("webauthn.create", &challenge);
    let expected = Expected {
        ceremony: Ceremony::Registration,
        challenge_digest: &sha256(&challenge),
        origins: &[ORIGIN],
    };
    client_data::verify(&json, &expected).unwrap();
    let object = authenticator.create();
    let object = attestation_object::parse(&object).unwrap();
    assert_eq!(object.format(), "none");
    let (flags, credential) =
        authenticator_data::parse_registration(object.auth_data(), RP_ID).unwrap();
    assert!(flags.user_verified() && flags.backup_eligible() && flags.backed_up());
    assert_eq!(flags.sign_count(), 1);
    assert_eq!(credential.aaguid(), &AAGUID);
    assert_eq!(credential.credential_id(), &CREDENTIAL_ID);
    let stored_key = credential.public_key().to_vec();
    let key = cose_key::parse(&stored_key).unwrap();
    assert_eq!(key.algorithm(), Algorithm::MlDsa65);
    assert_eq!(
        key.public_key(),
        authenticator.key.verifying_key().as_bytes()
    );

    // Authentication with the stored key.
    let challenge = [0x02; 32];
    let json = client_data_json("webauthn.get", &challenge);
    let expected = Expected {
        ceremony: Ceremony::Assertion,
        challenge_digest: &sha256(&challenge),
        origins: &[ORIGIN],
    };
    let client = client_data::verify(&json, &expected).unwrap();
    let (auth_data, signature) = authenticator.get(&json);
    let flags = authenticator_data::parse_assertion(&auth_data, RP_ID).unwrap();
    assert_eq!(flags.sign_count(), 2);
    assert_eq!(
        assertion::verify(&key, &auth_data, client.digest(), &signature),
        Ok(())
    );

    // The signature does not verify for different client data.
    let other = client_data_json("webauthn.get", &[0x03; 32]);
    assert_eq!(
        assertion::verify(&key, &auth_data, &sha256(&other), &signature),
        Err(PasskeyError::InvalidSignature)
    );
}
