//! The signature of an assertion (WebAuthn, section 7.2, step 21) (PKY-1, PKY-2).
//!
//! The signed message is `authenticatorData || SHA-256(clientDataJSON)`. An ML-DSA passkey signs
//! it with pure ML-DSA and the empty context string (RFC 9964, section 5).

use pqauth_crypto::sig::{self, SigContext, Signature, VerifyingKey};

use crate::PasskeyError;
use crate::cose_key::{Algorithm, PublicKey};

/// Verifies the signature of an assertion.
///
/// `authenticator_data` is the exact bytes that the client sent. `client_data_digest` is
/// [`crate::client_data::ClientData::digest`].
///
/// # Errors
///
/// [`PasskeyError::NoVerifierForAlgorithm`] for ML-DSA-44 and ML-DSA-87.
/// [`PasskeyError::InvalidSignature`] if the signature is not correct.
pub fn verify(
    key: &PublicKey<'_>,
    authenticator_data: &[u8],
    client_data_digest: &[u8; 32],
    signature: &[u8],
) -> Result<(), PasskeyError> {
    if key.algorithm() != Algorithm::MlDsa65 {
        return Err(PasskeyError::NoVerifierForAlgorithm);
    }
    let public =
        VerifyingKey::from_bytes(key.public_key()).map_err(|_| PasskeyError::InvalidSignature)?;
    let message = [authenticator_data, client_data_digest].concat();
    sig::verify(
        &public,
        SigContext::WebAuthn,
        &message,
        &Signature::from_bytes(signature),
    )
    .map_err(|_| PasskeyError::InvalidSignature)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cose_key;
    use pqauth_crypto::sig::SigningKey;
    use pqauth_testkit::FakeEntropy;

    const AUTHENTICATOR_DATA: [u8; 37] = [0x5a; 37];
    const DIGEST: [u8; 32] = [0xc1; 32];

    /// A test authenticator: an ML-DSA-65 key from a fixed seed.
    fn authenticator(seed: u64) -> SigningKey {
        sig::generate(&FakeEntropy::with_seed(seed)).unwrap()
    }

    /// The COSE key `{1: 7, 3: -49, -1: pub}` of the authenticator.
    fn cose_of(key: &SigningKey) -> Vec<u8> {
        let mut bytes = vec![0xa3, 0x01, 0x07, 0x03, 0x38, 0x30, 0x20, 0x59, 0x07, 0xa0];
        bytes.extend(key.verifying_key().as_bytes());
        bytes
    }

    fn sign(key: &SigningKey, message: &[u8]) -> Vec<u8> {
        sig::sign(
            key,
            SigContext::WebAuthn,
            message,
            &FakeEntropy::with_seed(9),
        )
        .unwrap()
        .as_bytes()
        .to_vec()
    }

    #[test]
    fn pky_2_an_ml_dsa_65_assertion_over_the_data_and_the_client_data_digest_verifies() {
        let key = authenticator(1);
        let cose = cose_of(&key);
        let public = cose_key::parse(&cose).unwrap();
        let signature = sign(&key, &[AUTHENTICATOR_DATA.as_slice(), &DIGEST].concat());
        assert_eq!(signature.len(), 3309);
        assert_eq!(
            verify(&public, &AUTHENTICATOR_DATA, &DIGEST, &signature),
            Ok(())
        );
    }

    #[test]
    fn pky_2_a_changed_message_key_or_signature_is_refused() {
        let key = authenticator(1);
        let cose = cose_of(&key);
        let public = cose_key::parse(&cose).unwrap();
        let message = [AUTHENTICATOR_DATA.as_slice(), &DIGEST].concat();
        let signature = sign(&key, &message);

        let mut data = AUTHENTICATOR_DATA;
        data[32] ^= 0x04;
        assert_eq!(
            verify(&public, &data, &DIGEST, &signature),
            Err(PasskeyError::InvalidSignature)
        );
        let mut digest = DIGEST;
        digest[31] ^= 1;
        assert_eq!(
            verify(&public, &AUTHENTICATOR_DATA, &digest, &signature),
            Err(PasskeyError::InvalidSignature)
        );
        // A signature over the client data digest only.
        let only_digest = sign(&key, &DIGEST);
        assert_eq!(
            verify(&public, &AUTHENTICATOR_DATA, &DIGEST, &only_digest),
            Err(PasskeyError::InvalidSignature)
        );
        // A different key.
        let other = cose_of(&authenticator(2));
        let other = cose_key::parse(&other).unwrap();
        assert_eq!(
            verify(&other, &AUTHENTICATOR_DATA, &DIGEST, &signature),
            Err(PasskeyError::InvalidSignature)
        );
        // A changed or truncated signature.
        let mut changed = signature.clone();
        changed[100] ^= 1;
        for bad in [changed, signature[..3308].to_vec(), Vec::new()] {
            assert_eq!(
                verify(&public, &AUTHENTICATOR_DATA, &DIGEST, &bad),
                Err(PasskeyError::InvalidSignature)
            );
        }
    }

    #[test]
    fn pky_2_ml_dsa_44_and_ml_dsa_87_have_no_verifier_yet() {
        for (alg, len) in [(0x2f, 1312), (0x31, 2592)] {
            let mut bytes = vec![0xa3, 0x01, 0x07, 0x03, 0x38, alg, 0x20, 0x59];
            bytes.extend(u16::try_from(len).unwrap().to_be_bytes());
            bytes.extend(vec![0x42; len]);
            let public = cose_key::parse(&bytes).unwrap();
            assert_eq!(
                verify(&public, &AUTHENTICATOR_DATA, &DIGEST, &[0; 2420]),
                Err(PasskeyError::NoVerifierForAlgorithm)
            );
        }
    }
}
