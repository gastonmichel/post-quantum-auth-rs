//! The opt-in native backend: `aws-lc-rs` (CRY-1).
//!
//! `aws-lc-rs` supplies SHA-256, HMAC-SHA-256, HKDF-SHA-256, the ML-DSA-65
//! public key of a seed, and the verification of a signature with an empty
//! context string.
//!
//! The ML-DSA API of `aws-lc-rs` 1.19 does not accept a context string or the
//! random value `rnd` of FIPS 204. It always signs with its own random bytes.
//! Thus this backend gives these operations to `RustCrypto`:
//!
//! - Each signature. The 32 bytes of `rnd` come from the entropy port
//!   (CRY-4), and `aws-lc-rs` cannot use them.
//! - The verification of a signature with a context string that is not empty.

use aws_lc_rs::signature::{
    KeyPair, ML_DSA_65, ML_DSA_65_SIGNING, PqdsaKeyPair, UnparsedPublicKey,
};
use aws_lc_rs::{digest, hkdf, hmac};

use super::Backend;
use super::rustcrypto::RustCrypto;
use crate::Invalid;

/// The `aws-lc-rs` backend. It compiles only for native targets.
pub(crate) struct AwsLc;

/// The output length of an HKDF expansion.
struct OkmLen(usize);

impl hkdf::KeyType for OkmLen {
    fn len(&self) -> usize {
        self.0
    }
}

impl Backend for AwsLc {
    fn sha256(msg: &[u8]) -> [u8; 32] {
        let mut out = [0; 32];
        out.copy_from_slice(digest::digest(&digest::SHA256, msg).as_ref());
        out
    }

    fn hmac_sha256(key: &[u8], msg: &[u8]) -> Result<[u8; 32], Invalid> {
        let key = hmac::Key::new(hmac::HMAC_SHA256, key);
        let mut out = [0; 32];
        out.copy_from_slice(hmac::sign(&key, msg).as_ref());
        Ok(out)
    }

    fn hkdf_sha256(salt: &[u8], ikm: &[u8], info: &[u8], okm: &mut [u8]) -> Result<(), Invalid> {
        let info = [info];
        hkdf::Salt::new(hkdf::HKDF_SHA256, salt)
            .extract(ikm)
            .expand(&info, OkmLen(okm.len()))
            .and_then(|expanded| expanded.fill(okm))
            .map_err(|_| Invalid)
    }

    fn ml_dsa_65_public_key(seed: &[u8; 32]) -> Box<[u8]> {
        public_key_or_rust_crypto(PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, seed), seed)
    }

    fn ml_dsa_65_sign(
        seed: &[u8; 32],
        ctx: &[u8],
        msg: &[u8],
        rnd: &[u8; 32],
    ) -> Result<Box<[u8]>, Invalid> {
        RustCrypto::ml_dsa_65_sign(seed, ctx, msg, rnd)
    }

    fn ml_dsa_65_verify(
        public_key: &[u8],
        ctx: &[u8],
        msg: &[u8],
        signature: &[u8],
    ) -> Result<(), Invalid> {
        if !ctx.is_empty() {
            return RustCrypto::ml_dsa_65_verify(public_key, ctx, msg, signature);
        }
        UnparsedPublicKey::new(&ML_DSA_65, public_key)
            .verify(msg, signature)
            .map_err(|_| Invalid)
    }
}

/// Gives the public key of the key pair that `aws-lc-rs` made from `seed`.
///
/// A seed of 32 bytes is always valid for ML-DSA-65. If AWS-LC fails
/// nevertheless, the function gives the public key of `RustCrypto` for the
/// same seed. The two backends give the same public key for a seed (QA-1).
/// Thus the function never gives an unusable key.
fn public_key_or_rust_crypto<E>(key: Result<PqdsaKeyPair, E>, seed: &[u8; 32]) -> Box<[u8]> {
    key.map_or_else(
        |_| RustCrypto::ml_dsa_65_public_key(seed),
        |key| Box::from(key.public_key().as_ref()),
    )
}

#[cfg(test)]
mod tests {
    use aws_lc_rs::signature::{ML_DSA_65_SIGNING, PqdsaKeyPair};

    use super::{AwsLc, public_key_or_rust_crypto};
    use crate::Invalid;
    use crate::backend::Backend;
    use crate::backend::conformance;
    use crate::backend::rustcrypto::RustCrypto;

    /// Fixed seeds. The tests do not read entropy. Only the signature of
    /// `aws-lc-rs` uses random bytes, and `aws-lc-rs` reads them itself.
    const SEEDS: [[u8; 32]; 3] = [[0; 32], [0x5a; 32], [0xff; 32]];

    /// The message of the tests across the backends.
    const MSG: &[u8] = b"the test across the two backends (QA-1)";

    #[test]
    fn qa_1_the_same_seed_gives_the_same_public_key_on_the_two_backends() {
        for seed in &SEEDS {
            let aws_lc = AwsLc::ml_dsa_65_public_key(seed);
            assert_eq!(aws_lc.len(), 1952);
            assert_eq!(aws_lc, RustCrypto::ml_dsa_65_public_key(seed));
        }
    }

    #[test]
    fn cry_1_an_error_of_aws_lc_key_generation_gives_the_rust_crypto_public_key() {
        for seed in &SEEDS {
            let public_key = public_key_or_rust_crypto(Err::<PqdsaKeyPair, _>(()), seed);
            assert_eq!(public_key.len(), 1952);
            assert_eq!(public_key, RustCrypto::ml_dsa_65_public_key(seed));
        }
    }

    #[test]
    fn qa_1_aws_lc_verifies_the_signatures_of_rust_crypto() {
        for seed in &SEEDS {
            let public_key = RustCrypto::ml_dsa_65_public_key(seed);
            let signature = RustCrypto::ml_dsa_65_sign(seed, b"", MSG, &[7; 32]).unwrap();
            assert_eq!(
                AwsLc::ml_dsa_65_verify(&public_key, b"", MSG, &signature),
                Ok(())
            );
            assert_eq!(
                AwsLc::ml_dsa_65_verify(&public_key, b"", b"a different message", &signature),
                Err(Invalid)
            );
        }
    }

    /// `aws-lc-rs` signs only with its own random bytes. Thus the signatures
    /// of this test change at each run, but each one must verify. The test
    /// calls `aws-lc-rs` directly, because `AwsLc` gives each signature to
    /// `RustCrypto`.
    #[test]
    fn qa_1_rust_crypto_verifies_the_signatures_of_aws_lc() {
        for seed in &SEEDS {
            let key = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, seed).unwrap();
            let mut signature = vec![0; ML_DSA_65_SIGNING.signature_len()];
            key.sign(MSG, &mut signature).unwrap();
            let public_key = AwsLc::ml_dsa_65_public_key(seed);
            assert_eq!(
                RustCrypto::ml_dsa_65_verify(&public_key, b"", MSG, &signature),
                Ok(())
            );
            assert_eq!(
                RustCrypto::ml_dsa_65_verify(&public_key, b"", b"a different message", &signature),
                Err(Invalid)
            );
        }
    }

    #[test]
    fn cry_2_sha_256_acvp_aft() {
        conformance::sha256_acvp_aft::<AwsLc>();
    }

    #[test]
    fn cry_2_hmac_sha_256_rfc_4231() {
        conformance::hmac_sha256_rfc_4231::<AwsLc>();
    }

    #[test]
    fn cry_2_hmac_sha_256_wycheproof() {
        conformance::hmac_sha256_wycheproof::<AwsLc>();
    }

    #[test]
    fn cry_2_hkdf_sha_256_rfc_5869() {
        conformance::hkdf_sha256_rfc_5869::<AwsLc>();
    }

    #[test]
    fn cry_2_hkdf_sha_256_wycheproof() {
        conformance::hkdf_sha256_wycheproof::<AwsLc>();
    }

    #[test]
    fn cry_2_ml_dsa_65_acvp_key_gen() {
        conformance::ml_dsa_65_acvp_key_gen::<AwsLc>();
    }

    #[test]
    fn cry_2_ml_dsa_65_acvp_sig_ver() {
        conformance::ml_dsa_65_acvp_sig_ver::<AwsLc>();
    }

    #[test]
    fn cry_2_ml_dsa_65_acvp_sig_gen_results_verify() {
        conformance::ml_dsa_65_acvp_sig_gen_results_verify::<AwsLc>();
    }

    #[test]
    fn cry_2_ml_dsa_65_wycheproof_sign_seed() {
        conformance::ml_dsa_65_wycheproof_sign_seed::<AwsLc>();
    }

    #[test]
    fn cry_2_ml_dsa_65_wycheproof_verify() {
        conformance::ml_dsa_65_wycheproof_verify::<AwsLc>();
    }
}
