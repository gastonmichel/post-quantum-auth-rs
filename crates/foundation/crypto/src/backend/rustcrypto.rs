//! The backend: the `RustCrypto` crates (CRY-1).

use hkdf::Hkdf;
use hmac::{Hmac, KeyInit, Mac};
use ml_dsa::signature::rand_core::{TryCryptoRng, TryRng};
use ml_dsa::{
    EncodedVerifyingKey, ExpandedSigningKey, Keypair, MlDsa44, MlDsa65, MlDsa87, MlDsaParams, Seed,
    Signature, SigningKey, VerifyingKey,
};
use sha2::{Digest, Sha256};

use super::Backend;
use crate::Invalid;

/// The `RustCrypto` backend. It compiles for native targets and for wasm32.
pub(crate) struct RustCrypto;

impl Backend for RustCrypto {
    fn sha256(msg: &[u8]) -> [u8; 32] {
        Sha256::digest(msg).into()
    }

    fn hmac_sha256(key: &[u8], msg: &[u8]) -> Result<[u8; 32], Invalid> {
        let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(key).map_err(|_| Invalid)?;
        mac.update(msg);
        Ok(mac.finalize().into_bytes().into())
    }

    fn hkdf_sha256(salt: &[u8], ikm: &[u8], info: &[u8], okm: &mut [u8]) -> Result<(), Invalid> {
        Hkdf::<Sha256>::new(Some(salt), ikm)
            .expand(info, okm)
            .map_err(|_| Invalid)
    }

    fn ml_dsa_65_public_key(seed: &[u8; 32]) -> Box<[u8]> {
        let key = SigningKey::<MlDsa65>::from_seed(&Seed::from(*seed));
        Box::from(key.verifying_key().encode().as_slice())
    }

    fn ml_dsa_65_sign(
        seed: &[u8; 32],
        ctx: &[u8],
        msg: &[u8],
        rnd: &[u8; 32],
    ) -> Result<Box<[u8]>, Invalid> {
        let key = SigningKey::<MlDsa65>::from_seed(&Seed::from(*seed));
        sign_expanded(key.expanded_key(), ctx, msg, rnd)
    }

    fn ml_dsa_65_verify(
        public_key: &[u8],
        ctx: &[u8],
        msg: &[u8],
        signature: &[u8],
    ) -> Result<(), Invalid> {
        let encoded = EncodedVerifyingKey::<MlDsa65>::try_from(public_key).map_err(|_| Invalid)?;
        let signature = Signature::<MlDsa65>::try_from(signature).map_err(|_| Invalid)?;
        if VerifyingKey::<MlDsa65>::decode(&encoded).verify_with_context(msg, ctx, &signature) {
            Ok(())
        } else {
            Err(Invalid)
        }
    }

    fn ml_dsa_44_verify(
        public_key: &[u8],
        ctx: &[u8],
        msg: &[u8],
        signature: &[u8],
    ) -> Result<(), Invalid> {
        verify::<MlDsa44>(public_key, ctx, msg, signature)
    }

    fn ml_dsa_87_verify(
        public_key: &[u8],
        ctx: &[u8],
        msg: &[u8],
        signature: &[u8],
    ) -> Result<(), Invalid> {
        verify::<MlDsa87>(public_key, ctx, msg, signature)
    }

    fn ml_dsa_65_external_mu(
        public_key: &[u8],
        ctx: &[u8],
        msg: &[u8],
    ) -> Result<[u8; 64], Invalid> {
        let encoded = EncodedVerifyingKey::<MlDsa65>::try_from(public_key).map_err(|_| Invalid)?;
        VerifyingKey::<MlDsa65>::decode(&encoded)
            .compute_mu(
                |state| {
                    hmac::digest::Update::update(state, msg);
                    Ok(())
                },
                ctx,
            )
            .map(Into::into)
            .map_err(|_| Invalid)
    }
}

/// Verifies a pure ML-DSA signature of the parameter set `P` (FIPS 204, algorithm 3).
fn verify<P: MlDsaParams>(
    public_key: &[u8],
    ctx: &[u8],
    msg: &[u8],
    signature: &[u8],
) -> Result<(), Invalid> {
    let encoded = EncodedVerifyingKey::<P>::try_from(public_key).map_err(|_| Invalid)?;
    let signature = Signature::<P>::try_from(signature).map_err(|_| Invalid)?;
    if VerifyingKey::<P>::decode(&encoded).verify_with_context(msg, ctx, &signature) {
        Ok(())
    } else {
        Err(Invalid)
    }
}

/// Signs with ML-DSA.Sign of FIPS 204 (algorithm 2): pure ML-DSA, with the
/// context string, and hedged with `rnd`.
fn sign_expanded(
    key: &ExpandedSigningKey<MlDsa65>,
    ctx: &[u8],
    msg: &[u8],
    rnd: &[u8; 32],
) -> Result<Box<[u8]>, Invalid> {
    let mut rng = OneShotRng(Some(rnd));
    let signature = key
        .sign_randomized(msg, ctx, &mut rng)
        .map_err(|_| Invalid)?;
    Ok(Box::from(signature.encode().as_slice()))
}

/// Gives the 32 bytes of `rnd` to `ml-dsa` one time.
///
/// `ml-dsa` asks for exactly 32 random bytes for each signature. A second
/// request, or a request of a different length, is an error. Thus the
/// signature uses only the bytes that the caller got from the entropy port.
struct OneShotRng<'a>(Option<&'a [u8; 32]>);

/// `OneShotRng` cannot give more bytes.
#[derive(Debug)]
struct RngExhausted;

impl core::fmt::Display for RngExhausted {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("the random bytes of the signature were used")
    }
}

impl core::error::Error for RngExhausted {}

impl TryRng for OneShotRng<'_> {
    type Error = RngExhausted;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        Err(RngExhausted)
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        Err(RngExhausted)
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        match self.0.take() {
            Some(rnd) if dst.len() == rnd.len() => {
                dst.copy_from_slice(rnd);
                Ok(())
            }
            _ => Err(RngExhausted),
        }
    }
}

impl TryCryptoRng for OneShotRng<'_> {}

#[cfg(test)]
mod tests {
    use ml_dsa::signature::rand_core::TryRng;
    use ml_dsa::{ExpandedSigningKey, ExpandedSigningKeyBytes, MlDsa65, Seed, SigningKey};

    use super::{OneShotRng, RustCrypto, sign_expanded};
    use crate::backend::conformance;
    use crate::test_vectors::{bytes, id, parse, tests};

    #[test]
    fn cry_2_sha_256_acvp_aft() {
        conformance::sha256_acvp_aft::<RustCrypto>();
    }

    #[test]
    fn cry_2_hmac_sha_256_rfc_4231() {
        conformance::hmac_sha256_rfc_4231::<RustCrypto>();
    }

    #[test]
    fn cry_2_hmac_sha_256_wycheproof() {
        conformance::hmac_sha256_wycheproof::<RustCrypto>();
    }

    #[test]
    fn cry_2_hkdf_sha_256_rfc_5869() {
        conformance::hkdf_sha256_rfc_5869::<RustCrypto>();
    }

    #[test]
    fn cry_2_hkdf_sha_256_wycheproof() {
        conformance::hkdf_sha256_wycheproof::<RustCrypto>();
    }

    #[test]
    fn cry_2_ml_dsa_65_acvp_key_gen() {
        conformance::ml_dsa_65_acvp_key_gen::<RustCrypto>();
    }

    #[test]
    fn cry_2_ml_dsa_65_acvp_sig_ver() {
        conformance::ml_dsa_65_acvp_sig_ver::<RustCrypto>();
    }

    #[test]
    fn cry_2_ml_dsa_65_acvp_sig_gen_results_verify() {
        conformance::ml_dsa_65_acvp_sig_gen_results_verify::<RustCrypto>();
    }

    #[test]
    fn cry_2_ml_dsa_65_wycheproof_sign_seed() {
        conformance::ml_dsa_65_wycheproof_sign_seed::<RustCrypto>();
    }

    #[test]
    fn cry_2_ml_dsa_65_wycheproof_verify() {
        conformance::ml_dsa_65_wycheproof_verify::<RustCrypto>();
    }

    #[test]
    fn pky_2_ml_dsa_44_and_87_acvp_sig_ver() {
        conformance::ml_dsa_44_and_87_acvp_sig_ver::<RustCrypto>();
    }

    #[test]
    fn pky_2_ml_dsa_44_and_87_wycheproof_verify() {
        conformance::ml_dsa_44_and_87_wycheproof_verify::<RustCrypto>();
    }

    /// NIST ACVP, ML-DSA sigGen (FIPS 204), ML-DSA-65, the external interface
    /// with pure ML-DSA. The vectors give the expanded private key. Thus the
    /// test calls `sign_expanded`, which `ml_dsa_65_sign` also calls.
    ///
    /// A deterministic group has no `rnd`: FIPS 204 then uses 32 zero bytes.
    #[test]
    #[allow(deprecated, reason = "ACVP gives the expanded key, not the seed")]
    fn cry_2_ml_dsa_65_acvp_sig_gen() {
        let file = parse(include_str!(
            "../../tests/vectors/acvp/ML-DSA-sigGen-FIPS204.json"
        ));
        let (mut deterministic, mut hedged) = (0, 0);
        for (group, test) in tests(&file) {
            let encoded =
                ExpandedSigningKeyBytes::<MlDsa65>::try_from(bytes(test, "sk").as_slice()).unwrap();
            let key = ExpandedSigningKey::<MlDsa65>::from_expanded(&encoded);
            let rnd: [u8; 32] = if group["deterministic"].as_bool().unwrap() {
                deterministic += 1;
                [0; 32]
            } else {
                hedged += 1;
                bytes(test, "rnd").try_into().unwrap()
            };
            let signature =
                sign_expanded(&key, &bytes(test, "context"), &bytes(test, "message"), &rnd)
                    .unwrap();
            assert_eq!(
                signature.to_vec(),
                bytes(test, "signature"),
                "tcId {}",
                id(test)
            );
        }
        assert_eq!((deterministic, hedged), (15, 15));
    }

    /// NIST ACVP, ML-DSA keyGen (FIPS 204), ML-DSA-65: the seed also gives
    /// the expanded private key of the vector.
    #[test]
    #[allow(deprecated, reason = "ACVP gives the expanded key, not the seed")]
    fn cry_2_ml_dsa_65_acvp_key_gen_expanded_key() {
        let file = parse(include_str!(
            "../../tests/vectors/acvp/ML-DSA-keyGen-FIPS204.json"
        ));
        let mut count = 0;
        for (_, test) in tests(&file) {
            let seed = Seed::try_from(bytes(test, "seed").as_slice()).unwrap();
            let key = SigningKey::<MlDsa65>::from_seed(&seed);
            assert_eq!(
                key.expanded_key().to_expanded().to_vec(),
                bytes(test, "sk"),
                "tcId {}",
                id(test)
            );
            count += 1;
        }
        assert_eq!(count, 25);
    }

    /// The signature uses exactly the 32 bytes of `rnd`, and only one time.
    #[test]
    fn cry_4_the_rng_of_a_signature_gives_rnd_one_time() {
        let rnd = [7; 32];
        let mut rng = OneShotRng(Some(&rnd));
        let mut first = [0; 32];
        rng.try_fill_bytes(&mut first).unwrap();
        assert_eq!(first, rnd);
        assert!(rng.try_fill_bytes(&mut first).is_err());
        assert!(OneShotRng(Some(&rnd)).try_fill_bytes(&mut [0; 31]).is_err());
        assert!(OneShotRng(Some(&rnd)).try_next_u64().is_err());
    }
}
