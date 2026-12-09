//! The default backend: the RustCrypto crates (CRY-1).

use hkdf::Hkdf;
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};

use super::Backend;
use crate::Invalid;

/// The RustCrypto backend. It compiles for native targets and for wasm32.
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
}

#[cfg(test)]
mod tests {
    use super::RustCrypto;
    use crate::backend::conformance;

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
}
