//! The private backend trait (CRY-1).
//!
//! A backend supplies the primitives that CRY-1 lets a second backend replace:
//! ML-DSA, SHA-2, HMAC and HKDF. XChaCha20-Poly1305 and the constant-time
//! comparison always come from `RustCrypto`, thus they are not in this trait.
//!
//! The trait is private. If we replace the backend, no other crate changes.
//! A new backend adds one file in this folder, and one file of vector tests
//! that calls the generic functions of `conformance`.

#[cfg(all(feature = "backend-aws-lc", not(target_arch = "wasm32")))]
mod aws_lc;
#[cfg(test)]
pub(crate) mod conformance;
mod rustcrypto;

#[cfg(all(feature = "backend-aws-lc", target_arch = "wasm32"))]
compile_error!(
    "the cargo feature `backend-aws-lc` of pqauth-crypto is only for native targets (CRY-1). \
     Disable it for wasm32: the default backend RustCrypto compiles for wasm32."
);

use crate::Invalid;

/// The backend that the crate uses: `RustCrypto` by default.
#[cfg(not(all(feature = "backend-aws-lc", not(target_arch = "wasm32"))))]
pub(crate) type Active = rustcrypto::RustCrypto;

/// The backend that the crate uses: `aws-lc-rs`, because the cargo feature
/// `backend-aws-lc` is on (CRY-1).
#[cfg(all(feature = "backend-aws-lc", not(target_arch = "wasm32")))]
pub(crate) type Active = aws_lc::AwsLc;

/// The primitives of a backend.
pub(crate) trait Backend {
    /// Calculates the SHA-256 digest of `msg`.
    #[allow(dead_code, reason = "the token and key ring modules will call it")]
    fn sha256(msg: &[u8]) -> [u8; 32];

    /// Calculates the HMAC-SHA-256 tag of `msg` under `key`.
    ///
    /// HMAC accepts a key of each length. The error is only for a backend
    /// that refuses a key.
    #[allow(dead_code, reason = "the mac and key ring modules will call it")]
    fn hmac_sha256(key: &[u8], msg: &[u8]) -> Result<[u8; 32], Invalid>;

    /// Derives `okm.len()` bytes with HKDF-SHA-256 (RFC 5869).
    ///
    /// # Errors
    ///
    /// Returns `Invalid` if `okm` is longer than 255 × 32 bytes.
    #[allow(dead_code, reason = "the key ring module will call it")]
    fn hkdf_sha256(salt: &[u8], ikm: &[u8], info: &[u8], okm: &mut [u8]) -> Result<(), Invalid>;

    /// Derives the encoded ML-DSA-65 public key of a 32-byte FIPS 204 seed
    /// (ML-DSA.KeyGen_internal).
    fn ml_dsa_65_public_key(seed: &[u8; 32]) -> Box<[u8]>;

    /// Signs `msg` with pure ML-DSA-65 (FIPS 204, algorithm 2, not
    /// HashML-DSA) and the context string `ctx`.
    ///
    /// The signature is hedged: `rnd` is the 32-byte random value of FIPS 204.
    /// If all bytes of `rnd` are zero, the result is the deterministic variant.
    ///
    /// # Errors
    ///
    /// Returns `Invalid` if `ctx` is longer than 255 bytes, or if the
    /// rejection sampling does not find a signature in its bound.
    fn ml_dsa_65_sign(
        seed: &[u8; 32],
        ctx: &[u8],
        msg: &[u8],
        rnd: &[u8; 32],
    ) -> Result<Box<[u8]>, Invalid>;

    /// Verifies a pure ML-DSA-65 signature (FIPS 204, algorithm 3).
    ///
    /// # Errors
    ///
    /// Returns `Invalid` if the public key or the signature has an incorrect
    /// length or encoding, if `ctx` is longer than 255 bytes, or if the
    /// signature is not correct.
    fn ml_dsa_65_verify(
        public_key: &[u8],
        ctx: &[u8],
        msg: &[u8],
        signature: &[u8],
    ) -> Result<(), Invalid>;
}
