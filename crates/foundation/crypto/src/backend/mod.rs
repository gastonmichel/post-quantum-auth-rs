//! The private backend trait (CRY-1).
//!
//! A backend supplies the primitives ML-DSA, SHA-2, HMAC and HKDF.
//! `RustCrypto` is the only backend (CRY-1). XChaCha20-Poly1305 and the
//! constant-time comparison are not in this trait.
//!
//! The trait is private. If we replace the backend, no other crate changes.
//! A new backend adds one file in this folder, and one file of vector tests
//! that calls the generic functions of `conformance`.

#[cfg(test)]
pub(crate) mod conformance;
mod rustcrypto;

use crate::Invalid;

/// The backend that the crate uses: `RustCrypto` (CRY-1).
pub(crate) type Active = rustcrypto::RustCrypto;

/// The primitives of a backend.
pub(crate) trait Backend {
    /// Calculates the SHA-256 digest of `msg`.
    fn sha256(msg: &[u8]) -> [u8; 32];

    /// Calculates the HMAC-SHA-256 tag of `msg` under `key`.
    ///
    /// HMAC accepts a key of each length. The error is only for a backend
    /// that refuses a key.
    fn hmac_sha256(key: &[u8], msg: &[u8]) -> Result<[u8; 32], Invalid>;

    /// Derives `okm.len()` bytes with HKDF-SHA-256 (RFC 5869).
    ///
    /// # Errors
    ///
    /// Returns `Invalid` if `okm` is longer than 255 × 32 bytes.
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

    /// Verifies a pure ML-DSA-44 signature (FIPS 204, algorithm 3).
    ///
    /// pqauth uses ML-DSA-44 only to verify a passkey (CRY-2, PKY-2). The trait has no
    /// function that signs with this set.
    ///
    /// # Errors
    ///
    /// Returns `Invalid` if the public key or the signature has an incorrect
    /// length or encoding, if `ctx` is longer than 255 bytes, or if the
    /// signature is not correct.
    fn ml_dsa_44_verify(
        public_key: &[u8],
        ctx: &[u8],
        msg: &[u8],
        signature: &[u8],
    ) -> Result<(), Invalid>;

    /// Verifies a pure ML-DSA-87 signature (FIPS 204, algorithm 3).
    ///
    /// pqauth uses ML-DSA-87 only to verify a passkey (CRY-2, PKY-2). The trait has no
    /// function that signs with this set.
    ///
    /// # Errors
    ///
    /// Returns `Invalid` if the public key or the signature has an incorrect
    /// length or encoding, if `ctx` is longer than 255 bytes, or if the
    /// signature is not correct.
    fn ml_dsa_87_verify(
        public_key: &[u8],
        ctx: &[u8],
        msg: &[u8],
        signature: &[u8],
    ) -> Result<(), Invalid>;

    /// Calculates the external mu of a message for pure ML-DSA-65 (FIPS 204, algorithm 2,
    /// step 6, and CRY-13).
    ///
    /// # Errors
    ///
    /// Returns `Invalid` if the public key has an incorrect length, or if `ctx` is longer
    /// than 255 bytes.
    fn ml_dsa_65_external_mu(
        public_key: &[u8],
        ctx: &[u8],
        msg: &[u8],
    ) -> Result<[u8; 64], Invalid>;
}
