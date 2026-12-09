//! The private backend trait (CRY-1).
//!
//! A backend supplies the primitives that CRY-1 lets a second backend replace:
//! ML-DSA, SHA-2, HMAC and HKDF. XChaCha20-Poly1305 and the constant-time
//! comparison always come from RustCrypto, thus they are not in this trait.
//!
//! The trait is private. If we replace the backend, no other crate changes.
//! A new backend adds one file in this folder, and one file of vector tests
//! that calls the generic functions of `conformance`.

#[cfg(test)]
pub(crate) mod conformance;
mod rustcrypto;

pub(crate) use rustcrypto::RustCrypto;

use crate::Invalid;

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
}
