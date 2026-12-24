//! Classical passkeys for pqauth, only as a second factor (PKY-8, PKY-14).
//!
//! This crate is in the quarantine of POL-1. It verifies ES256 with `p256` and Ed25519 with
//! `ed25519-dalek`. It only verifies: it has no function that signs or makes a key (POL-5).
//!
//! The application gives [`ClassicalWebAuthn`] to the passkeys feature. A cargo feature alone
//! changes nothing (PKY-14).
#![forbid(unsafe_code)]

use ed25519_dalek::{Signature as Ed25519Signature, VerifyingKey as Ed25519Key};
use p256::ecdsa::signature::Verifier;
use p256::ecdsa::{Signature as Es256Signature, VerifyingKey as Es256Key};
use pqauth_core::ports::{ForeignAlg, ForeignKey, ForeignVerifier, Invalid};

/// The verifier of ES256 and Ed25519 passkeys (PKY-14). It implements the port
/// [`ForeignVerifier`] (CRY-10).
#[derive(Debug, Clone, Copy, Default)]
pub struct ClassicalWebAuthn;

impl ClassicalWebAuthn {
    /// Makes the verifier.
    #[must_use]
    pub const fn new() -> Self {
        Self
    }
}

impl ForeignVerifier for ClassicalWebAuthn {
    fn supports(&self, alg: ForeignAlg) -> bool {
        matches!(alg, ForeignAlg::Es256 | ForeignAlg::EdDsa)
    }

    fn check_key(&self, alg: ForeignAlg, key: &ForeignKey<'_>) -> Result<(), Invalid> {
        match (alg, key) {
            (ForeignAlg::Es256, ForeignKey::P256 { x, y }) => es256_key(x, y).map(|_| ()),
            (ForeignAlg::EdDsa, ForeignKey::Ed25519(bytes)) => ed25519_key(bytes).map(|_| ()),
            _ => Err(Invalid),
        }
    }

    fn verify(
        &self,
        alg: ForeignAlg,
        key: &ForeignKey<'_>,
        msg: &[u8],
        sig: &[u8],
    ) -> Result<(), Invalid> {
        match (alg, key) {
            (ForeignAlg::Es256, ForeignKey::P256 { x, y }) => {
                let key = es256_key(x, y)?;
                // PKY-14: the DER form of WebAuthn. The parser refuses each form that is not
                // strict DER, and a scalar that is zero or not less than the order. A high s is
                // correct, because authenticators make such signatures.
                let signature = Es256Signature::from_der(sig).map_err(|_| Invalid)?;
                key.verify(msg, &signature).map_err(|_| Invalid)
            }
            (ForeignAlg::EdDsa, ForeignKey::Ed25519(bytes)) => {
                let key = ed25519_key(bytes)?;
                let signature = Ed25519Signature::from_slice(sig).map_err(|_| Invalid)?;
                // PKY-14: the strict verification refuses an s that is not reduced and a point
                // of small order.
                key.verify_strict(msg, &signature).map_err(|_| Invalid)
            }
            _ => Err(Invalid),
        }
    }
}

/// Gives the P-256 key of the coordinates `x` and `y`. The point must be on the curve.
fn es256_key(x: &[u8; 32], y: &[u8; 32]) -> Result<Es256Key, Invalid> {
    // SEC 1, section 2.3.3: the uncompressed form.
    let mut encoded = [0; 65];
    let (tag, coordinates) = encoded.split_at_mut(1);
    let (first, second) = coordinates.split_at_mut(32);
    tag.copy_from_slice(&[0x04]);
    first.copy_from_slice(x);
    second.copy_from_slice(y);
    Es256Key::from_sec1_bytes(&encoded).map_err(|_| Invalid)
}

/// Gives the Ed25519 key of `bytes`. A key of small order is refused (PKY-14).
fn ed25519_key(bytes: &[u8; 32]) -> Result<Ed25519Key, Invalid> {
    let key = Ed25519Key::from_bytes(bytes).map_err(|_| Invalid)?;
    if key.is_weak() {
        return Err(Invalid);
    }
    Ok(key)
}
