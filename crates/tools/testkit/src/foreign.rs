//! A foreign verifier with a fake signature (CRY-10, PKY-14).
//!
//! No test can sign with a classical algorithm, because pqauth has no such code (POL-5). Thus the
//! tests of the classical passkeys and of the classical ID tokens use this fake. A fake signature is the SHA-256 digest of the
//! algorithm, the key and the message. The tests of the interop crate use real vectors.

use core::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use pqauth_core::ports::{ForeignAlg, ForeignKey, ForeignVerifier, Invalid};
use pqauth_crypto::digest::sha256;

/// The first byte of a key that the fake refuses, as a point that is not on the curve.
pub const FAKE_BAD_KEY_BYTE: u8 = 0xff;

/// A foreign verifier for ES256, Ed25519, RS256 and PS256 with a fake signature. It counts its
/// verifications.
#[derive(Debug, Clone, Default)]
pub struct FakeForeignVerifier {
    verifications: Arc<AtomicUsize>,
}

impl FakeForeignVerifier {
    /// Makes the fake.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Gives the count of the calls of [`ForeignVerifier::verify`].
    #[must_use]
    pub fn verifications(&self) -> usize {
        self.verifications.load(Ordering::SeqCst)
    }

    /// Gives the fake signature of `msg` with `key`. Only this fake accepts it.
    #[must_use]
    pub fn signature(alg: ForeignAlg, key: &ForeignKey<'_>, msg: &[u8]) -> Vec<u8> {
        let tag: &[u8] = match alg {
            ForeignAlg::Es256 => b"es256",
            ForeignAlg::Es256Jose => b"es256-jose",
            ForeignAlg::Rs256 => b"rs256",
            ForeignAlg::Ps256 => b"ps256",
            _ => b"ed25519",
        };
        let key = match key {
            ForeignKey::P256 { x, y } => [x.as_slice(), y.as_slice()].concat(),
            ForeignKey::Ed25519(bytes) => bytes.to_vec(),
            ForeignKey::Rsa { n, e } => [*n, *e].concat(),
            _ => Vec::new(),
        };
        sha256(&[tag, &key, msg].concat()).to_vec()
    }
}

impl ForeignVerifier for FakeForeignVerifier {
    fn supports(&self, alg: ForeignAlg) -> bool {
        matches!(
            alg,
            ForeignAlg::Es256
                | ForeignAlg::EdDsa
                | ForeignAlg::Rs256
                | ForeignAlg::Ps256
                | ForeignAlg::Es256Jose
        )
    }

    fn check_key(&self, alg: ForeignAlg, key: &ForeignKey<'_>) -> Result<(), Invalid> {
        let first = match (alg, key) {
            (ForeignAlg::Es256 | ForeignAlg::Es256Jose, ForeignKey::P256 { x, .. }) => x.first(),
            (ForeignAlg::Rs256 | ForeignAlg::Ps256, ForeignKey::Rsa { n, .. }) => n.first(),
            (ForeignAlg::EdDsa, ForeignKey::Ed25519(bytes)) => bytes.first(),
            _ => return Err(Invalid),
        };
        if first == Some(&FAKE_BAD_KEY_BYTE) {
            return Err(Invalid);
        }
        Ok(())
    }

    fn verify(
        &self,
        alg: ForeignAlg,
        key: &ForeignKey<'_>,
        msg: &[u8],
        sig: &[u8],
    ) -> Result<(), Invalid> {
        self.verifications.fetch_add(1, Ordering::SeqCst);
        self.check_key(alg, key)?;
        if sig == Self::signature(alg, key, msg) {
            Ok(())
        } else {
            Err(Invalid)
        }
    }
}
