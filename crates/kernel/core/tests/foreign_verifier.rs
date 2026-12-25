//! The port of a verifier for the signatures of third parties (CRY-10, PKY-14).
#![allow(clippy::unwrap_used)]

use std::sync::Arc;

use pqauth_core::ports::{ForeignAlg, ForeignKey, ForeignVerifier, Invalid};
use pqauth_core::session::Strength;

/// A verifier that accepts only Ed25519, and only a signature that is equal to the message.
struct OnlyEd25519;

impl ForeignVerifier for OnlyEd25519 {
    fn supports(&self, alg: ForeignAlg) -> bool {
        alg == ForeignAlg::EdDsa
    }

    fn check_key(&self, alg: ForeignAlg, key: &ForeignKey<'_>) -> Result<(), Invalid> {
        match (alg, key) {
            (ForeignAlg::EdDsa, ForeignKey::Ed25519(bytes)) if bytes[0] != 0 => Ok(()),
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
        self.check_key(alg, key)?;
        if msg == sig { Ok(()) } else { Err(Invalid) }
    }
}

#[test]
fn cry_10_a_foreign_signature_of_a_classical_algorithm_has_the_strength_classical() {
    for alg in [ForeignAlg::Es256, ForeignAlg::EdDsa] {
        assert_eq!(alg.strength(), Strength::Classical, "{alg:?}");
    }
}

#[test]
fn cry_10_the_kernel_keeps_a_foreign_verifier_as_a_shared_object() {
    let verifier: Arc<dyn ForeignVerifier> = Arc::new(OnlyEd25519);
    assert!(verifier.supports(ForeignAlg::EdDsa));
    assert!(!verifier.supports(ForeignAlg::Es256));
    let key = [7; 32];
    let ed25519 = ForeignKey::Ed25519(&key);
    assert_eq!(verifier.check_key(ForeignAlg::EdDsa, &ed25519), Ok(()));
    assert_eq!(
        verifier.verify(ForeignAlg::EdDsa, &ed25519, b"m", b"m"),
        Ok(())
    );
    assert_eq!(
        verifier.verify(ForeignAlg::EdDsa, &ed25519, b"m", b"x"),
        Err(Invalid)
    );
    let p256 = ForeignKey::P256 {
        x: &[1; 32],
        y: &[2; 32],
    };
    assert_eq!(verifier.check_key(ForeignAlg::Es256, &p256), Err(Invalid));
    // A configuration that holds the verifier can show itself in a log.
    assert_eq!(format!("{verifier:?}"), "ForeignVerifier");
}

#[test]
fn cry_14_each_jose_algorithm_has_the_strength_classical() {
    for alg in [ForeignAlg::Rs256, ForeignAlg::Ps256, ForeignAlg::Es256Jose] {
        assert_eq!(alg.strength(), Strength::Classical, "{alg:?}");
    }
    // The DER form of WebAuthn and the 64-byte form of JOSE are different algorithms.
    assert_ne!(ForeignAlg::Es256, ForeignAlg::Es256Jose);
}
