//! The classical passkey as a second factor (PKY-14).
//!
//! The application gives a `ForeignVerifier` to the configuration. Without it, the server
//! accepts only ML-DSA passkeys, and this module changes nothing.

use pqauth_core::AuthError;
use pqauth_core::ports::{ForeignAlg, ForeignVerifier};

use crate::PasskeyError;
use crate::cose_key;
use crate::feature::PasskeysFeature;
use crate::registration::OFFERED;
use crate::store::{ML_DSA_ALGORITHMS, StoredPasskey};
use crate::support::{refused, refused_by};

/// The classical algorithms in the sequence of PKY-2: Ed25519, then ES256.
const CLASSICAL: [(i32, ForeignAlg); 2] = [(-8, ForeignAlg::EdDsa), (-7, ForeignAlg::Es256)];

/// Gives the classical algorithm of the COSE identifier `algorithm`.
fn foreign_alg(algorithm: i32) -> Option<ForeignAlg> {
    CLASSICAL
        .iter()
        .find(|(id, _)| *id == algorithm)
        .map(|(_, alg)| *alg)
}

impl PasskeysFeature {
    /// The verifier of the classical passkeys, if the application gives one.
    fn foreign(&self) -> Option<&dyn ForeignVerifier> {
        self.config.classical_verifier.as_deref()
    }

    /// The algorithms of the registration options: the ML-DSA algorithms, and then each
    /// classical algorithm that the verifier supports (PKY-14).
    pub(crate) fn offered(&self) -> Vec<i32> {
        let classical = CLASSICAL.iter().filter(|(_, alg)| {
            self.foreign()
                .is_some_and(|verifier| verifier.supports(*alg))
        });
        OFFERED
            .iter()
            .copied()
            .chain(classical.map(|(id, _)| *id))
            .collect()
    }

    /// Gives the algorithm of a classical COSE key after the checks of PKY-14. Gives `None`
    /// without the verifier, or if the key is not a classical key. Then the error of the
    /// ML-DSA parser applies.
    pub(crate) fn classical_algorithm(&self, bytes: &[u8]) -> Option<Result<i32, AuthError>> {
        let verifier = self.foreign()?;
        let key = match cose_key::parse_classical(bytes) {
            Ok(key) => key,
            Err(PasskeyError::UnsupportedAlgorithm) => return None,
            Err(error) => return Some(Err(refused_by(error))),
        };
        let (alg, foreign) = key.foreign();
        if !verifier.supports(alg) {
            return None;
        }
        if verifier.check_key(alg, &foreign).is_err() {
            return Some(Err(refused("the verifier refused the key")));
        }
        Some(i32::try_from(key.cose_id()).map_err(|_| crate::support::internal()))
    }

    /// Gives `true` if the server can verify a signature of `passkey`: an ML-DSA passkey, or a
    /// classical passkey of an algorithm that the verifier supports (PKY-14).
    pub(crate) fn verifiable(&self, passkey: &StoredPasskey) -> bool {
        if ML_DSA_ALGORITHMS.contains(&passkey.algorithm) {
            return true;
        }
        let supported = |verifier: &dyn ForeignVerifier| {
            foreign_alg(passkey.algorithm).is_some_and(|alg| verifier.supports(alg))
        };
        self.foreign().is_some_and(supported)
    }

    /// Verifies the signature of the classical passkey `passkey` (PKY-14). The algorithm of the
    /// key must be the stored algorithm. Gives `None` if the server cannot verify it.
    pub(crate) fn signed_classical(
        &self,
        passkey: &StoredPasskey,
        message: &[u8],
        signature: &[u8],
    ) -> Option<bool> {
        let verifier = self.foreign()?;
        let alg = foreign_alg(passkey.algorithm)?;
        let key = cose_key::parse_classical(&passkey.public_key).ok()?;
        let (key_alg, key) = key.foreign();
        if key_alg != alg || !verifier.supports(alg) {
            return None;
        }
        Some(verifier.verify(alg, &key, message, signature).is_ok())
    }
}
