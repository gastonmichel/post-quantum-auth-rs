//! Classical ID tokens for pqauth (CRY-14).
//!
//! This crate is in the quarantine of POL-1. It verifies RS256 and PS256 with `rsa`, ES256 with
//! `p256` and `EdDSA` with `ed25519-dalek`. It only verifies: it has no function that signs,
//! decrypts or makes a key (POL-5). It does not parse JSON. The feature that reads the token
//! parses the header, the key and the claims.
//!
//! The application gives [`ClassicalJose`] to the feature that uses it. A cargo feature alone
//! changes nothing (CRY-14).
#![forbid(unsafe_code)]

use ed25519_dalek::{Signature as Ed25519Signature, VerifyingKey as Ed25519Key};
use p256::ecdsa::signature::Verifier;
use p256::ecdsa::{Signature as Es256Signature, VerifyingKey as Es256Key};
use pqauth_core::ports::{ForeignAlg, ForeignKey, ForeignVerifier, Invalid};
use rsa::sha2::Sha256;
use rsa::{BoxedUint, PublicKey as RsaKey};

/// The smallest permitted RSA modulus, in bits (CRY-14).
const MIN_MODULUS_BITS: usize = 2048;

/// The largest permitted RSA modulus, in bits. It prevents a request that uses too much
/// processor time (CRY-14).
const MAX_MODULUS_BITS: usize = 4096;

/// The only permitted public exponent, 65537, in its shortest big-endian form (CRY-14).
const EXPONENT: [u8; 3] = [0x01, 0x00, 0x01];

/// The verifier of the classical signatures of ID tokens: RS256, PS256, ES256 and `EdDSA`
/// (CRY-14). It implements the port [`ForeignVerifier`] (CRY-10).
#[derive(Debug, Clone, Copy, Default)]
pub struct ClassicalJose;

impl ClassicalJose {
    /// Makes the verifier.
    #[must_use]
    pub const fn new() -> Self {
        Self
    }
}

impl ForeignVerifier for ClassicalJose {
    fn supports(&self, alg: ForeignAlg) -> bool {
        matches!(
            alg,
            ForeignAlg::Rs256 | ForeignAlg::Ps256 | ForeignAlg::Es256Jose | ForeignAlg::EdDsa
        )
    }

    fn check_key(&self, alg: ForeignAlg, key: &ForeignKey<'_>) -> Result<(), Invalid> {
        match (alg, key) {
            (ForeignAlg::Rs256 | ForeignAlg::Ps256, ForeignKey::Rsa { n, e }) => {
                rsa_key(n, e).map(|_| ())
            }
            (ForeignAlg::Es256Jose, ForeignKey::P256 { x, y }) => es256_key(x, y).map(|_| ()),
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
            // RFC 8017, section 8.2.2: rsa refuses a signature that does not have the length of
            // the modulus or is not less than it. It compares the full encoded message.
            (ForeignAlg::Rs256, ForeignKey::Rsa { n, e }) => rsa_key(n, e)?
                .pkcs1v15_verify::<Sha256>(msg, sig)
                .map_err(|_| Invalid),
            // RFC 7518, section 3.5: MGF1 with SHA-256, and a salt of 32 bytes. pss_verify
            // refuses a salt of a different length.
            (ForeignAlg::Ps256, ForeignKey::Rsa { n, e }) => rsa_key(n, e)?
                .pss_verify::<Sha256>(msg, sig)
                .map_err(|_| Invalid),
            (ForeignAlg::Es256Jose, ForeignKey::P256 { x, y }) => {
                let key = es256_key(x, y)?;
                // RFC 7518, section 3.4: r and s with 32 bytes each. The parser refuses a
                // scalar that is zero or not less than the order. A high s is correct (CRY-14).
                let signature = Es256Signature::from_slice(sig).map_err(|_| Invalid)?;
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

/// Gives the RSA key of the modulus `n` and the exponent `e` (CRY-14).
fn rsa_key(n: &[u8], e: &[u8]) -> Result<RsaKey, Invalid> {
    // CRY-14: the first byte of the modulus is not zero, and the only exponent is 65537. The
    // length check comes first: a long modulus never gets to the conversion.
    if n.first().is_none_or(|first| *first == 0) || n.len() > MAX_MODULUS_BITS / 8 || e != EXPONENT
    {
        return Err(Invalid);
    }
    let bits = u32::try_from(n.len() * 8).map_err(|_| Invalid)?;
    let n = BoxedUint::from_be_slice(n, bits).map_err(|_| Invalid)?;
    let e = BoxedUint::from_be_slice(e, 64).map_err(|_| Invalid)?;
    // rsa refuses a modulus outside the range and an even modulus.
    RsaKey::new_with_size_limits(n, e, MIN_MODULUS_BITS..=MAX_MODULUS_BITS).map_err(|_| Invalid)
}

// The two functions below are a copy of those of pqauth-interop-classical-webauthn (PKY-14). A
// shared place makes a dependency between the two interop crates, or a change of the other
// crate. Keep the two copies the same.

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
