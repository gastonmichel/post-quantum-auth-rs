//! ML-DSA-65 signatures (CRY-2, CRY-4, CRY-8).
//!
//! pqauth signs with pure ML-DSA-65 of FIPS 204, not with HashML-DSA. Each
//! signature is hedged: it uses 32 new random bytes from the entropy port
//! (CRY-4). The context string comes from a closed enum, `SigContext`.

use pqauth_rt::{Entropy, EntropyError};
use pqauth_types::Secret;

use zeroize::Zeroizing;

use crate::Invalid;
use crate::backend::{Active, Backend};

/// The length of an encoded ML-DSA-65 public key.
const VERIFYING_KEY_LEN: usize = 1952;

/// An ML-DSA-65 signing key: the 32-byte FIPS 204 seed (CRY-4).
///
/// The seed is in a `Secret`. Thus it is zeroized on drop, and its `Debug`
/// form does not show it (POL-8).
#[derive(Debug)]
pub struct SigningKey(Secret<[u8; 32]>);

impl SigningKey {
    /// Derives the public key of this signing key.
    #[must_use]
    pub fn verifying_key(&self) -> VerifyingKey {
        VerifyingKey(Active::ml_dsa_65_public_key(self.0.expose_secret()))
    }
}

/// An encoded ML-DSA-65 public key (1,952 bytes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyingKey(Box<[u8]>);

impl VerifyingKey {
    /// Reads an encoded ML-DSA-65 public key.
    ///
    /// # Errors
    ///
    /// Returns `Invalid` if `bytes` does not have 1,952 bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Invalid> {
        if bytes.len() == VERIFYING_KEY_LEN {
            Ok(Self(Box::from(bytes)))
        } else {
            Err(Invalid)
        }
    }

    /// Gives the encoded public key.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

/// An encoded ML-DSA-65 signature (3,309 bytes for a valid signature).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signature(Box<[u8]>);

impl Signature {
    /// Keeps the bytes of a signature. `verify` examines them.
    #[must_use]
    pub fn from_bytes(bytes: &[u8]) -> Self {
        Self(Box::from(bytes))
    }

    /// Gives the encoded signature.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

/// The use of a signature. Each use has its FIPS 204 context string.
///
/// This enum is closed. To add a use, add a variant. Thus you can review all
/// uses of signing keys in one file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SigContext {
    /// A compact JWS (RFC 9964): the empty context string (CRY-8).
    Jws,
}

impl SigContext {
    /// Gives the FIPS 204 context string of this use.
    fn bytes(self) -> &'static [u8] {
        match self {
            Self::Jws => b"",
        }
    }
}

/// Makes a new signing key from 32 bytes of the entropy port.
///
/// # Errors
///
/// Returns `EntropyError` if the entropy source fails. Then no key is made.
pub fn generate(entropy: &dyn Entropy) -> Result<SigningKey, EntropyError> {
    let mut seed = Zeroizing::new([0; 32]);
    entropy.fill(seed.as_mut())?;
    Ok(SigningKey(Secret::new(*seed)))
}

/// Signs `msg` with pure ML-DSA-65 and the context string of `ctx`.
///
/// # Errors
///
/// Returns `EntropyError` if the entropy source fails. Then no signature is
/// made.
pub fn sign(
    key: &SigningKey,
    ctx: SigContext,
    msg: &[u8],
    entropy: &dyn Entropy,
) -> Result<Signature, EntropyError> {
    let mut rnd = Zeroizing::new([0; 32]);
    entropy.fill(rnd.as_mut())?;
    // The backend fails only when the rejection sampling does not find a
    // signature in its bound. The probability is negligible. pqauth then
    // issues no signature, as for a failed entropy source.
    Active::ml_dsa_65_sign(key.0.expose_secret(), ctx.bytes(), msg, &rnd)
        .map(Signature)
        .map_err(|Invalid| EntropyError)
}

/// Verifies a pure ML-DSA-65 signature with the context string of `ctx`.
///
/// # Errors
///
/// Returns `Invalid` if the signature is not correct for the key, the
/// context and the message.
pub fn verify(
    key: &VerifyingKey,
    ctx: SigContext,
    msg: &[u8],
    sig: &Signature,
) -> Result<(), Invalid> {
    Active::ml_dsa_65_verify(&key.0, ctx.bytes(), msg, &sig.0)
}
