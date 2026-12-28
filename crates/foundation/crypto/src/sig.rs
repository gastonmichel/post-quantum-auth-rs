//! ML-DSA-65 signatures (CRY-2, CRY-4, CRY-8), and the verification of ML-DSA passkeys (PKY-2).
//!
//! pqauth signs with pure ML-DSA-65 of FIPS 204, not with HashML-DSA. Each
//! signature is hedged: it uses 32 new random bytes from the entropy port
//! (CRY-4). The context string comes from a closed enum, `SigContext`.
//!
//! [`verify_passkey`] also verifies ML-DSA-44 and ML-DSA-87 for a WebAuthn assertion, and
//! [`verify_jws`] for an ID token (OAC-10). No function signs with these two sets.

use pqauth_rt::{Entropy, EntropyError};
use pqauth_types::Secret;

use zeroize::Zeroizing;

use crate::backend::{Active, Backend};
use crate::seal::{self, SealPurpose, Sealed};
use crate::{Invalid, Keyring};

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

    /// Seals the seed under `seal/signing-key` and the current root key (CRY-3, CRY-4).
    ///
    /// `row` is the identifier of the row that owns the key. Give the same bytes to
    /// [`SigningKey::open`]. The seed itself never leaves this crate.
    ///
    /// # Errors
    ///
    /// Returns `EntropyError` if the entropy source fails. Then no blob is made.
    pub fn seal(
        &self,
        ring: &Keyring,
        row: &[u8],
        entropy: &dyn Entropy,
    ) -> Result<Sealed, EntropyError> {
        let seed = self.0.expose_secret();
        seal::seal(ring, SealPurpose::SigningKey, row, seed, entropy)
    }

    /// Opens a key that [`SigningKey::seal`] sealed (CRY-4).
    ///
    /// # Errors
    ///
    /// Returns `Invalid` if the blob does not open for `row`, or if it is not a seed.
    pub fn open(ring: &Keyring, row: &[u8], sealed: &Sealed) -> Result<Self, Invalid> {
        let seed = seal::open(ring, SealPurpose::SigningKey, row, sealed)?;
        let seed: Zeroizing<[u8; 32]> = Zeroizing::new(
            seed.expose_secret()
                .as_slice()
                .try_into()
                .map_err(|_| Invalid)?,
        );
        Ok(Self(Secret::new(*seed)))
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

    /// Calculates the 64-byte external mu of `msg` for this key and the context string of
    /// `ctx` (FIPS 204, CRY-13).
    ///
    /// A signer that is not in this process can sign this value in place of a long message.
    ///
    /// # Errors
    ///
    /// Returns `Invalid` if the public key does not have the correct length.
    pub fn external_mu(&self, ctx: SigContext, msg: &[u8]) -> Result<[u8; 64], Invalid> {
        Active::ml_dsa_65_external_mu(&self.0, ctx.bytes(), msg)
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
    /// A WebAuthn assertion with an ML-DSA passkey (RFC 9964): the empty context string (PKY-2).
    WebAuthn,
}

impl SigContext {
    /// Gives the FIPS 204 context string of this use.
    fn bytes(self) -> &'static [u8] {
        match self {
            Self::Jws | Self::WebAuthn => b"",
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

/// The ML-DSA parameter set of a passkey (PKY-2).
///
/// The authenticator of the user selects the set, not pqauth. pqauth only verifies with ML-DSA-44
/// and ML-DSA-87. It never signs with them, and no suite contains them (CRY-2).
///
/// This enum is closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PasskeyAlgorithm {
    /// ML-DSA-44, COSE id -48.
    MlDsa44,
    /// ML-DSA-65, COSE id -49.
    MlDsa65,
    /// ML-DSA-87, COSE id -50.
    MlDsa87,
}

/// Verifies the signature of a WebAuthn assertion with pure ML-DSA and the context string of
/// [`SigContext::WebAuthn`] (RFC 9964, PKY-2).
///
/// # Errors
///
/// Returns `Invalid` if the public key or the signature does not have the length of
/// `algorithm`, or if the signature is not correct for the key and the message.
pub fn verify_passkey(
    algorithm: PasskeyAlgorithm,
    public_key: &[u8],
    msg: &[u8],
    signature: &[u8],
) -> Result<(), Invalid> {
    let ctx = SigContext::WebAuthn.bytes();
    match algorithm {
        PasskeyAlgorithm::MlDsa44 => Active::ml_dsa_44_verify(public_key, ctx, msg, signature),
        PasskeyAlgorithm::MlDsa65 => Active::ml_dsa_65_verify(public_key, ctx, msg, signature),
        PasskeyAlgorithm::MlDsa87 => Active::ml_dsa_87_verify(public_key, ctx, msg, signature),
    }
}

/// Verifies a JWS signature with pure ML-DSA and the context string of [`SigContext::Jws`]
/// (RFC 9964, OAC-10).
///
/// An ID token of a provider can use each parameter set of [`PasskeyAlgorithm`]. pqauth never
/// signs with ML-DSA-44 or ML-DSA-87 (CRY-2).
///
/// # Errors
///
/// Returns `Invalid` if the public key or the signature does not have the length of
/// `algorithm`, or if the signature is not correct for the key and the message.
pub fn verify_jws(
    algorithm: PasskeyAlgorithm,
    public_key: &[u8],
    msg: &[u8],
    signature: &[u8],
) -> Result<(), Invalid> {
    let ctx = SigContext::Jws.bytes();
    match algorithm {
        PasskeyAlgorithm::MlDsa44 => Active::ml_dsa_44_verify(public_key, ctx, msg, signature),
        PasskeyAlgorithm::MlDsa65 => Active::ml_dsa_65_verify(public_key, ctx, msg, signature),
        PasskeyAlgorithm::MlDsa87 => Active::ml_dsa_87_verify(public_key, ctx, msg, signature),
    }
}
