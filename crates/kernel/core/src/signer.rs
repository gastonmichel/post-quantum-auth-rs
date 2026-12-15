//! The `Signer` port: who holds the private ML-DSA key (CRY-4, CRY-13).
//!
//! The built-in implementation is [`SealedSigner`]. Its key is a 32-byte seed that is
//! sealed in the database. An external signer, for example a KMS, keeps the private key.
//! Then pqauth knows only the identifier of the key and its public key.

use core::fmt;

use pqauth_crypto::Keyring;
use pqauth_crypto::seal::Sealed;
use pqauth_crypto::sig::{self, SigningKey};
// An application that implements the port uses these types.
pub use pqauth_crypto::sig::{SigContext, Signature, VerifyingKey};

use crate::ports::{BoxFuture, Entropy, MaybeSend, MaybeSync};

/// The port that signs with an ML-DSA-65 key (CRY-4).
///
/// Each function gives a boxed future. Thus an implementation can make a network call.
pub trait Signer: MaybeSend + MaybeSync {
    /// Gives the public key of `key`.
    ///
    /// pqauth calls this function one time, when the application registers an external key.
    /// Then the public key is in the database (CRY-13).
    fn public_key<'a>(
        &'a self,
        key: SignerKey<'a>,
    ) -> BoxFuture<'a, Result<VerifyingKey, SignerError>>;

    /// Signs `input` with `key`: pure ML-DSA-65 of FIPS 204, and hedged (CRY-4).
    ///
    /// The signer selects the form of the input: [`SignInput::message`] or
    /// [`SignInput::external_mu`]. The two forms give the same signature scheme.
    fn sign<'a>(
        &'a self,
        key: SignerKey<'a>,
        input: SignInput<'a>,
    ) -> BoxFuture<'a, Result<Signature, SignerError>>;
}

/// The private key that a [`Signer`] uses.
#[derive(Debug, Clone, Copy)]
pub enum SignerKey<'a> {
    /// A seed that is sealed in the database, for [`SealedSigner`].
    Sealed {
        /// The identifier of the key. It is also the row of the seal (CRY-6).
        kid: &'a str,
        /// The sealed seed.
        seed: &'a Sealed,
    },
    /// The identifier of a key that an external signer holds, for example the name of a KMS
    /// key (CRY-13).
    External(&'a str),
}

/// The input of one signature.
///
/// Some signers accept only a short message. AWS KMS accepts 4,096 bytes (CRY-13). For a
/// longer message, such a signer uses the external mu.
#[derive(Clone, Copy)]
pub struct SignInput<'a> {
    key: &'a VerifyingKey,
    context: SigContext,
    message: &'a [u8],
}

impl<'a> SignInput<'a> {
    /// Makes the input of a signature of `message` with the private key of `key`.
    #[must_use]
    pub fn new(key: &'a VerifyingKey, context: SigContext, message: &'a [u8]) -> Self {
        Self {
            key,
            context,
            message,
        }
    }

    /// Gives the raw message.
    #[must_use]
    pub fn message(&self) -> &'a [u8] {
        self.message
    }

    /// Gives the context of the signature. The context string of a JWS is empty (CRY-8).
    #[must_use]
    pub fn context(&self) -> SigContext {
        self.context
    }

    /// Calculates the 64-byte external mu of FIPS 204 for the message (CRY-13).
    ///
    /// # Errors
    ///
    /// Returns [`SignerError::Refused`] if the public key is not valid.
    pub fn external_mu(&self) -> Result<[u8; 64], SignerError> {
        self.key
            .external_mu(self.context, self.message)
            .map_err(|_| SignerError::Refused)
    }
}

/// The message is the header and the claims of a token. The `Debug` form shows only its length.
impl fmt::Debug for SignInput<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SignInput")
            .field("context", &self.context)
            .field("message_len", &self.message.len())
            .finish_non_exhaustive()
    }
}

/// The reason why a [`Signer`] gave no signature. It contains no key material.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SignerError {
    /// The signer did not answer, or its entropy source failed. A later call can succeed.
    Unavailable,
    /// The signer does not have the key, or it refused the input.
    Refused,
}

impl fmt::Display for SignerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Unavailable => "the signer is not available",
            Self::Refused => "the signer refused the key or the input",
        })
    }
}

impl std::error::Error for SignerError {}

/// The built-in signer: the seed is sealed under `seal/signing-key` (CRY-3, CRY-4).
///
/// The seed and the expanded key are in memory only during the call.
#[derive(Clone, Copy)]
pub struct SealedSigner<'p> {
    keyring: &'p Keyring,
    entropy: &'p dyn Entropy,
}

impl<'p> SealedSigner<'p> {
    /// Makes the signer from the key ring and the entropy port.
    #[must_use]
    pub fn new(keyring: &'p Keyring, entropy: &'p dyn Entropy) -> Self {
        Self { keyring, entropy }
    }

    fn open(&self, key: SignerKey<'_>) -> Result<SigningKey, SignerError> {
        let SignerKey::Sealed { kid, seed } = key else {
            return Err(SignerError::Refused);
        };
        SigningKey::open(self.keyring, kid.as_bytes(), seed).map_err(|_| SignerError::Refused)
    }
}

impl Signer for SealedSigner<'_> {
    fn public_key<'a>(
        &'a self,
        key: SignerKey<'a>,
    ) -> BoxFuture<'a, Result<VerifyingKey, SignerError>> {
        Box::pin(async move { Ok(self.open(key)?.verifying_key()) })
    }

    fn sign<'a>(
        &'a self,
        key: SignerKey<'a>,
        input: SignInput<'a>,
    ) -> BoxFuture<'a, Result<Signature, SignerError>> {
        Box::pin(async move {
            let key = self.open(key)?;
            sig::sign(&key, input.context(), input.message(), self.entropy)
                .map_err(|_| SignerError::Unavailable)
        })
    }
}
