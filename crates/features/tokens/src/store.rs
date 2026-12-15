//! The repository trait of the tokens feature (STO-2): the signing keys (CRY-4, TOK-2).
//!
//! The feature holds no SQL. Each store crate implements this trait with its own SQL
//! files. Each method is one statement or one batch (STO-3).
//!
//! The database holds at most one key in the state `active` and at most one key in the state
//! `published`. Two unique indexes make sure of it. Thus two instances that change the keys
//! at the same time cannot make two active keys.

use core::fmt;

use pqauth_core::keys::{SigningKeyInfo, SigningKeyState};
use pqauth_core::ports::{BoxFuture, MaybeSend, MaybeSync};
use pqauth_core::store::StoreError;
use pqauth_crypto::seal::Sealed;
use pqauth_crypto::sig::VerifyingKey;
use pqauth_types::Timestamp;

/// Who holds the private key of a row.
#[derive(Clone, PartialEq, Eq)]
pub enum PrivateKey {
    /// The seed, sealed under `seal/signing-key` with the `kid` as the row (CRY-4, CRY-6).
    /// The column `sealed_key_version` holds the key version of the envelope.
    Sealed(Sealed),
    /// The identifier of a key in an external signer (CRY-13).
    External(String),
    /// The key had a sealed seed, and it does not sign again. Thus the store erased the seed.
    Erased,
}

/// The `Debug` form shows no bytes of the sealed seed.
impl fmt::Debug for PrivateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Sealed(_) => f.write_str("Sealed([REDACTED])"),
            Self::External(name) => f.debug_tuple("External").field(name).finish(),
            Self::Erased => f.write_str("Erased"),
        }
    }
}

/// A row of the table `pqauth_signing_keys` (CRY-4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredSigningKey {
    /// The RFC 9964 thumbprint of the public key.
    pub kid: String,
    /// The public key.
    pub public_key: VerifyingKey,
    /// Who holds the private key.
    pub private_key: PrivateKey,
    /// The state.
    pub state: SigningKeyState,
    /// The time of creation.
    pub created_at: Timestamp,
    /// The time when the key starts to sign. For an active key, the time when it started.
    pub activate_at: Timestamp,
    /// The time when the key stopped signing, for a key that is retiring or retired.
    pub retire_at: Option<Timestamp>,
    /// The time when the key leaves the key set, for a key that is retiring or retired.
    pub remove_at: Option<Timestamp>,
}

impl StoredSigningKey {
    /// Gives the public data of the key, for a list.
    #[must_use]
    pub fn info(&self) -> SigningKeyInfo {
        SigningKeyInfo {
            kid: self.kid.clone(),
            state: self.state,
            external: matches!(self.private_key, PrivateKey::External(_)),
            created_at: self.created_at,
            activate_at: self.activate_at,
            retire_at: self.retire_at,
            remove_at: self.remove_at,
        }
    }
}

/// The repository trait of the signing keys (STO-2).
pub trait TokenStore: MaybeSend + MaybeSync {
    /// Gives each key that is not retired, from the oldest to the newest. One statement.
    fn list_live_signing_keys(&self) -> BoxFuture<'_, Result<Vec<StoredSigningKey>, StoreError>>;

    /// Gives each key, from the oldest to the newest. One statement.
    fn list_signing_keys(&self) -> BoxFuture<'_, Result<Vec<StoredSigningKey>, StoreError>>;

    /// Writes the active key `key` if no key is active. One conditional statement.
    ///
    /// Gives `false`, and writes nothing, if a key is active, or if the `kid` exists.
    fn insert_active_signing_key<'a>(
        &'a self,
        key: &'a StoredSigningKey,
    ) -> BoxFuture<'a, Result<bool, StoreError>>;

    /// Writes the published key `key` if `active` is the active key and no key is published.
    /// One conditional statement.
    ///
    /// Gives `false`, and writes nothing, if a different instance changed the keys, or if
    /// the `kid` exists.
    fn insert_published_signing_key<'a>(
        &'a self,
        key: &'a StoredSigningKey,
        active: &'a str,
    ) -> BoxFuture<'a, Result<bool, StoreError>>;

    /// Makes the published key `kid` the active key. One batch.
    ///
    /// The key that was active becomes `retiring`: it stops at `now`, it leaves the key set
    /// at `remove_at`, and the batch erases its seed. Gives `false`, and writes nothing, if
    /// `kid` is not published.
    fn activate_signing_key<'a>(
        &'a self,
        kid: &'a str,
        now: Timestamp,
        remove_at: Timestamp,
    ) -> BoxFuture<'a, Result<bool, StoreError>>;

    /// Retires the key `kid` at `now`, in each state, and erases its seed. One statement.
    ///
    /// Gives `false`, and writes nothing, if the key is retired already or if it does not
    /// exist.
    fn revoke_signing_key<'a>(
        &'a self,
        kid: &'a str,
        now: Timestamp,
    ) -> BoxFuture<'a, Result<bool, StoreError>>;

    /// Retires each `retiring` key whose `remove_at` is `now` or before. One statement.
    /// Gives the count of rows.
    fn retire_signing_keys(&self, now: Timestamp) -> BoxFuture<'_, Result<u64, StoreError>>;

    /// Replaces the sealed seed of `kid` with `seed`, if the row has the key version
    /// `expected` (CRY-3). One conditional statement. Gives `false` if it writes nothing.
    fn reseal_signing_key<'a>(
        &'a self,
        kid: &'a str,
        expected: u32,
        seed: &'a Sealed,
    ) -> BoxFuture<'a, Result<bool, StoreError>>;

    /// Gives the count of the sealed seeds with the root key version `version` (CRY-3).
    fn count_signing_keys_with_key_version(
        &self,
        version: u32,
    ) -> BoxFuture<'_, Result<u64, StoreError>>;
}
