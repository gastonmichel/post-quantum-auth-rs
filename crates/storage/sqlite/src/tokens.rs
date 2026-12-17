//! The lists of `TokenStore` for SQLite and D1: the signing keys (CRY-3, CRY-4, CRY-13, TOK-2,
//! STO-3, STO-18).
//!
//! The macro [`token_store!`](crate::token_store) makes the implementation of the trait for a
//! store that runs lists.

use pqauth_core::keys::SigningKeyState;
use pqauth_core::store::StoreError;
use pqauth_crypto::seal::Sealed;
use pqauth_crypto::sig::VerifyingKey;
#[doc(hidden)]
pub use pqauth_tokens::store as types;
use pqauth_tokens::store::{PrivateKey, StoredSigningKey};
use pqauth_types::Timestamp;

use crate::convert::{optional_timestamp, timestamp};
use crate::list::{List, ListStore, Query, changes_one, row, statement};
use crate::maintenance::count_changes;

row! { KeyRow {
    kid: String,
    public_key: Vec<u8>,
    seed_sealed: Option<Vec<u8>>,
    external_key_ref: Option<String>,
    state: String,
    created_at: i64,
    activate_at: i64,
    retire_at: Option<i64>,
    remove_at: Option<i64>,
} }
row! { SeedsRow { seeds: i64 } }

/// Gives the signing key of a row.
fn signing_key(row: KeyRow) -> Result<StoredSigningKey, StoreError> {
    let private_key = match (row.seed_sealed, row.external_key_ref) {
        (Some(seed), None) => PrivateKey::Sealed(Sealed::from_bytes(&seed)),
        (None, Some(name)) => PrivateKey::External(name),
        (None, None) => PrivateKey::Erased,
        (Some(_), Some(_)) => return Err(StoreError::InvalidRow),
    };
    Ok(StoredSigningKey {
        kid: row.kid,
        public_key: VerifyingKey::from_bytes(&row.public_key)
            .map_err(|_| StoreError::InvalidRow)?,
        private_key,
        state: SigningKeyState::from_column(&row.state).ok_or(StoreError::InvalidRow)?,
        created_at: timestamp(row.created_at)?,
        activate_at: timestamp(row.activate_at)?,
        retire_at: optional_timestamp(row.retire_at)?,
        remove_at: optional_timestamp(row.remove_at)?,
    })
}

/// The columns `seed_sealed`, `sealed_key_version` and `external_key_ref`.
type PrivateColumns<'a> = (Option<&'a [u8]>, Option<i64>, Option<&'a str>);

/// Gives the columns of the private key of `key`.
fn private_columns(key: &StoredSigningKey) -> Result<PrivateColumns<'_>, StoreError> {
    match &key.private_key {
        PrivateKey::Sealed(seed) => Ok((Some(seed.as_bytes()), Some(key_version(seed)?), None)),
        PrivateKey::External(name) => Ok((None, None, Some(name))),
        PrivateKey::Erased => Ok((None, None, None)),
    }
}

/// Gives the column `sealed_key_version` of a sealed seed.
fn key_version(seed: &Sealed) -> Result<i64, StoreError> {
    let version = seed.key_version().ok_or(StoreError::InvalidRow)?;
    Ok(i64::from(version))
}

pub async fn list_live_signing_keys(
    store: &impl ListStore,
) -> Result<Vec<StoredSigningKey>, StoreError> {
    let live = statement!("sql/tokens/signing_keys_list_live.sql" => KeyRow);
    read_keys(store, live).await
}

pub async fn list_signing_keys(
    store: &impl ListStore,
) -> Result<Vec<StoredSigningKey>, StoreError> {
    let each = statement!("sql/tokens/signing_keys_list.sql" => KeyRow);
    read_keys(store, each).await
}

async fn read_keys(
    store: &impl ListStore,
    keys: Query<KeyRow>,
) -> Result<Vec<StoredSigningKey>, StoreError> {
    let mut list = List::default();
    let rows = list.read(keys);
    list.run(store, |mut results| {
        let rows = results.all(&rows)?;
        rows.into_iter().map(signing_key).collect()
    })
    .await
}

pub async fn insert_active_signing_key(
    store: &impl ListStore,
    key: &StoredSigningKey,
) -> Result<bool, StoreError> {
    let (seed, version, external) = private_columns(key)?;
    let insert = statement!(
        "sql/tokens/signing_key_insert_active.sql",
        key.kid.as_str(),
        key.public_key.as_bytes(),
        seed,
        version,
        external,
        key.created_at.unix_micros(),
        key.activate_at.unix_micros(),
    );
    changes_one(store, insert).await
}

pub async fn insert_published_signing_key(
    store: &impl ListStore,
    key: &StoredSigningKey,
    active: &str,
) -> Result<bool, StoreError> {
    let (seed, version, external) = private_columns(key)?;
    let insert = statement!(
        "sql/tokens/signing_key_insert_published.sql",
        key.kid.as_str(),
        key.public_key.as_bytes(),
        seed,
        version,
        external,
        key.created_at.unix_micros(),
        key.activate_at.unix_micros(),
        active,
    );
    changes_one(store, insert).await
}

pub async fn activate_signing_key(
    store: &impl ListStore,
    kid: &str,
    now: Timestamp,
    remove_at: Timestamp,
) -> Result<bool, StoreError> {
    // Stop the active key, then start the published key (TOK-2). The guard is false if `kid` is
    // not published. If it is published, the first statement stopped each active key. No other
    // write is between the two. Thus the unique index of the active key accepts the new one.
    let mut list = List::default();
    list.write(statement!(
        "sql/tokens/signing_key_stop_active.sql",
        now.unix_micros(),
        remove_at.unix_micros(),
        kid,
    ));
    list.write_one(
        statement!(
            "sql/tokens/signing_key_activate.sql",
            now.unix_micros(),
            kid
        ),
        Ok(false),
    );
    list.run(store, |_| Ok(true)).await
}

pub async fn revoke_signing_key(
    store: &impl ListStore,
    kid: &str,
    now: Timestamp,
) -> Result<bool, StoreError> {
    let revoke = statement!(
        "sql/tokens/signing_key_revoke.sql",
        now.unix_micros(),
        now.unix_micros(),
        kid,
    );
    changes_one(store, revoke).await
}

pub async fn retire_signing_keys(
    store: &impl ListStore,
    now: Timestamp,
) -> Result<u64, StoreError> {
    let retire = statement!("sql/tokens/signing_keys_retire.sql", now.unix_micros());
    count_changes(store, retire).await
}

pub async fn reseal_signing_key(
    store: &impl ListStore,
    kid: &str,
    expected: u32,
    seed: &Sealed,
) -> Result<bool, StoreError> {
    let reseal = statement!(
        "sql/tokens/signing_key_reseal.sql",
        seed.as_bytes(),
        key_version(seed)?,
        kid,
        i64::from(expected),
    );
    changes_one(store, reseal).await
}

pub async fn count_signing_keys_with_key_version(
    store: &impl ListStore,
    version: u32,
) -> Result<u64, StoreError> {
    let mut list = List::default();
    let rows = list.read(statement!(
        "sql/tokens/signing_keys_count_key_version.sql" => SeedsRow,
        i64::from(version)
    ));
    list.run(store, |mut results| {
        let row = results.first(&rows)?.ok_or(StoreError::InvalidRow)?;
        u64::try_from(row.seeds).map_err(|_| StoreError::InvalidRow)
    })
    .await
}

/// Implements `TokenStore` for a store that implements [`ListStore`](crate::list::ListStore)
/// (STO-2, STO-18).
#[doc(hidden)]
#[macro_export]
macro_rules! token_store {
    ($store:ty) => {
        const _: () = {
            use $crate::tokens as lists;
            use $crate::tokens::reexport::{BoxFuture, Sealed, StoreError, Timestamp};
            use $crate::tokens::types::{StoredSigningKey, TokenStore};

            impl TokenStore for $store {
                fn list_live_signing_keys(
                    &self,
                ) -> BoxFuture<'_, Result<Vec<StoredSigningKey>, StoreError>> {
                    Box::pin(lists::list_live_signing_keys(self))
                }

                fn list_signing_keys(
                    &self,
                ) -> BoxFuture<'_, Result<Vec<StoredSigningKey>, StoreError>> {
                    Box::pin(lists::list_signing_keys(self))
                }

                fn insert_active_signing_key<'a>(
                    &'a self,
                    key: &'a StoredSigningKey,
                ) -> BoxFuture<'a, Result<bool, StoreError>> {
                    Box::pin(lists::insert_active_signing_key(self, key))
                }

                fn insert_published_signing_key<'a>(
                    &'a self,
                    key: &'a StoredSigningKey,
                    active: &'a str,
                ) -> BoxFuture<'a, Result<bool, StoreError>> {
                    Box::pin(lists::insert_published_signing_key(self, key, active))
                }

                fn activate_signing_key<'a>(
                    &'a self,
                    kid: &'a str,
                    now: Timestamp,
                    remove_at: Timestamp,
                ) -> BoxFuture<'a, Result<bool, StoreError>> {
                    Box::pin(lists::activate_signing_key(self, kid, now, remove_at))
                }

                fn revoke_signing_key<'a>(
                    &'a self,
                    kid: &'a str,
                    now: Timestamp,
                ) -> BoxFuture<'a, Result<bool, StoreError>> {
                    Box::pin(lists::revoke_signing_key(self, kid, now))
                }

                fn retire_signing_keys(
                    &self,
                    now: Timestamp,
                ) -> BoxFuture<'_, Result<u64, StoreError>> {
                    Box::pin(lists::retire_signing_keys(self, now))
                }

                fn reseal_signing_key<'a>(
                    &'a self,
                    kid: &'a str,
                    expected: u32,
                    seed: &'a Sealed,
                ) -> BoxFuture<'a, Result<bool, StoreError>> {
                    Box::pin(lists::reseal_signing_key(self, kid, expected, seed))
                }

                fn count_signing_keys_with_key_version(
                    &self,
                    version: u32,
                ) -> BoxFuture<'_, Result<u64, StoreError>> {
                    Box::pin(lists::count_signing_keys_with_key_version(self, version))
                }
            }
        };
    };
}

/// The types of the signatures, for the macro `token_store!`.
#[doc(hidden)]
pub mod reexport {
    pub use pqauth_core::ports::BoxFuture;
    pub use pqauth_core::store::StoreError;
    pub use pqauth_crypto::seal::Sealed;
    pub use pqauth_types::Timestamp;
}

#[cfg(not(target_arch = "wasm32"))]
token_store!(crate::SqliteStore);
