//! `TokenStore` on SQLite: the signing keys (CRY-3, CRY-4, CRY-13, TOK-2, STO-3).

use pqauth_core::keys::SigningKeyState;
use pqauth_core::ports::BoxFuture;
use pqauth_core::store::StoreError;
use pqauth_crypto::seal::Sealed;
use pqauth_crypto::sig::VerifyingKey;
use pqauth_tokens::store::{PrivateKey, StoredSigningKey, TokenStore};
use pqauth_types::Timestamp;

use crate::convert::{optional_timestamp, timestamp};
use crate::error::store_error;
use crate::store::SqliteStore;

/// The columns that the two list statements give.
struct Row {
    kid: String,
    public_key: Vec<u8>,
    seed_sealed: Option<Vec<u8>>,
    external_key_ref: Option<String>,
    state: String,
    created_at: i64,
    activate_at: i64,
    retire_at: Option<i64>,
    remove_at: Option<i64>,
}

/// Gives the signing key of a row.
fn signing_key(row: Row) -> Result<StoredSigningKey, StoreError> {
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

impl TokenStore for SqliteStore {
    fn list_live_signing_keys(&self) -> BoxFuture<'_, Result<Vec<StoredSigningKey>, StoreError>> {
        Box::pin(async move {
            let rows = sqlx::query_file_as!(Row, "sql/tokens/signing_keys_list_live.sql")
                .fetch_all(&self.pool)
                .await
                .map_err(|e| store_error(&e))?;
            rows.into_iter().map(signing_key).collect()
        })
    }

    fn list_signing_keys(&self) -> BoxFuture<'_, Result<Vec<StoredSigningKey>, StoreError>> {
        Box::pin(async move {
            let rows = sqlx::query_file_as!(Row, "sql/tokens/signing_keys_list.sql")
                .fetch_all(&self.pool)
                .await
                .map_err(|e| store_error(&e))?;
            rows.into_iter().map(signing_key).collect()
        })
    }

    fn insert_active_signing_key<'a>(
        &'a self,
        key: &'a StoredSigningKey,
    ) -> BoxFuture<'a, Result<bool, StoreError>> {
        Box::pin(async move {
            let (seed, version, external) = private_columns(key)?;
            let result = sqlx::query_file!(
                "sql/tokens/signing_key_insert_active.sql",
                key.kid,
                key.public_key.as_bytes(),
                seed,
                version,
                external,
                key.created_at.unix_micros(),
                key.activate_at.unix_micros(),
            )
            .execute(&self.pool)
            .await
            .map_err(|e| store_error(&e))?;
            Ok(result.rows_affected() == 1)
        })
    }

    fn insert_published_signing_key<'a>(
        &'a self,
        key: &'a StoredSigningKey,
        active: &'a str,
    ) -> BoxFuture<'a, Result<bool, StoreError>> {
        Box::pin(async move {
            let (seed, version, external) = private_columns(key)?;
            let result = sqlx::query_file!(
                "sql/tokens/signing_key_insert_published.sql",
                key.kid,
                key.public_key.as_bytes(),
                seed,
                version,
                external,
                key.created_at.unix_micros(),
                key.activate_at.unix_micros(),
                active,
            )
            .execute(&self.pool)
            .await
            .map_err(|e| store_error(&e))?;
            Ok(result.rows_affected() == 1)
        })
    }

    fn activate_signing_key<'a>(
        &'a self,
        kid: &'a str,
        now: Timestamp,
        remove_at: Timestamp,
    ) -> BoxFuture<'a, Result<bool, StoreError>> {
        Box::pin(async move {
            // One batch (TOK-2, STO-3): stop the active key, then start the published key. A
            // key that is not published, and an error, drop the transaction. Then no row
            // changes, thus a crash between the two statements leaves the old active key.
            let mut transaction = self.begin().await.map_err(|e| store_error(&e))?;
            sqlx::query_file!(
                "sql/tokens/signing_key_stop_active.sql",
                now.unix_micros(),
                remove_at.unix_micros(),
                kid,
            )
            .execute(&mut *transaction)
            .await
            .map_err(|e| store_error(&e))?;
            let result = sqlx::query_file!(
                "sql/tokens/signing_key_activate.sql",
                now.unix_micros(),
                kid,
            )
            .execute(&mut *transaction)
            .await;
            let started = match result {
                Ok(result) => result.rows_affected() == 1,
                // A different instance made an active key after the first statement.
                Err(sqlx::Error::Database(error)) if error.is_unique_violation() => false,
                Err(error) => return Err(store_error(&error)),
            };
            if !started {
                return Ok(false);
            }
            transaction.commit().await.map_err(|e| store_error(&e))?;
            Ok(true)
        })
    }

    fn revoke_signing_key<'a>(
        &'a self,
        kid: &'a str,
        now: Timestamp,
    ) -> BoxFuture<'a, Result<bool, StoreError>> {
        Box::pin(async move {
            let result = sqlx::query_file!(
                "sql/tokens/signing_key_revoke.sql",
                now.unix_micros(),
                now.unix_micros(),
                kid,
            )
            .execute(&self.pool)
            .await
            .map_err(|e| store_error(&e))?;
            Ok(result.rows_affected() == 1)
        })
    }

    fn retire_signing_keys(&self, now: Timestamp) -> BoxFuture<'_, Result<u64, StoreError>> {
        Box::pin(async move {
            let result =
                sqlx::query_file!("sql/tokens/signing_keys_retire.sql", now.unix_micros(),)
                    .execute(&self.pool)
                    .await
                    .map_err(|e| store_error(&e))?;
            Ok(result.rows_affected())
        })
    }

    fn reseal_signing_key<'a>(
        &'a self,
        kid: &'a str,
        expected: u32,
        seed: &'a Sealed,
    ) -> BoxFuture<'a, Result<bool, StoreError>> {
        Box::pin(async move {
            let result = sqlx::query_file!(
                "sql/tokens/signing_key_reseal.sql",
                seed.as_bytes(),
                key_version(seed)?,
                kid,
                i64::from(expected),
            )
            .execute(&self.pool)
            .await
            .map_err(|e| store_error(&e))?;
            Ok(result.rows_affected() == 1)
        })
    }

    fn count_signing_keys_with_key_version(
        &self,
        version: u32,
    ) -> BoxFuture<'_, Result<u64, StoreError>> {
        Box::pin(async move {
            let seeds = sqlx::query_file_scalar!(
                "sql/tokens/signing_keys_count_key_version.sql",
                i64::from(version)
            )
            .fetch_one(&self.pool)
            .await
            .map_err(|e| store_error(&e))?;
            u64::try_from(seeds).map_err(|_| StoreError::InvalidRow)
        })
    }
}
