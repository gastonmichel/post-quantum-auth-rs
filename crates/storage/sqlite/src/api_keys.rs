//! `ApiKeyStore` on SQLite (AKY-1, AKY-3, STO-3, STO-15).

use pqauth_api_keys::store::{ApiKeyStore, ExpiringKey, KeyChanges, StoredApiKey};
use pqauth_core::contracts::KeyOwner;
use pqauth_core::ports::BoxFuture;
use pqauth_core::store::{StoreError, TokenDigest};
use pqauth_types::{ApiKeyId, PrincipalId, PrincipalKind, Timestamp};

use crate::convert::{count, id, optional_micros, optional_timestamp, text, timestamp};
use crate::error::store_error;
use crate::store::SqliteStore;

/// The columns of the two find statements and of the list statement. Each row has one scope.
struct Row {
    id: String,
    owner_id: String,
    kind: String,
    created_by: Option<String>,
    name: String,
    display_prefix: String,
    rate_limit: Option<i64>,
    expires_at: Option<i64>,
    last_used_at: Option<i64>,
    created_at: i64,
    scope: Option<String>,
}

/// Gives the owner of the columns `owner_id` and `kind`.
fn owner(owner: &str, kind: &str) -> Result<KeyOwner, StoreError> {
    Ok(KeyOwner {
        id: id(owner)?,
        kind: kind.parse().map_err(|_| StoreError::InvalidRow)?,
    })
}

/// Gives each key of `rows` with its owner and its scopes. The rows of one key are together.
fn keys(rows: Vec<Row>) -> Result<Vec<(StoredApiKey, KeyOwner)>, StoreError> {
    let mut keys: Vec<(StoredApiKey, KeyOwner)> = Vec::new();
    for mut row in rows {
        let key: ApiKeyId = id(&row.id)?;
        let scope = row.scope.take();
        match keys.last_mut() {
            Some((last, _)) if last.id == key => last.scopes.extend(scope),
            _ => {
                let owner = owner(&row.owner_id, &row.kind)?;
                let key = StoredApiKey {
                    id: key,
                    owner_id: owner.id,
                    created_by: row.created_by.as_deref().map(id).transpose()?,
                    name: row.name,
                    display_prefix: row.display_prefix,
                    scopes: scope.into_iter().collect(),
                    rate_limit: row.rate_limit.map(count).transpose()?,
                    expires_at: optional_timestamp(row.expires_at)?,
                    last_used_at: optional_timestamp(row.last_used_at)?,
                    created_at: timestamp(row.created_at)?,
                };
                keys.push((key, owner));
            }
        }
    }
    Ok(keys)
}

impl ApiKeyStore for SqliteStore {
    fn find_key_owner(
        &self,
        principal: PrincipalId,
    ) -> BoxFuture<'_, Result<Option<KeyOwner>, StoreError>> {
        Box::pin(find_owner(&self.pool, principal))
    }

    fn create_api_key<'a>(
        &'a self,
        key: &'a StoredApiKey,
        digest: &'a TokenDigest,
        max: u32,
    ) -> BoxFuture<'a, Result<bool, StoreError>> {
        Box::pin(async move {
            // One batch: the check of the owner, the key with the count, then the scopes
            // (AKY-1, STO-3). The transaction has the write lock from its start.
            let mut transaction = self.begin().await.map_err(|e| store_error(&e))?;
            let owner = find_owner(&mut *transaction, key.owner_id).await?;
            if owner.is_none() {
                return Err(StoreError::Deleted);
            }
            let result = sqlx::query_file!(
                "sql/api_keys/key_create.sql",
                text(key.id),
                text(key.owner_id),
                key.created_by.map(text),
                key.name,
                key.display_prefix,
                digest.as_bytes().as_slice(),
                key.rate_limit.map(i64::from),
                optional_micros(key.expires_at),
                key.created_at.unix_micros(),
                text(key.owner_id),
                i64::from(max),
            )
            .execute(&mut *transaction)
            .await
            .map_err(|e| store_error(&e))?;
            if result.rows_affected() != 1 {
                return Ok(false);
            }
            insert_scopes(&mut transaction, key.id, &key.scopes).await?;
            transaction.commit().await.map_err(|e| store_error(&e))?;
            Ok(true)
        })
    }

    fn find_api_key_by_digest<'a>(
        &'a self,
        digest: &'a TokenDigest,
    ) -> BoxFuture<'a, Result<Option<(StoredApiKey, KeyOwner)>, StoreError>> {
        Box::pin(async move {
            let rows = sqlx::query_file_as!(
                Row,
                "sql/api_keys/key_find_by_digest.sql",
                digest.as_bytes().as_slice()
            )
            .fetch_all(&self.pool)
            .await
            .map_err(|e| store_error(&e))?;
            Ok(keys(rows)?.pop())
        })
    }

    fn touch_api_key(
        &self,
        id: ApiKeyId,
        now: Timestamp,
        older_than: Timestamp,
    ) -> BoxFuture<'_, Result<bool, StoreError>> {
        Box::pin(async move {
            let result = sqlx::query_file!(
                "sql/api_keys/key_touch.sql",
                now.unix_micros(),
                text(id),
                older_than.unix_micros(),
            )
            .execute(&self.pool)
            .await
            .map_err(|e| store_error(&e))?;
            Ok(result.rows_affected() == 1)
        })
    }

    fn list_api_keys(
        &self,
        owner: PrincipalId,
    ) -> BoxFuture<'_, Result<Vec<StoredApiKey>, StoreError>> {
        Box::pin(async move {
            let rows = sqlx::query_file_as!(Row, "sql/api_keys/keys_list.sql", text(owner))
                .fetch_all(&self.pool)
                .await
                .map_err(|e| store_error(&e))?;
            Ok(keys(rows)?.into_iter().map(|(key, _)| key).collect())
        })
    }

    fn find_api_key(
        &self,
        owner: PrincipalId,
        id: ApiKeyId,
    ) -> BoxFuture<'_, Result<Option<StoredApiKey>, StoreError>> {
        Box::pin(async move {
            let rows =
                sqlx::query_file_as!(Row, "sql/api_keys/key_find.sql", text(owner), text(id))
                    .fetch_all(&self.pool)
                    .await
                    .map_err(|e| store_error(&e))?;
            Ok(keys(rows)?.pop().map(|(key, _)| key))
        })
    }

    fn update_api_key<'a>(
        &'a self,
        owner: PrincipalId,
        id: ApiKeyId,
        changes: &'a KeyChanges,
        now: Timestamp,
    ) -> BoxFuture<'a, Result<bool, StoreError>> {
        Box::pin(async move {
            // One batch: the conditional change of the key row, then the new scopes. The
            // transaction has the write lock from its start.
            let expires_at = optional_micros(changes.expires_at.flatten());
            let mut transaction = self.begin().await.map_err(|e| store_error(&e))?;
            let result = sqlx::query_file!(
                "sql/api_keys/key_update.sql",
                changes.name.as_deref(),
                changes.rate_limit.is_some(),
                changes.rate_limit.flatten().map(i64::from),
                changes.expires_at.is_some(),
                expires_at,
                changes.expires_at.is_some(),
                expires_at,
                text(owner),
                text(id),
                now.unix_micros(),
            )
            .execute(&mut *transaction)
            .await
            .map_err(|e| store_error(&e))?;
            if result.rows_affected() != 1 {
                return Ok(false);
            }
            if let Some(scopes) = &changes.scopes {
                sqlx::query_file!("sql/api_keys/scopes_delete.sql", text(id))
                    .execute(&mut *transaction)
                    .await
                    .map_err(|e| store_error(&e))?;
                insert_scopes(&mut transaction, id, scopes).await?;
            }
            transaction.commit().await.map_err(|e| store_error(&e))?;
            Ok(true)
        })
    }

    fn delete_api_key(
        &self,
        owner: PrincipalId,
        id: ApiKeyId,
    ) -> BoxFuture<'_, Result<bool, StoreError>> {
        Box::pin(async move {
            let result = sqlx::query_file!("sql/api_keys/key_delete.sql", text(owner), text(id))
                .execute(&self.pool)
                .await
                .map_err(|e| store_error(&e))?;
            Ok(result.rows_affected() == 1)
        })
    }

    fn count_active_api_keys(
        &self,
        owner: PrincipalId,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<u64, StoreError>> {
        Box::pin(async move {
            let keys = sqlx::query_file_scalar!(
                "sql/api_keys/keys_count_active.sql",
                text(owner),
                now.unix_micros(),
            )
            .fetch_one(&self.pool)
            .await
            .map_err(|e| store_error(&e))?;
            u64::try_from(keys).map_err(|_| StoreError::InvalidRow)
        })
    }

    fn list_expiring_api_keys(
        &self,
        now: Timestamp,
        until: Timestamp,
        after: Option<ApiKeyId>,
        limit: u32,
    ) -> BoxFuture<'_, Result<Vec<ExpiringKey>, StoreError>> {
        Box::pin(async move {
            let rows = sqlx::query_file!(
                "sql/api_keys/keys_list_expiring.sql",
                now.unix_micros(),
                until.unix_micros(),
                until.unix_micros().saturating_sub(now.unix_micros()),
                after.map_or_else(String::new, text),
                i64::from(limit),
            )
            .fetch_all(&self.pool)
            .await
            .map_err(|e| store_error(&e))?;
            rows.into_iter()
                .map(|row| {
                    Ok(ExpiringKey {
                        id: id(&row.id)?,
                        owner: owner(&row.owner_id, &row.kind)?,
                        created_by: row.created_by.as_deref().map(id).transpose()?,
                        name: row.name,
                        display_prefix: row.display_prefix,
                        expires_at: timestamp(row.expires_at)?,
                    })
                })
                .collect()
        })
    }

    fn claim_expiry_notice(
        &self,
        id: ApiKeyId,
        expires_at: Timestamp,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<bool, StoreError>> {
        Box::pin(async move {
            let result = sqlx::query_file!(
                "sql/api_keys/notice_claim.sql",
                now.unix_micros(),
                text(id),
                expires_at.unix_micros(),
            )
            .execute(&self.pool)
            .await
            .map_err(|e| store_error(&e))?;
            Ok(result.rows_affected() == 1)
        })
    }

    fn delete_expired_api_keys(
        &self,
        before: Timestamp,
        limit: u32,
    ) -> BoxFuture<'_, Result<u64, StoreError>> {
        Box::pin(async move {
            let result = sqlx::query_file!(
                "sql/api_keys/keys_delete_expired.sql",
                before.unix_micros(),
                before.unix_micros(),
                i64::from(limit),
            )
            .execute(&self.pool)
            .await
            .map_err(|e| store_error(&e))?;
            Ok(result.rows_affected())
        })
    }
}

/// Finds the kind of the principal `principal` if it is not deleted (STO-19).
async fn find_owner(
    executor: impl sqlx::SqliteExecutor<'_>,
    principal: PrincipalId,
) -> Result<Option<KeyOwner>, StoreError> {
    let kind = sqlx::query_file_scalar!("sql/api_keys/owner_find.sql", text(principal))
        .fetch_optional(executor)
        .await
        .map_err(|e| store_error(&e))?;
    let kind = kind.map(|kind| kind.parse::<PrincipalKind>());
    let kind = kind.transpose().map_err(|_| StoreError::InvalidRow)?;
    Ok(kind.map(|kind| KeyOwner {
        id: principal,
        kind,
    }))
}

/// Writes the scopes of the key `key` in the transaction of a batch (STO-3, STO-11).
async fn insert_scopes(
    transaction: &mut sqlx::SqliteConnection,
    key: ApiKeyId,
    scopes: &[String],
) -> Result<(), StoreError> {
    for scope in scopes {
        sqlx::query_file!("sql/api_keys/scope_create.sql", text(key), scope)
            .execute(&mut *transaction)
            .await
            .map_err(|e| store_error(&e))?;
    }
    Ok(())
}

/// Counts the rows of `pqauth_api_keys` and `pqauth_api_key_scopes` that a purge of the
/// principal `owner` removes (STO-2, STO-19).
pub(crate) async fn count_purge(
    store: &SqliteStore,
    owner: impl Into<PrincipalId>,
) -> Result<(i64, i64), StoreError> {
    let owner = text(owner.into());
    let keys = sqlx::query_file_scalar!("sql/api_keys/keys_count_purge.sql", owner)
        .fetch_one(&store.pool)
        .await
        .map_err(|e| store_error(&e))?;
    let scopes = sqlx::query_file_scalar!("sql/api_keys/key_scopes_count_purge.sql", owner)
        .fetch_one(&store.pool)
        .await
        .map_err(|e| store_error(&e))?;
    Ok((keys, scopes))
}
