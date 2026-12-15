//! `ApiKeyStore` on Postgres (AKY-1, AKY-3, STO-3, STO-15).

use pqauth_api_keys::store::{ApiKeyStore, ExpiringKey, KeyChanges, StoredApiKey};
use pqauth_core::contracts::KeyOwner;
use pqauth_core::ports::BoxFuture;
use pqauth_core::store::{StoreError, TokenDigest};
use pqauth_types::{ApiKeyId, PrincipalId, PrincipalKind, Timestamp};
use sqlx::types::Uuid;
use time::OffsetDateTime;

use crate::convert::{
    count, id, optional_time, optional_timestamp, time as time_value, timestamp, uuid,
};
use crate::error::store_error;
use crate::store::PgStore;

/// The columns of the two find statements and of the list statement. Each row has one scope.
struct Row {
    id: Uuid,
    owner_id: Uuid,
    kind: String,
    created_by: Option<Uuid>,
    name: String,
    display_prefix: String,
    rate_limit: Option<i64>,
    expires_at: Option<OffsetDateTime>,
    last_used_at: Option<OffsetDateTime>,
    created_at: OffsetDateTime,
    scope: Option<String>,
}

/// Gives the owner of the columns `owner_id` and `kind`.
fn owner(owner: Uuid, kind: &str) -> Result<KeyOwner, StoreError> {
    Ok(KeyOwner {
        id: id(owner)?,
        kind: kind.parse().map_err(|_| StoreError::InvalidRow)?,
    })
}

/// Gives each key of `rows` with its owner and its scopes. The rows of one key are together.
fn keys(rows: Vec<Row>) -> Result<Vec<(StoredApiKey, KeyOwner)>, StoreError> {
    let mut keys: Vec<(StoredApiKey, KeyOwner)> = Vec::new();
    for mut row in rows {
        let key: ApiKeyId = id(row.id)?;
        let scope = row.scope.take();
        match keys.last_mut() {
            Some((last, _)) if last.id == key => last.scopes.extend(scope),
            _ => {
                let owner = owner(row.owner_id, &row.kind)?;
                let key = StoredApiKey {
                    id: key,
                    owner_id: owner.id,
                    created_by: row.created_by.map(id).transpose()?,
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

impl ApiKeyStore for PgStore {
    fn find_key_owner(
        &self,
        principal: PrincipalId,
    ) -> BoxFuture<'_, Result<Option<KeyOwner>, StoreError>> {
        Box::pin(async move {
            let kind = sqlx::query_file_scalar!("sql/api_keys/owner_find.sql", uuid(principal)?)
                .fetch_optional(&self.pool)
                .await
                .map_err(|e| store_error(&e))?;
            let kind = kind.map(|kind| kind.parse::<PrincipalKind>());
            let kind = kind.transpose().map_err(|_| StoreError::InvalidRow)?;
            Ok(kind.map(|kind| KeyOwner {
                id: principal,
                kind,
            }))
        })
    }

    fn create_api_key<'a>(
        &'a self,
        key: &'a StoredApiKey,
        digest: &'a TokenDigest,
        max: u32,
    ) -> BoxFuture<'a, Result<bool, StoreError>> {
        Box::pin(async move {
            // One batch: the lock of the owner, the key with the count, then the scopes
            // (AKY-1, STO-3).
            let mut transaction = self.pool.begin().await.map_err(|e| store_error(&e))?;
            let locked =
                sqlx::query_file_scalar!("sql/api_keys/owner_lock.sql", uuid(key.owner_id)?)
                    .fetch_optional(&mut *transaction)
                    .await
                    .map_err(|e| store_error(&e))?;
            if locked.is_none() {
                return Err(StoreError::Deleted);
            }
            let result = sqlx::query_file!(
                "sql/api_keys/key_create.sql",
                uuid(key.id)?,
                uuid(key.owner_id)?,
                key.created_by.map(uuid).transpose()?,
                key.name,
                key.display_prefix,
                digest.as_bytes().as_slice(),
                key.rate_limit.map(i64::from),
                optional_time(key.expires_at)?,
                time_value(key.created_at)?,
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
                uuid(id)?,
                time_value(now)?,
                time_value(older_than)?,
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
            let rows = sqlx::query_file_as!(Row, "sql/api_keys/keys_list.sql", uuid(owner)?)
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
                sqlx::query_file_as!(Row, "sql/api_keys/key_find.sql", uuid(owner)?, uuid(id)?)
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
            // One batch: the conditional change of the key row, then the new scopes. The first
            // statement locks the key. Thus two changes of the scopes do not mix.
            let mut transaction = self.pool.begin().await.map_err(|e| store_error(&e))?;
            let result = sqlx::query_file!(
                "sql/api_keys/key_update.sql",
                uuid(owner)?,
                uuid(id)?,
                time_value(now)?,
                changes.name.as_deref(),
                changes.rate_limit.is_some(),
                changes.rate_limit.flatten().map(i64::from),
                changes.expires_at.is_some(),
                optional_time(changes.expires_at.flatten())?,
            )
            .execute(&mut *transaction)
            .await
            .map_err(|e| store_error(&e))?;
            if result.rows_affected() != 1 {
                return Ok(false);
            }
            if let Some(scopes) = &changes.scopes {
                sqlx::query_file!("sql/api_keys/scopes_delete.sql", uuid(id)?)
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
            let result = sqlx::query_file!("sql/api_keys/key_delete.sql", uuid(owner)?, uuid(id)?)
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
                uuid(owner)?,
                time_value(now)?,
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
                time_value(now)?,
                time_value(until)?,
                after.map(uuid).transpose()?,
                i64::from(limit),
            )
            .fetch_all(&self.pool)
            .await
            .map_err(|e| store_error(&e))?;
            rows.into_iter()
                .map(|row| {
                    Ok(ExpiringKey {
                        id: id(row.id)?,
                        owner: owner(row.owner_id, &row.kind)?,
                        created_by: row.created_by.map(id).transpose()?,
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
                uuid(id)?,
                time_value(expires_at)?,
                time_value(now)?,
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
                time_value(before)?,
                i64::from(limit),
            )
            .execute(&self.pool)
            .await
            .map_err(|e| store_error(&e))?;
            Ok(result.rows_affected())
        })
    }
}

/// Writes the scopes of the key `key` in the transaction of a batch (STO-3, STO-11).
async fn insert_scopes(
    transaction: &mut sqlx::PgConnection,
    key: ApiKeyId,
    scopes: &[String],
) -> Result<(), StoreError> {
    sqlx::query_file!("sql/api_keys/scopes_create.sql", uuid(key)?, scopes)
        .execute(transaction)
        .await
        .map_err(|e| store_error(&e))?;
    Ok(())
}

/// Counts the rows of `pqauth_api_keys` and `pqauth_api_key_scopes` that a purge of the
/// principal `owner` removes (STO-2, STO-19).
pub(crate) async fn count_purge(
    store: &PgStore,
    owner: impl Into<PrincipalId>,
) -> Result<(i64, i64), StoreError> {
    let owner = uuid(owner.into())?;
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
