//! `MaintenanceStore` on SQLite (STO-9).

use pqauth_core::maintenance::MaintenanceStore;
use pqauth_core::ports::BoxFuture;
use pqauth_core::store::StoreError;
use pqauth_types::{Timestamp, UserId};

use crate::convert::{id, text};
use crate::counters::delete_expired_counters;
use crate::error::store_error;
use crate::store::SqliteStore;

impl MaintenanceStore for SqliteStore {
    fn delete_expired_sessions(
        &self,
        now: Timestamp,
        limit: u32,
    ) -> BoxFuture<'_, Result<u64, StoreError>> {
        Box::pin(async move {
            let result = sqlx::query_file!(
                "sql/kernel/sessions_delete_expired.sql",
                now.unix_micros(),
                now.unix_micros(),
                now.unix_micros(),
                now.unix_micros(),
                i64::from(limit),
            )
            .execute(&self.pool)
            .await
            .map_err(|e| store_error(&e))?;
            Ok(result.rows_affected())
        })
    }

    fn delete_expired_challenges(
        &self,
        now: Timestamp,
        limit: u32,
    ) -> BoxFuture<'_, Result<u64, StoreError>> {
        Box::pin(async move {
            let result = sqlx::query_file!(
                "sql/kernel/challenges_delete_expired.sql",
                now.unix_micros(),
                i64::from(limit),
            )
            .execute(&self.pool)
            .await
            .map_err(|e| store_error(&e))?;
            Ok(result.rows_affected())
        })
    }

    fn delete_expired_counters(
        &self,
        now: Timestamp,
        limit: u32,
    ) -> BoxFuture<'_, Result<u64, StoreError>> {
        Box::pin(async move {
            delete_expired_counters(&self.pool, now.unix_micros(), i64::from(limit))
                .await
                .map_err(|e| store_error(&e))
        })
    }

    fn list_deleted_users(
        &self,
        before: Timestamp,
        after: Option<UserId>,
        limit: u32,
    ) -> BoxFuture<'_, Result<Vec<UserId>, StoreError>> {
        Box::pin(async move {
            let after = after.map(text);
            let rows = sqlx::query_file!(
                "sql/kernel/users_list_deleted.sql",
                before.unix_micros(),
                after,
                after,
                i64::from(limit),
            )
            .fetch_all(&self.pool)
            .await
            .map_err(|e| store_error(&e))?;
            rows.into_iter().map(|row| id(&row.id)).collect()
        })
    }

    fn purge_deleted_user(
        &self,
        user: UserId,
        before: Timestamp,
    ) -> BoxFuture<'_, Result<bool, StoreError>> {
        Box::pin(async move {
            let result = sqlx::query_file!(
                "sql/kernel/user_purge_deleted_before.sql",
                text(user),
                before.unix_micros(),
            )
            .execute(&self.pool)
            .await
            .map_err(|e| store_error(&e))?;
            Ok(result.rows_affected() == 1)
        })
    }
}
