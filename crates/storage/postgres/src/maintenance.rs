//! `MaintenanceStore` on Postgres (STO-9).

use pqauth_core::maintenance::MaintenanceStore;
use pqauth_core::ports::BoxFuture;
use pqauth_core::store::StoreError;
use pqauth_types::Timestamp;

use crate::convert::time;
use crate::error::store_error;
use crate::store::PgStore;

impl MaintenanceStore for PgStore {
    fn delete_expired_sessions(
        &self,
        now: Timestamp,
        limit: u32,
    ) -> BoxFuture<'_, Result<u64, StoreError>> {
        Box::pin(async move {
            let result = sqlx::query_file!(
                "sql/kernel/sessions_delete_expired.sql",
                time(now)?,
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
                time(now)?,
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
            let result = sqlx::query_file!(
                "sql/kernel/counters_delete_expired.sql",
                time(now)?,
                i64::from(limit),
            )
            .execute(&self.pool)
            .await
            .map_err(|e| store_error(&e))?;
            Ok(result.rows_affected())
        })
    }
}
