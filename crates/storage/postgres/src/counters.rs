//! The SQL counter store on Postgres (STO-8).

use std::sync::Arc;

use pqauth_core::SqlCounters;
use pqauth_core::ports::{BoxFuture, Clock, Entropy, KeyValue, KvError};
use pqauth_store_sql::counters::{CounterDriver, SqlKeyValue};

use sqlx::PgPool;
use time::OffsetDateTime;

use crate::{PgStore, counter_increment, offset_date_time};

/// Deletes at most `limit` counter rows with a window that ended at `now`, and gives
/// the number of rows that it deleted (STO-8, STO-9).
///
/// This is the one helper that runs `counters_delete_expired.sql` (STO-17). The
/// counter store and `MaintenanceStore` call it.
pub(crate) async fn delete_expired_counters(
    pool: &PgPool,
    now: OffsetDateTime,
    limit: i64,
) -> Result<u64, sqlx::Error> {
    let result = sqlx::query_file!("sql/kernel/counters_delete_expired.sql", now, limit)
        .execute(pool)
        .await?;
    Ok(result.rows_affected())
}

/// Each error of the database makes the store not available. Then the kernel
/// uses its local counters (STO-8).
fn unavailable(_error: sqlx::Error) -> KvError {
    KvError::Unavailable
}

impl SqlCounters for PgStore {
    fn into_key_value(
        self: Box<Self>,
        clock: Arc<dyn Clock>,
        entropy: Arc<dyn Entropy>,
    ) -> Arc<dyn KeyValue> {
        Arc::new(SqlKeyValue::new(*self, clock, entropy))
    }
}

impl CounterDriver for PgStore {
    fn increment<'a>(
        &'a self,
        key: &'a str,
        now: i64,
        window_end: i64,
    ) -> BoxFuture<'a, Result<(i64, i64), KvError>> {
        Box::pin(async move {
            counter_increment(&self.pool, key, now, window_end)
                .await
                .map_err(unavailable)
        })
    }

    fn get<'a>(
        &'a self,
        key: &'a str,
        now: i64,
    ) -> BoxFuture<'a, Result<Option<Vec<u8>>, KvError>> {
        Box::pin(async move {
            let now = offset_date_time(now).map_err(unavailable)?;
            let row = sqlx::query_file!("sql/kernel/counter_get.sql", key, now)
                .fetch_optional(&self.pool)
                .await
                .map_err(unavailable)?;
            Ok(row.and_then(|row| row.value))
        })
    }

    fn set<'a>(
        &'a self,
        key: &'a str,
        value: &'a [u8],
        expires_at: i64,
    ) -> BoxFuture<'a, Result<(), KvError>> {
        Box::pin(async move {
            let expires_at = offset_date_time(expires_at).map_err(unavailable)?;
            sqlx::query_file!("sql/kernel/counter_set.sql", key, expires_at, value)
                .execute(&self.pool)
                .await
                .map_err(unavailable)?;
            Ok(())
        })
    }

    fn delete<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<(), KvError>> {
        Box::pin(async move {
            sqlx::query_file!("sql/kernel/counter_delete.sql", key)
                .execute(&self.pool)
                .await
                .map_err(unavailable)?;
            Ok(())
        })
    }

    fn delete_expired(&self, now: i64, limit: i64) -> BoxFuture<'_, Result<(), KvError>> {
        Box::pin(async move {
            let now = offset_date_time(now).map_err(unavailable)?;
            delete_expired_counters(&self.pool, now, limit)
                .await
                .map_err(unavailable)?;
            Ok(())
        })
    }
}
