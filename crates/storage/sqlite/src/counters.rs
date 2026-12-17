//! The lists of the SQL counter store for SQLite and D1 (STO-8, STO-18).
//!
//! SQLite has no table that all connections share without a log. Thus the counters
//! are in a usual table. The pool of the counters can point at a separate database
//! file (STO-8).
//!
//! The macro [`counter_store!`](crate::counter_store) makes the implementation of the traits for a
//! store that runs lists.

use pqauth_core::ports::KvError;
use pqauth_core::store::StoreError;

use crate::list::{List, ListStore, Query, Statement, row, statement, write};

row! { pub(crate) CounterRow { count: i64, window_end: i64 } }
row! { ValueRow { value: Option<Vec<u8>> } }

/// Each error of the database makes the store not available. Then the kernel
/// uses its local counters (STO-8).
fn unavailable(_error: StoreError) -> KvError {
    KvError::Unavailable
}

pub async fn increment(
    store: &impl ListStore,
    key: &str,
    now: i64,
    window_end: i64,
) -> Result<(i64, i64), KvError> {
    let mut list = List::default();
    let rows = list.read(increment_counter(key, now, window_end));
    list.run(store, |mut results| {
        let row = results.first(&rows)?.ok_or(StoreError::InvalidRow)?;
        Ok((row.count, row.window_end))
    })
    .await
    .map_err(unavailable)
}

pub async fn get(store: &impl ListStore, key: &str, now: i64) -> Result<Option<Vec<u8>>, KvError> {
    let mut list = List::default();
    let rows = list.read(statement!("sql/kernel/counter_get.sql" => ValueRow, key, now));
    list.run(store, |mut results| {
        Ok(results.first(&rows)?.and_then(|row| row.value))
    })
    .await
    .map_err(unavailable)
}

pub async fn set(
    store: &impl ListStore,
    key: &str,
    value: &[u8],
    expires_at: i64,
) -> Result<(), KvError> {
    let set = statement!("sql/kernel/counter_set.sql", key, expires_at, value);
    write(store, set).await.map_err(unavailable)
}

pub async fn delete(store: &impl ListStore, key: &str) -> Result<(), KvError> {
    let delete = statement!("sql/kernel/counter_delete.sql", key);
    write(store, delete).await.map_err(unavailable)
}

pub async fn delete_expired(store: &impl ListStore, now: i64, limit: i64) -> Result<(), KvError> {
    write(store, delete_expired_counters(now, limit))
        .await
        .map_err(unavailable)
}

/// Adds one to the counter `key` in one atomic upsert (STO-8). The times are counts of Unix
/// microseconds.
pub(crate) fn increment_counter(key: &str, now: i64, window_end: i64) -> Query<CounterRow> {
    statement!("sql/kernel/counter_increment.sql" => CounterRow, key, window_end, now, now)
}

/// Deletes at most `limit` counter rows with a window that ended at `now` (STO-8, STO-9). `now`
/// is a count of Unix microseconds. The counter store and `MaintenanceStore` use it.
pub(crate) fn delete_expired_counters(now: i64, limit: i64) -> Statement {
    statement!("sql/kernel/counters_delete_expired.sql", now, now, limit)
}

/// Implements `SqlCounters` and `CounterDriver` for a store that implements
/// [`ListStore`](crate::list::ListStore) (STO-8, STO-18).
#[doc(hidden)]
#[macro_export]
macro_rules! counter_store {
    ($store:ty) => {
        const _: () = {
            use $crate::counters as lists;
            use $crate::counters::reexport::{
                Arc, BoxFuture, Clock, CounterDriver, Entropy, KeyValue, KvError, SqlCounters,
                SqlKeyValue,
            };

            impl SqlCounters for $store {
                fn into_key_value(
                    self: Box<Self>,
                    clock: Arc<dyn Clock>,
                    entropy: Arc<dyn Entropy>,
                ) -> Arc<dyn KeyValue> {
                    Arc::new(SqlKeyValue::new(*self, clock, entropy))
                }
            }

            impl CounterDriver for $store {
                fn increment<'a>(
                    &'a self,
                    key: &'a str,
                    now: i64,
                    window_end: i64,
                ) -> BoxFuture<'a, Result<(i64, i64), KvError>> {
                    Box::pin(lists::increment(self, key, now, window_end))
                }

                fn get<'a>(
                    &'a self,
                    key: &'a str,
                    now: i64,
                ) -> BoxFuture<'a, Result<Option<Vec<u8>>, KvError>> {
                    Box::pin(lists::get(self, key, now))
                }

                fn set<'a>(
                    &'a self,
                    key: &'a str,
                    value: &'a [u8],
                    expires_at: i64,
                ) -> BoxFuture<'a, Result<(), KvError>> {
                    Box::pin(lists::set(self, key, value, expires_at))
                }

                fn delete<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<(), KvError>> {
                    Box::pin(lists::delete(self, key))
                }

                fn delete_expired(
                    &self,
                    now: i64,
                    limit: i64,
                ) -> BoxFuture<'_, Result<(), KvError>> {
                    Box::pin(lists::delete_expired(self, now, limit))
                }
            }
        };
    };
}

/// The types of the signatures, for the macro `counter_store!`.
#[doc(hidden)]
pub mod reexport {
    pub use std::sync::Arc;

    pub use pqauth_core::SqlCounters;
    pub use pqauth_core::ports::{BoxFuture, Clock, Entropy, KeyValue, KvError};
    pub use pqauth_store_sql::counters::{CounterDriver, SqlKeyValue};
}

#[cfg(not(target_arch = "wasm32"))]
counter_store!(crate::SqliteStore);
