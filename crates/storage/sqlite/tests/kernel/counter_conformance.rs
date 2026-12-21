//! The counter suite on SQLite, in memory (STO-8, QA-12).

use core::future::Future;
use std::sync::Arc;

use pqauth_core::SqlCounters as _;
use pqauth_core::ports::{BoxFuture, Clock, Entropy, KeyValue};
use pqauth_store_sqlite::SqliteStore;
use pqauth_testkit::conformance::ConformanceCounters;
use pqauth_types::Timestamp;
use sqlx::SqlitePool;

use crate::support::{memory_pool, run};

/// The pool of the counter store under test.
struct Case {
    pool: SqlitePool,
}

impl ConformanceCounters for Case {
    fn counters(&self, clock: Arc<dyn Clock>, entropy: Arc<dyn Entropy>) -> Arc<dyn KeyValue> {
        Box::new(SqliteStore::new(self.pool.clone())).into_key_value(clock, entropy)
    }

    fn counter_rows(&self) -> BoxFuture<'_, u64> {
        Box::pin(async move {
            let rows: i64 = sqlx::query_scalar(include_str!("../sql/counters_count.sql"))
                .fetch_one(&self.pool)
                .await
                .unwrap();
            u64::try_from(rows).unwrap()
        })
    }
}

/// Runs a case on a new migrated database in memory.
fn harness<F: Future<Output = ()>>(case: impl FnOnce(Case) -> F) {
    run(async {
        let pool = memory_pool().await;
        let now = Timestamp::from_unix_micros(1_796_460_191_000_000).unwrap();
        SqliteStore::new(pool.clone()).migrate(now).await.unwrap();
        case(Case { pool }).await;
    });
}

pqauth_testkit::counter_conformance! { harness;
    #[test] fn sto_8_increment_counts_in_the_window_and_gives_the_time_that_remains;
    #[test] fn sto_8_concurrent_increments_give_each_count_one_time;
    #[test] fn sto_8_a_value_stays_until_it_expires_and_delete_removes_it;
    #[test] fn sto_8_a_selected_write_deletes_a_maximum_of_100_expired_rows;
    #[test] fn sto_8_an_increment_of_a_live_value_removes_it_and_starts_a_new_window;
    #[test] fn sto_8_an_increment_of_an_expired_value_removes_it_and_starts_a_new_window;
    #[test] fn sto_8_a_set_on_a_counter_removes_the_count;
    #[test] fn sto_8_a_get_on_a_counter_gives_no_value;
    #[test] fn sto_8_a_delete_of_a_counter_removes_the_count_and_the_window;
}
