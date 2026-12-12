//! Tests of the counter functions on a SQLite database in memory (QA-3, QA-12).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::str::FromStr as _;

use pqauth_store_sqlite::SqliteStore;
use pqauth_types::Timestamp;
use sqlx::sqlite::{SqliteConnectOptions, SqlitePool, SqlitePoolOptions};

/// A migrated database in memory, with one connection that the pool never closes.
async fn pool() -> SqlitePool {
    let options = SqliteConnectOptions::from_str("sqlite::memory:")
        .unwrap()
        .foreign_keys(true);
    let pool = SqlitePoolOptions::new()
        .max_connections(1)
        .min_connections(1)
        .idle_timeout(None)
        .max_lifetime(None)
        .connect_with(options)
        .await
        .unwrap();
    let now = Timestamp::from_unix_micros(1_796_460_191_000_000).unwrap();
    SqliteStore::new(pool.clone()).migrate(now).await.unwrap();
    pool
}

fn run<F: std::future::Future>(future: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(future)
}

/// The first and the last time that `pqauth_types::Timestamp` permits, in Unix
/// microseconds.
const MIN_MICROS: i64 = -62_167_219_200_000_000;
const MAX_MICROS: i64 = 253_402_300_799_999_999;

/// A time in Unix microseconds, `seconds` after a fixed instant.
fn at(seconds: i64) -> i64 {
    (1_800_000_000 + seconds) * 1_000_000
}

#[test]
fn sto_17_counter_increment_counts_in_the_window_and_starts_again_after_it() {
    run(async {
        let pool = pool().await;
        let window = 60 * 1_000_000;
        let increment = |now: i64| {
            pqauth_store_sqlite::counter_increment(&pool, "sign-in:a", now, now + window)
        };
        assert_eq!(increment(at(0)).await.unwrap(), (1, at(0) + window));
        assert_eq!(increment(at(59)).await.unwrap(), (2, at(0) + window));
        assert_eq!(increment(at(60)).await.unwrap(), (1, at(60) + window));
        assert_eq!(increment(at(61)).await.unwrap(), (2, at(60) + window));
    });
}

#[test]
fn sto_4_counter_increment_compares_times_at_the_limits_and_before_1970() {
    run(async {
        let pool = pool().await;
        let increment = |key, now, window_end| {
            pqauth_store_sqlite::counter_increment(&pool, key, now, window_end)
        };
        assert_eq!(
            increment("limits", MIN_MICROS, MAX_MICROS).await.unwrap(),
            (1, MAX_MICROS)
        );
        assert_eq!(
            increment("limits", MAX_MICROS - 1, MAX_MICROS)
                .await
                .unwrap(),
            (2, MAX_MICROS)
        );
        assert_eq!(
            increment("limits", MAX_MICROS, MAX_MICROS).await.unwrap(),
            (1, MAX_MICROS)
        );
        assert_eq!(
            increment("before-1970", MIN_MICROS, -1).await.unwrap(),
            (1, -1)
        );
        assert_eq!(increment("before-1970", -2, -1).await.unwrap(), (2, -1));
        assert_eq!(increment("before-1970", -1, 0).await.unwrap(), (1, 0));
    });
}

#[test]
fn sto_8_the_counter_table_has_an_index_on_the_window_end() {
    run(async {
        let pool = pool().await;
        // The cleanup of expired rows finds them with this index, not with a scan.
        let indexes: Vec<String> = sqlx::query_scalar(include_str!("sql/index_first_column.sql"))
            .bind("pqauth_counters")
            .bind("window_end")
            .fetch_all(&pool)
            .await
            .unwrap();
        assert_eq!(indexes, ["pqauth_counters_window_end"]);
    });
}
