//! Tests of the counter functions against the Postgres server of `cargo xtask test`
//! (QA-12, QA-16). These tests do not skip. Run them with `cargo xtask test` in the Nix
//! flake shell.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use sqlx::postgres::{PgConnectOptions, PgPool};
use sqlx::{ConnectOptions as _, Connection as _, Executor as _};
use std::str::FromStr as _;
use std::sync::atomic::{AtomicU32, Ordering};

const URL_VARIABLE: &str = "PQAUTH_TEST_POSTGRES_URL";

fn server() -> PgConnectOptions {
    let url = std::env::var(URL_VARIABLE).unwrap_or_else(|_| {
        panic!(
            "{URL_VARIABLE} is not set. Run the tests with `cargo xtask test` \
             in the Nix flake shell (QA-16)"
        )
    });
    PgConnectOptions::from_str(&url).unwrap()
}

/// Runs one statement on the maintenance database of the server.
async fn admin(statement: String) {
    let mut admin = server().connect().await.unwrap();
    // The text has only a database name that the test made. Thus it is safe.
    admin.execute(sqlx::AssertSqlSafe(statement)).await.unwrap();
    admin.close().await.unwrap();
}

/// A copy of the migrated template that only one test uses (QA-16).
///
/// The name has the process identifier and a counter. Thus a second run on a server
/// that stays gets a different name. The value drops the database, also when the
/// test fails.
struct TestDatabase {
    name: String,
}

impl TestDatabase {
    fn create(prefix: &str) -> Self {
        static COUNTER: AtomicU32 = AtomicU32::new(0);
        let counter = COUNTER.fetch_add(1, Ordering::Relaxed);
        let name = format!("{prefix}_{}_{counter}", std::process::id());
        run(admin(format!(
            "CREATE DATABASE {name} TEMPLATE pqauth_template"
        )));
        Self { name }
    }

    fn name(&self) -> &str {
        &self.name
    }

    fn options(&self) -> PgConnectOptions {
        server().database(&self.name)
    }

    async fn pool(&self) -> PgPool {
        PgPool::connect_with(self.options()).await.unwrap()
    }
}

impl Drop for TestDatabase {
    fn drop(&mut self) {
        // FORCE closes the connections of a pool that is still open.
        run(admin(format!(
            "DROP DATABASE IF EXISTS {} WITH (FORCE)",
            self.name
        )));
    }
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
fn qa_16_each_test_database_has_its_own_name_and_the_guard_drops_it() {
    let first = TestDatabase::create("qa_16_guard");
    let second = TestDatabase::create("qa_16_guard");
    assert_ne!(first.name(), second.name());
    let options = first.options();
    drop(first);
    assert!(run(options.connect()).is_err());
    assert!(run(second.options().connect()).is_ok());
}

#[test]
fn sto_17_counter_increment_counts_in_the_window_and_starts_again_after_it() {
    let database = TestDatabase::create("sto_17_counter_increment");
    run(async {
        let pool = database.pool().await;
        let window = 60 * 1_000_000;
        let increment = |now: i64| {
            pqauth_store_postgres::counter_increment(&pool, "sign-in:a", now, now + window)
        };
        assert_eq!(increment(at(0)).await.unwrap(), (1, at(0) + window));
        assert_eq!(increment(at(59)).await.unwrap(), (2, at(0) + window));
        assert_eq!(increment(at(60)).await.unwrap(), (1, at(60) + window));
        assert_eq!(increment(at(61)).await.unwrap(), (2, at(60) + window));
    });
}

#[test]
fn sto_4_counter_increment_compares_times_at_the_limits_and_before_1970() {
    let database = TestDatabase::create("sto_4_counter_limits");
    run(async {
        let pool = database.pool().await;
        let increment = |key, now, window_end| {
            pqauth_store_postgres::counter_increment(&pool, key, now, window_end)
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
fn sto_8_the_counter_table_is_unlogged_on_postgres() {
    let database = TestDatabase::create("sto_8_unlogged");
    run(async {
        let pool = database.pool().await;
        let persistence: String = sqlx::query_scalar(include_str!("sql/table_persistence.sql"))
            .bind("pqauth_counters")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(persistence, "u");
        let persistence: String = sqlx::query_scalar(include_str!("sql/table_persistence.sql"))
            .bind("pqauth_users")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(persistence, "p");
    });
}

#[test]
fn sto_8_the_counter_table_has_an_index_on_the_window_end() {
    let database = TestDatabase::create("sto_8_window_end_index");
    run(async {
        let pool = database.pool().await;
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
