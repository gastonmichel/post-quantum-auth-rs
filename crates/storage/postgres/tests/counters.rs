//! Tests of the counter functions against the Postgres server of `cargo xtask test`
//! (QA-12, QA-16). These tests do not skip. Run them with `cargo xtask test` in the Nix
//! flake shell.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use chrono::{DateTime, Duration, Utc};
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

fn at(seconds: i64) -> DateTime<Utc> {
    DateTime::from_timestamp(1_800_000_000 + seconds, 0).unwrap()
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
        let window = Duration::seconds(60);
        let increment = |now: DateTime<Utc>| {
            pqauth_store_postgres::counter_increment(&pool, "sign-in:a", now, now + window)
        };
        assert_eq!(increment(at(0)).await.unwrap(), 1);
        assert_eq!(increment(at(59)).await.unwrap(), 2);
        assert_eq!(increment(at(60)).await.unwrap(), 1);
        assert_eq!(increment(at(61)).await.unwrap(), 2);
    });
}
