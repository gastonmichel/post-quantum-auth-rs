//! Tests of the counter functions against the Postgres server of `cargo xtask test`
//! (QA-12, QA-16). These tests do not skip. Run them with `cargo xtask test` in the Nix
//! flake shell.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use chrono::{DateTime, Duration, Utc};
use sqlx::postgres::{PgConnectOptions, PgPool};
use sqlx::{ConnectOptions as _, Connection as _, Executor as _};
use std::str::FromStr as _;

const URL_VARIABLE: &str = "PQAUTH_TEST_POSTGRES_URL";

/// Creates the database `name` as a copy of the migrated template, and connects to it.
/// The name of the test is the name of the database. Thus each test has its own data.
async fn database(name: &str) -> PgPool {
    let url = std::env::var(URL_VARIABLE).unwrap_or_else(|_| {
        panic!(
            "{URL_VARIABLE} is not set. Run the tests with `cargo xtask test` \
             in the Nix flake shell (QA-16)"
        )
    });
    let options = PgConnectOptions::from_str(&url).unwrap();
    // The name comes from the test, not from an input. Thus it is safe in the text.
    let create = format!("CREATE DATABASE {name} TEMPLATE pqauth_template");
    let mut admin = options.connect().await.unwrap();
    admin.execute(sqlx::AssertSqlSafe(create)).await.unwrap();
    admin.close().await.unwrap();
    PgPool::connect_with(options.database(name)).await.unwrap()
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
fn sto_17_counter_increment_counts_in_the_window_and_starts_again_after_it() {
    run(async {
        let pool = database("sto_17_counter_increment").await;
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
