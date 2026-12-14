//! The databases of the tests (QA-16).

use sqlx::postgres::{PgConnectOptions, PgPool, PgPoolOptions};
use sqlx::{ConnectOptions as _, Connection as _, Executor as _};
use sqlx::{Postgres, Transaction};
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

/// A database that only one test uses. The value drops the database, also when the test fails.
pub struct TestDatabase {
    name: String,
}

impl TestDatabase {
    fn create(prefix: &str, template: &str) -> Self {
        static COUNTER: AtomicU32 = AtomicU32::new(0);
        let counter = COUNTER.fetch_add(1, Ordering::Relaxed);
        let name = format!("{prefix}_{}_{counter}", std::process::id());
        run(admin(format!("CREATE DATABASE {name} TEMPLATE {template}")));
        Self { name }
    }

    /// A copy of the migrated template of `cargo xtask test` (QA-16).
    pub fn migrated(prefix: &str) -> Self {
        Self::create(prefix, "pqauth_template")
    }

    /// A database with no pqauth table.
    pub fn empty(prefix: &str) -> Self {
        Self::create(prefix, "template0")
    }

    pub fn options(&self) -> PgConnectOptions {
        server().database(&self.name)
    }

    pub async fn pool(&self) -> PgPool {
        PgPool::connect_with(self.options()).await.unwrap()
    }

    /// A pool whose connections have the search path `search_path`.
    pub async fn pool_with_search_path(&self, search_path: &str) -> PgPool {
        let options = self.options().options([("search_path", search_path)]);
        PgPoolOptions::new().connect_with(options).await.unwrap()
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

/// A database role with no login that only one test uses (STO-16). The role has no
/// permission on a database other than the permissions of `PUBLIC`. The value drops the
/// role. Make the value before the databases of the test, because a role that owns
/// objects in a database cannot be dropped.
pub struct TestRole {
    name: String,
}

impl TestRole {
    pub fn create(prefix: &str) -> Self {
        static COUNTER: AtomicU32 = AtomicU32::new(0);
        let counter = COUNTER.fetch_add(1, Ordering::Relaxed);
        let name = format!("{prefix}_{}_{counter}", std::process::id());
        run(admin(format!("CREATE ROLE {name} NOLOGIN")));
        Self { name }
    }

    pub fn name(&self) -> &str {
        &self.name
    }
}

impl Drop for TestRole {
    fn drop(&mut self) {
        run(admin(format!("DROP ROLE IF EXISTS {}", self.name)));
    }
}

impl TestDatabase {
    /// A pool whose connections act as the role `role` (SET ROLE).
    pub async fn pool_as(&self, role: &TestRole) -> PgPool {
        let statement = format!("SET ROLE {}", role.name());
        PgPoolOptions::new()
            .after_connect(move |connection, _| {
                let statement = statement.clone();
                Box::pin(async move {
                    // The text has only a role name that the test made. Thus it is safe.
                    connection.execute(sqlx::AssertSqlSafe(statement)).await?;
                    Ok(())
                })
            })
            .connect_with(self.options())
            .await
            .unwrap()
    }
}

pub fn run<F: std::future::Future>(future: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(future)
}

/// Commits `transaction` after a different connection waits for a lock that it holds,
/// or after `task` ends with no wait. Thus a statement that does not wait cannot stop the test.
pub async fn commit_when_a_connection_waits<T>(
    pool: &PgPool,
    transaction: Transaction<'_, Postgres>,
    task: &tokio::task::JoinHandle<T>,
) {
    commit_when_connections_wait(pool, transaction, 1, core::slice::from_ref(task)).await;
}

/// Commits `transaction` after `count` different connections wait for a lock, or after
/// each task of `tasks` ends.
pub async fn commit_when_connections_wait<T>(
    pool: &PgPool,
    transaction: Transaction<'_, Postgres>,
    count: i64,
    tasks: &[tokio::task::JoinHandle<T>],
) {
    while !tasks.iter().all(tokio::task::JoinHandle::is_finished) {
        let waits: i64 = sqlx::query_scalar(include_str!("../sql/lock_waits.sql"))
            .fetch_one(pool)
            .await
            .unwrap();
        if waits >= count {
            break;
        }
        tokio::task::yield_now().await;
    }
    transaction.commit().await.unwrap();
}
