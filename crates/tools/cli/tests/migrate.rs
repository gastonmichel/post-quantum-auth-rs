//! The command migrate on SQLite in memory, with the fake clock and the fake entropy
//! source (PLT-3, STO-7).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use core::fmt::Write as _;
use core::str::FromStr as _;
use std::sync::Arc;

use pqauth_cli::{CliError, Command, Migrations};
use pqauth_core::Auth;
use pqauth_store_sql::{Migration, MigrationError};
use pqauth_store_sqlite::{MIGRATIONS, SqliteStore};
use pqauth_testkit::{MemoryKeyValue, TestPorts, fixtures};
use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};

/// A store on a new database in memory, with one connection that never closes.
async fn store() -> SqliteStore {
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
    SqliteStore::new(pool)
}

/// An `Auth` value on `store`, with the fake ports of `ports`.
fn auth(ports: &TestPorts, store: &SqliteStore) -> Auth {
    Auth::builder_unchecked()
        .base_url(fixtures::BASE_URL)
        .unwrap()
        .store(store.clone())
        .keyring(fixtures::keyring())
        .runtime(ports.runtime())
        .entropy(ports.entropy())
        .key_value(MemoryKeyValue::new(Arc::new(ports.clock.clone())))
        .build()
        .unwrap()
}

/// Runs `command` with the migrations `list` of `store`, and gives its output.
async fn run(
    auth: &Auth,
    store: &SqliteStore,
    list: &[Migration],
    command: Command,
) -> Result<String, CliError> {
    let mut out = Vec::new();
    let migrations = Migrations::new(store, list);
    pqauth_cli::run_with(command, auth, Some(migrations), &mut out).await?;
    Ok(String::from_utf8(out).unwrap())
}

fn block_on<F: Future>(future: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(future)
}

/// Makes sure that `text` has the header and the SQL text of each migration of
/// `pending`, and the header of no migration of `applied` (PLT-3, STO-7).
fn assert_plan_has(text: &str, pending: &[Migration], applied: &[Migration]) {
    for m in pending {
        let mut header = String::new();
        writeln!(header, "-- pqauth migration {} {}", m.namespace, m.version).unwrap();
        assert!(text.contains(&header), "{header}");
        assert!(text.contains(m.sql), "{} {}", m.namespace, m.version);
    }
    for m in applied {
        let mut header = String::new();
        writeln!(header, "-- pqauth migration {} {}", m.namespace, m.version).unwrap();
        assert!(!text.contains(&header), "{header}");
    }
}

#[test]
fn plt_3_sto_7_migrate_plan_prints_the_sql_of_each_pending_migration_and_applies_nothing() {
    block_on(async {
        let ports = TestPorts::new();
        let store = store().await;
        let auth = auth(&ports, &store);
        let plan = Command::Migrate { plan: true };
        let text = run(&auth, &store, MIGRATIONS, plan).await.unwrap();
        assert!(MIGRATIONS.iter().all(|m| m.sql.ends_with('\n')));
        assert_plan_has(&text, MIGRATIONS, &[]);
        assert_eq!(
            pqauth_store_sql::check(&store, MIGRATIONS).await,
            Err(MigrationError::Pending {
                count: MIGRATIONS.len()
            })
        );
    });
}

#[test]
fn plt_3_sto_7_migrate_applies_each_pending_migration() {
    block_on(async {
        let ports = TestPorts::new();
        let store = store().await;
        let auth = auth(&ports, &store);
        let migrate = Command::Migrate { plan: false };
        let text = run(&auth, &store, &MIGRATIONS[..1], migrate).await.unwrap();
        assert_eq!(text, "applied 1 migrations\n");
        let text = run(&auth, &store, MIGRATIONS, migrate).await.unwrap();
        assert_eq!(
            text,
            format!("applied {} migrations\n", MIGRATIONS.len() - 1)
        );
        assert_eq!(pqauth_store_sql::check(&store, MIGRATIONS).await, Ok(()));
        let text = run(&auth, &store, MIGRATIONS, migrate).await.unwrap();
        assert_eq!(text, "applied 0 migrations\n");
    });
}

#[test]
fn plt_3_sto_7_migrate_plan_prints_only_the_migrations_that_the_database_did_not_get() {
    block_on(async {
        let ports = TestPorts::new();
        let store = store().await;
        let auth = auth(&ports, &store);
        run(
            &auth,
            &store,
            &MIGRATIONS[..1],
            Command::Migrate { plan: false },
        )
        .await
        .unwrap();
        let plan = Command::Migrate { plan: true };
        let text = run(&auth, &store, MIGRATIONS, plan).await.unwrap();
        assert_plan_has(&text, &MIGRATIONS[1..], &MIGRATIONS[..1]);
        run(&auth, &store, MIGRATIONS, Command::Migrate { plan: false })
            .await
            .unwrap();
        let text = run(&auth, &store, MIGRATIONS, plan).await.unwrap();
        assert_eq!(text, "-- the database has all the pqauth migrations\n");
    });
}

#[test]
fn plt_3_sto_7_migrate_refuses_a_migration_that_changed_after_the_database_got_it() {
    block_on(async {
        let ports = TestPorts::new();
        let store = store().await;
        let auth = auth(&ports, &store);
        run(&auth, &store, MIGRATIONS, Command::Migrate { plan: false })
            .await
            .unwrap();
        let mut changed = MIGRATIONS.to_vec();
        changed[0].sql = "-- a different text\n";
        for plan in [false, true] {
            let error = run(&auth, &store, &changed, Command::Migrate { plan })
                .await
                .unwrap_err();
            assert!(
                matches!(
                    error,
                    CliError::Migration(MigrationError::Changed { version: 1, .. })
                ),
                "{error:?}"
            );
        }
    });
}

/// A pool on a new database in memory, with one connection that never closes.
async fn pool() -> sqlx::SqlitePool {
    let options = SqliteConnectOptions::from_str("sqlite::memory:")
        .unwrap()
        .foreign_keys(true);
    SqlitePoolOptions::new()
        .max_connections(1)
        .min_connections(1)
        .idle_timeout(None)
        .max_lifetime(None)
        .connect_with(options)
        .await
        .unwrap()
}

#[test]
fn plt_3_sto_7_the_plan_on_a_plain_connection_gives_the_database_that_migrate_gives() {
    block_on(async {
        let ports = TestPorts::new();
        let pool = pool().await;
        let store = SqliteStore::new(pool.clone());
        let auth = auth(&ports, &store);
        let plan = Command::Migrate { plan: true };
        let text = run(&auth, &store, MIGRATIONS, plan).await.unwrap();
        // An external tool runs the plan on its own connection.
        sqlx::raw_sql(sqlx::AssertSqlSafe(text))
            .execute(&pool)
            .await
            .unwrap();
        assert_eq!(store.check().await, Ok(()));
        let migrate = Command::Migrate { plan: false };
        let text = run(&auth, &store, MIGRATIONS, migrate).await.unwrap();
        assert_eq!(text, "applied 0 migrations\n");
    });
}

#[test]
fn plt_3_sto_7_the_plan_records_each_migration_with_the_time_of_the_clock_port() {
    block_on(async {
        let ports = TestPorts::new();
        let pool = pool().await;
        let store = SqliteStore::new(pool.clone());
        let auth = auth(&ports, &store);
        let plan = Command::Migrate { plan: true };
        let text = run(&auth, &store, MIGRATIONS, plan).await.unwrap();
        let micros = i64::try_from(fixtures::START.as_micros()).unwrap();
        assert!(text.contains(&micros.to_string()), "{text}");
    });
}

#[test]
fn plt_3_sto_7_migrate_plan_writes_nothing_and_creates_no_migrations_table() {
    block_on(async {
        let ports = TestPorts::new();
        let pool = pool().await;
        let store = SqliteStore::new(pool.clone());
        let auth = auth(&ports, &store);
        let plan = Command::Migrate { plan: true };
        run(&auth, &store, MIGRATIONS, plan).await.unwrap();
        let tables: i64 = sqlx::query_scalar(include_str!("sql/table_count.sql"))
            .bind("pqauth_migrations")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(tables, 0);
    });
}
