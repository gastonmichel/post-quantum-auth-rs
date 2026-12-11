//! The migration runner on SQLite (STO-7, STO-14, QA-12).

use pqauth_store_sql::{Migration, MigrationDriver as _, MigrationError};
use pqauth_store_sqlite::{CheckError, MIGRATIONS, SqliteStore};
use pqauth_types::Timestamp;
use sqlx::Row as _;

use crate::support::{TestFile, memory_pool, run};

fn now() -> Timestamp {
    Timestamp::from_unix_micros(1_796_460_191_000_000).unwrap()
}

#[test]
fn sto_7_migrate_applies_each_file_on_a_new_database_and_records_it() {
    run(async {
        let store = SqliteStore::new(memory_pool().await);
        assert_eq!(store.migrate(now()).await, Ok(MIGRATIONS.len()));
        assert_eq!(store.migrate(now()).await, Ok(0));
        let applied = store.applied().await.unwrap();
        assert_eq!(applied.len(), MIGRATIONS.len());
        for (row, migration) in applied.iter().zip(MIGRATIONS) {
            assert_eq!(row.checksum, migration.checksum().to_vec());
        }
    });
}

#[test]
fn sto_7_the_check_at_startup_refuses_a_new_database_and_accepts_a_migrated_one() {
    run(async {
        let store = SqliteStore::new(memory_pool().await);
        assert_eq!(
            store.check().await,
            Err(CheckError::Migration(MigrationError::Pending {
                count: MIGRATIONS.len()
            }))
        );
        store.migrate(now()).await.unwrap();
        assert_eq!(store.check().await, Ok(()));
    });
}

#[test]
fn sto_7_a_migration_that_fails_has_no_effect() {
    run(async {
        let pool = memory_pool().await;
        let store = SqliteStore::new(pool.clone());
        let broken = Migration {
            namespace: "kernel",
            version: u32::try_from(MIGRATIONS.len() + 1).unwrap(),
            sql: "CREATE TABLE pqauth_broken (x INTEGER) STRICT; SELECT * FROM pqauth_absent;",
        };
        let list: Vec<Migration> = MIGRATIONS.iter().copied().chain([broken]).collect();
        assert!(
            pqauth_store_sql::migrate(&store, &list, now())
                .await
                .is_err()
        );
        assert_eq!(store.applied().await.unwrap().len(), MIGRATIONS.len());
        let tables = sqlx::query(include_str!("../sql/tables_list.sql"))
            .fetch_all(&pool)
            .await
            .unwrap();
        assert!(
            tables
                .iter()
                .all(|row| row.get::<String, _>("name") != "pqauth_broken")
        );
        assert_eq!(store.check().await, Ok(()));
    });
}

#[test]
fn sto_14_the_check_at_startup_refuses_a_connection_without_foreign_keys() {
    let file = TestFile::new("sto_14_check");
    run(async {
        let store = SqliteStore::new(file.pool().await);
        store.migrate(now()).await.unwrap();
        assert_eq!(store.check().await, Ok(()));
        let off = sqlx::SqlitePool::connect_with(file.options().foreign_keys(false))
            .await
            .unwrap();
        assert_eq!(
            SqliteStore::new(off).check().await,
            Err(CheckError::ForeignKeys)
        );
    });
}

#[test]
fn sto_7_two_runs_at_the_same_time_on_one_new_database_apply_each_migration_one_time() {
    for _ in 0..5 {
        let file = TestFile::new("sto_7_two_runs");
        run(async {
            let first = SqliteStore::new(file.pool().await);
            let second = SqliteStore::new(file.pool().await);
            let one = tokio::spawn(async move { first.migrate(now()).await });
            let two = tokio::spawn(async move { second.migrate(now()).await });
            let (one, two) = (one.await.unwrap(), two.await.unwrap());
            assert!(one.is_ok(), "{one:?}");
            assert!(two.is_ok(), "{two:?}");
            let first = SqliteStore::new(file.pool().await);
            let applied = first.applied().await.unwrap();
            assert_eq!(applied.len(), MIGRATIONS.len());
            assert_eq!(first.check().await, Ok(()));
        });
    }
}
