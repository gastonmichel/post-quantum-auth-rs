//! The migration runner of the D1 store (STO-7). The tests of the SQLite store in
//! `crates/storage/sqlite/tests/kernel/migrations.rs` give the same results.

use pqauth_core::store::StoreError;
use pqauth_store_d1::{D1Store, MIGRATIONS};
use pqauth_store_sql::{Migration, MigrationDriver as _, MigrationError, plan};
use pqauth_types::Timestamp;
use serde_json::Value as Json;
use worker::D1Database;

use crate::check::{Check, contains, equal};
use crate::database::{Batch, count, message, query};
use crate::kernel_races::{at, text};
use crate::migrations::statements;
use crate::races::race_of;
use crate::serve::{Context, database};

/// The operation of one request of the tests with runs at the same time.
pub(crate) const MIGRATE: &str = "runner_migrate";

/// The count of the runs at the same time.
const RUNS: u64 = 8;

/// The kernel files, with no file of a feature. A build with each cargo feature off has this list.
const KERNEL: &[Migration] = MIGRATIONS.split_at(2).0;

fn now() -> Check<Timestamp> {
    at(0)
}

/// Makes a store on the database of the test.
fn store(context: &Context) -> Check<D1Store> {
    let db = database(&context.env, context.index).map_err(message)?;
    Ok(D1Store::new(db))
}

/// Records the version 1 of `namespace`, and does not apply its file.
async fn record(db: &D1Database, namespace: &str, checksum: &[u8]) -> Check {
    let sql = include_str!("../../../storage/sqlite/tests/sql/migration_insert.sql");
    let values = [namespace.into(), 1.into(), checksum.into(), 1.into()];
    query(db, sql, values).await.map(drop)
}

/// Gives the text `column` of each row.
fn texts(rows: &[Json], column: &str) -> Vec<String> {
    let found = rows.iter().filter_map(|row| row.get(column)?.as_str());
    found.map(str::to_owned).collect()
}

/// Gives the name of each pqauth table.
async fn tables(db: &D1Database) -> Check<Vec<String>> {
    let sql = include_str!("../../../storage/sqlite/tests/sql/tables_list.sql");
    let mut found = texts(&query(db, sql, []).await?, "name");
    found.retain(|name| name.starts_with("pqauth_"));
    Ok(found)
}

/// Describes the schema. The committed file of the SQLite store has the same form (QA-12). D1 keeps
/// the line end of the file `migrations_prepare.sql` in the text of its table, and sqlx does not.
async fn schema(db: &D1Database) -> Check<String> {
    let sql = include_str!("../../../storage/sqlite/tests/sql/schema_describe.sql");
    let lines = texts(&query(db, sql, []).await?, "line");
    let lines: Vec<&str> = lines.iter().map(|line| line.trim_end()).collect();
    Ok(lines.join("\n"))
}

/// The schema of the SQLite store with each feature.
const SCHEMA: &str = include_str!("../../../storage/sqlite/tests/schema.txt");

/// Gives an error if the schema is not the schema of the SQLite store. The error has the first line
/// that is different.
async fn same_schema(db: &D1Database) -> Check {
    let found = schema(db).await?;
    let pairs = found.lines().zip(SCHEMA.lines());
    for (found, expected) in pairs {
        equal(&found, &expected)?;
    }
    equal(&found.lines().count(), &SCHEMA.lines().count())
}

/// Runs one request with a run of the migrations.
pub(crate) async fn call(db: D1Database) -> Check<String> {
    Ok(text(D1Store::new(db).migrate(now()?).await))
}

pub(crate) async fn sto_7_migrate_on_d1_applies_each_file_in_sequence_and_records_it(
    context: Context,
) -> Check {
    let store = store(&context)?;
    equal(&store.migrate(now()?).await, &Ok(MIGRATIONS.len()))?;
    same_schema(&context.db).await?;
    // The sequence of the rowid is the sequence of the writes.
    let sql = "SELECT namespace || ' ' || version AS file, applied_at
        FROM pqauth_migrations ORDER BY rowid";
    let rows = query(&context.db, sql, []).await?;
    let expected = MIGRATIONS.iter();
    let expected: Vec<String> = expected
        .map(|migration| format!("{} {}", migration.namespace, migration.version))
        .collect();
    equal(&texts(&rows, "file"), &expected)?;
    let times = rows.iter().map(|row| row.get("applied_at")?.as_i64());
    let time = Some(now()?.unix_micros());
    equal(&times.collect(), &vec![time; MIGRATIONS.len()])?;
    let applied = store.applied().await.map_err(text)?;
    equal(&applied.len(), &MIGRATIONS.len())?;
    for migration in MIGRATIONS {
        let row = applied
            .iter()
            .find(|row| row.namespace == migration.namespace && row.version == migration.version);
        let checksum = row.map(|row| row.checksum.clone());
        equal(&checksum, &Some(migration.checksum().to_vec()))?;
    }
    Ok(())
}

pub(crate) async fn sto_7_a_second_run_on_d1_changes_nothing(context: Context) -> Check {
    let store = store(&context)?;
    equal(&store.migrate(now()?).await, &Ok(MIGRATIONS.len()))?;
    equal(&store.migrate(at(1)?).await, &Ok(0))?;
    same_schema(&context.db).await?;
    let later = format!(
        "pqauth_migrations WHERE applied_at <> {}",
        now()?.unix_micros()
    );
    equal(&count(&context.db, &later).await?, &0)
}

pub(crate) async fn sto_7_d1_gets_only_the_files_that_it_does_not_have(context: Context) -> Check {
    let store = store(&context)?;
    let first = pqauth_store_sql::migrate(&store, KERNEL, now()?).await;
    equal(&first, &Ok(KERNEL.len()))?;
    let pending = MIGRATIONS.len() - KERNEL.len();
    equal(
        &store.check().await,
        &Err(MigrationError::Pending { count: pending }),
    )?;
    equal(&store.migrate(now()?).await, &Ok(pending))?;
    equal(&store.check().await, &Ok(()))?;
    same_schema(&context.db).await
}

pub(crate) async fn sto_7_the_check_at_startup_on_d1_refuses_a_missing_migration(
    context: Context,
) -> Check {
    let store = store(&context)?;
    let count = MIGRATIONS.len();
    equal(
        &store.check().await,
        &Err(MigrationError::Pending { count }),
    )?;
    // The check writes nothing.
    equal(&tables(&context.db).await?, &Vec::new())?;
    store.migrate(now()?).await.map_err(text)?;
    equal(&store.check().await, &Ok(()))
}

/// The table `pqauth_migrations` exists, and D1 cannot read its rows. The driver gives an error and
/// not an empty list. The text of an error has no effect on the result.
pub(crate) async fn sto_7_a_read_of_the_migrations_that_fails_on_d1_is_an_error(
    context: Context,
) -> Check {
    let store = store(&context)?;
    // The error of the last table has the text of the error for a table that does not exist.
    let tables: [&[&str]; 2] = [
        &["CREATE TABLE pqauth_migrations (x INTEGER) STRICT"],
        &[
            "DROP TABLE pqauth_migrations",
            "CREATE TABLE pqauth_migrations (namespace TEXT, version INTEGER)",
            "INSERT INTO pqauth_migrations (namespace, version) VALUES ('kernel', 1)",
            // SQLite calculates this column only when a statement uses it.
            "ALTER TABLE pqauth_migrations ADD COLUMN checksum BLOB
                AS (json_extract('{}', 'no such table: pqauth_migrations')) VIRTUAL",
        ],
    ];
    for table in tables {
        let mut batch = Batch::default();
        for sql in table {
            batch.add(sql, []);
        }
        batch.run(&context.db).await?;
        equal(&store.applied().await.err(), &Some(StoreError::Unavailable))?;
        let error = MigrationError::Store(StoreError::Unavailable);
        equal(&store.check().await, &Err(error))?;
    }
    Ok(())
}

pub(crate) async fn sto_7_d1_refuses_a_file_with_a_changed_checksum(context: Context) -> Check {
    let store = store(&context)?;
    store.migrate(now()?).await.map_err(text)?;
    let sql = "UPDATE pqauth_migrations SET checksum = ? WHERE namespace = ? AND version = 2";
    let values = [vec![0; 32].as_slice().into(), "kernel".into()];
    query(&context.db, sql, values).await?;
    let changed = MigrationError::Changed {
        namespace: "kernel".to_owned(),
        version: 2,
    };
    equal(&store.check().await, &Err(changed.clone()))?;
    equal(&store.migrate(now()?).await, &Err(changed))
}

pub(crate) async fn sto_7_d1_refuses_a_namespace_that_the_crate_does_not_know(
    context: Context,
) -> Check {
    let store = store(&context)?;
    store.migrate(now()?).await.map_err(text)?;
    record(&context.db, "pqauth_unknown", &[0; 32]).await?;
    let unknown = MigrationError::Unknown {
        namespace: "pqauth_unknown".to_owned(),
        version: 1,
    };
    equal(&store.check().await, &Err(unknown.clone()))?;
    equal(&store.migrate(now()?).await, &Err(unknown))
}

pub(crate) async fn sto_2_d1_ignores_a_namespace_that_is_known_and_disabled(
    context: Context,
) -> Check {
    // A build with each feature on migrated the database earlier.
    store(&context)?.migrate(now()?).await.map_err(text)?;
    let db = database(&context.env, context.index).map_err(message)?;
    let kernel = D1Store::with_migrations(db, KERNEL);
    equal(&kernel.check().await, &Ok(()))?;
    equal(&kernel.migrate(now()?).await, &Ok(0))?;
    // The same build refuses a namespace that the crate does not know.
    record(&context.db, "pqauth_unknown", &[0; 32]).await?;
    let unknown = MigrationError::Unknown {
        namespace: "pqauth_unknown".to_owned(),
        version: 1,
    };
    equal(&kernel.check().await, &Err(unknown))
}

/// The second table of the file is there, and then its last statement fails.
pub(crate) async fn sto_7_a_migration_that_fails_on_d1_has_no_effect(context: Context) -> Check {
    let store = store(&context)?;
    let broken = Migration {
        namespace: "kernel",
        version: 3,
        sql: "CREATE TABLE pqauth_broken (x INTEGER) STRICT;
            CREATE TABLE pqauth_broken_too (x INTEGER) STRICT;
            SELECT * FROM pqauth_absent;",
    };
    let list: Vec<Migration> = MIGRATIONS.iter().copied().chain([broken]).collect();
    equal(
        &pqauth_store_sql::migrate(&store, &list, now()?).await,
        &Err(MigrationError::Store(StoreError::Unavailable)),
    )?;
    // The files before the error stay applied. The schema has no table of the file.
    same_schema(&context.db).await?;
    let applied = store.applied().await.map_err(text)?;
    equal(&applied.len(), &MIGRATIONS.len())?;
    equal(&store.check().await, &Ok(()))
}

/// Two Workers read the list of the applied migrations before one of them writes. Thus the two
/// apply the same file. The statements of this file can run two times with no error.
pub(crate) async fn sto_7_the_second_caller_of_one_migration_on_d1_gets_no_error(
    context: Context,
) -> Check {
    let store = store(&context)?;
    store.migrate(now()?).await.map_err(text)?;
    let repeat = Migration {
        namespace: "kernel",
        version: 3,
        sql: "CREATE TABLE IF NOT EXISTS pqauth_repeat (x INTEGER) STRICT;
            INSERT INTO pqauth_repeat (x) VALUES (1);",
    };
    equal(&store.apply(&repeat, now()?).await, &Ok(()))?;
    equal(&store.apply(&repeat, at(1)?).await, &Ok(()))?;
    // The rollback removed the writes of the second caller.
    equal(&count(&context.db, "pqauth_repeat").await?, &1)?;
    // A different file with the same version is an error, and it has no effect.
    let different = Migration {
        sql: "CREATE TABLE pqauth_different (x INTEGER) STRICT;",
        ..repeat
    };
    equal(
        &store.apply(&different, now()?).await,
        &Err(StoreError::Constraint),
    )?;
    let found = tables(&context.db).await?;
    equal(&found.contains(&"pqauth_different".to_owned()), &false)
}

pub(crate) async fn sto_7_runs_at_the_same_time_on_d1_apply_each_migration_one_time(
    context: Context,
) -> Check {
    let found = race_of(&context, MIGRATE, RUNS).await?;
    equal(&u64::try_from(found.len()).ok(), &Some(RUNS))?;
    let mut counts = Vec::new();
    for run in &found {
        let count = run
            .strip_prefix("Ok(")
            .and_then(|run| run.strip_suffix(')'));
        let count = count.and_then(|count| count.parse::<usize>().ok());
        // A run counts the migrations that the database did not have when the run read the list.
        let count = count.filter(|count| *count <= MIGRATIONS.len());
        counts.push(count.ok_or_else(|| format!("found {run:?}, expected a correct count"))?);
    }
    // The first run that reads the list finds no migration.
    equal(&counts.contains(&MIGRATIONS.len()), &true)?;
    equal(&store(&context)?.check().await, &Ok(()))?;
    let records = count(&context.db, "pqauth_migrations").await?;
    equal(&usize::try_from(records).ok(), &Some(MIGRATIONS.len()))?;
    same_schema(&context.db).await
}

/// The command `auth migrate --plan` calls these functions (PLT-3).
pub(crate) async fn sto_7_the_plan_on_d1_gives_the_sql_and_changes_nothing(
    context: Context,
) -> Check {
    let store = store(&context)?;
    let applied = store.applied().await.map_err(text)?;
    let pending = plan(MIGRATIONS, &applied).map_err(text)?;
    let script = store.plan_script(&pending, now()?);
    equal(&tables(&context.db).await?, &Vec::new())?;
    for migration in MIGRATIONS {
        contains(&script, migration.sql)?;
    }
    // D1 refuses a transaction statement (STO-13). An external tool runs the text with no change.
    let mut batch = Batch::default();
    for sql in statements(&script) {
        batch.add(sql, []);
    }
    batch.run(&context.db).await?;
    equal(&store.check().await, &Ok(()))?;
    equal(&store.migrate(now()?).await, &Ok(0))?;
    same_schema(&context.db).await
}
