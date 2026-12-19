//! The migration files of the SQLite store on D1 (STO-7, STO-13, STO-17).

use pqauth_store_d1::D1Store;
use serde_json::Value as Json;
use worker::D1Database;
use worker::wasm_bindgen::JsCast as _;

use crate::check::{Check, contains, equal};
use crate::database::{Batch, Value, count, query};
use crate::kernel_races::{at, text};
use crate::migrations::{FILES, File, statements};
use crate::serve::Context;
use crate::sql_files::{REFUSED, SQL_FILES, parameters};

const PREPARE: &str = include_str!("../../../storage/sqlite/sql/runner/migrations_prepare.sql");
const RECORD: &str = include_str!("../../../storage/sqlite/sql/runner/migration_record.sql");

/// Adds the statement that records `file`. The checksum is not important here.
fn record(batch: &mut Batch, file: File, version: i64) {
    let checksum = Value::Blob(vec![0; 32]);
    batch.add(
        RECORD,
        [file.path.into(), version.into(), checksum, 1.into()],
    );
}

/// Applies each migration file with the runner of the D1 store (STO-7).
pub(crate) async fn migrate(db: &D1Database) -> Check {
    // The store takes the binding, and the type of the binding has no copy.
    let store = D1Store::new(D1Database::unchecked_from_js(db.as_ref().clone()));
    let applied = store.migrate(at(0)?).await;
    applied.map(drop).map_err(text)
}

/// Applies the migration files `files`. One batch has the statements of one file and its record.
async fn apply(db: &D1Database, files: &[File]) -> Check {
    for file in files {
        let mut batch = Batch::default();
        for sql in statements(file.sql) {
            batch.add(sql, []);
        }
        record(&mut batch, *file, 1);
        let applied = batch.run(db).await;
        applied.map_err(|error| format!("{}: {error}", file.path))?;
    }
    Ok(())
}

/// Examines that the database has each table of the files, and that each one is `STRICT`.
async fn examine(db: &D1Database) -> Check {
    let expected = FILES.iter().flat_map(|file| file.sql.lines());
    let expected = expected
        .filter(|line| line.starts_with("CREATE TABLE"))
        .count();
    let strict = "sqlite_master WHERE type = 'table' AND name LIKE 'pqauth_%'
        AND name <> 'pqauth_migrations' AND sql LIKE '%) STRICT'";
    let found = count(db, strict).await?;
    equal(&usize::try_from(found).ok(), &Some(expected))?;
    equal(&count(db, "pqauth_migrations").await?, &11)
}

pub(crate) async fn sto_17_d1_applies_each_migration_of_the_sqlite_store(
    context: Context,
) -> Check {
    migrate(&context.db).await?;
    examine(&context.db).await
}

/// This test sends each statement alone. Thus the error has each statement that D1 refuses.
pub(crate) async fn sto_17_d1_refuses_no_statement_of_a_migration(context: Context) -> Check {
    let mut errors = Vec::new();
    let mut sent = 0;
    for file in FILES {
        for sql in statements(file.sql) {
            sent += 1;
            if let Err(error) = query(&context.db, sql, []).await {
                errors.push(format!("{}: {error}: {sql}", file.path));
            }
        }
    }
    equal(&errors, &Vec::new())?;
    equal(&(sent > 50), &true)
}

/// The local runtime also runs a file as one statement of a batch. The split is not necessary.
pub(crate) async fn sto_17_a_full_migration_file_can_be_one_statement(context: Context) -> Check {
    query(&context.db, PREPARE, []).await?;
    for file in FILES {
        let mut batch = Batch::default();
        batch.add(file.sql, []);
        record(&mut batch, *file, 1);
        let applied = batch.run(&context.db).await;
        applied.map_err(|error| format!("{}: {error}", file.path))?;
    }
    examine(&context.db).await
}

/// Gives the name of each table and of each index of pqauth that is not in `known`.
async fn objects(db: &D1Database, known: &[Json]) -> Check<Vec<Json>> {
    let sql = "SELECT name FROM sqlite_master WHERE tbl_name LIKE 'pqauth_%' ORDER BY name";
    let mut found = query(db, sql, []).await?;
    found.retain(|object| !known.contains(object));
    Ok(found)
}

/// The record of a migration is the last statement of its batch. Here, the record exists before
/// the batch. Thus all the tables and the indexes of the file are successful writes, and then the
/// record fails. The rollback must remove all of them.
pub(crate) async fn sto_7_a_record_that_fails_rolls_the_tables_of_the_migration_back(
    context: Context,
) -> Check {
    let db = &context.db;
    let (last, files) = FILES.split_last().ok_or("no migration file")?;
    query(db, PREPARE, []).await?;
    apply(db, files).await?;
    let mut first = Batch::default();
    record(&mut first, *last, 1);
    first.run(db).await?;
    let before = objects(db, &[]).await?;
    let Err(error) = apply(db, &[*last]).await else {
        return Err("D1 accepted a second record of a migration".to_owned());
    };
    let expected =
        "UNIQUE constraint failed: pqauth_migrations.namespace, pqauth_migrations.version";
    contains(&error, expected)?;
    equal(&objects(db, &before).await?, &Vec::new())?;
    // The file makes tables and indexes. Thus the empty list above has a meaning.
    query(
        db,
        "DELETE FROM pqauth_migrations WHERE namespace = ?",
        [last.path.into()],
    )
    .await?;
    apply(db, &[*last]).await?;
    let made = objects(db, &before).await?.len();
    equal(&(made >= statements(last.sql).len()), &true)?;
    examine(db).await
}

/// Compiles `files` on D1 with `EXPLAIN`, which does not execute the statement.
async fn compile(db: &D1Database, files: &[(&str, &str)]) -> Check {
    let mut batch = Batch::default();
    for (_, sql) in files {
        let values = std::iter::repeat_n(Value::Null, parameters(sql));
        batch.add(&format!("EXPLAIN {sql}"), values);
    }
    batch.run(db).await.map(drop)
}

/// One batch is one query. 15 batches and the migrations are less than the 50 queries of a
/// request on the free plan. If a batch fails, the test compiles its 20 files one at a time,
/// because the error of a batch does not name the statement.
pub(crate) async fn sto_18_d1_compiles_each_sql_file_of_the_sqlite_store(
    context: Context,
) -> Check {
    let db = &context.db;
    migrate(db).await?;
    let (refused, files): (Vec<_>, Vec<_>) = SQL_FILES
        .iter()
        .copied()
        .partition(|(path, _)| REFUSED.contains(path));
    for batch in files.chunks(20) {
        if compile(db, batch).await.is_ok() {
            continue;
        }
        for file in batch {
            let compiled = compile(db, &[*file]).await;
            compiled.map_err(|error| format!("{}: {error}", file.0))?;
        }
        return Err("a batch failed, but each of its files compiles".to_owned());
    }
    // The list of the exceptions must not have a file that D1 accepts.
    equal(&refused.len(), &REFUSED.len())?;
    for file in refused {
        if compile(db, &[file]).await.is_ok() {
            return Err(format!("D1 compiles {}", file.0));
        }
    }
    Ok(())
}
