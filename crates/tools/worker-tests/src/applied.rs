//! The migration files of the SQLite store on D1 (STO-7, STO-13, STO-17).

use worker::D1Database;

use crate::check::{Check, equal};
use crate::database::{Batch, Value, count, query};
use crate::migrations::{FILES, File, statements};
use crate::serve::Context;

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

/// Applies each migration file. One batch has the statements of one file and its record.
pub(crate) async fn migrate(db: &D1Database) -> Check {
    query(db, PREPARE, []).await?;
    for file in FILES {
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

/// The record of a migration is in the same batch. Thus a second run changes nothing.
pub(crate) async fn sto_7_a_second_run_of_a_migration_rolls_back(context: Context) -> Check {
    migrate(&context.db).await?;
    let Err(error) = migrate(&context.db).await else {
        return Err("D1 applied a migration two times".to_owned());
    };
    crate::check::contains(&error, "already exists")?;
    examine(&context.db).await
}
