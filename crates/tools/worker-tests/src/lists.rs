//! The lists of statements on D1 (STO-3, STO-18). The tests of the SQLite store in
//! `crates/storage/sqlite/tests/kernel/lists.rs` give the same results.

use pqauth_core::store::StoreError;
use pqauth_store_d1::D1Store;
use pqauth_store_sqlite::list::{Columns, List, Query, Row, Statement, Value};
use worker::D1Database;

use crate::applied::migrate;
use crate::check::{Check, equal};
use crate::database::{count, message};
use crate::serve::{Context, database};

/// The largest integer that a JavaScript number has with no change (STO-4).
const MAXIMUM: i64 = (1 << 53) - 1;

/// Writes the counter `key`. A second write of one key is an error of the database.
fn insert(key: &str) -> Statement {
    Statement {
        sql: include_str!("../../../storage/sqlite/tests/sql/counter_insert.sql"),
        values: vec![key.into(), 7_i64.into()],
    }
}

/// Gives a row if the counter `key` exists.
fn find(key: &str) -> Statement {
    Statement {
        sql: include_str!("../../../storage/sqlite/tests/sql/counter_find.sql"),
        values: vec![key.into()],
    }
}

/// Deletes the counter `key`.
fn delete(key: &str) -> Statement {
    Statement {
        sql: include_str!("../../../storage/sqlite/sql/kernel/counter_delete.sql"),
        values: vec![key.into()],
    }
}

/// Runs a list. It gives `Ok("done")` if it completes. Also gives the count of the counters.
async fn run(
    context: Context,
    list: List<&'static str>,
) -> Check<(Result<&'static str, StoreError>, i64)> {
    migrate(&context.db).await?;
    let store = D1Store::new(database(&context.env, context.index).map_err(message)?);
    let found = list.run(&store, |_| Ok("done")).await;
    Ok((found, count(&context.db, "pqauth_counters").await?))
}

pub(crate) async fn sto_3_a_list_with_no_false_guard_writes_each_row(context: Context) -> Check {
    let mut list = List::default();
    list.write(insert("a"));
    list.must_exist(find("a"), Ok("no row"));
    list.write_one(insert("b"), Ok("no change"));
    equal(&run(context, list).await?, &(Ok("done"), 2))
}

pub(crate) async fn sto_3_a_false_guard_for_a_row_gives_its_result_and_changes_no_row(
    context: Context,
) -> Check {
    let mut list = List::default();
    list.write(insert("a"));
    list.must_exist(find("a"), Ok("a different guard"));
    list.must_exist(find("x"), Ok("no row"));
    list.write(insert("b"));
    equal(&run(context, list).await?, &(Ok("no row"), 0))
}

pub(crate) async fn sto_3_a_false_guard_for_a_change_gives_its_result_and_changes_no_row(
    context: Context,
) -> Check {
    let mut list = List::default();
    list.write(insert("a"));
    list.write_one(delete("x"), Err(StoreError::Deleted));
    list.write(insert("b"));
    equal(&run(context, list).await?, &(Err(StoreError::Deleted), 0))
}

pub(crate) async fn sto_3_an_error_of_the_database_in_a_list_changes_no_row(
    context: Context,
) -> Check {
    let mut list = List::default();
    list.write(insert("a"));
    list.write(insert("a"));
    equal(
        &run(context, list).await?,
        &(Err(StoreError::Constraint), 0),
    )
}

/// D1 refuses an empty batch (`sto_13_d1_refuses_an_empty_batch`). Thus the store sends none.
pub(crate) async fn sto_3_an_empty_list_gives_no_error_and_sends_no_batch(
    context: Context,
) -> Check {
    equal(&run(context, List::default()).await?, &(Ok("done"), 0))
}

/// A row with a value of each type of SQLite.
#[derive(Debug, PartialEq)]
struct Types {
    number: i64,
    text: String,
    blob: Vec<u8>,
    null: Option<i64>,
}

impl Row for Types {
    fn read(mut columns: Columns) -> Result<Self, StoreError> {
        Ok(Self {
            number: columns.take("number")?,
            text: columns.take("text")?,
            blob: columns.take("blob")?,
            null: columns.take("null")?,
        })
    }
}

async fn types(db: D1Database) -> Result<Option<Types>, StoreError> {
    let mut list = List::default();
    // The guard is one more statement of the batch. Thus the rows have a different index there.
    list.must_exist(find_one(), Err(StoreError::Deleted));
    let rows = list.read(Query::new(Statement {
        sql: include_str!("../../../storage/sqlite/tests/sql/values_give.sql"),
        values: vec![
            MAXIMUM.into(),
            "x".into(),
            Value::Blob(vec![0, 255]),
            Value::Null,
        ],
    }));
    let store = D1Store::new(db);
    list.run(&store, |mut results| results.first(&rows)).await
}

/// A statement that gives one row in each database.
fn find_one() -> Statement {
    Statement {
        sql: include_str!("../../../storage/sqlite/tests/sql/values_give.sql"),
        values: vec![1_i64.into(), Value::Null, Value::Null, Value::Null],
    }
}

pub(crate) async fn sto_4_a_value_of_each_type_binds_and_reads_back(context: Context) -> Check {
    let expected = Types {
        number: MAXIMUM,
        text: "x".to_owned(),
        blob: vec![0, 255],
        null: None,
    };
    equal(&types(context.db).await, &Ok(Some(expected)))
}

pub(crate) async fn sto_4_the_store_writes_no_integer_that_is_not_exact(context: Context) -> Check {
    let mut statement = insert("a");
    statement.values = vec!["a".into(), (MAXIMUM + 1).into()];
    let mut list = List::default();
    list.write(statement);
    equal(
        &run(context, list).await?,
        &(Err(StoreError::InvalidRow), 0),
    )
}

/// Gives an integer as the column `number`, with no large parameter.
fn large() -> Statement {
    Statement {
        sql: include_str!("../sql/integer_large.sql"),
        values: Vec::new(),
    }
}

pub(crate) async fn sto_4_an_integer_that_is_not_exact_is_an_invalid_row(
    context: Context,
) -> Check {
    let mut list = List::default();
    let rows = list.read(Query::<Number>::new(large()));
    let store = D1Store::new(context.db);
    let found = list.run(&store, |mut results| results.first(&rows)).await;
    equal(&found, &Err(StoreError::InvalidRow))
}

/// A row with one integer.
#[derive(Debug, PartialEq)]
struct Number(i64);

impl Row for Number {
    fn read(mut columns: Columns) -> Result<Self, StoreError> {
        columns.take("number").map(Self)
    }
}
