//! The lists of statements on SQLite (STO-3, STO-18).

use pqauth_core::store::StoreError;
use pqauth_store_sqlite::SqliteStore;
use pqauth_store_sqlite::list::{Columns, List, Query, Row, Statement, Value};
use pqauth_testkit::conformance::ConformanceStore as _;

use crate::conformance::harness;

/// Writes the counter `key`. A second write of one key is an error of the database.
fn insert(key: &str) -> Statement {
    Statement {
        sql: include_str!("../sql/counter_insert.sql"),
        values: vec![key.into(), 7_i64.into()],
    }
}

/// Gives a row if the counter `key` exists.
fn find(key: &str) -> Statement {
    Statement {
        sql: include_str!("../sql/counter_find.sql"),
        values: vec![key.into()],
    }
}

/// Deletes the counter `key`.
fn delete(key: &str) -> Statement {
    Statement {
        sql: include_str!("../../sql/kernel/counter_delete.sql"),
        values: vec![key.into()],
    }
}

/// Runs a list in a new store. The list gives `Ok("done")` if it completes.
async fn run_list(
    store: &SqliteStore,
    list: List<&'static str>,
) -> Result<&'static str, StoreError> {
    list.run(store, |_| Ok("done")).await
}

#[test]
fn sto_3_a_list_with_no_false_guard_writes_each_row() {
    harness(|case| async move {
        let mut list = List::default();
        list.write(insert("a"));
        list.must_exist(find("a"), Ok("no row"));
        list.write_one(insert("b"), Ok("no change"));
        assert_eq!(run_list(case.store(), list).await, Ok("done"));
        assert!(case.counter_exists("a").await);
        assert!(case.counter_exists("b").await);
    });
}

#[test]
fn sto_3_a_false_guard_gives_its_result_and_changes_no_row() {
    harness(|case| async move {
        let mut absent = List::default();
        absent.write(insert("a"));
        absent.must_exist(find("x"), Ok("no row"));
        absent.write(insert("b"));
        assert_eq!(run_list(case.store(), absent).await, Ok("no row"));
        let mut unchanged = List::default();
        unchanged.write(insert("a"));
        unchanged.write_one(delete("x"), Err(StoreError::Deleted));
        unchanged.write(insert("b"));
        assert_eq!(
            run_list(case.store(), unchanged).await,
            Err(StoreError::Deleted)
        );
        assert!(!case.counter_exists("a").await);
        assert!(!case.counter_exists("b").await);
    });
}

#[test]
fn sto_3_an_error_of_the_database_in_a_list_changes_no_row() {
    harness(|case| async move {
        let mut list = List::default();
        list.write(insert("a"));
        list.write(insert("a"));
        assert_eq!(
            run_list(case.store(), list).await,
            Err(StoreError::Constraint)
        );
        assert!(!case.counter_exists("a").await);
    });
}

#[test]
fn sto_3_an_empty_list_gives_no_error_and_uses_no_connection() {
    harness(|case| async move {
        // A closed pool gives an error for each use of the database.
        case.pool.close().await;
        let mut list = List::default();
        list.write(insert("a"));
        assert_eq!(
            run_list(case.store(), list).await,
            Err(StoreError::Unavailable)
        );
        assert_eq!(run_list(case.store(), List::default()).await, Ok("done"));
    });
}

/// A row with a value of each type of SQLite.
#[derive(Debug)]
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

#[test]
fn sto_4_a_value_of_each_type_binds_and_reads_back() {
    harness(|case| async move {
        let mut list = List::default();
        let rows = list.read(Query::<Types>::new(Statement {
            sql: include_str!("../sql/values_give.sql"),
            values: vec![
                i64::MAX.into(),
                "x".into(),
                Value::Blob(vec![0, 255]),
                Value::Null,
            ],
        }));
        let found = list
            .run(case.store(), |mut results| results.first(&rows))
            .await;
        let found = found.unwrap().unwrap();
        assert_eq!((found.number, found.text.as_str()), (i64::MAX, "x"));
        assert_eq!((found.blob, found.null), (vec![0, 255], None));
    });
}
