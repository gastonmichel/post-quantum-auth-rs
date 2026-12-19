//! The lists of statements on SQLite (STO-3, STO-18).

use pqauth_core::session::SessionStore as _;
use pqauth_core::store::{Committed, StoreError};
use pqauth_core::user::{User, UserStore as _};
use pqauth_store_sqlite::SqliteStore;
use pqauth_store_sqlite::list::{Columns, List, Query, Row, Statement, Value};
use pqauth_testkit::conformance::ConformanceStore as _;
use pqauth_types::{Email, Timestamp, UserId};

use crate::conformance::{Case, harness};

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

/// A row with one text.
struct Text {
    #[expect(dead_code, reason = "the read of the row must fail")]
    text: String,
}

impl Row for Text {
    fn read(mut columns: Columns) -> Result<Self, StoreError> {
        columns.take("text").map(|text| Self { text })
    }
}

/// Gives a TEXT value that is not UTF-8.
fn not_utf8() -> Query<Text> {
    Query::new(Statement {
        sql: include_str!("../sql/text_not_utf8.sql"),
        values: Vec::new(),
    })
}

#[test]
fn sto_3_a_row_that_pqauth_cannot_read_gives_invalid_row_and_the_writes_stay() {
    harness(|case| async move {
        let mut list = List::default();
        list.write(insert("a"));
        let rows = list.read(not_utf8());
        list.write(insert("b"));
        let found = list
            .run(case.store(), |mut results| {
                results.all(&rows).map(|_| "done")
            })
            .await;
        assert_eq!(found, Err(StoreError::InvalidRow));
        assert!(case.counter_exists("a").await);
        assert!(case.counter_exists("b").await);
    });
}

#[test]
fn sto_3_a_row_that_pqauth_cannot_read_does_not_stop_a_false_guard() {
    harness(|case| async move {
        let mut list = List::default();
        list.write(insert("a"));
        list.read(not_utf8());
        list.must_exist(find("x"), Ok("no row"));
        assert_eq!(run_list(case.store(), list).await, Ok("no row"));
        assert!(!case.counter_exists("a").await);
    });
}

#[test]
fn sto_3_a_false_guard_before_a_row_that_pqauth_cannot_read_gives_its_result() {
    harness(|case| async move {
        let mut list = List::default();
        list.write(insert("a"));
        list.must_exist(find("x"), Ok("no row"));
        list.read(not_utf8());
        assert_eq!(run_list(case.store(), list).await, Ok("no row"));
        assert!(!case.counter_exists("a").await);
    });
}

#[test]
fn sto_3_run_committed_gives_the_readable_rows_and_the_error_of_the_row() {
    harness(|case| async move {
        let mut list = List::default();
        list.write(insert("a"));
        list.read(not_utf8());
        let found = list.run_committed(case.store(), |_| "done").await;
        let parts = ("done", Err(StoreError::InvalidRow));
        assert_eq!(found.map(Committed::into_parts), Ok(parts));
        assert!(case.counter_exists("a").await);
        // A false guard gives no error of a row, because the list is not committed.
        let mut list = List::default();
        list.read(not_utf8());
        list.must_exist(find("x"), Ok("no row"));
        let found = list.run_committed(case.store(), |_| "done").await;
        assert_eq!(found.map(Committed::into_parts), Ok(("no row", Ok(()))));
        // An error of the database is an error of the function.
        let mut list = List::default();
        list.read(not_utf8());
        list.write(insert("a"));
        let found = list.run_committed(case.store(), |_| "done").await;
        assert_eq!(found, Err(StoreError::Constraint));
    });
}

#[test]
fn sto_3_a_row_that_pqauth_cannot_read_does_not_stop_an_error_of_the_database() {
    harness(|case| async move {
        let mut list = List::default();
        list.write(insert("a"));
        list.read(not_utf8());
        list.write(insert("a"));
        assert_eq!(
            run_list(case.store(), list).await,
            Err(StoreError::Constraint)
        );
        assert!(!case.counter_exists("a").await);
    });
}

/// The user of the session tests.
fn ada() -> User {
    let at = Timestamp::from_unix_micros(1_796_460_191_000_000).unwrap();
    User {
        id: UserId::new(at, [1; 10]).unwrap(),
        email: Some(Email::new("ada@example.com")),
        email_verified_at: None,
        name: None,
    }
}

/// Writes the user [`ada`] with one session that pqauth can read and one session whose
/// identifier is not UTF-8.
async fn ada_with_a_corrupt_session(case: &Case) -> User {
    let ada = ada();
    let at = Timestamp::from_unix_micros(1_796_460_191_000_000).unwrap();
    case.store().create_user(&ada, at).await.unwrap();
    let readable = b"00000000-0000-7000-8000-000000000001".to_vec();
    for (n, id) in [(1_u8, readable), (2, vec![0xFF; 36])] {
        sqlx::query(include_str!("../sql/session_insert_bytes.sql"))
            .bind(id)
            .bind(ada.id.to_string())
            .bind(vec![n; 32])
            .execute(&case.pool)
            .await
            .unwrap();
    }
    assert_eq!(sessions(case, &ada).await, 2);
    ada
}

/// Counts the sessions of `user`.
async fn sessions(case: &Case, user: &User) -> i64 {
    sqlx::query_scalar(include_str!("../sql/sessions_count.sql"))
        .bind(user.id.to_string())
        .fetch_one(&case.pool)
        .await
        .unwrap()
}

#[test]
fn sto_3_delete_sessions_deletes_each_session_also_when_one_row_is_corrupt() {
    harness(|case| async move {
        let ada = ada_with_a_corrupt_session(&case).await;
        let found = case.store().delete_sessions(ada.id, None).await;
        assert_eq!(found, Err(StoreError::InvalidRow));
        assert_eq!(sessions(&case, &ada).await, 0);
    });
}

#[test]
fn sto_3_set_user_email_writes_the_address_also_when_one_session_row_is_corrupt() {
    harness(|case| async move {
        let ada = ada_with_a_corrupt_session(&case).await;
        let email = Email::new("ada.new@example.com");
        let at = Timestamp::from_unix_micros(1_796_460_192_000_000).unwrap();
        let found = case.store().set_user_email(ada.id, &email, at).await;
        assert_eq!(found.err(), Some(StoreError::InvalidRow));
        assert_eq!(sessions(&case, &ada).await, 0);
        let changed = case.store().find_user(ada.id).await.unwrap().unwrap();
        assert_eq!(changed.email, Some(email));
    });
}
