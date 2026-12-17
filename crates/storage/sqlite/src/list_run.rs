//! The lists of statements on SQLite (STO-3). A list is one transaction.

use pqauth_core::ports::{BoxFuture, MaybeSend};
use pqauth_core::store::StoreError;
use sqlx::query::Query;
use sqlx::sqlite::{SqliteArguments, SqliteRow};
use sqlx::{
    Column as _, Row as _, Sqlite, SqliteConnection, SqliteExecutor, TypeInfo as _, ValueRef as _,
};

use crate::error::store_error;
use crate::list::{Columns, List, ListStore, Results, Row, Statement, Step, Value};
use crate::store::SqliteStore;

impl ListStore for SqliteStore {
    fn run_list<'a, T: MaybeSend + 'a>(
        &'a self,
        list: List<T>,
    ) -> BoxFuture<'a, Result<Results, Result<T, StoreError>>> {
        Box::pin(async move {
            let steps = list.into_steps();
            if steps.is_empty() {
                return Ok(Results::default());
            }
            // One statement with no guard is atomic. Thus a read does not take the write lock.
            if let [Step::Write(_) | Step::Read(_)] = steps.as_slice() {
                let mut connection = self.pool.acquire().await.map_err(failed)?;
                return run_steps(&mut connection, steps).await;
            }
            let mut transaction = self.begin().await.map_err(failed)?;
            // A false guard and an error drop the transaction. Then no row changes.
            let results = run_steps(&mut transaction, steps).await?;
            transaction.commit().await.map_err(failed)?;
            Ok(results)
        })
    }
}

/// Runs a list in the open transaction of a function that is not a list at this time (STO-3).
///
/// If a guard is false, the caller must not commit the transaction.
pub(crate) async fn run_on<T>(
    connection: &mut SqliteConnection,
    list: List<T>,
    done: impl FnOnce(Results) -> Result<T, StoreError>,
) -> Result<T, StoreError> {
    match run_steps(connection, list.into_steps()).await {
        Ok(results) => done(results),
        Err(otherwise) => otherwise,
    }
}

/// Runs one write in the open transaction of a function that is not a list at this time
/// (STO-3). Gives the count of the rows that it changed.
pub(crate) async fn execute<'c>(
    executor: impl SqliteExecutor<'c>,
    statement: Statement,
) -> Result<u64, StoreError> {
    let result = query(statement).execute(executor).await;
    Ok(result.map_err(|e| store_error(&e))?.rows_affected())
}

/// Runs one statement that gives rows, as [`execute`].
pub(crate) async fn fetch_all<'c, R: Row>(
    executor: impl SqliteExecutor<'c>,
    statement: crate::list::Query<R>,
) -> Result<Vec<R>, StoreError> {
    let rows = query(statement.into_statement()).fetch_all(executor).await;
    let rows = rows.map_err(|e| store_error(&e))?;
    rows.iter().map(|row| R::read(columns(row)?)).collect()
}

/// Gives the error of the database as the result of the function.
#[expect(
    clippy::needless_pass_by_value,
    reason = "the argument of map_err has this type"
)]
fn failed<T>(error: sqlx::Error) -> Result<T, StoreError> {
    Err(store_error(&error))
}

/// Runs the steps and stops at the first guard that is false.
async fn run_steps<T>(
    connection: &mut SqliteConnection,
    steps: Vec<Step<T>>,
) -> Result<Results, Result<T, StoreError>> {
    let mut results = Results::default();
    for step in steps {
        let mut rows = Vec::new();
        match step {
            Step::Write(statement) => {
                let query = query(statement).execute(&mut *connection);
                query.await.map_err(failed)?;
            }
            Step::WriteOne(statement, otherwise) => {
                let query = query(statement).execute(&mut *connection);
                if query.await.map_err(failed)?.rows_affected() != 1 {
                    return Err(otherwise);
                }
            }
            Step::Exists(statement, otherwise) => {
                let query = query(statement).fetch_optional(&mut *connection);
                if query.await.map_err(failed)?.is_none() {
                    return Err(otherwise);
                }
            }
            Step::Read(statement) => {
                let query = query(statement).fetch_all(&mut *connection);
                for row in query.await.map_err(failed)? {
                    rows.push(columns(&row).map_err(Err)?);
                }
            }
        }
        results.add(rows);
    }
    Ok(results)
}

pub(crate) fn query(statement: Statement) -> Query<'static, Sqlite, SqliteArguments> {
    let mut query = sqlx::query(statement.sql);
    for value in statement.values {
        query = match value {
            Value::Null => query.bind(None::<i64>),
            Value::Integer(value) => query.bind(value),
            Value::Text(value) => query.bind(value),
            Value::Blob(value) => query.bind(value),
        };
    }
    query
}

fn columns(row: &SqliteRow) -> Result<Columns, StoreError> {
    let mut columns = Columns::default();
    for column in row.columns() {
        let at = column.ordinal();
        let raw = row.try_get_raw(at).map_err(|e| store_error(&e))?;
        // The type is the type of this value, not the declared type of the column.
        let value = match raw.type_info().name() {
            _ if raw.is_null() => Ok(Value::Null),
            "INTEGER" => row.try_get(at).map(Value::Integer),
            "TEXT" => row.try_get(at).map(Value::Text),
            "BLOB" => row.try_get(at).map(Value::Blob),
            _ => return Err(StoreError::InvalidRow),
        };
        columns.add(column.name(), value.map_err(|e| store_error(&e))?);
    }
    Ok(columns)
}
