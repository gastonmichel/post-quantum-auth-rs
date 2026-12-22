//! The lists of statements on D1 (STO-3, STO-18). A list is one batch.
//!
//! D1 gives no control between two statements of a batch. Thus a guard is one more statement,
//! and it gives an error if its condition is false. Then D1 rolls the full batch back. The error
//! has the mark of the guard.

use pqauth_core::ports::BoxFuture;
use pqauth_core::store::StoreError;
use pqauth_store_sqlite::list::{Columns, List, ListStore, Results, Step, Value};
use serde_json::{Map, Value as Json};
use worker::js_sys::Uint8Array;
use worker::wasm_bindgen::JsValue;
use worker::{D1Database, D1PreparedStatement, D1Result};

use crate::D1Store;

const GUARD_CHANGE: &str = include_str!("../sql/guard_change.sql");
const GUARD_EXISTS: &str = include_str!("../sql/guard_exists.sql");

/// The largest integer that a JavaScript number has with no change (STO-4).
const MAXIMUM: u64 = (1 << 53) - 1;

impl ListStore for D1Store {
    fn run_list<'a, T: 'a>(
        &'a self,
        list: List<T>,
    ) -> BoxFuture<'a, Result<Results, Result<T, StoreError>>> {
        Box::pin(run(&self.db, list))
    }
}

async fn run<T>(db: &D1Database, list: List<T>) -> Result<Results, Result<T, StoreError>> {
    let mut batch = Vec::new();
    // For each step, the index of its rows in the batch, if it is a read.
    let mut reads = Vec::new();
    // The result of each guard. The mark of a guard has its index.
    let mut guards = Vec::new();
    for step in list.into_steps() {
        let mut read = None;
        match step {
            Step::Write(statement) => {
                batch.push(bind(db, statement.sql, &statement.values).map_err(Err)?);
            }
            Step::Read(statement) => {
                read = Some(batch.len());
                batch.push(bind(db, statement.sql, &statement.values).map_err(Err)?);
            }
            Step::WriteOne(statement, otherwise) => {
                batch.push(bind(db, statement.sql, &statement.values).map_err(Err)?);
                let values = [Value::Text(mark(guards.len()))];
                batch.push(bind(db, GUARD_CHANGE, &values).map_err(Err)?);
                guards.push(otherwise);
            }
            Step::Exists(mut statement, otherwise) => {
                let sql =
                    GUARD_EXISTS.replacen("\n{query}\n", &format!("\n{}\n", statement.sql), 1);
                statement.values.push(Value::Text(mark(guards.len())));
                batch.push(bind(db, &sql, &statement.values).map_err(Err)?);
                guards.push(otherwise);
            }
        }
        reads.push(read);
    }
    // D1 refuses an empty batch (STO-13).
    if batch.is_empty() {
        return Ok(Results::default());
    }
    let found = match db.batch(batch).await {
        Ok(found) => found,
        Err(error) => {
            let error = match error {
                worker::Error::D1(error) => error.cause(),
                error => error.to_string(),
            };
            let guard = guards.iter().enumerate();
            let guard = guard.map(|(index, _)| index).find(|index| {
                // SQLite writes: bad JSON path: '<mark>'.
                error.contains(&format!("bad JSON path: '{}'", mark(*index)))
            });
            return Err(match guard {
                Some(index) => guards.swap_remove(index),
                None if error.contains("SQLITE_CONSTRAINT") => Err(StoreError::Constraint),
                None => Err(StoreError::Unavailable),
            });
        }
    };
    let mut results = Results::default();
    for read in reads {
        let mut rows = Vec::new();
        if let Some(index) = read {
            // The batch is committed. Thus a row that is not valid does not stop the function (STO-3).
            let found = found.get(index).map(D1Result::results::<Map<String, Json>>);
            let found = found.and_then(Result::ok).ok_or(StoreError::InvalidRow);
            for row in results.keep(found).unwrap_or_default() {
                rows.extend(results.keep(columns(row)));
            }
        }
        results.add(rows);
    }
    Ok(results)
}

fn mark(guard: usize) -> String {
    format!("pqauth_guard:{guard}")
}

fn bind(db: &D1Database, sql: &str, values: &[Value]) -> Result<D1PreparedStatement, StoreError> {
    let values = values.iter().map(parameter);
    let values = values.collect::<Result<Vec<_>, _>>()?;
    let statement = db.prepare(sql).bind(&values);
    statement.map_err(|_| StoreError::Unavailable)
}

/// D1 refuses a `BigInt`. Thus an integer must be exact as a JavaScript number (STO-13).
#[expect(clippy::cast_precision_loss, reason = "the value is below 2^53")]
fn parameter(value: &Value) -> Result<JsValue, StoreError> {
    Ok(match value {
        Value::Null => JsValue::NULL,
        Value::Integer(value) if value.unsigned_abs() > MAXIMUM => {
            return Err(StoreError::InvalidRow);
        }
        Value::Integer(value) => JsValue::from_f64(*value as f64),
        Value::Text(value) => JsValue::from_str(value),
        Value::Blob(value) => Uint8Array::from(value.as_slice()).into(),
    })
}

/// Reads the columns of a row of a batch. The keys are the names of the columns (STO-18).
pub(crate) fn columns(row: Map<String, Json>) -> Result<Columns, StoreError> {
    let mut columns = Columns::default();
    for (name, value) in row {
        let value = match value {
            Json::Null => Value::Null,
            Json::String(text) => Value::Text(text),
            // A number that is not exact is not an integer here, or it is above the maximum.
            Json::Number(number) => match number.as_i64() {
                Some(number) if number.unsigned_abs() <= MAXIMUM => Value::Integer(number),
                _ => return Err(StoreError::InvalidRow),
            },
            Json::Array(bytes) => Value::Blob(
                bytes
                    .iter()
                    .map(|byte| byte.as_u64().and_then(|byte| u8::try_from(byte).ok()))
                    .collect::<Option<_>>()
                    .ok_or(StoreError::InvalidRow)?,
            ),
            _ => return Err(StoreError::InvalidRow),
        };
        columns.add(&name, value);
    }
    Ok(columns)
}

pqauth_store_sqlite::user_store!(D1Store);
pqauth_store_sqlite::session_store!(D1Store);
pqauth_store_sqlite::challenge_store!(D1Store);
pqauth_store_sqlite::device_store!(D1Store);
pqauth_store_sqlite::maintenance_store!(D1Store);
pqauth_store_sqlite::counter_store!(D1Store);
#[cfg(feature = "admin")]
pqauth_store_sqlite::admin_store!(D1Store);
#[cfg(feature = "api-keys")]
pqauth_store_sqlite::api_key_store!(D1Store);
#[cfg(feature = "credentials")]
pqauth_store_sqlite::credential_store!(D1Store);
#[cfg(feature = "oauth-client")]
pqauth_store_sqlite::oauth_client_store!(D1Store);
#[cfg(feature = "oauth-provider")]
pqauth_store_sqlite::oauth_provider_store!(D1Store);
#[cfg(feature = "organizations")]
pqauth_store_sqlite::organization_store!(D1Store);
#[cfg(feature = "organizations")]
pqauth_store_sqlite::invitation_store!(D1Store);
#[cfg(feature = "passkeys")]
pqauth_store_sqlite::passkey_store!(D1Store);
#[cfg(feature = "passwordless")]
pqauth_store_sqlite::passwordless_store!(D1Store);
#[cfg(feature = "tokens")]
pqauth_store_sqlite::token_store!(D1Store);
#[cfg(feature = "two-factor")]
pqauth_store_sqlite::two_factor_store!(D1Store);
