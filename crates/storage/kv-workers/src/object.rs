//! The Durable Object of the counters (STO-8).
//!
//! The object runs the statements of the SQLite store on its own database (STO-18). Each command
//! is one statement, and no other command runs between the start and the end of a statement. Thus
//! an increment is atomic. The runtime sends the answer after the write is durable.
//!
//! The object does not read a clock. Each command has its time.

use core::cell::Cell;

use pqauth_core::ports::{BoxFuture, KvError};
use pqauth_core::store::StoreError;
use pqauth_store_sqlite::counters;
use pqauth_store_sqlite::list::{Columns, List, ListStore, Results, Step, Value};
use serde_json::{Value as Json, json};
// The macro `durable_object` uses the name `wasm_bindgen`.
use worker::wasm_bindgen;
use worker::{
    DurableObject, Env, Request, Response, Result as WorkerResult, SqlStorage, SqlStorageValue,
    State, durable_object,
};

const CREATE: &str = include_str!("../sql/counters_create.sql");
#[cfg(feature = "test-support")]
const COUNT: &str = include_str!("../sql/counters_count.sql");

/// The Durable Object that holds the counters and the locks (STO-8).
///
/// The configuration of the Worker must have a binding to this class, and a migration with the
/// class in `new_sqlite_classes`. The macro of the `worker` crate exports the class from the Worker
/// of the application. Only a Worker with a binding to the class can send a command.
///
/// The keys contain personal data (ARC-7).
#[durable_object(fetch)]
#[derive(Debug)]
pub struct CounterObject {
    state: State,
    /// `true` after this instance made sure that the table is there.
    ready: Cell<bool>,
}

impl DurableObject for CounterObject {
    fn new(state: State, _env: Env) -> Self {
        let ready = Cell::new(false);
        Self { state, ready }
    }

    /// Runs one command. The status 400 is an unknown command, and the status 500 is an error of
    /// the database. The text of an error does not contain the key.
    async fn fetch(&self, mut request: Request) -> WorkerResult<Response> {
        let command = request.text().await?;
        let Some(command) = Command::read(&command) else {
            return Response::error("the command is not known", 400);
        };
        let sql = self.state.storage().sql();
        if !self.ready.get() {
            sql.exec(CREATE, None)?;
            self.ready.set(true);
        }
        match command.run(sql).await {
            Ok(answer) => Response::ok(answer.to_string()),
            Err(_) => Response::error("the statement failed", 500),
        }
    }
}

/// A command of the store. Each time is a count of Unix microseconds (STO-4).
enum Command {
    Increment {
        key: String,
        now: i64,
        window_end: i64,
    },
    Get {
        key: String,
        now: i64,
    },
    Set {
        key: String,
        value: Vec<u8>,
        expires_at: i64,
    },
    Delete {
        key: String,
    },
    DeleteExpired {
        now: i64,
        limit: i64,
    },
    #[cfg(feature = "test-support")]
    Count,
}

impl Command {
    /// Reads the JSON text of `store.rs`.
    fn read(text: &str) -> Option<Self> {
        let command: Json = serde_json::from_str(text).ok()?;
        let text = |name| command.get(name)?.as_str().map(str::to_owned);
        let number = |name| command.get(name)?.as_i64();
        Some(match command.get("command")?.as_str()? {
            "increment" => Self::Increment {
                key: text("key")?,
                now: number("now")?,
                window_end: number("window_end")?,
            },
            "get" => Self::Get {
                key: text("key")?,
                now: number("now")?,
            },
            "set" => Self::Set {
                key: text("key")?,
                value: bytes(command.get("value")?)?,
                expires_at: number("expires_at")?,
            },
            "delete" => Self::Delete { key: text("key")? },
            "delete_expired" => Self::DeleteExpired {
                now: number("now")?,
                limit: number("limit")?,
            },
            #[cfg(feature = "test-support")]
            "count" => Self::Count,
            _ => return None,
        })
    }

    async fn run(self, sql: SqlStorage) -> Result<Json, KvError> {
        let store = Database(sql);
        match self {
            Self::Increment {
                key,
                now,
                window_end,
            } => {
                let counted = counters::increment(&store, &key, now, window_end).await?;
                Ok(json!(counted))
            }
            Self::Get { key, now } => Ok(json!(counters::get(&store, &key, now).await?)),
            Self::Set {
                key,
                value,
                expires_at,
            } => {
                counters::set(&store, &key, &value, expires_at).await?;
                Ok(Json::Null)
            }
            Self::Delete { key } => {
                counters::delete(&store, &key).await?;
                Ok(Json::Null)
            }
            Self::DeleteExpired { now, limit } => {
                counters::delete_expired(&store, now, limit).await?;
                Ok(Json::Null)
            }
            #[cfg(feature = "test-support")]
            Self::Count => {
                let rows = store.exec(COUNT, Vec::new());
                let mut rows = rows.map_err(|_| KvError::Unavailable)?;
                let row = rows.pop().ok_or(KvError::Unavailable)?;
                let count = { row }.take::<i64>("count(*)");
                Ok(json!(count.map_err(|_| KvError::Unavailable)?))
            }
        }
    }
}

/// Reads a JSON array of bytes.
pub(crate) fn bytes(value: &Json) -> Option<Vec<u8>> {
    let bytes = value.as_array()?.iter();
    bytes
        .map(|byte| u8::try_from(byte.as_u64()?).ok())
        .collect()
}

/// The database of the object.
struct Database(SqlStorage);

impl Database {
    /// Runs one statement and reads all its rows.
    fn exec(&self, sql: &str, values: Vec<Value>) -> Result<Vec<Columns>, StoreError> {
        let values = values.into_iter().map(parameter);
        let values = values.collect::<Result<Vec<_>, _>>()?;
        let cursor = self.0.exec(sql, values);
        let cursor = cursor.map_err(|_| StoreError::Unavailable)?;
        let names = cursor.column_names();
        let mut rows = Vec::new();
        for row in cursor.raw() {
            let mut columns = Columns::default();
            let row = row.map_err(|_| StoreError::Unavailable)?;
            for (name, value) in names.iter().zip(row) {
                columns.add(name, column(value)?);
            }
            rows.push(columns);
        }
        Ok(rows)
    }
}

/// The object permits only a list of one step with no guard. Each function of the counters has such
/// a list. Thus the object needs no transaction with more than one statement.
impl ListStore for Database {
    fn run_list<'a, T: 'a>(
        &'a self,
        list: List<T>,
    ) -> BoxFuture<'a, Result<Results, Result<T, StoreError>>> {
        Box::pin(async move {
            let mut steps = list.into_steps();
            let (Some(Step::Write(statement) | Step::Read(statement)), true) =
                (steps.pop(), steps.is_empty())
            else {
                return Err(Err(StoreError::Unavailable));
            };
            let rows = self.exec(statement.sql, statement.values).map_err(Err)?;
            let mut results = Results::default();
            results.add(rows);
            Ok(results)
        })
    }
}

/// An integer must be exact as a JavaScript number (STO-13).
fn parameter(value: Value) -> Result<SqlStorageValue, StoreError> {
    Ok(match value {
        Value::Null => SqlStorageValue::Null,
        Value::Integer(value) => {
            SqlStorageValue::try_from_i64(value).map_err(|_| StoreError::InvalidRow)?
        }
        Value::Text(value) => SqlStorageValue::String(value),
        Value::Blob(value) => SqlStorageValue::Blob(value),
    })
}

fn column(value: SqlStorageValue) -> Result<Value, StoreError> {
    Ok(match value {
        SqlStorageValue::Null => Value::Null,
        SqlStorageValue::Integer(value) => Value::Integer(value),
        SqlStorageValue::String(value) => Value::Text(value),
        SqlStorageValue::Blob(value) => Value::Blob(value),
        // A number that is not exact is not an integer here.
        SqlStorageValue::Boolean(_) | SqlStorageValue::Float(_) => {
            return Err(StoreError::InvalidRow);
        }
    })
}
