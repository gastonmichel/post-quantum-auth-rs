//! The same exchange in a Durable Object with SQLite storage (STO-3, STO-13).
//!
//! `transactionSync` runs a synchronous function in one transaction. Thus Rust decides between
//! the statements, as in the SQLite store. The worker crate has no function for it.

use worker::js_sys::{Function, Reflect};
// The macro `durable_object` uses the name `wasm_bindgen`.
use worker::wasm_bindgen::{self, JsCast, JsValue, closure::Closure};
use worker::{
    DurableObject, Env, Request, Response, Result, SqlStorage, SqlStorageValue, State,
    durable_object,
};

use crate::check::Check;
use crate::database::{Value, message};
use crate::migrations::FILES;
use crate::prototype::{
    CHALLENGE_CLAIM, NewSession, SESSION_CREATE, SESSION_METHOD_CREATE, SOURCE_FIND,
};
use crate::seed::{NOW, SOURCE, USER, challenge, id, session};

/// The challenge that the object has after `/seed`.
pub(crate) const CODE: u64 = 20;

/// The Durable Object of the tests. Its database is in the object.
#[durable_object(fetch)]
pub(crate) struct TestObject {
    state: State,
}

impl DurableObject for TestObject {
    fn new(state: State, _env: Env) -> Self {
        Self { state }
    }

    /// `/seed` makes the tables and the rows. `/exchange/<number>` exchanges the code for the
    /// session `<number>`. `/refused/<number>` does the same, but Rust refuses it at the end.
    /// `/count/<table>` counts the rows.
    #[expect(
        clippy::unused_async_trait_impl,
        reason = "the trait has an async function"
    )]
    async fn fetch(&self, request: Request) -> Result<Response> {
        let path = request.path();
        let sql = self.state.storage().sql();
        let mut parts = path.trim_start_matches('/').split('/');
        let (command, value) = (parts.next().unwrap_or(""), parts.next().unwrap_or(""));
        let number = value.parse().unwrap_or(0);
        let found = match command {
            "seed" => seed(&sql).map(|()| "seeded".to_owned()),
            "exchange" => self.exchange(number, true).map(|done| done.to_string()),
            "refused" => self.exchange(number, false).map(|done| done.to_string()),
            "count" => count(&sql, value).map(|count| count.to_string()),
            _ => Err(format!("no command {path}")),
        };
        match found {
            Ok(text) => Response::ok(text),
            Err(text) => Response::error(text, 500),
        }
    }
}

impl TestObject {
    /// Exchanges the code in one `transactionSync`. Gives `false` if a step does not apply.
    fn exchange(&self, number: u64, accept: bool) -> Check<bool> {
        let sql = self.state.storage().sql();
        let new = session(number);
        self.transaction(move || Ok(exchange(&sql, &new)? && accept))
    }

    /// Runs `body` in one transaction. The transaction rolls back if `body` gives an error or
    /// `false`. JavaScript must throw for a rollback, thus `false` is the thrown value.
    fn transaction(&self, body: impl FnOnce() -> Check<bool> + 'static) -> Check<bool> {
        let storage = self.state.storage();
        let storage = storage.as_raw();
        let text = |error: JsValue| format!("{error:?}");
        let run = Reflect::get(storage, &"transactionSync".into()).map_err(text)?;
        let run: Function = run.dyn_into().map_err(text)?;
        let body = Closure::once(move || match body() {
            Ok(true) => Ok(JsValue::TRUE),
            Ok(false) => Err(JsValue::FALSE),
            Err(error) => Err(JsValue::from_str(&error)),
        });
        match run.call1(storage, body.as_ref()) {
            Ok(_) => Ok(true),
            Err(thrown) if thrown == JsValue::FALSE => Ok(false),
            Err(thrown) => Err(text(thrown)),
        }
    }
}

/// The steps of `exchange_handoff` of the SQLite store, with the decisions in Rust.
fn exchange(sql: &SqlStorage, session: &NewSession) -> Check<bool> {
    let now = session.created_at;
    let source = [
        (&id(SOURCE)).into(),
        (&session.user).into(),
        now.into(),
        now.into(),
    ];
    if run(sql, SOURCE_FIND, &source)?.is_empty() {
        return Ok(false);
    }
    run(
        sql,
        CHALLENGE_CLAIM,
        &[now.into(), (&id(CODE)).into(), now.into()],
    )?;
    if changes(sql)? != 1 {
        return Ok(false);
    }
    run(sql, SESSION_CREATE, &session.values())?;
    if changes(sql)? != 1 {
        return Err("deleted".to_owned());
    }
    run(sql, SESSION_METHOD_CREATE, &session.method())?;
    Ok(true)
}

/// Runs one statement and gives its rows.
fn run(sql: &SqlStorage, text: &str, values: &[Value]) -> Check<Vec<serde_json::Value>> {
    let mut given = Vec::with_capacity(values.len());
    for value in values {
        given.push(match value {
            Value::Null => SqlStorageValue::Null,
            Value::Integer(value) => SqlStorageValue::try_from_i64(*value).map_err(message)?,
            Value::Text(value) => SqlStorageValue::String(value.clone()),
            Value::Blob(value) => SqlStorageValue::Blob(value.clone()),
        });
    }
    let cursor = sql.exec(text, given).map_err(message)?;
    cursor.to_array().map_err(message)
}

/// The count of rows that the last write changed. The cursor has no such count: `rowsWritten`
/// also counts the rows of the indexes.
fn changes(sql: &SqlStorage) -> Check<i64> {
    number(&run(sql, "SELECT changes() AS n", &[])?)
}

fn count(sql: &SqlStorage, table: &str) -> Check<i64> {
    number(&run(
        sql,
        &format!("SELECT count(*) AS n FROM {table}"),
        &[],
    )?)
}

fn number(rows: &[serde_json::Value]) -> Check<i64> {
    let number = rows.first().and_then(|row| row.get("n")?.as_i64());
    number.ok_or_else(|| "the statement gave no number".to_owned())
}

/// Makes the tables with the files of the SQLite store, then the user, the source session and
/// the code.
fn seed(sql: &SqlStorage) -> Check {
    for file in FILES {
        run(sql, file.sql, &[]).map_err(|error| format!("{}: {error}", file.path))?;
    }
    let user = id(USER);
    let principal = include_str!("../../../storage/sqlite/sql/kernel/principal_create.sql");
    run(sql, principal, &[(&user).into(), NOW.into()])?;
    let values = [
        (&user).into(),
        Value::Null,
        Value::Null,
        Value::Null,
        Value::Null,
        NOW.into(),
        NOW.into(),
    ];
    let create = include_str!("../../../storage/sqlite/sql/kernel/user_create.sql");
    run(sql, create, &values)?;
    run(sql, SESSION_CREATE, &session(SOURCE).values())?;
    let (create, values) = challenge(CODE, "handoff");
    run(sql, create, &values)?;
    Ok(())
}
