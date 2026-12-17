//! The small layer between the tests and the D1 binding.

use serde_json::Value as Json;
use worker::js_sys::Uint8Array;
use worker::wasm_bindgen::JsValue;
use worker::{D1Database, D1Result};

use crate::check::Check;

/// One value of a statement.
#[derive(Debug, Clone)]
pub(crate) enum Value {
    Null,
    Integer(i64),
    Text(String),
    Blob(Vec<u8>),
}

impl From<i64> for Value {
    fn from(value: i64) -> Self {
        Self::Integer(value)
    }
}

impl From<&str> for Value {
    fn from(value: &str) -> Self {
        Self::Text(value.to_owned())
    }
}

impl From<&String> for Value {
    fn from(value: &String) -> Self {
        Self::Text(value.clone())
    }
}

impl From<&[u8]> for Value {
    fn from(value: &[u8]) -> Self {
        Self::Blob(value.to_vec())
    }
}

impl<T: Into<Value>> From<Option<T>> for Value {
    fn from(value: Option<T>) -> Self {
        value.map_or(Self::Null, Into::into)
    }
}

impl From<&Value> for JsValue {
    /// D1 refuses a `BigInt`, and a JavaScript number has 53 bits. The tests give no larger
    /// value here.
    #[expect(clippy::cast_precision_loss, reason = "the values are below 2^53")]
    fn from(value: &Value) -> Self {
        match value {
            Value::Null => Self::NULL,
            Value::Integer(value) => Self::from_f64(*value as f64),
            Value::Text(value) => Self::from_str(value),
            Value::Blob(value) => Uint8Array::from(value.as_slice()).into(),
        }
    }
}

/// The statements of one batch.
#[derive(Debug, Default, Clone)]
pub(crate) struct Batch {
    statements: Vec<(String, Vec<Value>)>,
}

impl Batch {
    /// Adds a statement and gives its index in the results.
    pub(crate) fn add(&mut self, sql: &str, values: impl IntoIterator<Item = Value>) -> usize {
        self.statements
            .push((sql.to_owned(), values.into_iter().collect()));
        self.statements.len() - 1
    }

    /// Runs the statements in one transaction of D1. The error is the text of the cause.
    pub(crate) async fn run(&self, db: &D1Database) -> Check<Results> {
        let mut prepared = Vec::with_capacity(self.statements.len());
        for (sql, values) in &self.statements {
            let values: Vec<JsValue> = values.iter().map(JsValue::from).collect();
            prepared.push(db.prepare(sql).bind(&values).map_err(message)?);
        }
        db.batch(prepared).await.map(Results).map_err(message)
    }
}

/// The results of a batch, one for each statement.
#[derive(Debug)]
pub(crate) struct Results(Vec<D1Result>);

impl Results {
    /// The count of the results.
    pub(crate) fn count(&self) -> usize {
        self.0.len()
    }

    /// The rows of the statement `index`. A row is an object with the column names as keys.
    pub(crate) fn rows(&self, index: usize) -> Check<Vec<Json>> {
        let result = self.0.get(index).ok_or("the batch has no such result")?;
        result.results().map_err(message)
    }

    /// The count of changed rows that D1 gives for the statement `index`.
    pub(crate) fn changes(&self, index: usize) -> Check<usize> {
        let result = self.0.get(index).ok_or("the batch has no such result")?;
        let meta = result.meta().map_err(message)?;
        meta.and_then(|meta| meta.changes)
            .ok_or_else(|| "the result has no count".to_owned())
    }
}

/// Gives the text of an error. The text of a D1 error is the text of its cause.
pub(crate) fn message(error: worker::Error) -> String {
    match error {
        worker::Error::D1(error) => error.cause(),
        error => error.to_string(),
    }
}

/// Runs one statement and gives its rows.
pub(crate) async fn query<const N: usize>(
    db: &D1Database,
    sql: &str,
    values: [Value; N],
) -> Check<Vec<Json>> {
    let mut batch = Batch::default();
    let index = batch.add(sql, values);
    batch.run(db).await?.rows(index)
}

/// Runs one statement that must fail, and gives the text of the error.
pub(crate) async fn refused<const N: usize>(
    db: &D1Database,
    sql: &str,
    values: [Value; N],
) -> Check<String> {
    match query(db, sql, values).await {
        Ok(rows) => Err(format!("D1 accepted {sql:?} and gave {rows:?}")),
        Err(error) => Ok(error),
    }
}

/// Runs one statement with raw JavaScript values. The type [`Value`] cannot make each value.
pub(crate) async fn query_raw(db: &D1Database, sql: &str, values: &[JsValue]) -> Check<Vec<Json>> {
    let statement = db.prepare(sql).bind(values).map_err(message)?;
    let result = statement.all().await.map_err(message)?;
    result.results().map_err(message)
}

/// Gives the count of the rows of `table`.
pub(crate) async fn count(db: &D1Database, table: &str) -> Check<i64> {
    let rows = query(db, &format!("SELECT count(*) AS n FROM {table}"), []).await?;
    let count = rows.first().and_then(|row| row.get("n")?.as_i64());
    count.ok_or_else(|| "the count has no row".to_owned())
}

/// Removes each table, the last one first. A migration makes a parent before its children. Thus no
/// foreign key refuses the removal. D1 has its own tables with the prefix `_cf_`.
pub(crate) async fn clean(db: &D1Database) -> Check {
    let tables =
        "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite\\_%'
        ESCAPE '\\' AND name NOT LIKE '\\_cf\\_%' ESCAPE '\\' ORDER BY rowid DESC";
    let mut batch = Batch::default();
    for row in query(db, tables, []).await? {
        let name = row.get("name").and_then(Json::as_str);
        let name = name.ok_or("a table has no name")?;
        batch.add(&format!("DROP TABLE \"{name}\""), []);
    }
    // D1 refuses an empty batch.
    if batch.statements.is_empty() {
        return Ok(());
    }
    batch.run(db).await.map(drop)
}
