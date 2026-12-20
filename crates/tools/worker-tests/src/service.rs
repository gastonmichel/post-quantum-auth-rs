//! What the run on the real service depends on (QA-16): the secret, and one database for all tests.

use serde_json::json;
use worker::{Env, Headers, RequestInit, Response};

use crate::access::HEADER;
use crate::check::{Check, contains, equal};
use crate::database::{clean, message, query};
use crate::prototype::{Failure, guard_error};
use crate::seed::seed;
use crate::serve::Context;

/// Sends a request from the Worker to itself, through the service binding `SELF`.
pub(crate) async fn fetch(env: &Env, path: &str, secret: Option<&str>) -> Check<Response> {
    let headers = Headers::new();
    if let Some(secret) = secret {
        headers.set(HEADER, secret).map_err(message)?;
    }
    let mut init = RequestInit::new();
    init.with_headers(headers);
    let worker = env.service("SELF").map_err(message)?;
    let response = worker.fetch(format!("http://worker/{path}"), Some(init));
    Response::try_from(response.await.map_err(message)?).map_err(message)
}

pub(crate) async fn qa_16_the_worker_refuses_a_request_without_the_secret(
    context: Context,
) -> Check {
    for path in ["tests", "tests/none", "clean", "call/0/exchange/0", "none"] {
        for secret in [None, Some(""), Some("incorrect")] {
            let status = fetch(&context.env, path, secret).await?.status_code();
            equal(&(path, secret, status), &(path, secret, 404))?;
        }
    }
    let secret = context.secret()?;
    let status = fetch(&context.env, "tests", Some(&secret)).await?;
    equal(&status.status_code(), &200)
}

/// The tests on the real service have one database. Thus a test must find no table of the test
/// before it, also when a foreign key has `RESTRICT`.
pub(crate) async fn qa_16_the_worker_removes_each_table_between_two_tests(
    context: Context,
) -> Check {
    let db = &context.db;
    seed(db).await?;
    crate::facts::family(&context).await?;
    clean(db).await?;
    let sql = "SELECT name FROM sqlite_master WHERE tbl_name NOT LIKE '\\_cf\\_%' ESCAPE '\\'";
    equal(&query(db, sql, []).await?, &Vec::new())?;
    // A database with no table is also correct.
    clean(db).await?;
    seed(db).await
}

/// The output has the exact text, because the real service can give a different text.
pub(crate) async fn sto_18_the_error_of_a_guard_has_the_name_of_the_guard(
    context: Context,
) -> Check {
    let error = guard_error(&context.db, "example").await?;
    context.note(format!("the text of the guard error is {error:?}"));
    contains(&error, "bad JSON path: 'pqauth_guard:example'")?;
    equal(&Failure::from(error), &Failure::Guard("example".to_owned()))?;
    equal(
        &query(&context.db, "SELECT 1 AS n", []).await?,
        &vec![json!({"n": 1})],
    )
}
