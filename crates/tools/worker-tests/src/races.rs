//! Requests at the same time (STO-3). Each call is a different request to the Worker, through the
//! service binding `SELF`, or a different request to the Durable Object.

use std::future::{Future, poll_fn};
use std::pin::Pin;
use std::task::Poll;

use worker::{D1Database, Env, Response};

use crate::check::{Check, equal};
use crate::database::{count, message, query};
use crate::object::CODE;
use crate::prototype::{ConsentStep, approve, exchange_handoff};
use crate::seed::{SOURCE, approval, id, open, seed, session};
use crate::serve::Context;
use crate::service::fetch;

/// The count of the requests at the same time.
const REQUESTS: u64 = 8;

/// The scope that each request has, and the start of the scope that only one request has.
const SHARED_SCOPE: &str = "openid";

/// Runs the operation of one request, and gives its result as text.
pub(crate) async fn call(db: &D1Database, operation: &str, number: u64) -> Check<String> {
    match operation {
        "exchange" => {
            let new = session(100 + number);
            let done = exchange_handoff(db, &id(CODE), &id(SOURCE), &new).await;
            done.map(|done| done.to_string())
                .map_err(|error| format!("{error:?}"))
        }
        // Each request approves the same authorization request.
        "same" => {
            let mut approval = approval(30, ConsentStep::Write, &[SHARED_SCOPE]);
            (approval.code, approval.code_digest) =
                (id(300 + number), session(300 + number).token_digest);
            let done = approve(db, &approval, async || Ok(())).await;
            done.map(|done| format!("{done:?}"))
                .map_err(|error| format!("{error:?}"))
        }
        // Each request approves its own authorization request of the same user and client.
        "different" => {
            let own = format!("scope{number}");
            let approval = approval(40 + number, ConsentStep::Write, &[SHARED_SCOPE, &own]);
            let done = approve(db, &approval, async || Ok(())).await;
            done.map(|done| format!("{done:?}"))
                .map_err(|error| format!("{error:?}"))
        }
        _ => Err(format!("no operation {operation}")),
    }
}

/// Waits for all the futures. All of them are in operation at the same time.
async fn join<F: Future>(futures: impl IntoIterator<Item = F>) -> Vec<F::Output> {
    let mut waiting: Vec<Pin<Box<F>>> = futures.into_iter().map(Box::pin).collect();
    let mut found = Vec::new();
    poll_fn(|context| {
        waiting.retain_mut(|future| match future.as_mut().poll(context) {
            Poll::Ready(output) => {
                found.push(output);
                false
            }
            Poll::Pending => true,
        });
        if waiting.is_empty() {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    })
    .await;
    found
}

async fn text(response: Check<Response>) -> Check<String> {
    let mut response = response?;
    let body = response.text().await.map_err(message)?;
    if response.status_code() == 200 {
        Ok(body)
    } else {
        Err(body)
    }
}

/// Sends [`REQUESTS`] requests at the same time, and gives the sorted results.
async fn race(context: &Context, operation: &str) -> Check<Vec<String>> {
    race_of(context, operation, REQUESTS).await
}

/// Sends `requests` requests at the same time, and gives the sorted results.
pub(crate) async fn race_of(
    context: &Context,
    operation: &str,
    requests: u64,
) -> Check<Vec<String>> {
    let secret = &context.secret()?;
    let calls = (0..requests).map(|number| {
        let path = format!("call/{}/{operation}/{number}", context.index);
        async move { text(fetch(&context.env, &path, Some(secret)).await).await }
    });
    let mut found = join(calls)
        .await
        .into_iter()
        .collect::<Check<Vec<String>>>()?;
    found.sort();
    Ok(found)
}

/// Gives a sorted list with one time `one`, and `other` for each other request.
fn one_of(one: &str, other: &str) -> Vec<String> {
    let mut expected = vec![one.to_owned()];
    expected.extend((1..REQUESTS).map(|_| other.to_owned()));
    expected.sort();
    expected
}

pub(crate) async fn pwl_7_one_of_the_exchanges_at_the_same_time_gets_the_session(
    context: Context,
) -> Check {
    seed(&context.db).await?;
    open(&context.db, CODE, "handoff").await?;
    equal(&race(&context, "exchange").await?, &one_of("true", "false"))?;
    equal(&count(&context.db, "pqauth_sessions").await?, &2)
}

pub(crate) async fn oap_7_one_of_the_approvals_at_the_same_time_gets_the_code(
    context: Context,
) -> Check {
    seed(&context.db).await?;
    open(&context.db, 30, "oauth_authorization_request").await?;
    let expected = one_of("Done { consent_changed: true }", "Gone");
    equal(&race(&context, "same").await?, &expected)?;
    equal(
        &count(&context.db, "pqauth_oauth_authorization_codes").await?,
        &1,
    )?;
    equal(&count(&context.db, "pqauth_oauth_consents").await?, &1)
}

pub(crate) async fn oap_7_approvals_at_the_same_time_write_one_consent(context: Context) -> Check {
    seed(&context.db).await?;
    for number in 0..REQUESTS {
        open(&context.db, 40 + number, "oauth_authorization_request").await?;
    }
    let found = race(&context, "different").await?;
    equal(
        &found,
        &vec!["Done { consent_changed: true }".to_owned(); found.len()],
    )?;
    equal(
        &count(&context.db, "pqauth_oauth_authorization_codes").await?,
        &8,
    )?;
    equal(&count(&context.db, "pqauth_oauth_consents").await?, &1)?;
    // The shared scope and one scope of each request.
    equal(
        &count(&context.db, "pqauth_oauth_consent_scopes").await?,
        &9,
    )?;
    let sql = "SELECT count(*) AS n FROM pqauth_challenges WHERE consumed_at IS NULL";
    let open = query(&context.db, sql, []).await?;
    equal(&open, &vec![serde_json::json!({"n": 8})])
}

/// Sends one command to the Durable Object of this test.
async fn object(env: &Env, name: &str, command: &str) -> Check<String> {
    let namespace = env.durable_object("OBJECT").map_err(message)?;
    let stub = namespace.get_by_name(name).map_err(message)?;
    let url = format!("http://object/{command}");
    text(stub.fetch_with_str(&url).await.map_err(message)).await
}

pub(crate) async fn pwl_7_one_of_the_exchanges_in_a_durable_object_gets_the_session(
    context: Context,
) -> Check {
    let env = &context.env;
    object(env, "race", "seed").await?;
    let commands: Vec<String> = (0..REQUESTS)
        .map(|n| format!("exchange/{}", 100 + n))
        .collect();
    let found = join(commands.iter().map(|command| object(env, "race", command))).await;
    let mut found = found.into_iter().collect::<Check<Vec<String>>>()?;
    found.sort();
    equal(&found, &one_of("true", "false"))?;
    equal(
        &object(env, "race", "count/pqauth_sessions").await?.as_str(),
        &"2",
    )
}

/// Rust refuses the exchange after all the writes. The transaction must roll back.
pub(crate) async fn sto_3_a_durable_object_rolls_back_when_rust_refuses(context: Context) -> Check {
    let env = &context.env;
    object(env, "refuse", "seed").await?;
    equal(
        &object(env, "refuse", "refused/100").await?.as_str(),
        &"false",
    )?;
    equal(
        &object(env, "refuse", "count/pqauth_sessions")
            .await?
            .as_str(),
        &"1",
    )?;
    equal(
        &object(env, "refuse", "exchange/100").await?.as_str(),
        &"true",
    )
}
