//! The tests of the prototype, with one request at a time (STO-3, PWL-7, OAP-7).

use serde_json::json;
use worker::D1Database;

use crate::check::{Check, contains, equal};
use crate::database::{count, query};
use crate::prototype::{Approved, ConsentStep, Failure, approve, create_user, exchange_handoff};
use crate::seed::{CLIENT, NOW, SOURCE, USER, approval, id, open, seed, session};
use crate::serve::Context;

const DONE: Result<Approved, Failure> = Ok(Approved::Done {
    consent_changed: true,
});
const SAME: Result<Approved, Failure> = Ok(Approved::Done {
    consent_changed: false,
});

/// Examines that the challenge `number` is open, and that no code exists.
async fn unchanged(db: &D1Database, number: u64) -> Check {
    let sql = "SELECT consumed_at FROM pqauth_challenges WHERE id = ?";
    let rows = query(db, sql, [(&id(number)).into()]).await?;
    equal(&rows, &vec![json!({"consumed_at": null})])?;
    equal(&count(db, "pqauth_oauth_authorization_codes").await?, &0)
}

/// Gives the scopes of all the consents, in a sequence.
async fn scopes(db: &D1Database) -> Check<Vec<serde_json::Value>> {
    query(
        db,
        "SELECT scope FROM pqauth_oauth_consent_scopes ORDER BY scope",
        [],
    )
    .await
}

async fn nothing() -> Check {
    Ok(())
}

pub(crate) async fn sto_3_create_user_is_one_batch(context: Context) -> Check {
    seed(&context.db).await?;
    // The address is not unique. Thus the batch also drops the principal row.
    match create_user(&context.db, &id(9), "user@example.com", NOW).await {
        Err(Failure::Constraint(text)) => contains(&text, "pqauth_users.email_normalized")?,
        other => return Err(format!("{other:?}")),
    }
    equal(&count(&context.db, "pqauth_principals").await?, &1)?;
    let created = create_user(&context.db, &id(9), "second@example.com", NOW).await;
    equal(&created, &Ok(()))?;
    equal(&count(&context.db, "pqauth_users").await?, &2)
}

pub(crate) async fn pwl_7_an_exchange_claims_the_code_one_time(context: Context) -> Check {
    let db = &context.db;
    seed(db).await?;
    open(db, 20, "handoff").await?;
    let first = exchange_handoff(db, &id(20), &id(SOURCE), &session(21)).await;
    equal(&first, &Ok(true))?;
    let second = exchange_handoff(db, &id(20), &id(SOURCE), &session(22)).await;
    equal(&second, &Ok(false))?;
    equal(&count(db, "pqauth_sessions").await?, &2)?;
    equal(&count(db, "pqauth_session_methods").await?, &2)
}

pub(crate) async fn pwl_7_an_exchange_with_no_valid_source_changes_nothing(
    context: Context,
) -> Check {
    let db = &context.db;
    seed(db).await?;
    open(db, 20, "handoff").await?;
    let found = exchange_handoff(db, &id(20), &id(99), &session(21)).await;
    equal(&found, &Ok(false))?;
    unchanged(db, 20).await
}

/// The claim comes before the error. Thus the rollback must open the challenge again.
pub(crate) async fn sto_3_an_exchange_with_a_constraint_error_keeps_the_code_open(
    context: Context,
) -> Check {
    let db = &context.db;
    seed(db).await?;
    open(db, 20, "handoff").await?;
    let mut new = session(21);
    new.token_digest = session(SOURCE).token_digest;
    match exchange_handoff(db, &id(20), &id(SOURCE), &new).await {
        Err(Failure::Constraint(text)) => contains(&text, "pqauth_sessions.token_digest")?,
        other => return Err(format!("{other:?}")),
    }
    unchanged(db, 20).await
}

pub(crate) async fn oap_7_an_approval_writes_the_consent_and_the_code(context: Context) -> Check {
    let db = &context.db;
    seed(db).await?;
    open(db, 30, "oauth_authorization_request").await?;
    let first = approval(30, ConsentStep::Write, &["openid", "email"]);
    equal(&approve(db, &first, nothing).await, &DONE)?;
    equal(&approve(db, &first, nothing).await, &Ok(Approved::Gone))?;
    equal(
        &scopes(db).await?,
        &vec![json!({"scope": "email"}), json!({"scope": "openid"})],
    )?;
    equal(
        &count(db, "pqauth_oauth_authorization_code_scopes").await?,
        &2,
    )?;
    // The same scopes do not change the consent. A new scope changes it.
    open(db, 31, "oauth_authorization_request").await?;
    let same = approval(31, ConsentStep::Write, &["openid"]);
    equal(&approve(db, &same, nothing).await, &SAME)?;
    open(db, 32, "oauth_authorization_request").await?;
    let more = approval(32, ConsentStep::Write, &["profile"]);
    equal(&approve(db, &more, nothing).await, &DONE)?;
    equal(&count(db, "pqauth_oauth_consents").await?, &1)?;
    equal(&count(db, "pqauth_oauth_consent_scopes").await?, &3)
}

pub(crate) async fn oap_7_an_approval_examines_the_consent(context: Context) -> Check {
    let db = &context.db;
    seed(db).await?;
    open(db, 30, "oauth_authorization_request").await?;
    let examined = approval(30, ConsentStep::Examine, &["openid"]);
    equal(&approve(db, &examined, nothing).await, &Ok(Approved::Stale))?;
    unchanged(db, 30).await?;
    open(db, 31, "oauth_authorization_request").await?;
    let written = approval(31, ConsentStep::Write, &["openid"]);
    equal(&approve(db, &written, nothing).await, &DONE)?;
    equal(&approve(db, &examined, nothing).await, &SAME)?;
    // A first-party client has no consent.
    open(db, 32, "oauth_authorization_request").await?;
    let ignored = approval(32, ConsentStep::Ignore, &["profile"]);
    equal(&approve(db, &ignored, nothing).await, &SAME)?;
    equal(&count(db, "pqauth_oauth_consent_scopes").await?, &1)
}

/// Each step that does not apply gives the result of the SQLite store and changes nothing.
pub(crate) async fn oap_7_an_approval_that_does_not_apply_changes_nothing(
    context: Context,
) -> Check {
    let db = &context.db;
    seed(db).await?;
    open(db, 30, "oauth_authorization_request").await?;
    let correct = approval(30, ConsentStep::Write, &["openid"]);
    let mut expired = correct.clone();
    expired.now = NOW + 500;
    let mut session = correct.clone();
    session.session = id(99);
    let mut user = correct.clone();
    user.user = id(99);
    let mut client = correct.clone();
    client.client = (id(CLIENT), NOW - 1);
    let mut resource = correct.clone();
    resource.resource = Some((id(99), NOW));
    for (name, approval, expected) in [
        ("user", user, Approved::Gone),
        ("expired", expired, Approved::Gone),
        ("session", session, Approved::Gone),
        ("client", client, Approved::Stale),
        ("resource", resource, Approved::Stale),
    ] {
        let found = approve(db, &approval, nothing).await;
        equal(&(name, found), &(name, Ok(expected)))?;
        unchanged(db, 30).await?;
        equal(&count(db, "pqauth_oauth_consents").await?, &0)?;
    }
    equal(&approve(db, &correct, nothing).await, &DONE)
}

/// A second approval completes between the read and the batch of the first one. Thus the guard
/// fails, and the first approval reads the consent again.
pub(crate) async fn oap_7_an_approval_reads_the_consent_again_after_a_change(
    context: Context,
) -> Check {
    let db = &context.db;
    seed(db).await?;
    open(db, 30, "oauth_authorization_request").await?;
    open(db, 31, "oauth_authorization_request").await?;
    let first = approval(30, ConsentStep::Write, &["openid"]);
    let second = approval(31, ConsentStep::Write, &["email"]);
    let mut reads = 0;
    let found = approve(db, &first, async || {
        reads += 1;
        if reads == 1 {
            equal(&approve(db, &second, nothing).await, &DONE)?;
        }
        Ok(())
    })
    .await;
    equal(&found, &DONE)?;
    equal(&reads, &2)?;
    equal(&count(db, "pqauth_oauth_consents").await?, &1)?;
    equal(
        &scopes(db).await?,
        &vec![json!({"scope": "email"}), json!({"scope": "openid"})],
    )
}

/// The user removes the consent between the read and the batch. The code must not exist.
pub(crate) async fn oap_7_an_approval_sees_a_removed_consent(context: Context) -> Check {
    let db = &context.db;
    seed(db).await?;
    open(db, 30, "oauth_authorization_request").await?;
    open(db, 31, "oauth_authorization_request").await?;
    let written = approval(30, ConsentStep::Write, &["openid"]);
    equal(&approve(db, &written, nothing).await, &DONE)?;
    let examined = approval(31, ConsentStep::Examine, &["openid"]);
    let found = approve(db, &examined, async || {
        let sql = include_str!("../../../storage/sqlite/sql/oauth_provider/consent_delete.sql");
        let values = [(&id(30 + 2000)).into(), (&id(USER)).into()];
        query(db, sql, values).await.map(drop)
    })
    .await;
    equal(&found, &Ok(Approved::Stale))?;
    equal(&count(db, "pqauth_oauth_authorization_codes").await?, &1)
}

/// A different approval adds the missing scope between the read and the batch. SQLite reads in the
/// transaction, thus it finds the scope and gives `Done`.
pub(crate) async fn oap_7_an_approval_sees_a_scope_that_a_different_approval_added(
    context: Context,
) -> Check {
    let db = &context.db;
    seed(db).await?;
    for number in [30, 31, 32] {
        open(db, number, "oauth_authorization_request").await?;
    }
    let written = approval(30, ConsentStep::Write, &["openid"]);
    equal(&approve(db, &written, nothing).await, &DONE)?;
    let examined = approval(31, ConsentStep::Examine, &["openid", "email"]);
    let second = approval(32, ConsentStep::Write, &["email"]);
    let mut reads = 0;
    let found = approve(db, &examined, async || {
        reads += 1;
        if reads == 1 {
            equal(&approve(db, &second, nothing).await, &DONE)?;
        }
        Ok(())
    })
    .await;
    equal(&found, &SAME)?;
    equal(&reads, &2)
}

/// The user removes the consent, and a different approval makes it again with the same identifier
/// and a different scope. The code must not exist.
pub(crate) async fn oap_7_an_approval_sees_a_consent_that_has_other_scopes(
    context: Context,
) -> Check {
    let db = &context.db;
    seed(db).await?;
    for number in [30, 31, 32] {
        open(db, number, "oauth_authorization_request").await?;
    }
    let written = approval(30, ConsentStep::Write, &["openid"]);
    equal(&approve(db, &written, nothing).await, &DONE)?;
    let examined = approval(31, ConsentStep::Examine, &["openid"]);
    let mut again = approval(32, ConsentStep::Write, &["email"]);
    again.new_consent.clone_from(&written.new_consent);
    let mut reads = 0;
    let found = approve(db, &examined, async || {
        reads += 1;
        if reads == 1 {
            let sql = include_str!("../../../storage/sqlite/sql/oauth_provider/consent_delete.sql");
            let values = [(&written.new_consent).into(), (&id(USER)).into()];
            query(db, sql, values).await?;
            equal(&approve(db, &again, nothing).await, &DONE)?;
        }
        Ok(())
    })
    .await;
    equal(&found, &Ok(Approved::Stale))?;
    equal(&count(db, "pqauth_oauth_authorization_codes").await?, &2)
}

/// Two approvals add the same scope. The second one inserts no row. Thus it must not change the
/// time of the last change.
pub(crate) async fn oap_7_an_approval_that_adds_no_scope_keeps_the_time_of_the_consent(
    context: Context,
) -> Check {
    let db = &context.db;
    seed(db).await?;
    for number in [30, 31, 32] {
        open(db, number, "oauth_authorization_request").await?;
    }
    let written = approval(30, ConsentStep::Write, &["openid"]);
    equal(&approve(db, &written, nothing).await, &DONE)?;
    let first = approval(31, ConsentStep::Write, &["email"]);
    let mut second = approval(32, ConsentStep::Write, &["email"]);
    second.now = NOW + 2;
    let mut reads = 0;
    let found = approve(db, &first, async || {
        reads += 1;
        if reads == 1 {
            equal(&approve(db, &second, nothing).await, &DONE)?;
        }
        Ok(())
    })
    .await;
    equal(&found, &SAME)?;
    let rows = query(db, "SELECT updated_at FROM pqauth_oauth_consents", []).await?;
    equal(&rows, &vec![json!({"updated_at": NOW + 2})])
}

/// Each of the other approvals of `races` can change the consent one time. The approval must
/// accept all of these changes.
pub(crate) async fn oap_7_an_approval_reads_the_consent_again_after_each_of_seven_changes(
    context: Context,
) -> Check {
    let db = &context.db;
    seed(db).await?;
    open(db, 30, "oauth_authorization_request").await?;
    open(db, 31, "oauth_authorization_request").await?;
    let written = approval(30, ConsentStep::Write, &["openid"]);
    equal(&approve(db, &written, nothing).await, &DONE)?;
    let last = approval(31, ConsentStep::Write, &["email"]);
    let mut reads = 0;
    let found = approve(db, &last, async || {
        reads += 1;
        if reads > 7 {
            return Ok(());
        }
        let sql =
            include_str!("../../../storage/sqlite/sql/oauth_provider/consent_scope_create.sql");
        let scope = format!("scope{reads}");
        let values = [(&written.new_consent).into(), (&scope).into()];
        query(db, sql, values).await.map(drop)
    })
    .await;
    equal(&found, &DONE)?;
    equal(&reads, &8)
}
