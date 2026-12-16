//! The rows that the tests of the prototype start with.

use worker::D1Database;

use crate::applied::migrate;
use crate::check::Check;
use crate::database::{Value, query};
use crate::prototype::{
    Approval, ConsentStep, NewSession, SESSION_CREATE, SESSION_METHOD_CREATE, create_user,
};

/// The time of the tests, in microseconds (STO-4). No test reads a clock.
pub(crate) const NOW: i64 = 1_800_000_000_000_000;

/// The user of the tests.
pub(crate) const USER: u64 = 1;
/// The session that is the source of a handoff, and the session of an approval.
pub(crate) const SOURCE: u64 = 2;
/// The OAuth client.
pub(crate) const CLIENT: u64 = 3;

/// Gives an identifier in the UUID form.
pub(crate) fn id(number: u64) -> String {
    format!("00000000-0000-7000-8000-{number:012}")
}

/// Gives a digest that is different for each number.
pub(crate) fn digest(number: u64) -> [u8; 32] {
    let mut digest = [0; 32];
    for (byte, value) in digest.iter_mut().zip(number.to_be_bytes()) {
        *byte = value;
    }
    digest
}

/// The session `number` of the user.
pub(crate) fn session(number: u64) -> NewSession {
    NewSession {
        id: id(number),
        user: id(USER),
        token_digest: digest(number),
        created_at: NOW,
        expires_at: NOW + 1000,
    }
}

/// The statement that writes an open challenge of the user, and its values.
pub(crate) fn challenge(number: u64, purpose: &str) -> (&'static str, [Value; 9]) {
    let sql = include_str!("../../../storage/sqlite/sql/kernel/challenge_create.sql");
    let values = [
        (&id(number)).into(),
        purpose.into(),
        (&id(USER)).into(),
        digest(number).as_slice().into(),
        0.into(),
        1.into(),
        NOW.into(),
        (NOW + 500).into(),
        Value::Null,
    ];
    (sql, values)
}

/// Makes the tables, the user, the session [`SOURCE`] and the client.
pub(crate) async fn seed(db: &D1Database) -> Check {
    migrate(db).await?;
    let created = create_user(db, &id(USER), "user@example.com", NOW).await;
    created.map_err(|error| format!("{error:?}"))?;
    let source = session(SOURCE);
    query(db, SESSION_CREATE, source.values()).await?;
    query(db, SESSION_METHOD_CREATE, source.method()).await?;
    let client = "INSERT INTO pqauth_oauth_clients (
            id, name, auth_method, grant_authorization_code, grant_refresh_token,
            grant_client_credentials, consent_policy, subject_type, created_at, updated_at
        ) VALUES (?, 'client', 'none', 1, 0, 0, 'required', 'public', ?, ?)";
    let values = [(&id(CLIENT)).into(), NOW.into(), NOW.into()];
    query(db, client, values).await?;
    Ok(())
}

/// Writes the open challenge `number`.
pub(crate) async fn open(db: &D1Database, number: u64, purpose: &str) -> Check {
    let (sql, values) = challenge(number, purpose);
    query(db, sql, values).await.map(drop)
}

/// The approval of the request `number`. Its code has the identifier `number + 1000`, and its
/// new consent has the identifier `number + 2000`.
pub(crate) fn approval(number: u64, consent: ConsentStep, scopes: &[&str]) -> Approval {
    Approval {
        request: id(number),
        user: id(USER),
        session: id(SOURCE),
        client: (id(CLIENT), NOW),
        resource: None,
        consent,
        new_consent: id(number + 2000),
        scopes: scopes.iter().map(|scope| (*scope).to_owned()).collect(),
        code: id(number + 1000),
        code_digest: digest(number + 1000),
        now: NOW + 1,
    }
}
