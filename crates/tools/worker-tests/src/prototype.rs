//! A prototype of three batches of the SQLite store on D1 (STO-3, STO-13).
//!
//! D1 has no interactive transaction. The functions of the SQLite store read in the transaction,
//! decide in Rust, and drop the transaction if a step does not apply. Here, a guard statement
//! does that decision in the batch. If its condition is false, the guard fails, and D1 rolls the
//! full batch back. The error has the name of the guard.
//!
//! Each `.sql` file is a file of the SQLite store with no change. The only exceptions are the two
//! files of `sql/` that add a scope to a consent. The lists of the store find the consent with its
//! user, its client and its resource, but the prototype reads the consent first.

use serde_json::{Value as Json, json};
use worker::D1Database;

use crate::check::Check;
use crate::database::{Batch, Results, Value};

/// Gives the text of a statement of the SQLite store.
macro_rules! sql {
    ($path:literal) => {
        include_str!(concat!("../../../storage/sqlite/sql/", $path))
    };
}

/// The start of the text that a guard puts in the error.
const MARK: &str = "pqauth_guard:";

/// How many times `approve` reads the consent. A guard fails only if a different approval or the
/// user changed the consent. Thus 8 requests at the same time cause a maximum of 8 reads.
const MAXIMUM_READS: usize = 8;

/// Why a batch wrote nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Failure {
    /// The condition of the guard with this name was false.
    Guard(String),
    /// The database refused a value. The text has the name of the constraint.
    Constraint(String),
    /// A different error.
    Other(String),
}

impl From<String> for Failure {
    fn from(error: String) -> Self {
        // SQLite writes: bad JSON path: 'pqauth_guard:<name>'.
        let name = error
            .split_once(MARK)
            .and_then(|(_, rest)| rest.split_once('\''));
        if let Some((name, _)) = name {
            return Self::Guard(name.to_owned());
        }
        if error.contains("SQLITE_CONSTRAINT") {
            return Self::Constraint(error);
        }
        Self::Other(error)
    }
}

/// Adds a guard: the batch fails if the statement `sql` gives no row.
fn guard_row<const N: usize>(batch: &mut Batch, name: &str, sql: &str, values: [Value; N]) {
    guard(batch, name, &format!("EXISTS (\n{sql}\n)"), values);
}

/// Adds a guard: the batch fails if the statement before it did not change `count` rows. The
/// function `changes()` of SQLite does not count the rows of a cascade.
fn guard_changes(batch: &mut Batch, name: &str, count: i64) {
    guard(batch, name, "changes() = ?", [count.into()]);
}

/// Adds a statement that fails if `condition` is false. `json_extract` gives an error for a path
/// that does not start with `$`, and the error has the text of the path.
fn guard<const N: usize>(batch: &mut Batch, name: &str, condition: &str, values: [Value; N]) {
    let sql = format!("SELECT json_extract('{{}}', iif({condition}, '$', ?)) AS guard");
    let mark = Value::Text(format!("{MARK}{name}"));
    batch.add(&sql, values.into_iter().chain([mark]));
}

/// Gives the text of the error of a guard that fails.
pub(crate) async fn guard_error(db: &D1Database, name: &str) -> Check<String> {
    let mut batch = Batch::default();
    guard(&mut batch, name, "FALSE", []);
    match batch.run(db).await {
        Ok(_) => Err("the guard did not fail".to_owned()),
        Err(error) => Ok(error),
    }
}

async fn run(db: &D1Database, batch: &Batch) -> Result<Results, Failure> {
    batch.run(db).await.map_err(Failure::from)
}

/// `create_user` of `users.rs`: the principal row, then the user row.
pub(crate) async fn create_user(
    db: &D1Database,
    user: &str,
    email: &str,
    now: i64,
) -> Result<(), Failure> {
    let mut batch = Batch::default();
    batch.add(
        sql!("kernel/principal_create.sql"),
        [user.into(), now.into()],
    );
    batch.add(
        sql!("kernel/user_create.sql"),
        [
            user.into(),
            email.into(),
            email.into(),
            now.into(),
            Value::Null,
            now.into(),
            now.into(),
        ],
    );
    run(db, &batch).await.map(drop)
}

/// The columns of a new session that are different between the tests.
#[derive(Debug, Clone)]
pub(crate) struct NewSession {
    pub(crate) id: String,
    pub(crate) user: String,
    pub(crate) token_digest: [u8; 32],
    pub(crate) created_at: i64,
    pub(crate) expires_at: i64,
}

impl NewSession {
    /// The parameters of `session_create.sql`.
    pub(crate) fn values(&self) -> [Value; 15] {
        let (now, end) = (Value::from(self.created_at), Value::from(self.expires_at));
        [
            (&self.id).into(),
            (&self.user).into(),
            self.token_digest.as_slice().into(),
            now.clone(),
            now.clone(),
            end.clone(),
            end,
            now,
            1.into(),
            1.into(),
            0.into(),
            0.into(),
            Value::Null,
            Value::Null,
            (&self.user).into(),
        ]
    }

    /// The parameters of `session_method_create.sql`.
    pub(crate) fn method(&self) -> [Value; 4] {
        [
            (&self.id).into(),
            "handoff".into(),
            "symmetric".into(),
            self.created_at.into(),
        ]
    }
}

pub(crate) const SESSION_CREATE: &str = sql!("kernel/session_create.sql");
pub(crate) const SESSION_METHOD_CREATE: &str = sql!("kernel/session_method_create.sql");
pub(crate) const SOURCE_FIND: &str = sql!("passwordless/handoff_source_find.sql");
pub(crate) const CHALLENGE_CLAIM: &str = sql!("kernel/challenge_claim.sql");

/// `exchange_handoff` of `passwordless.rs`: examines the source session, claims the code, and
/// writes the new session. Gives `false` if a step does not apply.
pub(crate) async fn exchange_handoff(
    db: &D1Database,
    challenge: &str,
    source: &str,
    session: &NewSession,
) -> Result<bool, Failure> {
    let now = session.created_at;
    let mut batch = Batch::default();
    let values = [
        source.into(),
        (&session.user).into(),
        now.into(),
        now.into(),
    ];
    guard_row(&mut batch, "source", SOURCE_FIND, values);
    batch.add(CHALLENGE_CLAIM, [now.into(), challenge.into(), now.into()]);
    guard_changes(&mut batch, "claim", 1);
    batch.add(SESSION_CREATE, session.values());
    guard_changes(&mut batch, "deleted", 1);
    batch.add(SESSION_METHOD_CREATE, session.method());
    match run(db, &batch).await {
        Ok(_) => Ok(true),
        Err(Failure::Guard(name)) if name != "deleted" => Ok(false),
        Err(error) => Err(error),
    }
}

/// What the batch does with the consent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ConsentStep {
    Ignore,
    Examine,
    Write,
}

/// The data of `approve`.
#[derive(Debug, Clone)]
pub(crate) struct Approval {
    pub(crate) request: String,
    pub(crate) user: String,
    pub(crate) session: String,
    /// The client, and the time of its last change that the feature read.
    pub(crate) client: (String, i64),
    /// The resource, and the time of its last change that the feature read.
    pub(crate) resource: Option<(String, i64)>,
    pub(crate) consent: ConsentStep,
    /// The identifier of a new consent.
    pub(crate) new_consent: String,
    pub(crate) scopes: Vec<String>,
    /// The identifier and the digest of the code.
    pub(crate) code: String,
    pub(crate) code_digest: [u8; 32],
    pub(crate) now: i64,
}

/// The result of `approve`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Approved {
    Done { consent_changed: bool },
    Gone,
    Stale,
}

/// The consent that `approve` reads before its batch.
#[derive(Debug, Default)]
struct ReadConsent {
    id: Option<String>,
    scopes: Vec<String>,
}

impl ReadConsent {
    /// The identifier with each scope, in the sequence of the read. The guard makes the same text
    /// with `json_group_array`. The text is `[]` if no consent exists.
    fn text(&self) -> String {
        let rows: Vec<Json> = match &self.id {
            None => Vec::new(),
            // `consent_find.sql` gives one row with a null scope for a consent with no scope.
            Some(id) if self.scopes.is_empty() => vec![json!([id, null])],
            Some(id) => self.scopes.iter().map(|scope| json!([id, scope])).collect(),
        };
        Json::Array(rows).to_string()
    }
}

async fn read_consent(db: &D1Database, approval: &Approval) -> Check<ReadConsent> {
    let mut batch = Batch::default();
    let index = batch.add(
        sql!("oauth_provider/consent_find.sql"),
        consent_key(approval),
    );
    let rows = batch.run(db).await?.rows(index)?;
    let text = |row: &Json, key: &str| Some(row.get(key)?.as_str()?.to_owned());
    Ok(ReadConsent {
        id: rows.first().and_then(|row| text(row, "id")),
        scopes: rows.iter().filter_map(|row| text(row, "scope?")).collect(),
    })
}

/// The parameters of `consent_find.sql`.
fn consent_key(approval: &Approval) -> [Value; 3] {
    let resource = approval.resource.as_ref().map(|(id, _)| id);
    [
        (&approval.user).into(),
        (&approval.client.0).into(),
        resource.into(),
    ]
}

/// `approve` of `oauth_authorization.rs`, the most difficult batch of the SQLite store.
///
/// The function reads the consent before the batch, and a guard examines that a different batch
/// did not change it: the identifier and all the scopes are the same. If they are different, the
/// function reads the consent again.
/// `after_read` runs between the read and the batch. Thus a test can change the consent at that
/// moment.
pub(crate) async fn approve(
    db: &D1Database,
    approval: &Approval,
    mut after_read: impl AsyncFnMut() -> Check,
) -> Result<Approved, Failure> {
    for _ in 0..MAXIMUM_READS {
        let found = match approval.consent {
            ConsentStep::Ignore => ReadConsent::default(),
            _ => read_consent(db, approval).await?,
        };
        after_read().await?;
        let (batch, scopes) = approval_batch(approval, &found);
        match run(db, &batch).await {
            Ok(results) => {
                let mut consent_changed =
                    approval.consent == ConsentStep::Write && found.id.is_none();
                for index in scopes {
                    consent_changed |= results.changes(index)? > 0;
                }
                return Ok(Approved::Done { consent_changed });
            }
            Err(Failure::Guard(name)) => match name.as_str() {
                "user" | "claim" | "session" => return Ok(Approved::Gone),
                // A different batch created, changed or deleted the consent after the read.
                "consent" => {}
                _ => return Ok(Approved::Stale),
            },
            Err(error) => return Err(error),
        }
    }
    Err(Failure::Other(
        "the consent changed at each read".to_owned(),
    ))
}

/// Makes the batch of `approve`. Also gives the index of each write of a consent scope.
fn approval_batch(approval: &Approval, found: &ReadConsent) -> (Batch, Vec<usize>) {
    let now = Value::from(approval.now);
    let mut batch = Batch::default();
    let user = Value::from(&approval.user);
    guard_row(
        &mut batch,
        "user",
        sql!("oauth_provider/approval_user_find.sql"),
        [user.clone()],
    );
    batch.add(
        CHALLENGE_CLAIM,
        [now.clone(), (&approval.request).into(), now.clone()],
    );
    guard_changes(&mut batch, "claim", 1);
    guard_row(
        &mut batch,
        "session",
        sql!("oauth_provider/approval_session_find.sql"),
        [(&approval.session).into(), user, now.clone(), now.clone()],
    );
    let (client, client_updated_at) = &approval.client;
    guard_row(
        &mut batch,
        "client",
        sql!("oauth_provider/approval_client_find.sql"),
        [client.into(), (*client_updated_at).into()],
    );
    if let Some((resource, updated_at)) = &approval.resource {
        guard_row(
            &mut batch,
            "resource",
            sql!("oauth_provider/approval_resource_find.sql"),
            [resource.into(), (*updated_at).into()],
        );
    }
    let scopes = add_consent(&mut batch, approval, found);
    add_code(&mut batch, approval);
    (batch, scopes)
}

/// Adds the guard of the consent and its writes.
fn add_consent(batch: &mut Batch, approval: &Approval, found: &ReadConsent) -> Vec<usize> {
    if approval.consent == ConsentStep::Ignore {
        return Vec::new();
    }
    // The decision and the new scopes come from the read. Thus the guard compares the identifier
    // and the full set of scopes.
    let condition = format!(
        "(SELECT json_group_array(json_array(id, \"scope?\") ORDER BY \"scope?\") \
         FROM (\n{}\n)) = ?",
        sql!("oauth_provider/consent_find.sql")
    );
    let [user, client, resource] = consent_key(approval);
    let values = [
        user.clone(),
        client.clone(),
        resource.clone(),
        (&found.text()).into(),
    ];
    guard(batch, "consent", &condition, values);
    let new: Vec<&String> = approval
        .scopes
        .iter()
        .filter(|scope| !found.scopes.contains(scope))
        .collect();
    if approval.consent == ConsentStep::Examine {
        if found.id.is_none() || !new.is_empty() {
            // The steps before this one have their result first. Thus the decision is a guard.
            guard(batch, "scopes", "FALSE", []);
        }
        return Vec::new();
    }
    let now = Value::from(approval.now);
    let key = found.id.as_ref().unwrap_or(&approval.new_consent);
    if found.id.is_none() {
        batch.add(
            sql!("oauth_provider/consent_create.sql"),
            [key.into(), user, client, resource, now.clone(), now.clone()],
        );
    }
    let scopes: Vec<usize> = approval
        .scopes
        .iter()
        .map(|scope| {
            let sql = include_str!("../sql/consent_scope_create.sql");
            batch.add(sql, [key.into(), scope.into()])
        })
        .collect();
    if found.id.is_some() && !new.is_empty() {
        let sql = include_str!("../sql/consent_touch.sql");
        batch.add(sql, [now, key.into()]);
    }
    scopes
}

/// Adds the challenge of the code, the flow row and the scopes.
fn add_code(batch: &mut Batch, approval: &Approval) {
    let (key, now) = (Value::from(&approval.code), Value::from(approval.now));
    batch.add(
        sql!("kernel/challenge_create.sql"),
        [
            key.clone(),
            "oauth_authorization_code".into(),
            (&approval.user).into(),
            approval.code_digest.as_slice().into(),
            0.into(),
            1.into(),
            now.clone(),
            (approval.now + 60).into(),
            Value::Null,
        ],
    );
    batch.add(
        sql!("oauth_provider/code_create.sql"),
        [
            key.clone(),
            (&approval.client.0).into(),
            (&approval.session).into(),
            "https://client.test/callback".into(),
            approval.resource.as_ref().map(|(id, _)| id).into(),
            [7_u8; 32].as_slice().into(),
            Value::Null,
            now,
        ],
    );
    for scope in &approval.scopes {
        let sql = sql!("oauth_provider/code_scope_create.sql");
        batch.add(sql, [key.clone(), scope.into()]);
    }
}
