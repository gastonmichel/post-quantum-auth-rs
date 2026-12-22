//! The lists of `PasswordlessStore` for SQLite and D1 (PWL-1, PWL-3, PWL-7, SES-5, TFA-6, CRY-7,
//! STO-3, STO-12, STO-18).
//!
//! The macro [`passwordless_store!`](crate::passwordless_store) makes the implementation of the
//! trait for a store that runs lists.

use pqauth_core::challenge::Challenge;
use pqauth_core::session::{MethodRecord, Rotation, Session, SessionRows};
use pqauth_core::store::{StoreError, TokenDigest};
use pqauth_core::user::User;
use pqauth_crypto::mac::Tag;
#[doc(hidden)]
pub use pqauth_passwordless::store as types;
use pqauth_passwordless::store::{Handoff, OpenHandoff, PendingEmailSignIn, StoredCode};
use pqauth_store_sql::rules::{
    method_from_text, normalized_email, purpose_from_text, strength_from_text,
};
use pqauth_types::{ChallengeId, Email, SessionId, Timestamp, UserId};

use crate::challenges::{claim, insert_challenge};
use crate::convert::{
    count, deny_mark, digest, flag, id, optional_micros, optional_timestamp, text, timestamp,
};
use crate::list::{List, ListStore, Query, changes_one, row, statement};
use crate::sessions::{insert_session, rotate_session_row, session_columns};

row! { UserRow {
    id: String,
    email: Option<String>,
    email_verified_at: Option<i64>,
    name: Option<String>,
} }
row! { UserIdRow { id: String } }
// The rows of `email_sign_in_find.sql` and of `email_sign_in_find_by_token.sql`.
row! { EmailSignInRow {
    id: String,
    purpose: String,
    user_id: Option<String>,
    secret_digest: Option<Vec<u8>>,
    code_mac: Option<Vec<u8>>,
    attempts: i64,
    max_attempts: i64,
    created_at: i64,
    expires_at: i64,
    consumed_at: Option<i64>,
    denied_after_sign_in: Option<i64>,
    email: String,
    name: Option<String>,
    persistent: i64,
    binding_digest: Vec<u8>,
    code_key_version: Option<i64>,
} }
row! { HandoffRow {
    challenge_id: String,
    code_challenge: Vec<u8>,
    id: String,
    user_id: String,
    created_at: i64,
    last_seen_at: i64,
    idle_expires_at: i64,
    absolute_expires_at: i64,
    authenticated_at: i64,
    assurance: i64,
    fresh_assurance: i64,
    classical: i64,
    persistent: i64,
    ip: Option<String>,
    user_agent: Option<String>,
    email: Option<String>,
    email_verified_at: Option<i64>,
    name: Option<String>,
    method: String,
    strength: String,
    method_at: i64,
} }
row! { StepUpRow {
    id: String,
    purpose: String,
    user_id: Option<String>,
    secret_digest: Option<Vec<u8>>,
    attempts: i64,
    max_attempts: i64,
    created_at: i64,
    expires_at: i64,
    consumed_at: Option<i64>,
    denied_after_sign_in: Option<i64>,
    session_id: String,
} }
row! { CodeRow {
    email_normalized: String,
    code_mac: Vec<u8>,
    code_key_version: i64,
    expires_at: i64,
} }
row! { StepUpCodeRow {
    id: String,
    purpose: String,
    user_id: Option<String>,
    secret_digest: Option<Vec<u8>>,
    attempts: i64,
    max_attempts: i64,
    created_at: i64,
    expires_at: i64,
    consumed_at: Option<i64>,
    denied_after_sign_in: Option<i64>,
    email_normalized: String,
    code_mac: Vec<u8>,
    code_key_version: i64,
    code_expires_at: i64,
} }

/// Makes the challenge from the challenge columns of a row.
macro_rules! challenge_from_row {
    ($row:expr) => {
        Challenge {
            id: id(&$row.id)?,
            purpose: purpose_from_text(&$row.purpose)?,
            user_id: $row.user_id.as_deref().map(id).transpose()?,
            secret_digest: $row.secret_digest.as_deref().map(digest).transpose()?,
            attempts: count($row.attempts)?,
            max_attempts: count($row.max_attempts)?,
            created_at: timestamp($row.created_at)?,
            expires_at: timestamp($row.expires_at)?,
            consumed_at: optional_timestamp($row.consumed_at)?,
            denied_after_sign_in: $row.denied_after_sign_in.map(deny_mark),
        }
    };
}

pub async fn find_user_by_email(
    store: &impl ListStore,
    email: &Email,
) -> Result<Option<User>, StoreError> {
    let mut list = List::default();
    let rows = list.read(statement!(
        "sql/passwordless/user_find_by_email.sql" => UserRow,
        normalized_email(email)
    ));
    list.run(store, |mut results| {
        let row = results.first(&rows)?;
        row.map(|row| {
            Ok(User {
                id: id(&row.id)?,
                email: row.email.map(Email::new),
                email_verified_at: optional_timestamp(row.email_verified_at)?,
                name: row.name,
            })
        })
        .transpose()
    })
    .await
}

pub async fn find_deleted_user_by_email(
    store: &impl ListStore,
    email: &Email,
) -> Result<Option<UserId>, StoreError> {
    let mut list = List::default();
    let rows = list.read(statement!(
        "sql/passwordless/user_find_deleted_by_email.sql" => UserIdRow,
        normalized_email(email)
    ));
    list.run(store, |mut results| {
        results.first(&rows)?.map(|row| id(&row.id)).transpose()
    })
    .await
}

pub async fn replace_email_sign_in(
    store: &impl ListStore,
    challenge: &Challenge,
    pending: &PendingEmailSignIn,
) -> Result<(), StoreError> {
    // End the newest mark of the address, end the earlier challenges, then write the new rows
    // (PWL-1). If a different list wrote the newest mark, the unique constraint refuses this list.
    let normalized = normalized_email(&pending.email);
    let normalized = normalized.as_str();
    let now = challenge.created_at.unix_micros();
    let mut list = List::default();
    list.write(statement!(
        "sql/passwordless/email_sign_in_unmark.sql",
        normalized
    ));
    list.write(statement!(
        "sql/passwordless/email_sign_ins_expire.sql",
        now,
        normalized
    ));
    list.write(statement!(
        "sql/passwordless/email_sign_in_challenge_create.sql",
        text(challenge.id),
        challenge.purpose.as_str(),
        challenge.user_id.map(text),
        challenge
            .secret_digest
            .as_ref()
            .map(|d| d.as_bytes().as_slice()),
        pending.code.as_ref().map(|tag| tag.as_bytes().as_slice()),
        i64::from(challenge.attempts),
        i64::from(challenge.max_attempts),
        now,
        challenge.expires_at.unix_micros(),
        optional_micros(challenge.consumed_at),
    ));
    list.write(statement!(
        "sql/passwordless/email_sign_in_create.sql",
        text(challenge.id),
        pending.email.as_str(),
        normalized,
        pending.name.as_deref(),
        i64::from(pending.persistent),
        pending.binding_digest.as_bytes().as_slice(),
        pending.code.as_ref().map(|tag| i64::from(tag.version())),
        normalized,
    ));
    list.run(store, |_| Ok(())).await
}

pub async fn find_email_sign_in_by_token(
    store: &impl ListStore,
    secret: &TokenDigest,
) -> Result<Option<(Challenge, PendingEmailSignIn)>, StoreError> {
    let find = statement!(
        "sql/passwordless/email_sign_in_find_by_token.sql" => EmailSignInRow,
        secret.as_bytes().as_slice()
    );
    read_email_sign_in(store, find).await
}

pub async fn find_email_sign_in(
    store: &impl ListStore,
    challenge: ChallengeId,
) -> Result<Option<(Challenge, PendingEmailSignIn)>, StoreError> {
    let find = statement!(
        "sql/passwordless/email_sign_in_find.sql" => EmailSignInRow,
        text(challenge)
    );
    read_email_sign_in(store, find).await
}

pub async fn mark_email_verified(
    store: &impl ListStore,
    user: UserId,
    email: &Email,
    at: Timestamp,
) -> Result<bool, StoreError> {
    let verify = statement!(
        "sql/passwordless/user_email_verify.sql",
        at.unix_micros(),
        text(user),
        normalized_email(email)
    );
    changes_one(store, verify).await
}

pub async fn replace_handoff(
    store: &impl ListStore,
    challenge: &Challenge,
    handoff: &Handoff,
) -> Result<bool, StoreError> {
    // Examine the source session, delete its earlier code, then write the challenge and the flow
    // row (PWL-7).
    let Some(user) = challenge.user_id else {
        return Err(StoreError::Constraint);
    };
    let session = handoff.session_id;
    let mut list = List::default();
    find_source(&mut list, session, user, challenge.created_at);
    list.write(statement!(
        "sql/passwordless/handoff_delete_earlier.sql",
        text(session)
    ));
    list.write(insert_challenge(challenge));
    list.write(statement!(
        "sql/passwordless/handoff_create.sql",
        text(challenge.id),
        text(session),
        handoff.code_challenge.as_slice(),
    ));
    list.run(store, |_| Ok(true)).await
}

pub async fn find_handoff(
    store: &impl ListStore,
    secret: &TokenDigest,
    now: Timestamp,
) -> Result<Option<OpenHandoff>, StoreError> {
    let now = now.unix_micros();
    let mut list = List::default();
    let rows = list.read(statement!(
        "sql/passwordless/handoff_find.sql" => HandoffRow,
        secret.as_bytes().as_slice(),
        now,
        now,
        now
    ));
    list.run(store, |mut results| {
        let mut found: Option<OpenHandoff> = None;
        for row in results.all(&rows)? {
            let record = MethodRecord {
                method: method_from_text(&row.method)?,
                strength: strength_from_text(&row.strength)?,
                at: timestamp(row.method_at)?,
            };
            if let Some(handoff) = &mut found {
                handoff.methods.push(record);
                continue;
            }
            found = Some(OpenHandoff {
                challenge_id: id(&row.challenge_id)?,
                code_challenge: row
                    .code_challenge
                    .as_slice()
                    .try_into()
                    .map_err(|_| StoreError::InvalidRow)?,
                user: User {
                    id: id(&row.user_id)?,
                    email: row.email.map(Email::new),
                    email_verified_at: optional_timestamp(row.email_verified_at)?,
                    name: row.name,
                },
                methods: vec![record],
                session: session_columns!(row).session()?,
            });
        }
        Ok(found)
    })
    .await
}

pub async fn exchange_handoff(
    store: &impl ListStore,
    challenge: ChallengeId,
    source: SessionId,
    rows: &SessionRows,
    now: Timestamp,
) -> Result<bool, StoreError> {
    // Examine the source session, claim the code, then write the new session (PWL-7).
    let mut list = List::default();
    find_source(&mut list, source, rows.session.user_id, now);
    list.write_one(claim(challenge, now), Ok(false));
    insert_session(&mut list, rows)?;
    list.run(store, |_| Ok(true)).await
}

pub async fn replace_step_up(
    store: &impl ListStore,
    challenge: &Challenge,
    session: SessionId,
    email: &Email,
) -> Result<bool, StoreError> {
    // Examine the session and the address of its user, delete the earlier link, then write the
    // challenge and the flow row (SES-5).
    let Some(user) = challenge.user_id else {
        return Err(StoreError::Constraint);
    };
    let mut list = List::default();
    find_step_up_source(&mut list, session, user, email, challenge.created_at);
    list.write(statement!(
        "sql/passwordless/step_up_delete_earlier.sql",
        text(session)
    ));
    list.write(insert_challenge(challenge));
    list.write(statement!(
        "sql/passwordless/step_up_create.sql",
        text(challenge.id),
        text(session),
    ));
    list.run(store, |_| Ok(true)).await
}

pub async fn find_step_up(
    store: &impl ListStore,
    secret: &TokenDigest,
) -> Result<Option<(Challenge, SessionId)>, StoreError> {
    let mut list = List::default();
    let rows = list.read(statement!(
        "sql/passwordless/step_up_find.sql" => StepUpRow,
        secret.as_bytes().as_slice()
    ));
    list.run(store, |mut results| {
        let Some(row) = results.first(&rows)? else {
            return Ok(None);
        };
        Ok(Some((challenge_from_row!(row), id(&row.session_id)?)))
    })
    .await
}

pub async fn complete_step_up(
    store: &impl ListStore,
    challenge: ChallengeId,
    session: &Session,
    old: &TokenDigest,
    rotation: &Rotation,
    now: Timestamp,
) -> Result<bool, StoreError> {
    // Examine the session, claim the link, then rotate the token (SES-3, SES-5).
    let mut list = List::default();
    find_source(&mut list, session.id, session.user_id, now);
    list.write_one(claim(challenge, now), Ok(false));
    rotate_session_row(&mut list, session.id, old, rotation, Ok(false))?;
    list.run(store, |_| Ok(true)).await
}

pub async fn replace_sign_in_code(
    store: &impl ListStore,
    challenge: ChallengeId,
    user: UserId,
    code: &StoredCode,
    now: Timestamp,
) -> Result<bool, StoreError> {
    // Examine the challenge and the address of its user, then write the code (TFA-6).
    let mut list = List::default();
    list.must_exist(
        statement!(
            "sql/passwordless/second_factor_code_source_find.sql" => exists,
            text(challenge),
            text(user),
            normalized_email(&code.email),
            now.unix_micros(),
        ),
        Ok(false),
    );
    write_code(&mut list, challenge, None, code);
    list.run(store, |_| Ok(true)).await
}

pub async fn find_sign_in_code(
    store: &impl ListStore,
    challenge: ChallengeId,
) -> Result<Option<StoredCode>, StoreError> {
    let mut list = List::default();
    let rows = list.read(statement!(
        "sql/passwordless/second_factor_code_find.sql" => CodeRow,
        text(challenge)
    ));
    list.run(store, |mut results| {
        let row = results.first(&rows)?;
        row.map(|row| {
            Ok(StoredCode {
                email: Email::new(row.email_normalized),
                code: tag(&row.code_mac, row.code_key_version)?,
                expires_at: timestamp(row.expires_at)?,
            })
        })
        .transpose()
    })
    .await
}

pub async fn replace_step_up_code(
    store: &impl ListStore,
    challenge: &Challenge,
    session: SessionId,
    code: &StoredCode,
) -> Result<bool, StoreError> {
    // As `replace_step_up`, but with the email code (TFA-6, SES-5).
    let Some(user) = challenge.user_id else {
        return Err(StoreError::Constraint);
    };
    let mut list = List::default();
    find_step_up_source(&mut list, session, user, &code.email, challenge.created_at);
    list.write(statement!(
        "sql/passwordless/step_up_code_delete_earlier.sql",
        text(session)
    ));
    list.write(insert_challenge(challenge));
    write_code(&mut list, challenge.id, Some(session), code);
    list.run(store, |_| Ok(true)).await
}

pub async fn find_step_up_code(
    store: &impl ListStore,
    session: SessionId,
) -> Result<Option<(Challenge, StoredCode)>, StoreError> {
    let mut list = List::default();
    let rows = list.read(statement!(
        "sql/passwordless/step_up_code_find.sql" => StepUpCodeRow,
        text(session)
    ));
    list.run(store, |mut results| {
        let Some(row) = results.first(&rows)? else {
            return Ok(None);
        };
        let challenge = challenge_from_row!(row);
        let code = StoredCode {
            email: Email::new(row.email_normalized),
            code: tag(&row.code_mac, row.code_key_version)?,
            expires_at: timestamp(row.code_expires_at)?,
        };
        Ok(Some((challenge, code)))
    })
    .await
}

/// Reads the email sign-in of `find`, which gives one row or none (PWL-1).
async fn read_email_sign_in(
    store: &impl ListStore,
    find: Query<EmailSignInRow>,
) -> Result<Option<(Challenge, PendingEmailSignIn)>, StoreError> {
    let mut list = List::default();
    let rows = list.read(find);
    list.run(store, |mut results| {
        let Some(row) = results.first(&rows)? else {
            return Ok(None);
        };
        let challenge = challenge_from_row!(row);
        // The MAC of the code and its root key version are null together (CRY-7).
        let code = match (row.code_mac, row.code_key_version) {
            (None, None) => None,
            (Some(mac), Some(version)) => Some(tag(&mac, version)?),
            _ => return Err(StoreError::InvalidRow),
        };
        let pending = PendingEmailSignIn {
            email: Email::new(row.email),
            name: row.name,
            persistent: flag(row.persistent)?,
            binding_digest: digest(&row.binding_digest)?,
            code,
        };
        Ok(Some((challenge, pending)))
    })
    .await
}

/// Examines that `source` is a valid session of `user` at `now` (PWL-7, SES-2, STO-19). If it is
/// not, the function gives `false`.
fn find_source(list: &mut List<bool>, source: SessionId, user: UserId, now: Timestamp) {
    let now = now.unix_micros();
    list.must_exist(
        statement!(
            "sql/passwordless/handoff_source_find.sql" => exists,
            text(source),
            text(user),
            now,
            now
        ),
        Ok(false),
    );
}

/// Examines that `session` is a valid session of `user` at `now`, and that `email` is the
/// verified address of the user (SES-5, TFA-6). If one is not correct, the function gives
/// `false`.
fn find_step_up_source(
    list: &mut List<bool>,
    session: SessionId,
    user: UserId,
    email: &Email,
    now: Timestamp,
) {
    let now = now.unix_micros();
    list.must_exist(
        statement!(
            "sql/passwordless/step_up_source_find.sql" => exists,
            text(session),
            text(user),
            normalized_email(email),
            now,
            now,
        ),
        Ok(false),
    );
}

/// Writes the email code of `challenge`, or replaces its earlier code (TFA-6).
fn write_code(
    list: &mut List<bool>,
    challenge: ChallengeId,
    session: Option<SessionId>,
    code: &StoredCode,
) {
    list.write(statement!(
        "sql/passwordless/second_factor_code_write.sql",
        text(challenge),
        session.map(text),
        normalized_email(&code.email),
        code.code.as_bytes().as_slice(),
        i64::from(code.code.version()),
        code.expires_at.unix_micros(),
    ));
}

/// Reads the MAC of a code with its root key version (CRY-7).
fn tag(mac: &[u8], version: i64) -> Result<Tag, StoreError> {
    let bytes = <[u8; 32]>::try_from(mac).map_err(|_| StoreError::InvalidRow)?;
    Ok(Tag::new(count(version)?, bytes))
}

/// Implements `PasswordlessStore` for a store that implements
/// [`ListStore`](crate::list::ListStore) (STO-2, STO-18).
#[doc(hidden)]
#[macro_export]
macro_rules! passwordless_store {
    ($store:ty) => {
        const _: () = {
            use $crate::passwordless as lists;
            use $crate::passwordless::reexport::{
                BoxFuture, Challenge, ChallengeId, Email, Rotation, Session, SessionId,
                SessionRows, StoreError, Timestamp, TokenDigest, User, UserId,
            };
            use $crate::passwordless::types::{
                Handoff, OpenHandoff, PasswordlessStore, PendingEmailSignIn, StoredCode,
            };

            impl PasswordlessStore for $store {
                fn find_user_by_email<'a>(
                    &'a self,
                    email: &'a Email,
                ) -> BoxFuture<'a, Result<Option<User>, StoreError>> {
                    Box::pin(lists::find_user_by_email(self, email))
                }

                fn find_deleted_user_by_email<'a>(
                    &'a self,
                    email: &'a Email,
                ) -> BoxFuture<'a, Result<Option<UserId>, StoreError>> {
                    Box::pin(lists::find_deleted_user_by_email(self, email))
                }

                fn replace_email_sign_in<'a>(
                    &'a self,
                    challenge: &'a Challenge,
                    pending: &'a PendingEmailSignIn,
                ) -> BoxFuture<'a, Result<(), StoreError>> {
                    Box::pin(lists::replace_email_sign_in(self, challenge, pending))
                }

                fn find_email_sign_in_by_token<'a>(
                    &'a self,
                    secret: &'a TokenDigest,
                ) -> BoxFuture<'a, Result<Option<(Challenge, PendingEmailSignIn)>, StoreError>>
                {
                    Box::pin(lists::find_email_sign_in_by_token(self, secret))
                }

                fn find_email_sign_in(
                    &self,
                    challenge: ChallengeId,
                ) -> BoxFuture<'_, Result<Option<(Challenge, PendingEmailSignIn)>, StoreError>>
                {
                    Box::pin(lists::find_email_sign_in(self, challenge))
                }

                fn mark_email_verified<'a>(
                    &'a self,
                    user: UserId,
                    email: &'a Email,
                    at: Timestamp,
                ) -> BoxFuture<'a, Result<bool, StoreError>> {
                    Box::pin(lists::mark_email_verified(self, user, email, at))
                }

                fn replace_handoff<'a>(
                    &'a self,
                    challenge: &'a Challenge,
                    handoff: &'a Handoff,
                ) -> BoxFuture<'a, Result<bool, StoreError>> {
                    Box::pin(lists::replace_handoff(self, challenge, handoff))
                }

                fn find_handoff<'a>(
                    &'a self,
                    secret: &'a TokenDigest,
                    now: Timestamp,
                ) -> BoxFuture<'a, Result<Option<OpenHandoff>, StoreError>> {
                    Box::pin(lists::find_handoff(self, secret, now))
                }

                fn exchange_handoff<'a>(
                    &'a self,
                    challenge: ChallengeId,
                    source: SessionId,
                    rows: &'a SessionRows,
                    now: Timestamp,
                ) -> BoxFuture<'a, Result<bool, StoreError>> {
                    Box::pin(lists::exchange_handoff(self, challenge, source, rows, now))
                }

                fn replace_step_up<'a>(
                    &'a self,
                    challenge: &'a Challenge,
                    session: SessionId,
                    email: &'a Email,
                ) -> BoxFuture<'a, Result<bool, StoreError>> {
                    Box::pin(lists::replace_step_up(self, challenge, session, email))
                }

                fn find_step_up<'a>(
                    &'a self,
                    secret: &'a TokenDigest,
                ) -> BoxFuture<'a, Result<Option<(Challenge, SessionId)>, StoreError>> {
                    Box::pin(lists::find_step_up(self, secret))
                }

                fn complete_step_up<'a>(
                    &'a self,
                    challenge: ChallengeId,
                    session: &'a Session,
                    old: &'a TokenDigest,
                    rotation: &'a Rotation,
                    now: Timestamp,
                ) -> BoxFuture<'a, Result<bool, StoreError>> {
                    Box::pin(lists::complete_step_up(
                        self, challenge, session, old, rotation, now,
                    ))
                }

                fn replace_sign_in_code<'a>(
                    &'a self,
                    challenge: ChallengeId,
                    user: UserId,
                    code: &'a StoredCode,
                    now: Timestamp,
                ) -> BoxFuture<'a, Result<bool, StoreError>> {
                    Box::pin(lists::replace_sign_in_code(
                        self, challenge, user, code, now,
                    ))
                }

                fn find_sign_in_code(
                    &self,
                    challenge: ChallengeId,
                ) -> BoxFuture<'_, Result<Option<StoredCode>, StoreError>> {
                    Box::pin(lists::find_sign_in_code(self, challenge))
                }

                fn replace_step_up_code<'a>(
                    &'a self,
                    challenge: &'a Challenge,
                    session: SessionId,
                    code: &'a StoredCode,
                ) -> BoxFuture<'a, Result<bool, StoreError>> {
                    Box::pin(lists::replace_step_up_code(self, challenge, session, code))
                }

                fn find_step_up_code(
                    &self,
                    session: SessionId,
                ) -> BoxFuture<'_, Result<Option<(Challenge, StoredCode)>, StoreError>> {
                    Box::pin(lists::find_step_up_code(self, session))
                }
            }
        };
    };
}

/// The types of the signatures, for the macro `passwordless_store!`.
#[doc(hidden)]
pub mod reexport {
    pub use pqauth_core::challenge::Challenge;
    pub use pqauth_core::ports::BoxFuture;
    pub use pqauth_core::session::{Rotation, Session, SessionRows};
    pub use pqauth_core::store::{StoreError, TokenDigest};
    pub use pqauth_core::user::User;
    pub use pqauth_types::{ChallengeId, Email, SessionId, Timestamp, UserId};
}

#[cfg(not(target_arch = "wasm32"))]
passwordless_store!(crate::SqliteStore);
