//! `PasswordlessStore` on Postgres (PWL-1, PWL-3, CRY-7, STO-3, STO-12).

use pqauth_core::challenge::Challenge;
use pqauth_core::ports::BoxFuture;
use pqauth_core::session::{MethodRecord, Rotation, Session, SessionRows};
use pqauth_core::store::{StoreError, TokenDigest};
use pqauth_core::user::User;
use pqauth_crypto::mac::Tag;
use pqauth_passwordless::store::{
    Handoff, OpenHandoff, PasswordlessStore, PendingEmailSignIn, StoredCode,
};
use pqauth_store_sql::rules::{
    method_from_text, normalized_email, purpose_from_text, strength_from_text,
};
use pqauth_types::{ChallengeId, Email, SessionId, Timestamp, UserId};

use crate::challenges::{claim, insert_challenge};
use crate::convert::{count, digest, id, optional_time, optional_timestamp, time, timestamp, uuid};
use crate::error::store_error;
use crate::sessions::{insert_session, lock_user_sessions, rotate_session_row, session_columns};
use crate::store::PgStore;

/// Makes the challenge and the flow row from a row of `email_sign_in_find.sql` or of
/// `email_sign_in_find_by_token.sql`. The two files give the same columns.
macro_rules! email_sign_in_from_row {
    ($row:expr) => {{
        let row = $row;
        let challenge = Challenge {
            id: id(row.id)?,
            purpose: purpose_from_text(&row.purpose)?,
            user_id: row.user_id.map(id).transpose()?,
            secret_digest: row.secret_digest.as_deref().map(digest).transpose()?,
            attempts: count(row.attempts)?,
            max_attempts: count(row.max_attempts)?,
            created_at: timestamp(row.created_at)?,
            expires_at: timestamp(row.expires_at)?,
            consumed_at: optional_timestamp(row.consumed_at)?,
            denied_after_sign_in: row.denied_after_sign_in,
        };
        let pending = PendingEmailSignIn {
            email: Email::new(row.email),
            name: row.name,
            persistent: row.persistent,
            binding_digest: digest(&row.binding_digest)?,
            code: code(row.code_mac, row.code_key_version)?,
        };
        (challenge, pending)
    }};
}

/// Reads the MAC of the code and its root key version. The two are null together (CRY-7).
fn code(mac: Option<Vec<u8>>, version: Option<i64>) -> Result<Option<Tag>, StoreError> {
    match (mac, version) {
        (None, None) => Ok(None),
        (Some(mac), Some(version)) => {
            let bytes = <[u8; 32]>::try_from(mac.as_slice()).map_err(|_| StoreError::InvalidRow)?;
            Ok(Some(Tag::new(count(version)?, bytes)))
        }
        _ => Err(StoreError::InvalidRow),
    }
}

impl PasswordlessStore for PgStore {
    fn find_user_by_email<'a>(
        &'a self,
        email: &'a Email,
    ) -> BoxFuture<'a, Result<Option<User>, StoreError>> {
        Box::pin(async move {
            let row = sqlx::query_file!(
                "sql/passwordless/user_find_by_email.sql",
                normalized_email(email)
            )
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| store_error(&e))?;
            row.map(|row| {
                Ok(User {
                    id: id(row.id)?,
                    email: row.email.map(Email::new),
                    email_verified_at: optional_timestamp(row.email_verified_at)?,
                    name: row.name,
                })
            })
            .transpose()
        })
    }

    fn find_deleted_user_by_email<'a>(
        &'a self,
        email: &'a Email,
    ) -> BoxFuture<'a, Result<Option<UserId>, StoreError>> {
        Box::pin(async move {
            let normalized = normalized_email(email);
            let row = sqlx::query_file!(
                "sql/passwordless/user_find_deleted_by_email.sql",
                normalized
            )
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| store_error(&e))?;
            row.map(|row| id(row.id)).transpose()
        })
    }

    fn replace_email_sign_in<'a>(
        &'a self,
        challenge: &'a Challenge,
        pending: &'a PendingEmailSignIn,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        Box::pin(async move {
            // One batch (PWL-1, STO-3): lock the address, end the newest mark of the address,
            // end the earlier challenges, then write the new rows. If a concurrent batch
            // wrote the newest mark first, the unique constraint aborts this batch, and the
            // transaction writes no row.
            let normalized = normalized_email(&pending.email);
            let now = time(challenge.created_at)?;
            let mut transaction = self.pool.begin().await.map_err(|e| store_error(&e))?;
            // The lock of the address puts the batches of one address in a sequence. Without
            // it, two batches can each hold a challenge row and wait for the other.
            sqlx::query_file!("sql/passwordless/email_sign_in_lock.sql", normalized)
                .fetch_one(&mut *transaction)
                .await
                .map_err(|e| store_error(&e))?;
            if let Some(user) = challenge.user_id {
                lock_user_sessions(&mut *transaction, user).await?;
            }
            sqlx::query_file!("sql/passwordless/email_sign_in_unmark.sql", normalized)
                .execute(&mut *transaction)
                .await
                .map_err(|e| store_error(&e))?;
            sqlx::query_file!(
                "sql/passwordless/email_sign_ins_expire.sql",
                normalized,
                now
            )
            .execute(&mut *transaction)
            .await
            .map_err(|e| store_error(&e))?;
            sqlx::query_file!(
                "sql/passwordless/email_sign_in_create.sql",
                uuid(challenge.id)?,
                challenge.purpose.as_str(),
                challenge.user_id.map(uuid).transpose()?,
                challenge
                    .secret_digest
                    .as_ref()
                    .map(|d| d.as_bytes().as_slice()),
                pending.code.as_ref().map(|tag| tag.as_bytes().as_slice()),
                i64::from(challenge.attempts),
                i64::from(challenge.max_attempts),
                time(challenge.created_at)?,
                time(challenge.expires_at)?,
                optional_time(challenge.consumed_at)?,
                pending.email.as_str(),
                normalized,
                pending.name.as_deref(),
                pending.persistent,
                pending.binding_digest.as_bytes().as_slice(),
                pending.code.as_ref().map(|tag| i64::from(tag.version())),
            )
            .execute(&mut *transaction)
            .await
            .map_err(|e| store_error(&e))?;
            transaction.commit().await.map_err(|e| store_error(&e))
        })
    }

    fn find_email_sign_in_by_token<'a>(
        &'a self,
        secret: &'a TokenDigest,
    ) -> BoxFuture<'a, Result<Option<(Challenge, PendingEmailSignIn)>, StoreError>> {
        Box::pin(async move {
            let row = sqlx::query_file!(
                "sql/passwordless/email_sign_in_find_by_token.sql",
                secret.as_bytes().as_slice()
            )
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| store_error(&e))?;
            let Some(row) = row else {
                return Ok(None);
            };
            Ok(Some(email_sign_in_from_row!(row)))
        })
    }

    fn find_email_sign_in(
        &self,
        challenge: ChallengeId,
    ) -> BoxFuture<'_, Result<Option<(Challenge, PendingEmailSignIn)>, StoreError>> {
        Box::pin(async move {
            let row =
                sqlx::query_file!("sql/passwordless/email_sign_in_find.sql", uuid(challenge)?)
                    .fetch_optional(&self.pool)
                    .await
                    .map_err(|e| store_error(&e))?;
            let Some(row) = row else {
                return Ok(None);
            };
            Ok(Some(email_sign_in_from_row!(row)))
        })
    }

    fn mark_email_verified<'a>(
        &'a self,
        user: UserId,
        email: &'a Email,
        at: Timestamp,
    ) -> BoxFuture<'a, Result<bool, StoreError>> {
        Box::pin(async move {
            let result = sqlx::query_file!(
                "sql/passwordless/user_email_verify.sql",
                time(at)?,
                uuid(user)?,
                normalized_email(email)
            )
            .execute(&self.pool)
            .await
            .map_err(|e| store_error(&e))?;
            Ok(result.rows_affected() == 1)
        })
    }

    fn replace_handoff<'a>(
        &'a self,
        challenge: &'a Challenge,
        handoff: &'a Handoff,
    ) -> BoxFuture<'a, Result<bool, StoreError>> {
        Box::pin(async move {
            // One batch (PWL-7, STO-3): examine the source session, delete its earlier code,
            // then write the challenge and the flow row.
            let Some(user) = challenge.user_id else {
                return Err(StoreError::Constraint);
            };
            let mut transaction = self.pool.begin().await.map_err(|e| store_error(&e))?;
            let now = challenge.created_at;
            if !source_is_valid(&mut transaction, handoff.session_id, user, now).await? {
                return Ok(false);
            }
            sqlx::query_file!(
                "sql/passwordless/handoff_delete_earlier.sql",
                uuid(handoff.session_id)?
            )
            .execute(&mut *transaction)
            .await
            .map_err(|e| store_error(&e))?;
            insert_challenge(&mut *transaction, challenge).await?;
            sqlx::query_file!(
                "sql/passwordless/handoff_create.sql",
                uuid(challenge.id)?,
                uuid(handoff.session_id)?,
                handoff.code_challenge.as_slice(),
            )
            .execute(&mut *transaction)
            .await
            .map_err(|e| store_error(&e))?;
            transaction.commit().await.map_err(|e| store_error(&e))?;
            Ok(true)
        })
    }

    fn find_handoff<'a>(
        &'a self,
        secret: &'a TokenDigest,
        now: Timestamp,
    ) -> BoxFuture<'a, Result<Option<OpenHandoff>, StoreError>> {
        Box::pin(async move {
            let now = time(now)?;
            let rows = sqlx::query_file!(
                "sql/passwordless/handoff_find.sql",
                secret.as_bytes().as_slice(),
                now
            )
            .fetch_all(&self.pool)
            .await
            .map_err(|e| store_error(&e))?;
            let mut found: Option<OpenHandoff> = None;
            for row in rows {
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
                    challenge_id: id(row.challenge_id)?,
                    code_challenge: row
                        .code_challenge
                        .as_slice()
                        .try_into()
                        .map_err(|_| StoreError::InvalidRow)?,
                    user: User {
                        id: id(row.user_id)?,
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
    }

    fn exchange_handoff<'a>(
        &'a self,
        challenge: ChallengeId,
        source: SessionId,
        rows: &'a SessionRows,
        now: Timestamp,
    ) -> BoxFuture<'a, Result<bool, StoreError>> {
        Box::pin(async move {
            // One batch (PWL-7, STO-3): examine the source session, claim the code, then write
            // the new session. A step that does not apply drops the transaction.
            let mut transaction = self.pool.begin().await.map_err(|e| store_error(&e))?;
            let user = rows.session.user_id;
            if !source_is_valid(&mut transaction, source, user, now).await?
                || !claim(&mut *transaction, challenge, now).await?
            {
                return Ok(false);
            }
            insert_session(&mut *transaction, rows).await?;
            transaction.commit().await.map_err(|e| store_error(&e))?;
            Ok(true)
        })
    }

    fn replace_step_up<'a>(
        &'a self,
        challenge: &'a Challenge,
        session: SessionId,
        email: &'a Email,
    ) -> BoxFuture<'a, Result<bool, StoreError>> {
        Box::pin(async move {
            // One batch (SES-5, STO-3): examine the session and the address of its user, delete
            // the earlier link, then write the challenge and the flow row.
            let Some(user) = challenge.user_id else {
                return Err(StoreError::Constraint);
            };
            let mut transaction = self.pool.begin().await.map_err(|e| store_error(&e))?;
            let now = challenge.created_at;
            if !step_up_is_valid(&mut transaction, session, user, email, now).await? {
                return Ok(false);
            }
            sqlx::query_file!(
                "sql/passwordless/step_up_delete_earlier.sql",
                uuid(session)?
            )
            .execute(&mut *transaction)
            .await
            .map_err(|e| store_error(&e))?;
            insert_challenge(&mut *transaction, challenge).await?;
            sqlx::query_file!(
                "sql/passwordless/step_up_create.sql",
                uuid(challenge.id)?,
                uuid(session)?,
            )
            .execute(&mut *transaction)
            .await
            .map_err(|e| store_error(&e))?;
            transaction.commit().await.map_err(|e| store_error(&e))?;
            Ok(true)
        })
    }

    fn find_step_up<'a>(
        &'a self,
        secret: &'a TokenDigest,
    ) -> BoxFuture<'a, Result<Option<(Challenge, SessionId)>, StoreError>> {
        Box::pin(async move {
            let secret = secret.as_bytes().as_slice();
            let row = sqlx::query_file!("sql/passwordless/step_up_find.sql", secret)
                .fetch_optional(&self.pool)
                .await
                .map_err(|e| store_error(&e))?;
            let Some(row) = row else {
                return Ok(None);
            };
            let challenge = Challenge {
                id: id(row.id)?,
                purpose: purpose_from_text(&row.purpose)?,
                user_id: row.user_id.map(id).transpose()?,
                secret_digest: row.secret_digest.as_deref().map(digest).transpose()?,
                attempts: count(row.attempts)?,
                max_attempts: count(row.max_attempts)?,
                created_at: timestamp(row.created_at)?,
                expires_at: timestamp(row.expires_at)?,
                consumed_at: optional_timestamp(row.consumed_at)?,
                denied_after_sign_in: row.denied_after_sign_in,
            };
            Ok(Some((challenge, id(row.session_id)?)))
        })
    }

    fn complete_step_up<'a>(
        &'a self,
        challenge: ChallengeId,
        session: &'a Session,
        old: &'a TokenDigest,
        rotation: &'a Rotation,
        now: Timestamp,
    ) -> BoxFuture<'a, Result<bool, StoreError>> {
        Box::pin(async move {
            // One batch (SES-5, STO-3): examine the session, claim the link, then rotate the
            // token. A step that does not apply drops the transaction.
            let mut transaction = self.pool.begin().await.map_err(|e| store_error(&e))?;
            let (id, user) = (session.id, session.user_id);
            if !source_is_valid(&mut transaction, id, user, now).await?
                || !claim(&mut *transaction, challenge, now).await?
                || !rotate_session_row(&mut *transaction, id, old, rotation).await?
            {
                return Ok(false);
            }
            transaction.commit().await.map_err(|e| store_error(&e))?;
            Ok(true)
        })
    }

    fn replace_sign_in_code<'a>(
        &'a self,
        challenge: ChallengeId,
        user: UserId,
        code: &'a StoredCode,
        now: Timestamp,
    ) -> BoxFuture<'a, Result<bool, StoreError>> {
        Box::pin(async move {
            // One batch (TFA-6, STO-3): examine the challenge and the address of its user, then
            // write the code.
            let mut transaction = self.pool.begin().await.map_err(|e| store_error(&e))?;
            let row = sqlx::query_file!(
                "sql/passwordless/second_factor_code_source_lock.sql",
                uuid(challenge)?,
                uuid(user)?,
                time(now)?,
                normalized_email(&code.email),
            )
            .fetch_optional(&mut *transaction)
            .await
            .map_err(|e| store_error(&e))?;
            if row.is_none() {
                return Ok(false);
            }
            write_code(&mut transaction, challenge, None, code).await?;
            transaction.commit().await.map_err(|e| store_error(&e))?;
            Ok(true)
        })
    }

    fn find_sign_in_code(
        &self,
        challenge: ChallengeId,
    ) -> BoxFuture<'_, Result<Option<StoredCode>, StoreError>> {
        Box::pin(async move {
            let row = sqlx::query_file!(
                "sql/passwordless/second_factor_code_find.sql",
                uuid(challenge)?
            )
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| store_error(&e))?;
            row.map(|row| {
                Ok(StoredCode {
                    email: Email::new(row.email_normalized),
                    code: tag(&row.code_mac, row.code_key_version)?,
                    expires_at: timestamp(row.expires_at)?,
                })
            })
            .transpose()
        })
    }

    fn replace_step_up_code<'a>(
        &'a self,
        challenge: &'a Challenge,
        session: SessionId,
        code: &'a StoredCode,
    ) -> BoxFuture<'a, Result<bool, StoreError>> {
        Box::pin(async move {
            // One batch (TFA-6, SES-5, STO-3): examine the session and the address of its user,
            // delete the earlier code, then write the challenge and the flow row.
            let Some(user) = challenge.user_id else {
                return Err(StoreError::Constraint);
            };
            let mut transaction = self.pool.begin().await.map_err(|e| store_error(&e))?;
            let now = challenge.created_at;
            if !step_up_is_valid(&mut transaction, session, user, &code.email, now).await? {
                return Ok(false);
            }
            sqlx::query_file!(
                "sql/passwordless/step_up_code_delete_earlier.sql",
                uuid(session)?
            )
            .execute(&mut *transaction)
            .await
            .map_err(|e| store_error(&e))?;
            insert_challenge(&mut *transaction, challenge).await?;
            write_code(&mut transaction, challenge.id, Some(session), code).await?;
            transaction.commit().await.map_err(|e| store_error(&e))?;
            Ok(true)
        })
    }

    fn find_step_up_code(
        &self,
        session: SessionId,
    ) -> BoxFuture<'_, Result<Option<(Challenge, StoredCode)>, StoreError>> {
        Box::pin(async move {
            let row = sqlx::query_file!("sql/passwordless/step_up_code_find.sql", uuid(session)?)
                .fetch_optional(&self.pool)
                .await
                .map_err(|e| store_error(&e))?;
            let Some(row) = row else {
                return Ok(None);
            };
            let code = StoredCode {
                email: Email::new(row.email_normalized),
                code: tag(&row.code_mac, row.code_key_version)?,
                expires_at: timestamp(row.code_expires_at)?,
            };
            let challenge = Challenge {
                id: id(row.id)?,
                purpose: purpose_from_text(&row.purpose)?,
                user_id: row.user_id.map(id).transpose()?,
                secret_digest: row.secret_digest.as_deref().map(digest).transpose()?,
                attempts: count(row.attempts)?,
                max_attempts: count(row.max_attempts)?,
                created_at: timestamp(row.created_at)?,
                expires_at: timestamp(row.expires_at)?,
                consumed_at: optional_timestamp(row.consumed_at)?,
                denied_after_sign_in: row.denied_after_sign_in,
            };
            Ok(Some((challenge, code)))
        })
    }
}

/// Gives `true` if `session` is a valid session of `user` at `now`, and if `email` is the
/// verified address of the user (SES-5, TFA-6). The rows then stay locked to the end of the
/// transaction of the caller.
async fn step_up_is_valid(
    connection: &mut sqlx::PgConnection,
    session: SessionId,
    user: UserId,
    email: &Email,
    now: Timestamp,
) -> Result<bool, StoreError> {
    let row = sqlx::query_file!(
        "sql/passwordless/step_up_source_lock.sql",
        uuid(session)?,
        uuid(user)?,
        time(now)?,
        normalized_email(email),
    )
    .fetch_optional(&mut *connection)
    .await
    .map_err(|e| store_error(&e))?;
    Ok(row.is_some())
}

/// Writes the email code of `challenge`, in the transaction of the caller (TFA-6).
async fn write_code(
    connection: &mut sqlx::PgConnection,
    challenge: ChallengeId,
    session: Option<SessionId>,
    code: &StoredCode,
) -> Result<(), StoreError> {
    sqlx::query_file!(
        "sql/passwordless/second_factor_code_write.sql",
        uuid(challenge)?,
        session.map(uuid).transpose()?,
        normalized_email(&code.email),
        code.code.as_bytes().as_slice(),
        i64::from(code.code.version()),
        time(code.expires_at)?,
    )
    .execute(&mut *connection)
    .await
    .map_err(|e| store_error(&e))?;
    Ok(())
}

/// Reads the MAC of a code with its root key version (CRY-7).
fn tag(mac: &[u8], version: i64) -> Result<Tag, StoreError> {
    let bytes = <[u8; 32]>::try_from(mac).map_err(|_| StoreError::InvalidRow)?;
    Ok(Tag::new(count(version)?, bytes))
}

/// Gives `true` if `source` is a valid session of `user` at `now` (PWL-7, SES-2, STO-19).
/// The session and its user then stay locked to the end of the transaction of the caller.
async fn source_is_valid(
    connection: &mut sqlx::PgConnection,
    source: SessionId,
    user: UserId,
    now: Timestamp,
) -> Result<bool, StoreError> {
    let row = sqlx::query_file!(
        "sql/passwordless/handoff_source_lock.sql",
        uuid(source)?,
        uuid(user)?,
        time(now)?
    )
    .fetch_optional(&mut *connection)
    .await
    .map_err(|e| store_error(&e))?;
    Ok(row.is_some())
}

/// Counts the email sign-in rows of `user` for the plan of a purge (STO-2, STO-19).
pub(crate) async fn count_purge_email_sign_ins(
    store: &PgStore,
    user: UserId,
) -> Result<i64, StoreError> {
    sqlx::query_file_scalar!(
        "sql/passwordless/email_sign_in_count_purge.sql",
        uuid(user)?
    )
    .fetch_one(&store.pool)
    .await
    .map_err(|e| store_error(&e))
}

/// Counts the handoff rows of `user` for the plan of a purge (PWL-7, STO-2, STO-19).
pub(crate) async fn count_purge_handoffs(store: &PgStore, user: UserId) -> Result<i64, StoreError> {
    sqlx::query_file_scalar!("sql/passwordless/handoff_count_purge.sql", uuid(user)?)
        .fetch_one(&store.pool)
        .await
        .map_err(|e| store_error(&e))
}

/// Counts the step-up rows of `user` for the plan of a purge (SES-5, STO-2, STO-19).
pub(crate) async fn count_purge_step_ups(store: &PgStore, user: UserId) -> Result<i64, StoreError> {
    sqlx::query_file_scalar!("sql/passwordless/step_up_count_purge.sql", uuid(user)?)
        .fetch_one(&store.pool)
        .await
        .map_err(|e| store_error(&e))
}

/// Counts the email code rows of `user` for the plan of a purge (TFA-6, STO-2, STO-19).
pub(crate) async fn count_purge_codes(store: &PgStore, user: UserId) -> Result<i64, StoreError> {
    sqlx::query_file_scalar!(
        "sql/passwordless/second_factor_code_count_purge.sql",
        uuid(user)?
    )
    .fetch_one(&store.pool)
    .await
    .map_err(|e| store_error(&e))
}
