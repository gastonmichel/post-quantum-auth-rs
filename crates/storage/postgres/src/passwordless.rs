//! `PasswordlessStore` on Postgres (PWL-1, PWL-3, CRY-7, STO-3, STO-12).

use pqauth_core::challenge::Challenge;
use pqauth_core::ports::BoxFuture;
use pqauth_core::store::{StoreError, TokenDigest};
use pqauth_core::user::User;
use pqauth_crypto::mac::Tag;
use pqauth_passwordless::store::{PasswordlessStore, PendingEmailSignIn};
use pqauth_store_sql::rules::{normalized_email, purpose_from_text};
use pqauth_types::{ChallengeId, Email, Timestamp, UserId};

use crate::convert::{count, digest, id, optional_time, optional_timestamp, time, timestamp, uuid};
use crate::error::store_error;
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
