//! `CredentialStore` on SQLite (CRD-1, CRD-4, STO-3, STO-12).

use pqauth_core::challenge::{Challenge, ChallengePurpose};
use pqauth_core::ports::BoxFuture;
use pqauth_core::store::{StoreError, TokenDigest};
use pqauth_core::user::User;
use pqauth_credentials::store::{CredentialStore, PendingSignUp, StoredPassword};
use pqauth_crypto::password::PasswordHash;
use pqauth_store_sql::rules::{normalized_email, purpose_from_text};
use pqauth_types::{Email, Timestamp, UserId};

use crate::challenges::insert_challenge;
use crate::convert::{
    count, digest, flag, id, optional_micros, optional_timestamp, text, timestamp,
};
use crate::error::store_error;
use crate::store::SqliteStore;
use crate::users::insert_user;

impl CredentialStore for SqliteStore {
    fn find_user_by_email<'a>(
        &'a self,
        email: &'a Email,
    ) -> BoxFuture<'a, Result<Option<User>, StoreError>> {
        Box::pin(async move {
            let normalized = normalized_email(email);
            let row = sqlx::query_file!("sql/credentials/user_find_by_email.sql", normalized)
                .fetch_optional(&self.pool)
                .await
                .map_err(|e| store_error(&e))?;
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
    }

    fn create_pending_sign_up<'a>(
        &'a self,
        challenge: &'a Challenge,
        pending: &'a PendingSignUp,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        Box::pin(async move {
            // One batch: the challenge row, then its flow row (STO-2, STO-12). A constraint
            // violation drops the transaction, and no row stays (STO-3).
            let mut transaction = self.begin().await.map_err(|e| store_error(&e))?;
            insert_challenge(&mut *transaction, challenge).await?;
            sqlx::query_file!(
                "sql/credentials/pending_sign_up_create.sql",
                text(challenge.id),
                pending.email.as_str(),
                normalized_email(&pending.email),
                pending.name.as_deref(),
                pending
                    .invitation_digest
                    .as_ref()
                    .map(|d| d.as_bytes().as_slice()),
                pending.binding_digest.as_bytes().as_slice(),
            )
            .execute(&mut *transaction)
            .await
            .map_err(|e| store_error(&e))?;
            transaction.commit().await.map_err(|e| store_error(&e))
        })
    }

    fn replace_pending_sign_up<'a>(
        &'a self,
        challenge: &'a Challenge,
        pending: &'a PendingSignUp,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        Box::pin(async move {
            // One batch (CRD-4, STO-3): end the newest mark of the address, end the earlier
            // challenges, then write the new rows. A batch that loses the race to the newest
            // mark gets a unique violation, and the transaction writes no row.
            let normalized = normalized_email(&pending.email);
            let now = challenge.created_at.unix_micros();
            let mut transaction = self.begin().await.map_err(|e| store_error(&e))?;
            sqlx::query_file!("sql/credentials/pending_sign_up_unmark.sql", normalized)
                .execute(&mut *transaction)
                .await
                .map_err(|e| store_error(&e))?;
            expire_sign_ups(&mut *transaction, &normalized, now).await?;
            insert_challenge(&mut *transaction, challenge).await?;
            sqlx::query_file!(
                "sql/credentials/pending_sign_up_replace.sql",
                text(challenge.id),
                pending.email.as_str(),
                normalized,
                pending.name.as_deref(),
                pending
                    .invitation_digest
                    .as_ref()
                    .map(|d| d.as_bytes().as_slice()),
                pending.binding_digest.as_bytes().as_slice(),
                normalized,
            )
            .execute(&mut *transaction)
            .await
            .map_err(|e| store_error(&e))?;
            transaction.commit().await.map_err(|e| store_error(&e))
        })
    }

    fn find_pending_sign_up<'a>(
        &'a self,
        secret: &'a TokenDigest,
    ) -> BoxFuture<'a, Result<Option<(Challenge, PendingSignUp)>, StoreError>> {
        Box::pin(async move {
            let secret = secret.as_bytes().as_slice();
            let row = sqlx::query_file!("sql/credentials/pending_sign_up_find.sql", secret)
                .fetch_optional(&self.pool)
                .await
                .map_err(|e| store_error(&e))?;
            let Some(row) = row else {
                return Ok(None);
            };
            let challenge = Challenge {
                id: id(&row.id)?,
                purpose: purpose_from_text(&row.purpose)?,
                user_id: row.user_id.as_deref().map(id).transpose()?,
                secret_digest: row.secret_digest.as_deref().map(digest).transpose()?,
                attempts: count(row.attempts)?,
                max_attempts: count(row.max_attempts)?,
                created_at: timestamp(row.created_at)?,
                expires_at: timestamp(row.expires_at)?,
                consumed_at: optional_timestamp(row.consumed_at)?,
                denied_after_sign_in: row.denied_after_sign_in.map(flag).transpose()?,
            };
            let pending = PendingSignUp {
                email: Email::new(row.email),
                name: row.name,
                invitation_digest: row.invitation_digest.as_deref().map(digest).transpose()?,
                binding_digest: digest(&row.binding_digest)?,
            };
            Ok(Some((challenge, pending)))
        })
    }

    fn expire_pending_sign_ups<'a>(
        &'a self,
        email: &'a Email,
        now: Timestamp,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        Box::pin(async move {
            expire_sign_ups(&self.pool, &normalized_email(email), now.unix_micros()).await
        })
    }

    fn create_user_with_password<'a>(
        &'a self,
        user: &'a User,
        password: &'a StoredPassword,
        created_at: Timestamp,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        Box::pin(async move {
            // One batch: the principal and the user, then the password (STO-3, STO-20). A
            // constraint violation drops the transaction, and no row stays.
            let mut transaction = self.begin().await.map_err(|e| store_error(&e))?;
            insert_user(&mut transaction, user, created_at).await?;
            sqlx::query_file!(
                "sql/credentials/password_create.sql",
                text(user.id),
                password.hash.as_str(),
                password.pepper_version.map(i64::from),
                optional_micros(password.reset_required_at),
                password.updated_at.unix_micros(),
            )
            .execute(&mut *transaction)
            .await
            .map_err(|e| store_error(&e))?;
            transaction.commit().await.map_err(|e| store_error(&e))
        })
    }

    fn find_password(
        &self,
        user: UserId,
    ) -> BoxFuture<'_, Result<Option<StoredPassword>, StoreError>> {
        Box::pin(async move {
            let row = sqlx::query_file!("sql/credentials/password_find.sql", text(user))
                .fetch_optional(&self.pool)
                .await
                .map_err(|e| store_error(&e))?;
            row.map(|row| {
                Ok(StoredPassword {
                    hash: PasswordHash::from_phc(&row.hash),
                    pepper_version: row.pepper_version.map(count).transpose()?,
                    reset_required_at: optional_timestamp(row.reset_required_at)?,
                    updated_at: timestamp(row.updated_at)?,
                })
            })
            .transpose()
        })
    }

    fn create_password<'a>(
        &'a self,
        user: UserId,
        password: &'a StoredPassword,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        Box::pin(async move {
            sqlx::query_file!(
                "sql/credentials/password_add.sql",
                text(user),
                password.hash.as_str(),
                password.pepper_version.map(i64::from),
                optional_micros(password.reset_required_at),
                password.updated_at.unix_micros(),
            )
            .execute(&self.pool)
            .await
            .map_err(|e| store_error(&e))?;
            Ok(())
        })
    }

    fn require_password_reset(
        &self,
        user: UserId,
        at: Timestamp,
    ) -> BoxFuture<'_, Result<(), StoreError>> {
        Box::pin(async move {
            sqlx::query_file!(
                "sql/credentials/password_reset_require.sql",
                at.unix_micros(),
                text(user)
            )
            .execute(&self.pool)
            .await
            .map_err(|e| store_error(&e))?;
            Ok(())
        })
    }

    fn rehash_password<'a>(
        &'a self,
        user: UserId,
        old: &'a PasswordHash,
        new: &'a StoredPassword,
    ) -> BoxFuture<'a, Result<bool, StoreError>> {
        Box::pin(async move {
            let result = sqlx::query_file!(
                "sql/credentials/password_rehash.sql",
                new.hash.as_str(),
                new.pepper_version.map(i64::from),
                new.updated_at.unix_micros(),
                text(user),
                old.as_str(),
            )
            .execute(&self.pool)
            .await
            .map_err(|e| store_error(&e))?;
            Ok(result.rows_affected() == 1)
        })
    }

    fn find_user_challenge<'a>(
        &'a self,
        secret: &'a TokenDigest,
        purpose: ChallengePurpose,
    ) -> BoxFuture<'a, Result<Option<Challenge>, StoreError>> {
        Box::pin(async move {
            let secret = secret.as_bytes().as_slice();
            let row = sqlx::query_file!(
                "sql/credentials/user_challenge_find.sql",
                secret,
                purpose.as_str()
            )
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| store_error(&e))?;
            row.map(|row| {
                Ok(Challenge {
                    id: id(&row.id)?,
                    purpose: purpose_from_text(&row.purpose)?,
                    user_id: row.user_id.as_deref().map(id).transpose()?,
                    secret_digest: row.secret_digest.as_deref().map(digest).transpose()?,
                    attempts: count(row.attempts)?,
                    max_attempts: count(row.max_attempts)?,
                    created_at: timestamp(row.created_at)?,
                    expires_at: timestamp(row.expires_at)?,
                    consumed_at: optional_timestamp(row.consumed_at)?,
                    denied_after_sign_in: row.denied_after_sign_in.map(flag).transpose()?,
                })
            })
            .transpose()
        })
    }

    fn mark_email_verified(
        &self,
        user: UserId,
        at: Timestamp,
    ) -> BoxFuture<'_, Result<(), StoreError>> {
        Box::pin(async move {
            sqlx::query_file!(
                "sql/credentials/user_email_verify.sql",
                at.unix_micros(),
                text(user)
            )
            .execute(&self.pool)
            .await
            .map_err(|e| store_error(&e))?;
            Ok(())
        })
    }

    fn replace_password<'a>(
        &'a self,
        user: UserId,
        new: &'a StoredPassword,
    ) -> BoxFuture<'a, Result<bool, StoreError>> {
        Box::pin(async move {
            let result = sqlx::query_file!(
                "sql/credentials/password_replace.sql",
                new.hash.as_str(),
                new.pepper_version.map(i64::from),
                optional_micros(new.reset_required_at),
                new.updated_at.unix_micros(),
                text(user),
            )
            .execute(&self.pool)
            .await
            .map_err(|e| store_error(&e))?;
            Ok(result.rows_affected() == 1)
        })
    }

    fn replace_unchanged_password<'a>(
        &'a self,
        user: UserId,
        old: &'a PasswordHash,
        new: &'a StoredPassword,
    ) -> BoxFuture<'a, Result<bool, StoreError>> {
        Box::pin(async move {
            let result = sqlx::query_file!(
                "sql/credentials/password_replace_unchanged.sql",
                new.hash.as_str(),
                new.pepper_version.map(i64::from),
                optional_micros(new.reset_required_at),
                new.updated_at.unix_micros(),
                text(user),
                old.as_str(),
            )
            .execute(&self.pool)
            .await
            .map_err(|e| store_error(&e))?;
            Ok(result.rows_affected() == 1)
        })
    }
}

/// Ends at `now` each challenge of a pending sign-up for the lowercase address
/// `normalized` (CRD-4). The statement changes only a challenge that does not expire
/// before `now`.
async fn expire_sign_ups<'c>(
    executor: impl sqlx::SqliteExecutor<'c>,
    normalized: &str,
    now: i64,
) -> Result<(), StoreError> {
    sqlx::query_file!(
        "sql/credentials/pending_sign_ups_expire.sql",
        now,
        now,
        normalized
    )
    .execute(executor)
    .await
    .map_err(|e| store_error(&e))?;
    Ok(())
}
