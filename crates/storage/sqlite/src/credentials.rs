//! `CredentialStore` on SQLite (CRD-1, CRD-4, CRD-6, STO-3, STO-12).

use pqauth_core::challenge::{Challenge, ChallengePurpose};
use pqauth_core::ports::BoxFuture;
use pqauth_core::store::{StoreError, TokenDigest};
use pqauth_core::user::User;
use pqauth_credentials::store::{
    CompletedReset, CredentialStore, EmailChangeStep, PendingEmailChange, PendingSignUp,
    StoredPassword,
};
use pqauth_crypto::password::PasswordHash;
use pqauth_store_sql::rules::{normalized_email, purpose_from_text};
use pqauth_types::{ChallengeId, Email, SessionId, Timestamp, UserId};

use crate::challenges::{
    claim, deny_user_sign_ins, expire_user_challenges, insert_challenge, replace_user_challenge,
};
use crate::convert::{
    count, digest, flag, id, optional_micros, optional_timestamp, text, timestamp,
};
use crate::devices::delete_user_devices;
use crate::error::store_error;
use crate::sessions::delete_user_sessions;
use crate::store::SqliteStore;
use crate::users::{insert_user, write_user_email};

impl CredentialStore for SqliteStore {
    fn cancel_email_change(
        &self,
        user: UserId,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<(), StoreError>> {
        Box::pin(async move {
            // One batch (CRD-6, STO-3): delete the pending change, then end its links. An error
            // drops the transaction, and no row changes.
            let mut transaction = self.begin().await.map_err(|e| store_error(&e))?;
            delete_email_change(&mut *transaction, user).await?;
            for purpose in [
                ChallengePurpose::EmailChangeVerify,
                ChallengePurpose::EmailChangeApprove,
            ] {
                expire_user_challenges(&mut *transaction, user, purpose, now).await?;
            }
            transaction.commit().await.map_err(|e| store_error(&e))
        })
    }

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

    fn find_deleted_user_by_email<'a>(
        &'a self,
        email: &'a Email,
    ) -> BoxFuture<'a, Result<Option<UserId>, StoreError>> {
        Box::pin(async move {
            let normalized = normalized_email(email);
            let row =
                sqlx::query_file!("sql/credentials/user_find_deleted_by_email.sql", normalized)
                    .fetch_optional(&self.pool)
                    .await
                    .map_err(|e| store_error(&e))?;
            row.map(|row| id(&row.id)).transpose()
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
            replace_sign_up(self, None, challenge, pending).await?;
            Ok(())
        })
    }

    fn find_newest_pending_sign_up<'a>(
        &'a self,
        email: &'a Email,
    ) -> BoxFuture<'a, Result<Option<(Challenge, PendingSignUp)>, StoreError>> {
        Box::pin(async move {
            let normalized = normalized_email(email);
            let row = sqlx::query_file!(
                "sql/credentials/pending_sign_up_find_newest.sql",
                normalized
            )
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

    fn renew_pending_sign_up<'a>(
        &'a self,
        earlier: ChallengeId,
        challenge: &'a Challenge,
        pending: &'a PendingSignUp,
    ) -> BoxFuture<'a, Result<bool, StoreError>> {
        Box::pin(replace_sign_up(self, Some(earlier), challenge, pending))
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
        Box::pin(add_password(&self.pool, user, password))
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
    ) -> BoxFuture<'_, Result<bool, StoreError>> {
        Box::pin(verify_email(&self.pool, user, at))
    }

    fn replace_password<'a>(
        &'a self,
        user: UserId,
        new: &'a StoredPassword,
    ) -> BoxFuture<'a, Result<bool, StoreError>> {
        Box::pin(write_password(&self.pool, user, new))
    }

    fn replace_unchanged_password<'a>(
        &'a self,
        user: UserId,
        old: &'a PasswordHash,
        new: &'a StoredPassword,
    ) -> BoxFuture<'a, Result<bool, StoreError>> {
        Box::pin(write_unchanged_password(&self.pool, user, old, new))
    }

    fn complete_password_reset<'a>(
        &'a self,
        challenge: ChallengeId,
        user: UserId,
        password: &'a StoredPassword,
        now: Timestamp,
    ) -> BoxFuture<'a, Result<Option<CompletedReset>, StoreError>> {
        Box::pin(async move {
            // One batch (CRD-5, SES-6, SES-11, STO-3): claim the link, write the password,
            // mark the sign-ins, then delete the sessions and the devices. An error drops
            // the transaction. Then no row changes, and the link stays valid.
            let mut transaction = self.begin().await.map_err(|e| store_error(&e))?;
            if !claim(&mut *transaction, challenge, now).await? {
                return Ok(None);
            }
            if !write_password(&mut *transaction, user, password).await? {
                add_password(&mut *transaction, user, password).await?;
            }
            // ADM-4: the link went to the address, thus the reset also verifies it.
            let email_verified = verify_email(&mut *transaction, user, now).await?;
            deny_user_sign_ins(&mut *transaction, user, now).await?;
            expire_user_challenges(
                &mut *transaction,
                user,
                ChallengePurpose::PasswordReset,
                now,
            )
            .await?;
            let revoked = delete_user_sessions(&mut *transaction, user, None).await?;
            delete_user_devices(&mut *transaction, user).await?;
            transaction.commit().await.map_err(|e| store_error(&e))?;
            Ok(Some(CompletedReset {
                revoked,
                email_verified,
            }))
        })
    }

    fn count_passwords_with_pepper_version(
        &self,
        version: u32,
    ) -> BoxFuture<'_, Result<u64, StoreError>> {
        Box::pin(async move {
            let rows = sqlx::query_file_scalar!(
                "sql/credentials/password_count_pepper_version.sql",
                i64::from(version)
            )
            .fetch_one(&self.pool)
            .await
            .map_err(|e| store_error(&e))?;
            u64::try_from(rows).map_err(|_| StoreError::InvalidRow)
        })
    }

    fn complete_password_change<'a>(
        &'a self,
        user: UserId,
        old: &'a PasswordHash,
        new: &'a StoredPassword,
        keep: Option<SessionId>,
    ) -> BoxFuture<'a, Result<Option<Vec<SessionId>>, StoreError>> {
        Box::pin(async move {
            // One batch (CRD-6, CRD-5, SES-6, SES-11, STO-3): write the password if the row did
            // not change, mark the sign-ins, end the reset links, then delete the other
            // sessions. An error or a write that does not apply drops the transaction. Then
            // no row changes.
            let mut transaction = self.begin().await.map_err(|e| store_error(&e))?;
            if !write_unchanged_password(&mut *transaction, user, old, new).await? {
                return Ok(None);
            }
            let now = new.updated_at;
            deny_user_sign_ins(&mut *transaction, user, now).await?;
            expire_user_challenges(
                &mut *transaction,
                user,
                ChallengePurpose::PasswordReset,
                now,
            )
            .await?;
            let revoked = delete_user_sessions(&mut *transaction, user, keep).await?;
            transaction.commit().await.map_err(|e| store_error(&e))?;
            Ok(Some(revoked))
        })
    }

    fn complete_first_password<'a>(
        &'a self,
        user: UserId,
        password: &'a StoredPassword,
        keep: Option<SessionId>,
    ) -> BoxFuture<'a, Result<Vec<SessionId>, StoreError>> {
        Box::pin(async move {
            // One batch (CRD-6, PWL-1, SES-6, SES-11, STO-3): write the first password, mark the
            // sign-ins, then delete the other sessions. A constraint violation drops the
            // transaction, and no row changes.
            let mut transaction = self.begin().await.map_err(|e| store_error(&e))?;
            add_password(&mut *transaction, user, password).await?;
            deny_user_sign_ins(&mut *transaction, user, password.updated_at).await?;
            // ADM-4, CRD-5: the first password also ends each open link to set a password.
            expire_user_challenges(
                &mut *transaction,
                user,
                ChallengePurpose::PasswordReset,
                password.updated_at,
            )
            .await?;
            let revoked = delete_user_sessions(&mut *transaction, user, keep).await?;
            transaction.commit().await.map_err(|e| store_error(&e))?;
            Ok(revoked)
        })
    }

    fn replace_user_challenge<'a>(
        &'a self,
        challenge: &'a Challenge,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        Box::pin(replace_user_challenge(self, challenge))
    }

    fn renew_verification_link<'a>(
        &'a self,
        challenge: &'a Challenge,
        email: &'a Email,
    ) -> BoxFuture<'a, Result<bool, StoreError>> {
        Box::pin(async move {
            // One batch (CRD-4, SES-11, STO-3): examine if the link is still necessary, end the
            // earlier links, then write the new link. If the link is not necessary, the
            // transaction writes no row.
            let Some(user) = challenge.user_id else {
                return Err(StoreError::Constraint);
            };
            let mut transaction = self.begin().await.map_err(|e| store_error(&e))?;
            let found = sqlx::query_file_scalar!(
                "sql/credentials/user_email_unverified.sql",
                text(user),
                email.as_str()
            )
            .fetch_optional(&mut *transaction)
            .await
            .map_err(|e| store_error(&e))?;
            if found.is_none() {
                return Ok(false);
            }
            let now = challenge.created_at;
            expire_user_challenges(&mut *transaction, user, challenge.purpose, now).await?;
            insert_challenge(&mut *transaction, challenge).await?;
            transaction.commit().await.map_err(|e| store_error(&e))?;
            Ok(true)
        })
    }

    fn create_email_change<'a>(
        &'a self,
        pending: &'a PendingEmailChange,
        verify: &'a Challenge,
        approve: Option<&'a Challenge>,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        Box::pin(async move {
            // One batch (CRD-6, STO-3, STO-12): delete the earlier change of the user, write the
            // challenges, then write the new row. A constraint violation drops the
            // transaction, and no row changes.
            let mut transaction = self.begin().await.map_err(|e| store_error(&e))?;
            delete_email_change(&mut *transaction, pending.user_id).await?;
            insert_challenge(&mut *transaction, verify).await?;
            if let Some(approve) = approve {
                insert_challenge(&mut *transaction, approve).await?;
            }
            let user = text(pending.user_id);
            let normalized = normalized_email(&pending.email);
            let verify = text(pending.verify);
            let approve = pending.approve.map(text);
            let session = pending.session.map(text);
            sqlx::query_file!(
                "sql/credentials/email_change_create.sql",
                user,
                pending.email.as_str(),
                normalized,
                verify,
                approve,
                session,
            )
            .execute(&mut *transaction)
            .await
            .map_err(|e| store_error(&e))?;
            transaction.commit().await.map_err(|e| store_error(&e))
        })
    }

    fn find_email_change<'a>(
        &'a self,
        secret: &'a TokenDigest,
    ) -> BoxFuture<'a, Result<Option<(Challenge, PendingEmailChange)>, StoreError>> {
        Box::pin(async move {
            let secret = secret.as_bytes().as_slice();
            let row = sqlx::query_file!("sql/credentials/email_change_find.sql", secret)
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
            let pending = PendingEmailChange {
                user_id: id(&row.pending_user_id)?,
                email: Email::new(row.email),
                verify: id(&row.verify_challenge_id)?,
                approve: row.approve_challenge_id.as_deref().map(id).transpose()?,
                session: row.session_id.as_deref().map(id).transpose()?,
            };
            Ok(Some((challenge, pending)))
        })
    }

    fn answer_email_change(
        &self,
        user: UserId,
        challenge: ChallengeId,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<EmailChangeStep, StoreError>> {
        Box::pin(async move {
            // One batch (CRD-6, SES-6, STO-3): read the pending change in the write
            // transaction, claim the link, then apply the change if no link stays open. An
            // error or a step that does not apply drops the transaction. Then no row changes,
            // and the link stays open.
            let mut transaction = self.begin().await.map_err(|e| store_error(&e))?;
            let owner = text(user);
            let row = sqlx::query_file!("sql/credentials/email_change_lock.sql", owner)
                .fetch_optional(&mut *transaction)
                .await
                .map_err(|e| store_error(&e))?;
            let link = text(challenge);
            let Some(row) = row.filter(|row| {
                row.verify_challenge_id == link
                    || row.approve_challenge_id.as_deref() == Some(link.as_str())
            }) else {
                return Ok(EmailChangeStep::Replaced);
            };
            if !claim(&mut *transaction, challenge, now).await? {
                return Ok(EmailChangeStep::NotClaimed);
            }
            let open = sqlx::query_file!(
                "sql/credentials/email_change_open_count.sql",
                row.verify_challenge_id,
                row.approve_challenge_id,
            )
            .fetch_one(&mut *transaction)
            .await
            .map_err(|e| store_error(&e))?
            .open;
            if open > 0 {
                transaction.commit().await.map_err(|e| store_error(&e))?;
                return Ok(EmailChangeStep::Waiting);
            }
            let new = Email::new(row.email);
            if !write_user_email(&mut *transaction, user, &new, now).await? {
                return Ok(EmailChangeStep::NotClaimed);
            }
            delete_email_change(&mut *transaction, user).await?;
            let keep = row.session_id.as_deref().map(id).transpose()?;
            let revoked = delete_user_sessions(&mut *transaction, user, keep).await?;
            // CRD-5: a reset link from the old mailbox stops in the same batch.
            expire_user_challenges(
                &mut *transaction,
                user,
                ChallengePurpose::PasswordReset,
                now,
            )
            .await?;
            // SES-11: a pending sign-in or device confirmation stops in the same batch.
            deny_user_sign_ins(&mut *transaction, user, now).await?;
            // CRD-4: a verification link from the old mailbox stops in the same batch.
            expire_user_challenges(
                &mut *transaction,
                user,
                ChallengePurpose::EmailVerification,
                now,
            )
            .await?;
            transaction.commit().await.map_err(|e| store_error(&e))?;
            Ok(EmailChangeStep::Applied {
                old: row.old_email.map(Email::new),
                new,
                revoked,
            })
        })
    }

    fn end_reset_links(
        &self,
        user: UserId,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<(), StoreError>> {
        Box::pin(expire_user_challenges(
            &self.pool,
            user,
            ChallengePurpose::PasswordReset,
            now,
        ))
    }
}

/// Makes the challenge and its pending sign-up row the only active sign-up of the address
/// (CRD-4). `replace_pending_sign_up` and `renew_pending_sign_up` call it.
///
/// With `earlier`, the batch writes only if a new link can replace this sign-up. Gives `false`
/// if not, and then the transaction writes no row.
async fn replace_sign_up(
    store: &SqliteStore,
    earlier: Option<ChallengeId>,
    challenge: &Challenge,
    pending: &PendingSignUp,
) -> Result<bool, StoreError> {
    // One batch (CRD-4, STO-3): end the newest mark of the address, end the earlier
    // challenges, then write the new rows. A batch that loses the race to the newest
    // mark gets a unique violation, and the transaction writes no row.
    let normalized = normalized_email(&pending.email);
    let now = challenge.created_at.unix_micros();
    let mut transaction = store.begin().await.map_err(|e| store_error(&e))?;
    if let Some(earlier) = earlier {
        let found = sqlx::query_file_scalar!(
            "sql/credentials/pending_sign_up_renewable.sql",
            normalized,
            text(earlier),
            normalized,
        )
        .fetch_optional(&mut *transaction)
        .await
        .map_err(|e| store_error(&e))?;
        if found.is_none() {
            return Ok(false);
        }
    }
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
    transaction.commit().await.map_err(|e| store_error(&e))?;
    Ok(true)
}

/// Deletes the pending email change of `user`, in the executor of the caller (CRD-6).
async fn delete_email_change<'c>(
    executor: impl sqlx::SqliteExecutor<'c>,
    user: UserId,
) -> Result<(), StoreError> {
    let user = text(user);
    sqlx::query_file!("sql/credentials/email_change_delete.sql", user)
        .execute(executor)
        .await
        .map_err(|e| store_error(&e))?;
    Ok(())
}

/// Replaces the password hash `old` of `user` with `new`, in the executor of the caller
/// (CRD-6, SES-11). Gives `true` if the statement wrote the row.
async fn write_unchanged_password<'c>(
    executor: impl sqlx::SqliteExecutor<'c>,
    user: UserId,
    old: &PasswordHash,
    new: &StoredPassword,
) -> Result<bool, StoreError> {
    let result = sqlx::query_file!(
        "sql/credentials/password_replace_unchanged.sql",
        new.hash.as_str(),
        new.pepper_version.map(i64::from),
        optional_micros(new.reset_required_at),
        new.updated_at.unix_micros(),
        text(user),
        old.as_str(),
    )
    .execute(executor)
    .await
    .map_err(|e| store_error(&e))?;
    Ok(result.rows_affected() == 1)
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

/// Writes the first password of `user`, in the executor of the caller (CRD-6). Gives
/// [`StoreError::Constraint`] when the user has a password or does not exist.
async fn add_password<'c>(
    executor: impl sqlx::SqliteExecutor<'c>,
    user: UserId,
    password: &StoredPassword,
) -> Result<(), StoreError> {
    sqlx::query_file!(
        "sql/credentials/password_add.sql",
        text(user),
        password.hash.as_str(),
        password.pepper_version.map(i64::from),
        optional_micros(password.reset_required_at),
        password.updated_at.unix_micros(),
    )
    .execute(executor)
    .await
    .map_err(|e| store_error(&e))?;
    Ok(())
}

/// Replaces the password of `user` with `new`, in the executor of the caller (CRD-5).
/// Gives `false` if the user has no password row.
async fn write_password<'c>(
    executor: impl sqlx::SqliteExecutor<'c>,
    user: UserId,
    new: &StoredPassword,
) -> Result<bool, StoreError> {
    let result = sqlx::query_file!(
        "sql/credentials/password_replace.sql",
        new.hash.as_str(),
        new.pepper_version.map(i64::from),
        optional_micros(new.reset_required_at),
        new.updated_at.unix_micros(),
        text(user),
    )
    .execute(executor)
    .await
    .map_err(|e| store_error(&e))?;
    Ok(result.rows_affected() == 1)
}

/// Counts the password rows of `user` for the plan of a purge (STO-2, STO-19).
pub(crate) async fn count_purge_passwords(
    store: &SqliteStore,
    user: UserId,
) -> Result<i64, StoreError> {
    sqlx::query_file_scalar!("sql/credentials/password_count_purge.sql", text(user))
        .fetch_one(&store.pool)
        .await
        .map_err(|e| store_error(&e))
}

/// Counts the pending email change rows of `user` for the plan of a purge (CRD-6, STO-2,
/// STO-19).
pub(crate) async fn count_purge_email_changes(
    store: &SqliteStore,
    user: UserId,
) -> Result<i64, StoreError> {
    sqlx::query_file_scalar!("sql/credentials/email_change_count_purge.sql", text(user))
        .fetch_one(&store.pool)
        .await
        .map_err(|e| store_error(&e))
}

/// Marks the address of `user` as verified (CRD-4, ADM-4). Gives `false` if no row changed.
async fn verify_email<'e>(
    executor: impl sqlx::SqliteExecutor<'e>,
    user: UserId,
    at: Timestamp,
) -> Result<bool, StoreError> {
    let result = sqlx::query_file!(
        "sql/credentials/user_email_verify.sql",
        at.unix_micros(),
        text(user)
    )
    .execute(executor)
    .await
    .map_err(|e| store_error(&e))?;
    Ok(result.rows_affected() == 1)
}
