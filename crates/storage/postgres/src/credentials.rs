//! `CredentialStore` on Postgres (CRD-1, CRD-4, CRD-6, STO-3, STO-12).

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
    claim, deny_user_sign_ins, expire_user_challenges, insert_challenge, lock_user_purpose,
    replace_user_challenge,
};
use crate::convert::{count, digest, id, optional_time, optional_timestamp, time, timestamp, uuid};
use crate::devices::delete_user_devices;
use crate::error::store_error;
use crate::sessions::{delete_user_sessions, lock_user_sessions};
use crate::store::PgStore;
use crate::users::{insert_user, write_user_email};

impl CredentialStore for PgStore {
    fn cancel_email_change(
        &self,
        user: UserId,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<(), StoreError>> {
        Box::pin(async move {
            // One batch (CRD-6, STO-3): delete the pending change, then end its links. An error
            // drops the transaction, and no row changes.
            let mut transaction = self.pool.begin().await.map_err(|e| store_error(&e))?;
            // The lock of the user row puts the batch before or after an answer to a link and a
            // new request. The two take the same lock.
            lock_user_sessions(&mut *transaction, user).await?;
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
            let row = sqlx::query_file!(
                "sql/credentials/user_find_by_email.sql",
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
            let row =
                sqlx::query_file!("sql/credentials/user_find_deleted_by_email.sql", normalized)
                    .fetch_optional(&self.pool)
                    .await
                    .map_err(|e| store_error(&e))?;
            row.map(|row| id(row.id)).transpose()
        })
    }

    fn create_pending_sign_up<'a>(
        &'a self,
        challenge: &'a Challenge,
        pending: &'a PendingSignUp,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        Box::pin(async move {
            sqlx::query_file!(
                "sql/credentials/pending_sign_up_create.sql",
                uuid(challenge.id)?,
                challenge.purpose.as_str(),
                challenge
                    .secret_digest
                    .as_ref()
                    .map(|d| d.as_bytes().as_slice()),
                i64::from(challenge.attempts),
                i64::from(challenge.max_attempts),
                time(challenge.created_at)?,
                time(challenge.expires_at)?,
                optional_time(challenge.consumed_at)?,
                pending.email.as_str(),
                normalized_email(&pending.email),
                pending.name.as_deref(),
                pending
                    .invitation_digest
                    .as_ref()
                    .map(|d| d.as_bytes().as_slice()),
                pending.binding_digest.as_bytes().as_slice(),
            )
            .execute(&self.pool)
            .await
            .map_err(|e| store_error(&e))?;
            Ok(())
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
            let row = sqlx::query_file!(
                "sql/credentials/pending_sign_up_find_newest.sql",
                normalized_email(email)
            )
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
            let row = sqlx::query_file!(
                "sql/credentials/pending_sign_up_find.sql",
                secret.as_bytes().as_slice()
            )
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
        Box::pin(
            async move { expire_sign_ups(&self.pool, &normalized_email(email), time(now)?).await },
        )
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
            let mut transaction = self.pool.begin().await.map_err(|e| store_error(&e))?;
            insert_user(&mut *transaction, user, created_at).await?;
            sqlx::query_file!(
                "sql/credentials/password_create.sql",
                uuid(user.id)?,
                password.hash.as_str(),
                password.pepper_version.map(i64::from),
                optional_time(password.reset_required_at)?,
                time(password.updated_at)?,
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
            let row = sqlx::query_file!("sql/credentials/password_find.sql", uuid(user)?)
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
                time(at)?,
                uuid(user)?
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
                time(new.updated_at)?,
                uuid(user)?,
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
            let mut transaction = self.pool.begin().await.map_err(|e| store_error(&e))?;
            lock_user_sessions(&mut *transaction, user).await?;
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
            let mut transaction = self.pool.begin().await.map_err(|e| store_error(&e))?;
            lock_user_sessions(&mut *transaction, user).await?;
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
            let mut transaction = self.pool.begin().await.map_err(|e| store_error(&e))?;
            lock_user_sessions(&mut *transaction, user).await?;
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
            // One batch (CRD-4, SES-11, STO-3): the batch of `replace_user_challenge`, with the
            // same sequence of the locks. After the lock of the user row, it examines if the
            // link is still necessary. If not, the transaction writes no row.
            let Some(user) = challenge.user_id else {
                return Err(StoreError::Constraint);
            };
            let mut transaction = self.pool.begin().await.map_err(|e| store_error(&e))?;
            lock_user_purpose(&mut *transaction, user, challenge.purpose).await?;
            lock_user_sessions(&mut *transaction, user).await?;
            let found = sqlx::query_file_scalar!(
                "sql/credentials/user_email_unverified.sql",
                uuid(user)?,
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
            let mut transaction = self.pool.begin().await.map_err(|e| store_error(&e))?;
            // The lock puts the requests of one user in a sequence. Without it, two requests
            // can each delete no row, and the second insert fails.
            sqlx::query_file!(
                "sql/credentials/email_change_request_lock.sql",
                uuid(pending.user_id)?
            )
            .fetch_one(&mut *transaction)
            .await
            .map_err(|e| store_error(&e))?;
            lock_user_sessions(&mut *transaction, pending.user_id).await?;
            delete_email_change(&mut *transaction, pending.user_id).await?;
            insert_challenge(&mut *transaction, verify).await?;
            if let Some(approve) = approve {
                insert_challenge(&mut *transaction, approve).await?;
            }
            sqlx::query_file!(
                "sql/credentials/email_change_create.sql",
                uuid(pending.user_id)?,
                pending.email.as_str(),
                normalized_email(&pending.email),
                uuid(pending.verify)?,
                pending.approve.map(uuid).transpose()?,
                pending.session.map(uuid).transpose()?,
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
            let row = sqlx::query_file!(
                "sql/credentials/email_change_find.sql",
                secret.as_bytes().as_slice()
            )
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
            let pending = PendingEmailChange {
                user_id: id(row.pending_user_id)?,
                email: Email::new(row.email),
                verify: id(row.verify_challenge_id)?,
                approve: row.approve_challenge_id.map(id).transpose()?,
                session: row.session_id.map(id).transpose()?,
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
            // One batch (CRD-6, SES-6, STO-3): lock the user row and the pending change, claim
            // the link, then apply the change if no link stays open. An error or a step that
            // does not apply drops the transaction. Then no row changes, and the link stays
            // open.
            let mut transaction = self.pool.begin().await.map_err(|e| store_error(&e))?;
            lock_user_sessions(&mut *transaction, user).await?;
            let row = sqlx::query_file!("sql/credentials/email_change_lock.sql", uuid(user)?)
                .fetch_optional(&mut *transaction)
                .await
                .map_err(|e| store_error(&e))?;
            let link = uuid(challenge)?;
            let Some(row) = row.filter(|row| {
                row.verify_challenge_id == link || row.approve_challenge_id == Some(link)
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
            // The delete comes after the marks, because a cleanup locks a challenge and then
            // the flow row of the session (PWL-7, STO-9).
            let keep = row.session_id.map(id).transpose()?;
            let revoked = delete_user_sessions(&mut *transaction, user, keep).await?;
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
    store: &PgStore,
    earlier: Option<ChallengeId>,
    challenge: &Challenge,
    pending: &PendingSignUp,
) -> Result<bool, StoreError> {
    // One batch (CRD-4, STO-3): lock the address, end the newest mark of the address,
    // end the earlier challenges, then write the new rows. If a concurrent batch
    // wrote the newest mark first, the unique constraint aborts this batch, and the
    // transaction writes no row.
    let normalized = normalized_email(&pending.email);
    let now = time(challenge.created_at)?;
    let mut transaction = store.pool.begin().await.map_err(|e| store_error(&e))?;
    // The lock of the address puts the batches of one address in a sequence. Without
    // it, two batches can each hold a challenge row and wait for the other.
    sqlx::query_file!("sql/credentials/pending_sign_up_lock.sql", normalized)
        .fetch_one(&mut *transaction)
        .await
        .map_err(|e| store_error(&e))?;
    if let Some(earlier) = earlier {
        let found = sqlx::query_file_scalar!(
            "sql/credentials/pending_sign_up_renewable.sql",
            normalized,
            uuid(earlier)?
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
    sqlx::query_file!(
        "sql/credentials/pending_sign_up_replace.sql",
        uuid(challenge.id)?,
        challenge.purpose.as_str(),
        challenge
            .secret_digest
            .as_ref()
            .map(|d| d.as_bytes().as_slice()),
        i64::from(challenge.attempts),
        i64::from(challenge.max_attempts),
        time(challenge.created_at)?,
        time(challenge.expires_at)?,
        optional_time(challenge.consumed_at)?,
        pending.email.as_str(),
        normalized,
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
    transaction.commit().await.map_err(|e| store_error(&e))?;
    Ok(true)
}

/// Deletes the pending email change of `user`, in the executor of the caller (CRD-6).
async fn delete_email_change<'e>(
    executor: impl sqlx::PgExecutor<'e>,
    user: UserId,
) -> Result<(), StoreError> {
    sqlx::query_file!("sql/credentials/email_change_delete.sql", uuid(user)?)
        .execute(executor)
        .await
        .map_err(|e| store_error(&e))?;
    Ok(())
}

/// Replaces the password hash `old` of `user` with `new`, in the executor of the caller
/// (CRD-6, SES-11). Gives `true` if the statement wrote the row.
async fn write_unchanged_password<'e>(
    executor: impl sqlx::PgExecutor<'e>,
    user: UserId,
    old: &PasswordHash,
    new: &StoredPassword,
) -> Result<bool, StoreError> {
    let result = sqlx::query_file!(
        "sql/credentials/password_replace_unchanged.sql",
        new.hash.as_str(),
        new.pepper_version.map(i64::from),
        optional_time(new.reset_required_at)?,
        time(new.updated_at)?,
        uuid(user)?,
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
    executor: impl sqlx::PgExecutor<'c>,
    normalized: &str,
    now: time::OffsetDateTime,
) -> Result<(), StoreError> {
    sqlx::query_file!(
        "sql/credentials/pending_sign_ups_expire.sql",
        normalized,
        now
    )
    .execute(executor)
    .await
    .map_err(|e| store_error(&e))?;
    Ok(())
}

/// Writes the first password of `user`, in the executor of the caller (CRD-6). Gives
/// [`StoreError::Constraint`] when the user has a password or does not exist.
async fn add_password<'e>(
    executor: impl sqlx::PgExecutor<'e>,
    user: UserId,
    password: &StoredPassword,
) -> Result<(), StoreError> {
    sqlx::query_file!(
        "sql/credentials/password_add.sql",
        uuid(user)?,
        password.hash.as_str(),
        password.pepper_version.map(i64::from),
        optional_time(password.reset_required_at)?,
        time(password.updated_at)?,
    )
    .execute(executor)
    .await
    .map_err(|e| store_error(&e))?;
    Ok(())
}

/// Replaces the password of `user` with `new`, in the executor of the caller (CRD-5).
/// Gives `false` if the user has no password row.
async fn write_password<'e>(
    executor: impl sqlx::PgExecutor<'e>,
    user: UserId,
    new: &StoredPassword,
) -> Result<bool, StoreError> {
    let result = sqlx::query_file!(
        "sql/credentials/password_replace.sql",
        new.hash.as_str(),
        new.pepper_version.map(i64::from),
        optional_time(new.reset_required_at)?,
        time(new.updated_at)?,
        uuid(user)?,
    )
    .execute(executor)
    .await
    .map_err(|e| store_error(&e))?;
    Ok(result.rows_affected() == 1)
}

/// Counts the password rows of `user` for the plan of a purge (STO-2, STO-19).
pub(crate) async fn count_purge_passwords(
    store: &PgStore,
    user: UserId,
) -> Result<i64, StoreError> {
    sqlx::query_file_scalar!("sql/credentials/password_count_purge.sql", uuid(user)?)
        .fetch_one(&store.pool)
        .await
        .map_err(|e| store_error(&e))
}

/// Counts the pending email change rows of `user` for the plan of a purge (CRD-6, STO-2,
/// STO-19).
pub(crate) async fn count_purge_email_changes(
    store: &PgStore,
    user: UserId,
) -> Result<i64, StoreError> {
    sqlx::query_file_scalar!("sql/credentials/email_change_count_purge.sql", uuid(user)?)
        .fetch_one(&store.pool)
        .await
        .map_err(|e| store_error(&e))
}

/// Marks the address of `user` as verified (CRD-4, ADM-4). Gives `false` if no row changed.
async fn verify_email<'e>(
    executor: impl sqlx::PgExecutor<'e>,
    user: UserId,
    at: Timestamp,
) -> Result<bool, StoreError> {
    let result = sqlx::query_file!(
        "sql/credentials/user_email_verify.sql",
        time(at)?,
        uuid(user)?
    )
    .execute(executor)
    .await
    .map_err(|e| store_error(&e))?;
    Ok(result.rows_affected() == 1)
}
