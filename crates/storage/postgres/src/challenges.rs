//! `ChallengeStore` on Postgres (ARC-6, CRY-7, STO-12).

use pqauth_core::challenge::{Challenge, ChallengePurpose, ChallengeStore, PendingSignIn};
use pqauth_core::ports::BoxFuture;
use pqauth_core::session::MethodRecord;
use pqauth_core::store::StoreError;
use pqauth_store_sql::rules::{
    factors_from_text, factors_text, method_from_text, method_text, purpose_from_text,
    strength_from_text, strength_text,
};
use pqauth_types::{ChallengeId, Timestamp, UserId};

use crate::convert::{count, digest, id, optional_time, optional_timestamp, time, timestamp, uuid};
use sqlx::PgExecutor;

use crate::error::store_error;
use crate::sessions::lock_user_sessions;
use crate::store::PgStore;

impl PgStore {
    async fn find_pending(
        &self,
        challenge: ChallengeId,
    ) -> Result<Option<(Challenge, PendingSignIn)>, StoreError> {
        let row = sqlx::query_file!("sql/kernel/pending_sign_in_find.sql", uuid(challenge)?)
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
        let pending = PendingSignIn {
            first: MethodRecord {
                method: method_from_text(&row.first_method)?,
                strength: strength_from_text(&row.first_strength)?,
                at: timestamp(row.first_at)?,
            },
            persistent: row.persistent,
            known_device: row.known_device_id.map(id).transpose()?,
            binding_digest: digest(&row.binding_digest)?,
            factors: factors_from_text(&row.factors)?,
            identity: row.identity_id.map(id).transpose()?,
        };
        Ok(Some((challenge, pending)))
    }
}

impl ChallengeStore for PgStore {
    fn replace_challenge<'a>(
        &'a self,
        challenge: &'a Challenge,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        Box::pin(replace_user_challenge(self, challenge))
    }

    fn create_challenge<'a>(
        &'a self,
        challenge: &'a Challenge,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        Box::pin(insert_challenge(&self.pool, challenge))
    }

    fn create_pending_sign_in<'a>(
        &'a self,
        challenge: &'a Challenge,
        pending: &'a PendingSignIn,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        Box::pin(async move {
            sqlx::query_file!(
                "sql/kernel/pending_sign_in_create.sql",
                uuid(challenge.id)?,
                challenge.purpose.as_str(),
                challenge.user_id.map(uuid).transpose()?,
                challenge
                    .secret_digest
                    .as_ref()
                    .map(|d| d.as_bytes().as_slice()),
                i64::from(challenge.attempts),
                i64::from(challenge.max_attempts),
                time(challenge.created_at)?,
                time(challenge.expires_at)?,
                optional_time(challenge.consumed_at)?,
                method_text(pending.first.method)?,
                strength_text(pending.first.strength)?,
                time(pending.first.at)?,
                pending.persistent,
                pending.known_device.map(uuid).transpose()?,
                pending.binding_digest.as_bytes().as_slice(),
                factors_text(&pending.factors)?,
                pending.identity.map(uuid).transpose()?,
            )
            .execute(&self.pool)
            .await
            .map_err(|e| store_error(&e))?;
            Ok(())
        })
    }

    fn find_pending_sign_in(
        &self,
        challenge: ChallengeId,
    ) -> BoxFuture<'_, Result<Option<(Challenge, PendingSignIn)>, StoreError>> {
        Box::pin(self.find_pending(challenge))
    }

    fn claim_challenge(
        &self,
        challenge: ChallengeId,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<bool, StoreError>> {
        Box::pin(claim(&self.pool, challenge, now))
    }

    fn expire_challenge(
        &self,
        challenge: ChallengeId,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<bool, StoreError>> {
        Box::pin(async move {
            let result = sqlx::query_file!(
                "sql/kernel/challenge_expire.sql",
                uuid(challenge)?,
                time(now)?
            )
            .execute(&self.pool)
            .await
            .map_err(|e| store_error(&e))?;
            Ok(result.rows_affected() == 1)
        })
    }

    fn deny_challenge(
        &self,
        challenge: ChallengeId,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<Option<bool>, StoreError>> {
        Box::pin(async move {
            sqlx::query_file_scalar!(
                "sql/kernel/challenge_deny.sql",
                uuid(challenge)?,
                time(now)?
            )
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| store_error(&e))
        })
    }

    fn deny_sign_ins(&self, user: UserId, now: Timestamp) -> BoxFuture<'_, Result<(), StoreError>> {
        Box::pin(deny_user_sign_ins(&self.pool, user, now))
    }

    fn deny_email_sign_ins(
        &self,
        user: UserId,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<(), StoreError>> {
        Box::pin(async move {
            sqlx::query_file!(
                "sql/kernel/challenges_deny_email.sql",
                uuid(user)?,
                time(now)?
            )
            .execute(&self.pool)
            .await
            .map_err(|e| store_error(&e))?;
            Ok(())
        })
    }

    fn count_failure(
        &self,
        challenge: ChallengeId,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<bool, StoreError>> {
        Box::pin(async move {
            let result = sqlx::query_file!(
                "sql/kernel/challenge_count_failure.sql",
                uuid(challenge)?,
                time(now)?
            )
            .execute(&self.pool)
            .await
            .map_err(|e| store_error(&e))?;
            Ok(result.rows_affected() == 1)
        })
    }
}

/// Claims the challenge `challenge` at `now` with one conditional update, in the executor
/// of the caller (ARC-6, STO-3). Gives `true` if this call won the claim.
///
/// A batch of a feature that also claims a challenge calls it in its transaction (STO-2).
/// Writes a challenge with no flow row, in the executor of the caller (ARC-6).
pub(crate) async fn insert_challenge<'e>(
    executor: impl PgExecutor<'e>,
    challenge: &Challenge,
) -> Result<(), StoreError> {
    sqlx::query_file!(
        "sql/kernel/challenge_create.sql",
        uuid(challenge.id)?,
        challenge.purpose.as_str(),
        challenge.user_id.map(uuid).transpose()?,
        challenge
            .secret_digest
            .as_ref()
            .map(|d| d.as_bytes().as_slice()),
        i64::from(challenge.attempts),
        i64::from(challenge.max_attempts),
        time(challenge.created_at)?,
        time(challenge.expires_at)?,
        optional_time(challenge.consumed_at)?,
    )
    .execute(executor)
    .await
    .map_err(|e| store_error(&e))?;
    Ok(())
}

pub(crate) async fn claim<'e>(
    executor: impl PgExecutor<'e>,
    challenge: ChallengeId,
    now: Timestamp,
) -> Result<bool, StoreError> {
    let result = sqlx::query_file!(
        "sql/kernel/challenge_claim.sql",
        uuid(challenge)?,
        time(now)?
    )
    .execute(executor)
    .await
    .map_err(|e| store_error(&e))?;
    Ok(result.rows_affected() == 1)
}

/// Writes the deny mark on each sign-in challenge of `user` at `now`, in the executor of
/// the caller (SES-11).
pub(crate) async fn deny_user_sign_ins<'e>(
    executor: impl PgExecutor<'e>,
    user: UserId,
    now: Timestamp,
) -> Result<(), StoreError> {
    sqlx::query_file!(
        "sql/kernel/challenges_deny_user.sql",
        uuid(user)?,
        time(now)?
    )
    .execute(executor)
    .await
    .map_err(|e| store_error(&e))?;
    Ok(())
}

/// Ends the earlier challenges of the user of `challenge` with the same purpose, then writes
/// `challenge`. One batch (CRD-4, CRD-5, SES-11, STO-3). `replace_challenge` of the kernel
/// and `replace_user_challenge` of the credentials feature call it.
pub(crate) async fn replace_user_challenge(
    store: &PgStore,
    challenge: &Challenge,
) -> Result<(), StoreError> {
    // A constraint violation drops the transaction, and no row changes.
    let Some(user) = challenge.user_id else {
        return Err(StoreError::Constraint);
    };
    let mut transaction = store.pool.begin().await.map_err(|e| store_error(&e))?;
    // The lock puts the batches of one user and purpose in a sequence. Without it,
    // two batches can each end the earlier challenges, and two challenges stay open.
    lock_user_purpose(&mut *transaction, user, challenge.purpose).await?;
    lock_user_sessions(&mut *transaction, user).await?;
    expire_user_challenges(
        &mut *transaction,
        user,
        challenge.purpose,
        challenge.created_at,
    )
    .await?;
    insert_challenge(&mut *transaction, challenge).await?;
    transaction.commit().await.map_err(|e| store_error(&e))
}

/// Takes the transaction lock of `user` and `purpose`, in the executor of the caller (CRD-4,
/// CRD-5). A batch that replaces a challenge of the user runs it first.
pub(crate) async fn lock_user_purpose<'e>(
    executor: impl PgExecutor<'e>,
    user: UserId,
    purpose: ChallengePurpose,
) -> Result<(), StoreError> {
    sqlx::query_file!(
        "sql/kernel/user_challenge_lock.sql",
        uuid(user)?,
        purpose.as_str()
    )
    .fetch_one(executor)
    .await
    .map_err(|e| store_error(&e))?;
    Ok(())
}

/// Ends at `now` each challenge of `user` with the purpose `purpose`, in the executor of the
/// caller (CRD-4, CRD-5, SES-11).
pub(crate) async fn expire_user_challenges<'e>(
    executor: impl sqlx::PgExecutor<'e>,
    user: UserId,
    purpose: ChallengePurpose,
    now: Timestamp,
) -> Result<(), StoreError> {
    sqlx::query_file!(
        "sql/kernel/user_challenges_expire.sql",
        time(now)?,
        uuid(user)?,
        purpose.as_str(),
    )
    .execute(executor)
    .await
    .map_err(|e| store_error(&e))?;
    Ok(())
}
