//! `ChallengeStore` on SQLite (ARC-6, CRY-7, STO-12).

use pqauth_core::challenge::{Challenge, ChallengePurpose, ChallengeStore, PendingSignIn};
use pqauth_core::ports::BoxFuture;
use pqauth_core::session::MethodRecord;
use pqauth_core::store::StoreError;
use pqauth_store_sql::rules::{
    factors_from_text, factors_text, method_from_text, method_text, purpose_from_text,
    strength_from_text, strength_text,
};
use pqauth_types::{ChallengeId, Timestamp, UserId};
use sqlx::SqliteExecutor;

use crate::convert::{
    count, digest, flag, id, optional_micros, optional_timestamp, text, timestamp,
};
use crate::error::store_error;
use crate::store::SqliteStore;

/// Writes the challenge row. `create_challenge` and the batches of
/// `create_pending_sign_in` and `create_pending_sign_up` use it (STO-12).
pub(crate) async fn insert_challenge<'c>(
    executor: impl SqliteExecutor<'c>,
    challenge: &Challenge,
) -> Result<(), StoreError> {
    sqlx::query_file!(
        "sql/kernel/challenge_create.sql",
        text(challenge.id),
        challenge.purpose.as_str(),
        challenge.user_id.map(text),
        challenge
            .secret_digest
            .as_ref()
            .map(|d| d.as_bytes().as_slice()),
        i64::from(challenge.attempts),
        i64::from(challenge.max_attempts),
        challenge.created_at.unix_micros(),
        challenge.expires_at.unix_micros(),
        optional_micros(challenge.consumed_at),
    )
    .execute(executor)
    .await
    .map_err(|e| store_error(&e))?;
    Ok(())
}

impl SqliteStore {
    async fn create_pending(
        &self,
        challenge: &Challenge,
        pending: &PendingSignIn,
    ) -> Result<(), StoreError> {
        // One batch: the challenge row, then its flow row (STO-2, STO-12). A constraint
        // violation drops the transaction, and no row stays (STO-3).
        let mut transaction = self.begin().await.map_err(|e| store_error(&e))?;
        insert_challenge(&mut *transaction, challenge).await?;
        sqlx::query_file!(
            "sql/kernel/pending_sign_in_create.sql",
            text(challenge.id),
            method_text(pending.first.method)?,
            strength_text(pending.first.strength)?,
            pending.first.at.unix_micros(),
            pending.persistent,
            pending.known_device.map(text),
            pending.binding_digest.as_bytes().as_slice(),
            factors_text(&pending.factors)?,
            pending.identity.map(text),
        )
        .execute(&mut *transaction)
        .await
        .map_err(|e| store_error(&e))?;
        transaction.commit().await.map_err(|e| store_error(&e))
    }

    async fn find_pending(
        &self,
        challenge: ChallengeId,
    ) -> Result<Option<(Challenge, PendingSignIn)>, StoreError> {
        let row = sqlx::query_file!("sql/kernel/pending_sign_in_find.sql", text(challenge))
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
        let pending = PendingSignIn {
            first: MethodRecord {
                method: method_from_text(&row.first_method)?,
                strength: strength_from_text(&row.first_strength)?,
                at: timestamp(row.first_at)?,
            },
            persistent: flag(row.persistent)?,
            known_device: row.known_device_id.as_deref().map(id).transpose()?,
            binding_digest: digest(&row.binding_digest)?,
            factors: factors_from_text(&row.factors)?,
            identity: row.identity_id.as_deref().map(id).transpose()?,
        };
        Ok(Some((challenge, pending)))
    }
}

impl ChallengeStore for SqliteStore {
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
        Box::pin(self.create_pending(challenge, pending))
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
            let now = now.unix_micros();
            let result =
                sqlx::query_file!("sql/kernel/challenge_expire.sql", now, text(challenge), now)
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
            let now = now.unix_micros();
            let mark = sqlx::query_file_scalar!(
                "sql/kernel/challenge_deny.sql",
                now,
                text(challenge),
                now
            )
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| store_error(&e))?;
            mark.map(flag).transpose()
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
            let now = now.unix_micros();
            sqlx::query_file!("sql/kernel/challenges_deny_email.sql", now, text(user), now)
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
            let now = now.unix_micros();
            let result = sqlx::query_file!(
                "sql/kernel/challenge_count_failure.sql",
                now,
                text(challenge),
                now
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
pub(crate) async fn claim<'c>(
    executor: impl SqliteExecutor<'c>,
    challenge: ChallengeId,
    now: Timestamp,
) -> Result<bool, StoreError> {
    let now = now.unix_micros();
    let result = sqlx::query_file!("sql/kernel/challenge_claim.sql", now, text(challenge), now)
        .execute(executor)
        .await
        .map_err(|e| store_error(&e))?;
    Ok(result.rows_affected() == 1)
}

/// Writes the deny mark on each sign-in challenge of `user` at `now`, in the executor of
/// the caller (SES-11).
pub(crate) async fn deny_user_sign_ins<'c>(
    executor: impl SqliteExecutor<'c>,
    user: UserId,
    now: Timestamp,
) -> Result<(), StoreError> {
    let now = now.unix_micros();
    sqlx::query_file!("sql/kernel/challenges_deny_user.sql", now, text(user), now)
        .execute(executor)
        .await
        .map_err(|e| store_error(&e))?;
    Ok(())
}

/// Ends the earlier challenges of the user of `challenge` with the same purpose, then writes
/// `challenge`. One batch (CRD-4, CRD-5, SES-11, STO-3). `replace_challenge` of the kernel
/// and `replace_user_challenge` of the credentials feature call it.
pub(crate) async fn replace_user_challenge(
    store: &SqliteStore,
    challenge: &Challenge,
) -> Result<(), StoreError> {
    // A constraint violation drops the transaction, and no row changes.
    let Some(user) = challenge.user_id else {
        return Err(StoreError::Constraint);
    };
    let mut transaction = store.begin().await.map_err(|e| store_error(&e))?;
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

/// Ends at `now` each challenge of `user` with the purpose `purpose`, in the executor of the
/// caller (CRD-4, CRD-5, SES-11).
pub(crate) async fn expire_user_challenges<'c>(
    executor: impl sqlx::SqliteExecutor<'c>,
    user: UserId,
    purpose: ChallengePurpose,
    now: Timestamp,
) -> Result<(), StoreError> {
    let now = now.unix_micros();
    sqlx::query_file!(
        "sql/kernel/user_challenges_expire.sql",
        now,
        text(user),
        purpose.as_str(),
        now,
    )
    .execute(executor)
    .await
    .map_err(|e| store_error(&e))?;
    Ok(())
}
