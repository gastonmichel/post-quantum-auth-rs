//! The logout requests of `OAuthProviderStore` on Postgres (OAP-14, STO-12).
//!
//! The batch of a confirmation takes the locks in this sequence: the principal and the user, the
//! challenge of the request, and then the session. The foreign keys then change the rows of the
//! session. Thus two batches of one user run one after the other. The lock of the request is last.
//!
//! The deletion of a client holds no user, no challenge and no session. It locks the client, and
//! then the foreign keys delete the codes, the grants and the logout requests of the client. The
//! end of a session changes the same tables in the same sequence. Thus the first row that the two
//! transactions share decides which one waits, and we know of no deadlock. The lock of the request
//! is the last lock of the batch, thus it adds none. If a deadlock occurs, Postgres stops one of
//! the two transactions. That transaction then writes nothing, and the caller can try again.

use pqauth_core::challenge::Challenge;
use pqauth_core::store::StoreError;
use pqauth_oauth_provider::store::{LogoutConfirmed, LogoutRequest};
use pqauth_store_sql::rules::purpose_from_text;
use pqauth_types::{ChallengeId, SessionId, Timestamp, UserId};

use crate::challenges::{claim, insert_challenge};
use crate::convert::{count, digest, id, optional_timestamp, timestamp, uuid};
use crate::error::store_error;
use crate::sessions::{delete_session, lock_user_sessions};
use crate::store::PgStore;

pub(crate) async fn create(
    store: &PgStore,
    challenge: &Challenge,
    request: &LogoutRequest,
) -> Result<(), StoreError> {
    // One batch: the challenge, then the flow row (STO-3).
    let mut transaction = store.pool.begin().await.map_err(|e| store_error(&e))?;
    insert_challenge(&mut *transaction, challenge).await?;
    sqlx::query_file!(
        "sql/oauth_provider/logout_request_create.sql",
        uuid(challenge.id)?,
        request.has_hint,
        request.session_id.map(uuid).transpose()?,
        request.client_id.map(uuid).transpose()?,
        request.post_logout_redirect_uri,
        request.state,
        request.binding_digest.as_bytes().as_slice(),
    )
    .execute(&mut *transaction)
    .await
    .map_err(|e| store_error(&e))?;
    transaction.commit().await.map_err(|e| store_error(&e))
}

pub(crate) async fn find(
    store: &PgStore,
    challenge: ChallengeId,
) -> Result<Option<(Challenge, LogoutRequest)>, StoreError> {
    let row = sqlx::query_file!(
        "sql/oauth_provider/logout_request_find.sql",
        uuid(challenge)?
    )
    .fetch_optional(&store.pool)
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
    let request = LogoutRequest {
        has_hint: row.has_hint,
        session_id: row.session_id.map(id).transpose()?,
        client_id: row.client_id.map(id).transpose()?,
        post_logout_redirect_uri: row.post_logout_redirect_uri,
        state: row.state,
        binding_digest: digest(&row.binding_digest)?,
    };
    Ok(Some((challenge, request)))
}

pub(crate) async fn confirm(
    store: &PgStore,
    challenge: ChallengeId,
    session: Option<(UserId, SessionId)>,
    now: Timestamp,
) -> Result<LogoutConfirmed, StoreError> {
    let mut transaction = store.pool.begin().await.map_err(|e| store_error(&e))?;
    if let Some((user, _)) = session {
        lock_user_sessions(&mut *transaction, user).await?;
    }
    if !claim(&mut *transaction, challenge, now).await? {
        return Ok(LogoutConfirmed::Gone);
    }
    let session_ended = match session {
        Some((user, session)) => delete_session(&mut *transaction, user, session).await?,
        None => false,
    };
    // The deletion of the client deletes the request, but not its challenge (STO-14). This lock
    // comes after the session, because the rows of a feature are last in the sequence. An early
    // return drops the transaction. Thus the claim and the deletion of the session have no effect.
    let request = sqlx::query_file!(
        "sql/oauth_provider/logout_request_lock.sql",
        uuid(challenge)?
    )
    .fetch_optional(&mut *transaction)
    .await
    .map_err(|e| store_error(&e))?;
    if request.is_none() {
        return Ok(LogoutConfirmed::Gone);
    }
    transaction.commit().await.map_err(|e| store_error(&e))?;
    Ok(LogoutConfirmed::Done { session_ended })
}
