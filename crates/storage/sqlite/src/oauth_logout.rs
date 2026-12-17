//! The logout requests of `OAuthProviderStore` on SQLite (OAP-14, STO-12).
//!
//! Each batch has the write lock of the database from its start.

use pqauth_core::challenge::Challenge;
use pqauth_core::store::StoreError;
use pqauth_oauth_provider::store::{LogoutConfirmed, LogoutRequest};
use pqauth_store_sql::rules::purpose_from_text;
use pqauth_types::{ChallengeId, SessionId, Timestamp, UserId};

use crate::challenges::insert_challenge;
use crate::convert::{count, digest, flag, id, optional_timestamp, text, timestamp};
use crate::error::store_error;
use crate::sessions::delete_session;
use crate::store::SqliteStore;

pub(crate) async fn create(
    store: &SqliteStore,
    challenge: &Challenge,
    request: &LogoutRequest,
) -> Result<(), StoreError> {
    // One batch: the challenge, then the flow row (STO-3).
    let mut transaction = store.begin().await.map_err(|e| store_error(&e))?;
    insert_challenge(&mut *transaction, challenge).await?;
    sqlx::query_file!(
        "sql/oauth_provider/logout_request_create.sql",
        text(challenge.id),
        request.has_hint,
        request.session_id.map(text),
        request.client_id.map(text),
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
    store: &SqliteStore,
    challenge: ChallengeId,
) -> Result<Option<(Challenge, LogoutRequest)>, StoreError> {
    let row = sqlx::query_file!(
        "sql/oauth_provider/logout_request_find.sql",
        text(challenge)
    )
    .fetch_optional(&store.pool)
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
    let request = LogoutRequest {
        has_hint: flag(row.has_hint)?,
        session_id: row.session_id.as_deref().map(id).transpose()?,
        client_id: row.client_id.as_deref().map(id).transpose()?,
        post_logout_redirect_uri: row.post_logout_redirect_uri,
        state: row.state,
        binding_digest: digest(&row.binding_digest)?,
    };
    Ok(Some((challenge, request)))
}

pub(crate) async fn confirm(
    store: &SqliteStore,
    challenge: ChallengeId,
    session: Option<(UserId, SessionId)>,
    now: Timestamp,
) -> Result<LogoutConfirmed, StoreError> {
    let mut transaction = store.begin().await.map_err(|e| store_error(&e))?;
    // The claim also examines that the request exists (STO-14).
    let at = now.unix_micros();
    let claimed = sqlx::query_file!(
        "sql/oauth_provider/logout_request_claim.sql",
        at,
        text(challenge),
        at
    )
    .execute(&mut *transaction)
    .await
    .map_err(|e| store_error(&e))?;
    if claimed.rows_affected() != 1 {
        return Ok(LogoutConfirmed::Gone);
    }
    let session_ended = match session {
        Some((user, session)) => delete_session(&mut *transaction, user, session).await?,
        None => false,
    };
    transaction.commit().await.map_err(|e| store_error(&e))?;
    Ok(LogoutConfirmed::Done { session_ended })
}
