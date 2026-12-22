//! The lists of the logout requests of `OAuthProviderStore` for SQLite and D1 (OAP-14, STO-3, STO-12,
//! STO-18).

use pqauth_core::challenge::Challenge;
use pqauth_core::store::StoreError;
use pqauth_oauth_provider::store::{LogoutConfirmed, LogoutRequest};
use pqauth_store_sql::rules::purpose_from_text;
use pqauth_types::{ChallengeId, SessionId, Timestamp, UserId};

use crate::challenges::insert_challenge;
use crate::convert::{count, deny_mark, digest, flag, id, optional_timestamp, text, timestamp};
use crate::list::{List, ListStore, row, statement};
use crate::maintenance::{counted, write_counted};
use crate::oauth_authorization::challenge_from_row;
use crate::sessions::delete_user_session;

row! { LogoutRow {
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
    has_hint: i64,
    session_id: Option<String>,
    client_id: Option<String>,
    post_logout_redirect_uri: Option<String>,
    state: Option<String>,
    binding_digest: Vec<u8>,
} }

pub async fn create(
    store: &impl ListStore,
    challenge: &Challenge,
    request: &LogoutRequest,
) -> Result<(), StoreError> {
    // The challenge, then the flow row (STO-3).
    let mut list = List::default();
    list.write(insert_challenge(challenge));
    list.write(statement!(
        "sql/oauth_provider/logout_request_create.sql",
        text(challenge.id),
        i64::from(request.has_hint),
        request.session_id.map(text),
        request.client_id.map(text),
        request.post_logout_redirect_uri.as_deref(),
        request.state.as_deref(),
        request.binding_digest.as_bytes().as_slice(),
    ));
    list.run(store, |_| Ok(())).await
}

pub async fn find(
    store: &impl ListStore,
    challenge: ChallengeId,
) -> Result<Option<(Challenge, LogoutRequest)>, StoreError> {
    let mut list = List::default();
    let rows = list.read(statement!(
        "sql/oauth_provider/logout_request_find.sql" => LogoutRow,
        text(challenge)
    ));
    list.run(store, |mut results| {
        let Some(row) = results.first(&rows)? else {
            return Ok(None);
        };
        let challenge = challenge_from_row!(row);
        let request = LogoutRequest {
            has_hint: flag(row.has_hint)?,
            session_id: row.session_id.as_deref().map(id).transpose()?,
            client_id: row.client_id.as_deref().map(id).transpose()?,
            post_logout_redirect_uri: row.post_logout_redirect_uri,
            state: row.state,
            binding_digest: digest(&row.binding_digest)?,
        };
        Ok(Some((challenge, request)))
    })
    .await
}

pub async fn confirm(
    store: &impl ListStore,
    challenge: ChallengeId,
    session: Option<(UserId, SessionId)>,
    now: Timestamp,
) -> Result<LogoutConfirmed, StoreError> {
    // The claim, which also examines that the request exists (STO-14), then the session. The user
    // can have no such session. Thus the count of the deleted rows is a part of the result.
    let at = now.unix_micros();
    let mut list = List::default();
    list.write_one(
        statement!(
            "sql/oauth_provider/logout_request_claim.sql",
            at,
            text(challenge),
            at
        ),
        Ok(LogoutConfirmed::Gone),
    );
    let ended =
        session.map(|(user, session)| write_counted(&mut list, delete_user_session(user, session)));
    list.run(store, |mut results| {
        let ended = ended.map(|changes| counted(&mut results, &changes));
        let session_ended = ended.transpose()? == Some(1);
        Ok(LogoutConfirmed::Done { session_ended })
    })
    .await
}
