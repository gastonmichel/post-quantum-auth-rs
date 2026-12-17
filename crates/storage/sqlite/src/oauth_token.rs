//! The grants and the tokens of `OAuthProviderStore` on SQLite (OAP-12).
//!
//! Each batch has the write lock of the database from its start. A batch that finds a different row
//! gives `false`, and the transaction has no effect.

use pqauth_core::store::{StoreError, TokenDigest};
use pqauth_oauth_provider::store::{
    Exchange, LiveAccessToken, NewAccessToken, NewRefreshToken, Parents, Refresh, RefreshStep,
    StoredClient, StoredGrant, StoredRefreshToken, StoredResource, TokenGrant, UserProfile,
};
use pqauth_types::{ChallengeId, Email, OAuthClientId, OAuthGrantId, Timestamp, UserId};
use sqlx::SqliteConnection;

use crate::challenges::claim;
use crate::convert::{count, id, optional_timestamp, text, timestamp};
use crate::error::store_error;
use crate::oauth_authorization::{find_consent, parents_are_same, session_is_live, user_exists};
use crate::store::SqliteStore;

/// Examines the session, the client, the resource and the consent. Gives `false` if one of them is
/// not the same.
async fn rows_are_same(
    transaction: &mut SqliteConnection,
    parents: &Parents<'_>,
    grant: &StoredGrant,
    now: Timestamp,
) -> Result<bool, StoreError> {
    if let Some(session) = parents.session
        && !session_is_live(&mut *transaction, session, grant.user_id, now).await?
    {
        return Ok(false);
    }
    if !parents_are_same(&mut *transaction, parents.client, parents.resource).await? {
        return Ok(false);
    }
    if !parents.consent {
        return Ok(true);
    }
    let (user, client, resource) = (grant.user_id, grant.client_id, grant.resource_id);
    let consent = find_consent(transaction, user, client, resource).await?;
    Ok(consent.is_some_and(|consent| consent.has_scopes(&grant.scopes)))
}

async fn insert_refresh(
    transaction: &mut SqliteConnection,
    grant: OAuthGrantId,
    token: &NewRefreshToken,
) -> Result<(), StoreError> {
    sqlx::query_file!(
        "sql/oauth_provider/refresh_token_create.sql",
        token.digest.as_bytes().as_slice(),
        text(grant),
        token.created_at.unix_micros(),
        token.expires_at.unix_micros(),
    )
    .execute(transaction)
    .await
    .map_err(|e| store_error(&e))?;
    Ok(())
}

async fn insert_access(
    transaction: &mut SqliteConnection,
    client: OAuthClientId,
    grant: Option<OAuthGrantId>,
    token: &NewAccessToken,
) -> Result<(), StoreError> {
    let digest = token.digest.as_bytes().as_slice();
    sqlx::query_file!(
        "sql/oauth_provider/access_token_create.sql",
        digest,
        text(client),
        grant.map(text),
        token.resource_id.map(text),
        token.created_at.unix_micros(),
        token.expires_at.unix_micros(),
    )
    .execute(&mut *transaction)
    .await
    .map_err(|e| store_error(&e))?;
    for scope in &token.scopes {
        sqlx::query_file!(
            "sql/oauth_provider/access_token_scope_create.sql",
            digest,
            scope
        )
        .execute(&mut *transaction)
        .await
        .map_err(|e| store_error(&e))?;
    }
    Ok(())
}

pub(crate) async fn exchange_code(
    store: &SqliteStore,
    exchange: Exchange<'_>,
) -> Result<bool, StoreError> {
    let (grant, now) = (exchange.grant, exchange.grant.created_at);
    // One batch: the user, the claim of the code, the session, the client, the resource, the
    // grant, then the tokens (STO-3). An early return drops the transaction.
    let mut transaction = store.begin().await.map_err(|e| store_error(&e))?;
    if !user_exists(&mut transaction, grant.user_id).await?
        || !claim(&mut *transaction, grant.code_id, now).await?
        || !rows_are_same(&mut transaction, &exchange.parents, grant, now).await?
    {
        return Ok(false);
    }
    let key = text(grant.id);
    sqlx::query_file!(
        "sql/oauth_provider/grant_create.sql",
        key,
        text(grant.user_id),
        text(grant.client_id),
        grant.resource_id.map(text),
        grant.session_id.map(text),
        text(grant.code_id),
        grant.authenticated_at.unix_micros(),
        now.unix_micros(),
    )
    .execute(&mut *transaction)
    .await
    .map_err(|e| store_error(&e))?;
    for scope in &grant.scopes {
        sqlx::query_file!("sql/oauth_provider/grant_scope_create.sql", key, scope)
            .execute(&mut *transaction)
            .await
            .map_err(|e| store_error(&e))?;
    }
    if let Some(token) = exchange.refresh {
        insert_refresh(&mut transaction, grant.id, token).await?;
    }
    if let Some(token) = exchange.access {
        insert_access(&mut transaction, grant.client_id, Some(grant.id), token).await?;
    }
    transaction.commit().await.map_err(|e| store_error(&e))?;
    Ok(true)
}

pub(crate) async fn find_refresh_token(
    store: &SqliteStore,
    digest: &TokenDigest,
) -> Result<Option<(StoredRefreshToken, StoredGrant)>, StoreError> {
    let mut rows = sqlx::query_file!(
        "sql/oauth_provider/refresh_token_find.sql",
        digest.as_bytes().as_slice()
    )
    .fetch_all(&store.pool)
    .await
    .map_err(|e| store_error(&e))?;
    // Each row has the same token and one scope.
    let scopes = rows.iter_mut().filter_map(|row| row.scope.take()).collect();
    let Some(row) = rows.into_iter().next() else {
        return Ok(None);
    };
    let token = StoredRefreshToken {
        created_at: timestamp(row.token_created_at)?,
        expires_at: timestamp(row.expires_at)?,
        used_at: optional_timestamp(row.used_at)?,
        repeated_at: optional_timestamp(row.repeated_at)?,
        successor_key_version: row.successor_key_version.map(count).transpose()?,
    };
    let grant = StoredGrant {
        id: id(&row.id)?,
        user_id: id(&row.user_id)?,
        client_id: id(&row.client_id)?,
        resource_id: row.resource_id.as_deref().map(id).transpose()?,
        session_id: row.session_id.as_deref().map(id).transpose()?,
        code_id: id(&row.code_id)?,
        scopes,
        authenticated_at: timestamp(row.authenticated_at)?,
        created_at: timestamp(row.created_at)?,
        revoked_at: optional_timestamp(row.revoked_at)?,
    };
    Ok(Some((token, grant)))
}

/// Does the step of the old token. Gives `false` if it does not apply.
async fn step(
    transaction: &mut SqliteConnection,
    refresh: &Refresh<'_>,
) -> Result<bool, StoreError> {
    let (token, grant) = (refresh.token.as_bytes().as_slice(), text(refresh.grant.id));
    let now = refresh.now.unix_micros();
    let done = match refresh.step {
        RefreshStep::Use { key_version } => {
            sqlx::query_file!(
                "sql/oauth_provider/refresh_token_use.sql",
                now,
                i64::from(key_version),
                token,
                grant,
                now,
            )
            .execute(transaction)
            .await
        }
        RefreshStep::Repeat { used_after } => {
            sqlx::query_file!(
                "sql/oauth_provider/refresh_token_repeat.sql",
                now,
                token,
                grant,
                used_after.unix_micros(),
                refresh.successor.digest.as_bytes().as_slice(),
                grant,
                now,
            )
            .execute(transaction)
            .await
        }
    };
    Ok(done.map_err(|e| store_error(&e))?.rows_affected() == 1)
}

pub(crate) async fn refresh_grant(
    store: &SqliteStore,
    refresh: Refresh<'_>,
) -> Result<bool, StoreError> {
    let grant = refresh.grant;
    // One batch: the user, the session, the client, the resource, the grant, the old token, then
    // the new tokens (STO-3). An early return drops the transaction.
    let mut transaction = store.begin().await.map_err(|e| store_error(&e))?;
    if !user_exists(&mut transaction, grant.user_id).await?
        || !rows_are_same(&mut transaction, &refresh.parents, grant, refresh.now).await?
    {
        return Ok(false);
    }
    let found = sqlx::query_file!("sql/oauth_provider/grant_find_open.sql", text(grant.id))
        .fetch_optional(&mut *transaction)
        .await
        .map_err(|e| store_error(&e))?;
    if found.is_none() || !step(&mut transaction, &refresh).await? {
        return Ok(false);
    }
    if matches!(refresh.step, RefreshStep::Use { .. }) {
        insert_refresh(&mut transaction, grant.id, refresh.successor).await?;
    }
    if let Some(token) = refresh.access {
        insert_access(&mut transaction, grant.client_id, Some(grant.id), token).await?;
    }
    transaction.commit().await.map_err(|e| store_error(&e))?;
    Ok(true)
}

pub(crate) async fn create_client_token(
    store: &SqliteStore,
    client: &StoredClient,
    resource: &StoredResource,
    token: Option<&NewAccessToken>,
) -> Result<bool, StoreError> {
    let mut transaction = store.begin().await.map_err(|e| store_error(&e))?;
    if !parents_are_same(&mut transaction, client, Some(resource)).await? {
        return Ok(false);
    }
    if let Some(token) = token {
        insert_access(&mut transaction, client.id, None, token).await?;
    }
    transaction.commit().await.map_err(|e| store_error(&e))?;
    Ok(true)
}

pub(crate) async fn find_access_token(
    store: &SqliteStore,
    digest: &TokenDigest,
    now: Timestamp,
) -> Result<Option<LiveAccessToken>, StoreError> {
    let mut rows = sqlx::query_file!(
        "sql/oauth_provider/access_token_find.sql",
        digest.as_bytes().as_slice(),
        now.unix_micros(),
        now.unix_micros(),
        now.unix_micros(),
    )
    .fetch_all(&store.pool)
    .await
    .map_err(|e| store_error(&e))?;
    // Each row has the same token and one scope.
    let scopes = rows.iter_mut().filter_map(|row| row.scope.take()).collect();
    let Some(row) = rows.into_iter().next() else {
        return Ok(None);
    };
    let grant = match (row.grant_id, row.user_id, row.authenticated_at) {
        (Some(grant), Some(user), Some(authenticated_at)) => Some(TokenGrant {
            id: id(&grant)?,
            user_id: id(&user)?,
            session_id: row.session_id.as_deref().map(id).transpose()?,
            authenticated_at: timestamp(authenticated_at)?,
        }),
        _ => None,
    };
    Ok(Some(LiveAccessToken {
        client_id: id(&row.client_id)?,
        resource_id: row.resource_id.as_deref().map(id).transpose()?,
        scopes,
        created_at: timestamp(row.created_at)?,
        expires_at: timestamp(row.expires_at)?,
        grant,
    }))
}

pub(crate) async fn find_user_profile(
    store: &SqliteStore,
    user: UserId,
) -> Result<Option<UserProfile>, StoreError> {
    let row = sqlx::query_file!("sql/oauth_provider/user_profile_find.sql", text(user))
        .fetch_optional(&store.pool)
        .await
        .map_err(|e| store_error(&e))?;
    let Some(row) = row else {
        return Ok(None);
    };
    Ok(Some(UserProfile {
        email: row.email.map(Email::new),
        email_verified: row.email_verified_at.is_some(),
        name: row.name,
        image_url: row.image_url,
        updated_at: timestamp(row.updated_at)?,
    }))
}

pub(crate) async fn delete_access_token(
    store: &SqliteStore,
    digest: &TokenDigest,
    client: OAuthClientId,
) -> Result<bool, StoreError> {
    sqlx::query_file!(
        "sql/oauth_provider/access_token_delete.sql",
        digest.as_bytes().as_slice(),
        text(client),
    )
    .execute(&store.pool)
    .await
    .map(|done| done.rows_affected() == 1)
    .map_err(|e| store_error(&e))
}

pub(crate) async fn revoke_grant(
    store: &SqliteStore,
    grant: OAuthGrantId,
    now: Timestamp,
) -> Result<bool, StoreError> {
    sqlx::query_file!(
        "sql/oauth_provider/grant_revoke.sql",
        now.unix_micros(),
        text(grant)
    )
    .execute(&store.pool)
    .await
    .map(|done| done.rows_affected() == 1)
    .map_err(|e| store_error(&e))
}

pub(crate) async fn revoke_code_grant(
    store: &SqliteStore,
    code: ChallengeId,
    now: Timestamp,
) -> Result<bool, StoreError> {
    sqlx::query_file!(
        "sql/oauth_provider/grant_revoke_by_code.sql",
        now.unix_micros(),
        text(code)
    )
    .execute(&store.pool)
    .await
    .map(|done| done.rows_affected() == 1)
    .map_err(|e| store_error(&e))
}

pub(crate) async fn revoke_user_grants(
    store: &SqliteStore,
    user: UserId,
    now: Timestamp,
) -> Result<u64, StoreError> {
    sqlx::query_file!(
        "sql/oauth_provider/grants_revoke_user.sql",
        now.unix_micros(),
        text(user)
    )
    .execute(&store.pool)
    .await
    .map(|done| done.rows_affected())
    .map_err(|e| store_error(&e))
}

pub(crate) async fn delete_expired_access_tokens(
    store: &SqliteStore,
    before: Timestamp,
    limit: u32,
) -> Result<u64, StoreError> {
    sqlx::query_file!(
        "sql/oauth_provider/access_tokens_delete_expired.sql",
        before.unix_micros(),
        i64::from(limit),
    )
    .execute(&store.pool)
    .await
    .map(|done| done.rows_affected())
    .map_err(|e| store_error(&e))
}

pub(crate) async fn delete_expired_refresh_tokens(
    store: &SqliteStore,
    before: Timestamp,
    limit: u32,
) -> Result<u64, StoreError> {
    sqlx::query_file!(
        "sql/oauth_provider/refresh_tokens_delete_expired.sql",
        before.unix_micros(),
        i64::from(limit),
    )
    .execute(&store.pool)
    .await
    .map(|done| done.rows_affected())
    .map_err(|e| store_error(&e))
}

pub(crate) async fn delete_ended_grants(
    store: &SqliteStore,
    before: Timestamp,
    limit: u32,
) -> Result<u64, StoreError> {
    sqlx::query_file!(
        "sql/oauth_provider/grants_delete_ended.sql",
        before.unix_micros(),
        before.unix_micros(),
        i64::from(limit),
    )
    .execute(&store.pool)
    .await
    .map(|done| done.rows_affected())
    .map_err(|e| store_error(&e))
}

pub(crate) async fn count_successor_key_version(
    store: &SqliteStore,
    version: u32,
    used_after: Timestamp,
) -> Result<u64, StoreError> {
    let row = sqlx::query_file!(
        "sql/oauth_provider/successor_keys_count.sql",
        i64::from(version),
        used_after.unix_micros(),
    )
    .fetch_one(&store.pool)
    .await
    .map_err(|e| store_error(&e))?;
    u64::try_from(row.count).map_err(|_| StoreError::InvalidRow)
}

/// Counts the grants, their scopes, the refresh tokens, the access tokens and their scopes that a
/// purge of `user` removes (STO-2, STO-19).
pub(crate) async fn count_purge(store: &SqliteStore, user: UserId) -> Result<[i64; 5], StoreError> {
    let row = sqlx::query_file!("sql/oauth_provider/grants_count_purge.sql", text(user))
        .fetch_one(&store.pool)
        .await
        .map_err(|e| store_error(&e))?;
    Ok([
        row.grants,
        row.grant_scopes,
        row.refresh_tokens,
        row.access_tokens,
        row.access_token_scopes,
    ])
}
