//! The grants and the tokens of `OAuthProviderStore` on Postgres (OAP-12).
//!
//! The batches of the token endpoint take the locks in this sequence: the principal and the user,
//! the challenge of the code, the session, the client, the resource, the grant, and then the
//! tokens. A batch that finds a different row gives `false`, and the transaction has no effect.

use pqauth_core::store::{StoreError, TokenDigest};
use pqauth_oauth_provider::store::{
    Exchange, LiveAccessToken, NewAccessToken, NewRefreshToken, Parents, Refresh, RefreshStep,
    StoredClient, StoredGrant, StoredRefreshToken, StoredResource, TokenGrant, UserProfile,
};
use pqauth_types::{ChallengeId, Email, OAuthClientId, OAuthGrantId, Timestamp, UserId};
use sqlx::PgConnection;

use crate::challenges::claim;
use crate::convert::{count, id, optional_timestamp, time, timestamp, uuid};
use crate::error::store_error;
use crate::oauth_authorization::{find_consent, lock_parents, lock_session, lock_user};
use crate::store::PgStore;

/// Locks the session, the client and the resource, and examines the consent. The caller locks the
/// user first. Gives `false` if one of them is not the same.
async fn lock_rows(
    transaction: &mut PgConnection,
    parents: &Parents<'_>,
    grant: &StoredGrant,
    now: Timestamp,
) -> Result<bool, StoreError> {
    if let Some(session) = parents.session
        && !lock_session(&mut *transaction, session, grant.user_id, now).await?
    {
        return Ok(false);
    }
    if !lock_parents(&mut *transaction, parents.client, parents.resource).await? {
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
    transaction: &mut PgConnection,
    grant: OAuthGrantId,
    token: &NewRefreshToken,
) -> Result<(), StoreError> {
    sqlx::query_file!(
        "sql/oauth_provider/refresh_token_create.sql",
        token.digest.as_bytes().as_slice(),
        uuid(grant)?,
        time(token.created_at)?,
        time(token.expires_at)?,
    )
    .execute(transaction)
    .await
    .map_err(|e| store_error(&e))?;
    Ok(())
}

async fn insert_access(
    transaction: &mut PgConnection,
    client: OAuthClientId,
    grant: Option<OAuthGrantId>,
    token: &NewAccessToken,
) -> Result<(), StoreError> {
    let digest = token.digest.as_bytes().as_slice();
    sqlx::query_file!(
        "sql/oauth_provider/access_token_create.sql",
        digest,
        uuid(client)?,
        grant.map(uuid).transpose()?,
        token.resource_id.map(uuid).transpose()?,
        time(token.created_at)?,
        time(token.expires_at)?,
    )
    .execute(&mut *transaction)
    .await
    .map_err(|e| store_error(&e))?;
    sqlx::query_file!(
        "sql/oauth_provider/access_token_scopes_create.sql",
        digest,
        &token.scopes
    )
    .execute(transaction)
    .await
    .map_err(|e| store_error(&e))?;
    Ok(())
}

pub(crate) async fn exchange_code(
    store: &PgStore,
    exchange: Exchange<'_>,
) -> Result<bool, StoreError> {
    let (grant, now) = (exchange.grant, exchange.grant.created_at);
    // One batch: the user, the claim of the code, the session, the client, the resource, the
    // grant, then the tokens (STO-3). An early return drops the transaction.
    let mut transaction = store.pool.begin().await.map_err(|e| store_error(&e))?;
    if !lock_user(&mut transaction, grant.user_id).await?
        || !claim(&mut *transaction, grant.code_id, now).await?
        || !lock_rows(&mut transaction, &exchange.parents, grant, now).await?
    {
        return Ok(false);
    }
    let key = uuid(grant.id)?;
    sqlx::query_file!(
        "sql/oauth_provider/grant_create.sql",
        key,
        uuid(grant.user_id)?,
        uuid(grant.client_id)?,
        grant.resource_id.map(uuid).transpose()?,
        grant.session_id.map(uuid).transpose()?,
        uuid(grant.code_id)?,
        time(grant.authenticated_at)?,
        time(now)?,
    )
    .execute(&mut *transaction)
    .await
    .map_err(|e| store_error(&e))?;
    sqlx::query_file!(
        "sql/oauth_provider/grant_scopes_create.sql",
        key,
        &grant.scopes
    )
    .execute(&mut *transaction)
    .await
    .map_err(|e| store_error(&e))?;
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
    store: &PgStore,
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
        id: id(row.id)?,
        user_id: id(row.user_id)?,
        client_id: id(row.client_id)?,
        resource_id: row.resource_id.map(id).transpose()?,
        session_id: row.session_id.map(id).transpose()?,
        code_id: id(row.code_id)?,
        scopes,
        authenticated_at: timestamp(row.authenticated_at)?,
        created_at: timestamp(row.created_at)?,
        revoked_at: optional_timestamp(row.revoked_at)?,
    };
    Ok(Some((token, grant)))
}

/// Does the step of the old token. Gives `false` if it does not apply.
async fn step(transaction: &mut PgConnection, refresh: &Refresh<'_>) -> Result<bool, StoreError> {
    let (token, grant) = (refresh.token.as_bytes().as_slice(), uuid(refresh.grant.id)?);
    let now = time(refresh.now)?;
    let done = match refresh.step {
        RefreshStep::Use { key_version } => {
            sqlx::query_file!(
                "sql/oauth_provider/refresh_token_use.sql",
                token,
                grant,
                now,
                i64::from(key_version),
            )
            .execute(transaction)
            .await
        }
        RefreshStep::Repeat { used_after } => {
            sqlx::query_file!(
                "sql/oauth_provider/refresh_token_repeat.sql",
                token,
                grant,
                now,
                time(used_after)?,
                refresh.successor.digest.as_bytes().as_slice(),
            )
            .execute(transaction)
            .await
        }
    };
    Ok(done.map_err(|e| store_error(&e))?.rows_affected() == 1)
}

pub(crate) async fn refresh_grant(
    store: &PgStore,
    refresh: Refresh<'_>,
) -> Result<bool, StoreError> {
    let grant = refresh.grant;
    // One batch: the user, the session, the client, the resource, the grant, the old token, then
    // the new tokens (STO-3). An early return drops the transaction. The lock of the grant puts
    // the requests of one family in a sequence.
    let mut transaction = store.pool.begin().await.map_err(|e| store_error(&e))?;
    if !lock_user(&mut transaction, grant.user_id).await?
        || !lock_rows(&mut transaction, &refresh.parents, grant, refresh.now).await?
    {
        return Ok(false);
    }
    let locked = sqlx::query_file!("sql/oauth_provider/grant_lock.sql", uuid(grant.id)?)
        .fetch_optional(&mut *transaction)
        .await
        .map_err(|e| store_error(&e))?;
    if locked.is_none() || !step(&mut transaction, &refresh).await? {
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
    store: &PgStore,
    client: &StoredClient,
    resource: &StoredResource,
    token: Option<&NewAccessToken>,
) -> Result<bool, StoreError> {
    let mut transaction = store.pool.begin().await.map_err(|e| store_error(&e))?;
    if !lock_parents(&mut transaction, client, Some(resource)).await? {
        return Ok(false);
    }
    if let Some(token) = token {
        insert_access(&mut transaction, client.id, None, token).await?;
    }
    transaction.commit().await.map_err(|e| store_error(&e))?;
    Ok(true)
}

pub(crate) async fn find_access_token(
    store: &PgStore,
    digest: &TokenDigest,
    now: Timestamp,
) -> Result<Option<LiveAccessToken>, StoreError> {
    let mut rows = sqlx::query_file!(
        "sql/oauth_provider/access_token_find.sql",
        digest.as_bytes().as_slice(),
        time(now)?,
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
            id: id(grant)?,
            user_id: id(user)?,
            session_id: row.session_id.map(id).transpose()?,
            authenticated_at: timestamp(authenticated_at)?,
        }),
        _ => None,
    };
    Ok(Some(LiveAccessToken {
        client_id: id(row.client_id)?,
        resource_id: row.resource_id.map(id).transpose()?,
        scopes,
        created_at: timestamp(row.created_at)?,
        expires_at: timestamp(row.expires_at)?,
        grant,
    }))
}

pub(crate) async fn find_user_profile(
    store: &PgStore,
    user: UserId,
) -> Result<Option<UserProfile>, StoreError> {
    let row = sqlx::query_file!("sql/oauth_provider/user_profile_find.sql", uuid(user)?)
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
    store: &PgStore,
    digest: &TokenDigest,
    client: OAuthClientId,
) -> Result<bool, StoreError> {
    sqlx::query_file!(
        "sql/oauth_provider/access_token_delete.sql",
        digest.as_bytes().as_slice(),
        uuid(client)?,
    )
    .execute(&store.pool)
    .await
    .map(|done| done.rows_affected() == 1)
    .map_err(|e| store_error(&e))
}

pub(crate) async fn revoke_grant(
    store: &PgStore,
    grant: OAuthGrantId,
    now: Timestamp,
) -> Result<bool, StoreError> {
    sqlx::query_file!(
        "sql/oauth_provider/grant_revoke.sql",
        uuid(grant)?,
        time(now)?
    )
    .execute(&store.pool)
    .await
    .map(|done| done.rows_affected() == 1)
    .map_err(|e| store_error(&e))
}

pub(crate) async fn revoke_code_grant(
    store: &PgStore,
    code: ChallengeId,
    now: Timestamp,
) -> Result<bool, StoreError> {
    sqlx::query_file!(
        "sql/oauth_provider/grant_revoke_by_code.sql",
        uuid(code)?,
        time(now)?
    )
    .execute(&store.pool)
    .await
    .map(|done| done.rows_affected() == 1)
    .map_err(|e| store_error(&e))
}

pub(crate) async fn revoke_user_grants(
    store: &PgStore,
    user: UserId,
    now: Timestamp,
) -> Result<u64, StoreError> {
    sqlx::query_file!(
        "sql/oauth_provider/grants_revoke_user.sql",
        uuid(user)?,
        time(now)?
    )
    .execute(&store.pool)
    .await
    .map(|done| done.rows_affected())
    .map_err(|e| store_error(&e))
}

pub(crate) async fn delete_expired_access_tokens(
    store: &PgStore,
    before: Timestamp,
    limit: u32,
) -> Result<u64, StoreError> {
    sqlx::query_file!(
        "sql/oauth_provider/access_tokens_delete_expired.sql",
        time(before)?,
        i64::from(limit),
    )
    .execute(&store.pool)
    .await
    .map(|done| done.rows_affected())
    .map_err(|e| store_error(&e))
}

pub(crate) async fn delete_expired_refresh_tokens(
    store: &PgStore,
    before: Timestamp,
    limit: u32,
) -> Result<u64, StoreError> {
    sqlx::query_file!(
        "sql/oauth_provider/refresh_tokens_delete_expired.sql",
        time(before)?,
        i64::from(limit),
    )
    .execute(&store.pool)
    .await
    .map(|done| done.rows_affected())
    .map_err(|e| store_error(&e))
}

pub(crate) async fn delete_ended_grants(
    store: &PgStore,
    before: Timestamp,
    limit: u32,
) -> Result<u64, StoreError> {
    sqlx::query_file!(
        "sql/oauth_provider/grants_delete_ended.sql",
        time(before)?,
        i64::from(limit),
    )
    .execute(&store.pool)
    .await
    .map(|done| done.rows_affected())
    .map_err(|e| store_error(&e))
}

pub(crate) async fn count_successor_key_version(
    store: &PgStore,
    version: u32,
    used_after: Timestamp,
) -> Result<u64, StoreError> {
    let row = sqlx::query_file!(
        "sql/oauth_provider/successor_keys_count.sql",
        i64::from(version),
        time(used_after)?,
    )
    .fetch_one(&store.pool)
    .await
    .map_err(|e| store_error(&e))?;
    u64::try_from(row.count).map_err(|_| StoreError::InvalidRow)
}

/// Counts the grants, their scopes, the refresh tokens, the access tokens and their scopes that a
/// purge of `user` removes (STO-2, STO-19).
pub(crate) async fn count_purge(store: &PgStore, user: UserId) -> Result<[i64; 5], StoreError> {
    let row = sqlx::query_file!("sql/oauth_provider/grants_count_purge.sql", uuid(user)?)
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
