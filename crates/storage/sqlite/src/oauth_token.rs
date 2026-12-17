//! The lists of the grants and the tokens of `OAuthProviderStore` for SQLite and D1 (OAP-12, STO-3,
//! STO-18).
//!
//! A list that finds a different row gives `false`, and it changes no row.

use pqauth_core::store::{StoreError, TokenDigest};
use pqauth_oauth_provider::store::{
    Exchange, LiveAccessToken, NewAccessToken, NewRefreshToken, Parents, Refresh, RefreshStep,
    StoredClient, StoredGrant, StoredRefreshToken, StoredResource, TokenGrant, UserProfile,
};
use pqauth_types::{ChallengeId, Email, OAuthClientId, OAuthGrantId, Timestamp, UserId};

use crate::challenges::claim;
use crate::convert::{count, id, optional_timestamp, text, timestamp};
use crate::list::{List, ListStore, Statement, changes_one, row, statement};
use crate::maintenance::count_changes;
use crate::oauth_authorization::{
    ConsentKey, examine_consent, examine_parents, find_session, find_user,
};

row! { RefreshTokenRow {
    token_created_at: i64,
    expires_at: i64,
    used_at: Option<i64>,
    repeated_at: Option<i64>,
    successor_key_version: Option<i64>,
    id: String,
    user_id: String,
    client_id: String,
    resource_id: Option<String>,
    session_id: Option<String>,
    code_id: String,
    authenticated_at: i64,
    created_at: i64,
    revoked_at: Option<i64>,
    scope: Option<String>,
} }
row! { AccessTokenRow {
    client_id: String,
    resource_id: Option<String>,
    created_at: i64,
    expires_at: i64,
    grant_id: Option<String>,
    user_id: Option<String>,
    session_id: Option<String>,
    authenticated_at: Option<i64>,
    scope: Option<String>,
} }
row! { ProfileRow {
    email: Option<String>,
    email_verified_at: Option<i64>,
    name: Option<String>,
    image_url: Option<String>,
    updated_at: i64,
} }
row! { CountRow { count: i64 } }

/// Examines the session, the client, the resource and the consent. The function gives `false` if one
/// of them is not the same.
fn examine_rows(list: &mut List<bool>, parents: &Parents<'_>, grant: &StoredGrant, now: Timestamp) {
    if let Some(session) = parents.session {
        list.must_exist(find_session(session, grant.user_id, now), Ok(false));
    }
    examine_parents(list, parents.client, parents.resource, &false);
    if parents.consent {
        let key = ConsentKey {
            user: grant.user_id,
            client: grant.client_id,
            resource: grant.resource_id,
        };
        examine_consent(list, key, &grant.scopes, &false);
    }
}

fn insert_refresh(grant: OAuthGrantId, token: &NewRefreshToken) -> Statement {
    statement!(
        "sql/oauth_provider/refresh_token_create.sql",
        token.digest.as_bytes().as_slice(),
        text(grant),
        token.created_at.unix_micros(),
        token.expires_at.unix_micros(),
    )
}

fn insert_access<T>(
    list: &mut List<T>,
    client: OAuthClientId,
    grant: Option<OAuthGrantId>,
    token: &NewAccessToken,
) {
    let digest = token.digest.as_bytes().as_slice();
    list.write(statement!(
        "sql/oauth_provider/access_token_create.sql",
        digest,
        text(client),
        grant.map(text),
        token.resource_id.map(text),
        token.created_at.unix_micros(),
        token.expires_at.unix_micros(),
    ));
    for scope in &token.scopes {
        list.write(statement!(
            "sql/oauth_provider/access_token_scope_create.sql",
            digest,
            scope.as_str()
        ));
    }
}

pub async fn exchange_code(
    store: &impl ListStore,
    exchange: Exchange<'_>,
) -> Result<bool, StoreError> {
    let (grant, now) = (exchange.grant, exchange.grant.created_at);
    // The user, the claim of the code, the session, the client, the resource, the consent, the
    // grant, then the tokens (STO-3).
    let mut list = List::default();
    list.must_exist(find_user(grant.user_id), Ok(false));
    list.write_one(claim(grant.code_id, now), Ok(false));
    examine_rows(&mut list, &exchange.parents, grant, now);
    list.write(statement!(
        "sql/oauth_provider/grant_create.sql",
        text(grant.id),
        text(grant.user_id),
        text(grant.client_id),
        grant.resource_id.map(text),
        grant.session_id.map(text),
        text(grant.code_id),
        grant.authenticated_at.unix_micros(),
        now.unix_micros(),
    ));
    for scope in &grant.scopes {
        list.write(statement!(
            "sql/oauth_provider/grant_scope_create.sql",
            text(grant.id),
            scope.as_str()
        ));
    }
    if let Some(token) = exchange.refresh {
        list.write(insert_refresh(grant.id, token));
    }
    if let Some(token) = exchange.access {
        insert_access(&mut list, grant.client_id, Some(grant.id), token);
    }
    list.run(store, |_| Ok(true)).await
}

pub async fn find_refresh_token(
    store: &impl ListStore,
    digest: &TokenDigest,
) -> Result<Option<(StoredRefreshToken, StoredGrant)>, StoreError> {
    let mut list = List::default();
    let rows = list.read(statement!(
        "sql/oauth_provider/refresh_token_find.sql" => RefreshTokenRow,
        digest.as_bytes().as_slice()
    ));
    list.run(store, |mut results| {
        let mut rows = results.all(&rows)?;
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
    })
    .await
}

/// Does the step of the old token. The statement changes no row if the step does not apply.
fn step(refresh: &Refresh<'_>) -> Statement {
    let (token, grant) = (refresh.token.as_bytes().as_slice(), text(refresh.grant.id));
    let now = refresh.now.unix_micros();
    match refresh.step {
        RefreshStep::Use { key_version } => statement!(
            "sql/oauth_provider/refresh_token_use.sql",
            now,
            i64::from(key_version),
            token,
            grant,
            now,
        ),
        RefreshStep::Repeat { used_after } => statement!(
            "sql/oauth_provider/refresh_token_repeat.sql",
            now,
            token,
            grant.as_str(),
            used_after.unix_micros(),
            refresh.successor.digest.as_bytes().as_slice(),
            grant.as_str(),
            now,
        ),
    }
}

pub async fn refresh_grant(
    store: &impl ListStore,
    refresh: Refresh<'_>,
) -> Result<bool, StoreError> {
    let grant = refresh.grant;
    // The user, the session, the client, the resource, the consent, the grant, the old token, then
    // the new tokens (STO-3).
    let mut list = List::default();
    list.must_exist(find_user(grant.user_id), Ok(false));
    examine_rows(&mut list, &refresh.parents, grant, refresh.now);
    list.must_exist(
        statement!("sql/oauth_provider/grant_find_open.sql" => exists, text(grant.id)),
        Ok(false),
    );
    list.write_one(step(&refresh), Ok(false));
    if matches!(refresh.step, RefreshStep::Use { .. }) {
        list.write(insert_refresh(grant.id, refresh.successor));
    }
    if let Some(token) = refresh.access {
        insert_access(&mut list, grant.client_id, Some(grant.id), token);
    }
    list.run(store, |_| Ok(true)).await
}

pub async fn create_client_token(
    store: &impl ListStore,
    client: &StoredClient,
    resource: &StoredResource,
    token: Option<&NewAccessToken>,
) -> Result<bool, StoreError> {
    let mut list = List::default();
    examine_parents(&mut list, client, Some(resource), &false);
    if let Some(token) = token {
        insert_access(&mut list, client.id, None, token);
    }
    list.run(store, |_| Ok(true)).await
}

pub async fn find_access_token(
    store: &impl ListStore,
    digest: &TokenDigest,
    now: Timestamp,
) -> Result<Option<LiveAccessToken>, StoreError> {
    let now = now.unix_micros();
    let mut list = List::default();
    let rows = list.read(statement!(
        "sql/oauth_provider/access_token_find.sql" => AccessTokenRow,
        digest.as_bytes().as_slice(),
        now,
        now,
        now,
    ));
    list.run(store, |mut results| {
        let mut rows = results.all(&rows)?;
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
    })
    .await
}

pub async fn find_user_profile(
    store: &impl ListStore,
    user: UserId,
) -> Result<Option<UserProfile>, StoreError> {
    let mut list = List::default();
    let rows =
        list.read(statement!("sql/oauth_provider/user_profile_find.sql" => ProfileRow, text(user)));
    list.run(store, |mut results| {
        let Some(row) = results.first(&rows)? else {
            return Ok(None);
        };
        Ok(Some(UserProfile {
            email: row.email.map(Email::new),
            email_verified: row.email_verified_at.is_some(),
            name: row.name,
            image_url: row.image_url,
            updated_at: timestamp(row.updated_at)?,
        }))
    })
    .await
}

pub async fn delete_access_token(
    store: &impl ListStore,
    digest: &TokenDigest,
    client: OAuthClientId,
) -> Result<bool, StoreError> {
    let delete = statement!(
        "sql/oauth_provider/access_token_delete.sql",
        digest.as_bytes().as_slice(),
        text(client),
    );
    changes_one(store, delete).await
}

pub async fn revoke_grant(
    store: &impl ListStore,
    grant: OAuthGrantId,
    now: Timestamp,
) -> Result<bool, StoreError> {
    let revoke = statement!(
        "sql/oauth_provider/grant_revoke.sql",
        now.unix_micros(),
        text(grant)
    );
    changes_one(store, revoke).await
}

pub async fn revoke_code_grant(
    store: &impl ListStore,
    code: ChallengeId,
    now: Timestamp,
) -> Result<bool, StoreError> {
    let revoke = statement!(
        "sql/oauth_provider/grant_revoke_by_code.sql",
        now.unix_micros(),
        text(code)
    );
    changes_one(store, revoke).await
}

pub async fn revoke_user_grants(
    store: &impl ListStore,
    user: UserId,
    now: Timestamp,
) -> Result<u64, StoreError> {
    let revoke = statement!(
        "sql/oauth_provider/grants_revoke_user.sql",
        now.unix_micros(),
        text(user)
    );
    count_changes(store, revoke).await
}

pub async fn delete_expired_access_tokens(
    store: &impl ListStore,
    before: Timestamp,
    limit: u32,
) -> Result<u64, StoreError> {
    let delete = statement!(
        "sql/oauth_provider/access_tokens_delete_expired.sql",
        before.unix_micros(),
        i64::from(limit),
    );
    count_changes(store, delete).await
}

pub async fn delete_expired_refresh_tokens(
    store: &impl ListStore,
    before: Timestamp,
    limit: u32,
) -> Result<u64, StoreError> {
    let delete = statement!(
        "sql/oauth_provider/refresh_tokens_delete_expired.sql",
        before.unix_micros(),
        i64::from(limit),
    );
    count_changes(store, delete).await
}

pub async fn delete_ended_grants(
    store: &impl ListStore,
    before: Timestamp,
    limit: u32,
) -> Result<u64, StoreError> {
    let delete = statement!(
        "sql/oauth_provider/grants_delete_ended.sql",
        before.unix_micros(),
        before.unix_micros(),
        i64::from(limit),
    );
    count_changes(store, delete).await
}

pub async fn count_successor_key_version(
    store: &impl ListStore,
    version: u32,
    used_after: Timestamp,
) -> Result<u64, StoreError> {
    let mut list = List::default();
    let rows = list.read(statement!(
        "sql/oauth_provider/successor_keys_count.sql" => CountRow,
        i64::from(version),
        used_after.unix_micros(),
    ));
    list.run(store, |mut results| {
        let row = results.first(&rows)?.ok_or(StoreError::InvalidRow)?;
        u64::try_from(row.count).map_err(|_| StoreError::InvalidRow)
    })
    .await
}
