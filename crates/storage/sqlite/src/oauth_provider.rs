//! `OAuthProviderStore` on SQLite (OAP-11, STO-3, STO-15).
//!
//! Each batch has the write lock of the database from its start. Thus no different change can
//! occur between the comparison and the write.

use pqauth_core::challenge::Challenge;
use pqauth_core::ports::BoxFuture;
use pqauth_core::store::{StoreError, TokenDigest};
use pqauth_oauth_provider::store::{
    Approval, Approved, AuthorizationCode, AuthorizationRequest, Exchange, Grants, ListedConsent,
    LiveAccessToken, LogoutConfirmed, LogoutRequest, NewAccessToken, OAuthProviderStore, Refresh,
    StoredClient, StoredConsent, StoredGrant, StoredRefreshToken, StoredResource, TokenFormat,
    UserProfile, Written,
};
use pqauth_types::{
    ChallengeId, OAuthClientId, OAuthConsentId, OAuthGrantId, OAuthResourceId, SessionId,
    Timestamp, UserId,
};
use sqlx::{SqliteConnection, SqliteExecutor};

use crate::convert::{count, flag, id, text, timestamp};
use crate::error::store_error;
use crate::store::SqliteStore;
use crate::{oauth_authorization, oauth_logout, oauth_token};

/// The value of `kind` for a redirect URI.
const REDIRECT: &str = "redirect";
/// The value of `kind` for a post-logout URI.
const POST_LOGOUT: &str = "post_logout";

/// The columns of the statements that give a client. Each row has one entry of one list.
struct ClientRow {
    id: String,
    name: String,
    auth_method: String,
    grant_authorization_code: i64,
    grant_refresh_token: i64,
    grant_client_credentials: i64,
    consent_policy: String,
    subject_type: String,
    token_format: Option<String>,
    token_lifetime: Option<i64>,
    created_at: i64,
    updated_at: i64,
    kind: Option<String>,
    value: Option<String>,
}

/// The columns of the statements that give a resource. Each row has one scope.
struct ResourceRow {
    id: String,
    identifier: String,
    name: String,
    token_format: String,
    token_lifetime: Option<i64>,
    created_at: i64,
    updated_at: i64,
    scope: Option<String>,
}

/// Reads a value from its text.
fn parsed<T: core::str::FromStr>(value: &str) -> Result<T, StoreError> {
    value.parse().map_err(|_| StoreError::InvalidRow)
}

/// Gives the client of a row with no entry in its lists.
fn client(row: &ClientRow) -> Result<StoredClient, StoreError> {
    Ok(StoredClient {
        id: id(&row.id)?,
        name: row.name.clone(),
        auth_method: parsed(&row.auth_method)?,
        grants: Grants {
            authorization_code: flag(row.grant_authorization_code)?,
            refresh_token: flag(row.grant_refresh_token)?,
            client_credentials: flag(row.grant_client_credentials)?,
        },
        consent_policy: parsed(&row.consent_policy)?,
        subject_type: parsed(&row.subject_type)?,
        token_format: row.token_format.as_deref().map(parsed).transpose()?,
        token_lifetime: row.token_lifetime.map(count).transpose()?,
        redirect_uris: Vec::new(),
        post_logout_redirect_uris: Vec::new(),
        scopes: Vec::new(),
        resources: Vec::new(),
        created_at: timestamp(row.created_at)?,
        updated_at: timestamp(row.updated_at)?,
    })
}

/// Gives each client of `rows` with its lists. The rows of one client are together.
fn clients(rows: Vec<ClientRow>) -> Result<Vec<StoredClient>, StoreError> {
    let mut found: Vec<StoredClient> = Vec::new();
    for row in rows {
        let mut current = match found.pop() {
            Some(last) if text(last.id) == row.id => last,
            last => {
                found.extend(last);
                client(&row)?
            }
        };
        if let (Some(kind), Some(value)) = (row.kind, row.value) {
            match kind.as_str() {
                REDIRECT => current.redirect_uris.push(value),
                POST_LOGOUT => current.post_logout_redirect_uris.push(value),
                "scope" => current.scopes.push(value),
                "resource" => current.resources.push(parsed(&value)?),
                _ => return Err(StoreError::InvalidRow),
            }
        }
        found.push(current);
    }
    Ok(found)
}

/// Gives each resource of `rows` with its scopes. The rows of one resource are together.
fn resources(rows: Vec<ResourceRow>) -> Result<Vec<StoredResource>, StoreError> {
    let mut found: Vec<StoredResource> = Vec::new();
    for row in rows {
        let resource: OAuthResourceId = id(&row.id)?;
        match found.last_mut() {
            Some(last) if last.id == resource => last.scopes.extend(row.scope),
            _ => found.push(StoredResource {
                id: resource,
                identifier: row.identifier,
                name: row.name,
                token_format: parsed(&row.token_format)?,
                token_lifetime: row.token_lifetime.map(count).transpose()?,
                scopes: row.scope.into_iter().collect(),
                created_at: timestamp(row.created_at)?,
                updated_at: timestamp(row.updated_at)?,
            }),
        }
    }
    Ok(found)
}

async fn find_client(
    executor: impl SqliteExecutor<'_>,
    id: String,
) -> Result<Option<StoredClient>, StoreError> {
    let rows = sqlx::query_file_as!(ClientRow, "sql/oauth_provider/client_find.sql", id)
        .fetch_all(executor)
        .await
        .map_err(|e| store_error(&e))?;
    Ok(clients(rows)?.pop())
}

async fn find_resource(
    executor: impl SqliteExecutor<'_>,
    id: String,
) -> Result<Option<StoredResource>, StoreError> {
    let rows = sqlx::query_file_as!(ResourceRow, "sql/oauth_provider/resource_find.sql", id)
        .fetch_all(executor)
        .await
        .map_err(|e| store_error(&e))?;
    Ok(resources(rows)?.pop())
}

/// Writes the lists of `client`, one statement for each row. Gives `false` if a resource does
/// not exist.
async fn insert_client_lists(
    transaction: &mut SqliteConnection,
    client: &StoredClient,
) -> Result<bool, StoreError> {
    let id = text(client.id);
    for (kind, uris) in [
        (REDIRECT, &client.redirect_uris),
        (POST_LOGOUT, &client.post_logout_redirect_uris),
    ] {
        for uri in uris {
            sqlx::query_file!("sql/oauth_provider/client_uri_create.sql", id, kind, uri)
                .execute(&mut *transaction)
                .await
                .map_err(|e| store_error(&e))?;
        }
    }
    for scope in &client.scopes {
        sqlx::query_file!("sql/oauth_provider/client_scope_create.sql", id, scope)
            .execute(&mut *transaction)
            .await
            .map_err(|e| store_error(&e))?;
    }
    for resource in &client.resources {
        let result = sqlx::query_file!(
            "sql/oauth_provider/client_resource_create.sql",
            id,
            text(*resource)
        )
        .execute(&mut *transaction)
        .await
        .map_err(|e| store_error(&e))?;
        if result.rows_affected() != 1 {
            return Ok(false);
        }
    }
    Ok(true)
}

async fn delete_client_lists(
    transaction: &mut SqliteConnection,
    id: &str,
) -> Result<(), StoreError> {
    sqlx::query_file!("sql/oauth_provider/client_uris_delete.sql", id)
        .execute(&mut *transaction)
        .await
        .map_err(|e| store_error(&e))?;
    sqlx::query_file!("sql/oauth_provider/client_scopes_delete.sql", id)
        .execute(&mut *transaction)
        .await
        .map_err(|e| store_error(&e))?;
    sqlx::query_file!("sql/oauth_provider/client_resources_delete.sql", id)
        .execute(transaction)
        .await
        .map_err(|e| store_error(&e))?;
    Ok(())
}

async fn insert_resource_scopes(
    transaction: &mut SqliteConnection,
    id: &str,
    scopes: &[String],
) -> Result<(), StoreError> {
    for scope in scopes {
        sqlx::query_file!("sql/oauth_provider/resource_scope_create.sql", id, scope)
            .execute(&mut *transaction)
            .await
            .map_err(|e| store_error(&e))?;
    }
    Ok(())
}

impl OAuthProviderStore for SqliteStore {
    fn create_client<'a>(
        &'a self,
        client: &'a StoredClient,
        secret: Option<&'a TokenDigest>,
    ) -> BoxFuture<'a, Result<bool, StoreError>> {
        Box::pin(async move {
            // One batch: the client, then its lists (STO-3). An early return drops the
            // transaction.
            let mut transaction = self.begin().await.map_err(|e| store_error(&e))?;
            sqlx::query_file!(
                "sql/oauth_provider/client_create.sql",
                text(client.id),
                client.name,
                client.auth_method.as_str(),
                secret.map(|digest| digest.as_bytes().as_slice()),
                client.grants.authorization_code,
                client.grants.refresh_token,
                client.grants.client_credentials,
                client.consent_policy.as_str(),
                client.subject_type.as_str(),
                client.token_format.map(TokenFormat::as_str),
                client.token_lifetime.map(i64::from),
                client.created_at.unix_micros(),
                client.updated_at.unix_micros(),
            )
            .execute(&mut *transaction)
            .await
            .map_err(|e| store_error(&e))?;
            if !insert_client_lists(&mut transaction, client).await? {
                return Ok(false);
            }
            transaction.commit().await.map_err(|e| store_error(&e))?;
            Ok(true)
        })
    }

    fn find_client(
        &self,
        id: OAuthClientId,
    ) -> BoxFuture<'_, Result<Option<StoredClient>, StoreError>> {
        Box::pin(async move { find_client(&self.pool, text(id)).await })
    }

    fn list_clients(
        &self,
        after: Option<OAuthClientId>,
        limit: u32,
    ) -> BoxFuture<'_, Result<Vec<StoredClient>, StoreError>> {
        Box::pin(async move {
            let rows = sqlx::query_file_as!(
                ClientRow,
                "sql/oauth_provider/clients_list.sql",
                after.map_or_else(String::new, text),
                i64::from(limit),
            )
            .fetch_all(&self.pool)
            .await
            .map_err(|e| store_error(&e))?;
            clients(rows)
        })
    }

    fn has_client_secret<'a>(
        &'a self,
        id: OAuthClientId,
        secret: &'a TokenDigest,
    ) -> BoxFuture<'a, Result<bool, StoreError>> {
        Box::pin(async move {
            sqlx::query_file_scalar!(
                "sql/oauth_provider/client_secret_exists.sql",
                text(id),
                secret.as_bytes().as_slice(),
            )
            .fetch_one(&self.pool)
            .await
            .map_err(|e| store_error(&e))
        })
    }

    fn update_client<'a>(
        &'a self,
        seen: &'a StoredClient,
        new: &'a StoredClient,
    ) -> BoxFuture<'a, Result<Written, StoreError>> {
        Box::pin(async move {
            // One batch: the comparison, the client, then its lists (STO-3). An early return
            // drops the transaction.
            let mut transaction = self.begin().await.map_err(|e| store_error(&e))?;
            let id = text(seen.id);
            if find_client(&mut *transaction, id.clone()).await?.as_ref() != Some(seen) {
                return Ok(Written::Stale);
            }
            sqlx::query_file!(
                "sql/oauth_provider/client_update.sql",
                new.name,
                new.auth_method.as_str(),
                new.grants.authorization_code,
                new.grants.refresh_token,
                new.grants.client_credentials,
                new.consent_policy.as_str(),
                new.token_format.map(TokenFormat::as_str),
                new.token_lifetime.map(i64::from),
                new.updated_at.unix_micros(),
                id,
            )
            .execute(&mut *transaction)
            .await
            .map_err(|e| store_error(&e))?;
            delete_client_lists(&mut transaction, &id).await?;
            if !insert_client_lists(&mut transaction, new).await? {
                return Ok(Written::UnknownResource);
            }
            transaction.commit().await.map_err(|e| store_error(&e))?;
            Ok(Written::Done)
        })
    }

    fn rotate_client_secret<'a>(
        &'a self,
        seen: &'a StoredClient,
        secret: &'a TokenDigest,
        at: Timestamp,
    ) -> BoxFuture<'a, Result<bool, StoreError>> {
        Box::pin(async move {
            let result = sqlx::query_file!(
                "sql/oauth_provider/client_secret_rotate.sql",
                secret.as_bytes().as_slice(),
                at.unix_micros(),
                text(seen.id),
                seen.updated_at.unix_micros(),
            )
            .execute(&self.pool)
            .await
            .map_err(|e| store_error(&e))?;
            Ok(result.rows_affected() == 1)
        })
    }

    fn delete_client(&self, id: OAuthClientId) -> BoxFuture<'_, Result<bool, StoreError>> {
        Box::pin(async move {
            let result = sqlx::query_file!("sql/oauth_provider/client_delete.sql", text(id))
                .execute(&self.pool)
                .await
                .map_err(|e| store_error(&e))?;
            Ok(result.rows_affected() == 1)
        })
    }

    fn create_resource<'a>(
        &'a self,
        resource: &'a StoredResource,
    ) -> BoxFuture<'a, Result<bool, StoreError>> {
        Box::pin(async move {
            // One batch: the resource, then its scopes (STO-3).
            let mut transaction = self.begin().await.map_err(|e| store_error(&e))?;
            let id = text(resource.id);
            let result = sqlx::query_file!(
                "sql/oauth_provider/resource_create.sql",
                id,
                resource.identifier,
                resource.name,
                resource.token_format.as_str(),
                resource.token_lifetime.map(i64::from),
                resource.created_at.unix_micros(),
                resource.updated_at.unix_micros(),
            )
            .execute(&mut *transaction)
            .await
            .map_err(|e| store_error(&e))?;
            if result.rows_affected() != 1 {
                return Ok(false);
            }
            insert_resource_scopes(&mut transaction, &id, &resource.scopes).await?;
            transaction.commit().await.map_err(|e| store_error(&e))?;
            Ok(true)
        })
    }

    fn find_resource(
        &self,
        id: OAuthResourceId,
    ) -> BoxFuture<'_, Result<Option<StoredResource>, StoreError>> {
        Box::pin(async move { find_resource(&self.pool, text(id)).await })
    }

    fn list_resources(
        &self,
        after: Option<OAuthResourceId>,
        limit: u32,
    ) -> BoxFuture<'_, Result<Vec<StoredResource>, StoreError>> {
        Box::pin(async move {
            let rows = sqlx::query_file_as!(
                ResourceRow,
                "sql/oauth_provider/resources_list.sql",
                after.map_or_else(String::new, text),
                i64::from(limit),
            )
            .fetch_all(&self.pool)
            .await
            .map_err(|e| store_error(&e))?;
            resources(rows)
        })
    }

    fn update_resource<'a>(
        &'a self,
        seen: &'a StoredResource,
        new: &'a StoredResource,
    ) -> BoxFuture<'a, Result<Written, StoreError>> {
        Box::pin(async move {
            // One batch: the comparison, the resource, then its scopes (STO-3).
            let mut transaction = self.begin().await.map_err(|e| store_error(&e))?;
            let id = text(seen.id);
            if find_resource(&mut *transaction, id.clone()).await?.as_ref() != Some(seen) {
                return Ok(Written::Stale);
            }
            sqlx::query_file!(
                "sql/oauth_provider/resource_update.sql",
                new.name,
                new.token_format.as_str(),
                new.token_lifetime.map(i64::from),
                new.updated_at.unix_micros(),
                id,
            )
            .execute(&mut *transaction)
            .await
            .map_err(|e| store_error(&e))?;
            sqlx::query_file!("sql/oauth_provider/resource_scopes_delete.sql", id)
                .execute(&mut *transaction)
                .await
                .map_err(|e| store_error(&e))?;
            insert_resource_scopes(&mut transaction, &id, &new.scopes).await?;
            transaction.commit().await.map_err(|e| store_error(&e))?;
            Ok(Written::Done)
        })
    }

    fn delete_resource(&self, id: OAuthResourceId) -> BoxFuture<'_, Result<bool, StoreError>> {
        Box::pin(async move {
            let result = sqlx::query_file!("sql/oauth_provider/resource_delete.sql", text(id))
                .execute(&self.pool)
                .await
                .map_err(|e| store_error(&e))?;
            Ok(result.rows_affected() == 1)
        })
    }

    fn find_resource_by_identifier<'a>(
        &'a self,
        identifier: &'a str,
    ) -> BoxFuture<'a, Result<Option<StoredResource>, StoreError>> {
        Box::pin(async move {
            let rows = sqlx::query_file_as!(
                ResourceRow,
                "sql/oauth_provider/resource_find_by_identifier.sql",
                identifier
            )
            .fetch_all(&self.pool)
            .await
            .map_err(|e| store_error(&e))?;
            Ok(resources(rows)?.pop())
        })
    }

    fn create_authorization_request<'a>(
        &'a self,
        challenge: &'a Challenge,
        request: &'a AuthorizationRequest,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        Box::pin(oauth_authorization::create_request(
            self, challenge, request,
        ))
    }

    fn find_authorization_request(
        &self,
        id: ChallengeId,
    ) -> BoxFuture<'_, Result<Option<(Challenge, AuthorizationRequest)>, StoreError>> {
        Box::pin(oauth_authorization::find_request(self, id))
    }

    fn find_consent(
        &self,
        user: UserId,
        client: OAuthClientId,
        resource: Option<OAuthResourceId>,
    ) -> BoxFuture<'_, Result<Option<StoredConsent>, StoreError>> {
        Box::pin(oauth_authorization::find_consent(
            &self.pool, user, client, resource,
        ))
    }

    fn approve_request<'a>(
        &'a self,
        approval: Approval<'a>,
    ) -> BoxFuture<'a, Result<Approved, StoreError>> {
        Box::pin(oauth_authorization::approve(self, approval))
    }

    fn find_authorization_code<'a>(
        &'a self,
        digest: &'a TokenDigest,
    ) -> BoxFuture<'a, Result<Option<(Challenge, AuthorizationCode)>, StoreError>> {
        Box::pin(oauth_authorization::find_code(self, digest))
    }

    fn list_consents(
        &self,
        user: UserId,
        after: Option<OAuthConsentId>,
        limit: u32,
    ) -> BoxFuture<'_, Result<Vec<ListedConsent>, StoreError>> {
        Box::pin(oauth_authorization::list_consents(self, user, after, limit))
    }

    fn delete_consent(
        &self,
        user: UserId,
        id: OAuthConsentId,
    ) -> BoxFuture<'_, Result<Option<StoredConsent>, StoreError>> {
        Box::pin(oauth_authorization::delete_consent(self, user, id))
    }

    fn exchange_code<'a>(
        &'a self,
        exchange: Exchange<'a>,
    ) -> BoxFuture<'a, Result<bool, StoreError>> {
        Box::pin(oauth_token::exchange_code(self, exchange))
    }

    fn find_refresh_token<'a>(
        &'a self,
        digest: &'a TokenDigest,
    ) -> BoxFuture<'a, Result<Option<(StoredRefreshToken, StoredGrant)>, StoreError>> {
        Box::pin(oauth_token::find_refresh_token(self, digest))
    }

    fn refresh_grant<'a>(
        &'a self,
        refresh: Refresh<'a>,
    ) -> BoxFuture<'a, Result<bool, StoreError>> {
        Box::pin(oauth_token::refresh_grant(self, refresh))
    }

    fn create_client_token<'a>(
        &'a self,
        client: &'a StoredClient,
        resource: &'a StoredResource,
        token: Option<&'a NewAccessToken>,
    ) -> BoxFuture<'a, Result<bool, StoreError>> {
        Box::pin(oauth_token::create_client_token(
            self, client, resource, token,
        ))
    }

    fn find_access_token<'a>(
        &'a self,
        digest: &'a TokenDigest,
        now: Timestamp,
    ) -> BoxFuture<'a, Result<Option<LiveAccessToken>, StoreError>> {
        Box::pin(oauth_token::find_access_token(self, digest, now))
    }

    fn find_user_profile(
        &self,
        user: UserId,
    ) -> BoxFuture<'_, Result<Option<UserProfile>, StoreError>> {
        Box::pin(oauth_token::find_user_profile(self, user))
    }

    fn delete_access_token<'a>(
        &'a self,
        digest: &'a TokenDigest,
        client: OAuthClientId,
    ) -> BoxFuture<'a, Result<bool, StoreError>> {
        Box::pin(oauth_token::delete_access_token(self, digest, client))
    }

    fn revoke_grant(
        &self,
        id: OAuthGrantId,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<bool, StoreError>> {
        Box::pin(oauth_token::revoke_grant(self, id, now))
    }

    fn revoke_code_grant(
        &self,
        code: ChallengeId,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<bool, StoreError>> {
        Box::pin(oauth_token::revoke_code_grant(self, code, now))
    }

    fn revoke_user_grants(
        &self,
        user: UserId,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<u64, StoreError>> {
        Box::pin(oauth_token::revoke_user_grants(self, user, now))
    }

    fn delete_expired_access_tokens(
        &self,
        before: Timestamp,
        limit: u32,
    ) -> BoxFuture<'_, Result<u64, StoreError>> {
        Box::pin(oauth_token::delete_expired_access_tokens(
            self, before, limit,
        ))
    }

    fn delete_expired_refresh_tokens(
        &self,
        before: Timestamp,
        limit: u32,
    ) -> BoxFuture<'_, Result<u64, StoreError>> {
        Box::pin(oauth_token::delete_expired_refresh_tokens(
            self, before, limit,
        ))
    }

    fn delete_ended_grants(
        &self,
        before: Timestamp,
        limit: u32,
    ) -> BoxFuture<'_, Result<u64, StoreError>> {
        Box::pin(oauth_token::delete_ended_grants(self, before, limit))
    }

    fn count_successor_key_version(
        &self,
        version: u32,
        used_after: Timestamp,
    ) -> BoxFuture<'_, Result<u64, StoreError>> {
        Box::pin(oauth_token::count_successor_key_version(
            self, version, used_after,
        ))
    }

    fn create_logout_request<'a>(
        &'a self,
        challenge: &'a Challenge,
        request: &'a LogoutRequest,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        Box::pin(oauth_logout::create(self, challenge, request))
    }

    fn find_logout_request(
        &self,
        id: ChallengeId,
    ) -> BoxFuture<'_, Result<Option<(Challenge, LogoutRequest)>, StoreError>> {
        Box::pin(oauth_logout::find(self, id))
    }

    fn confirm_logout_request(
        &self,
        id: ChallengeId,
        session: Option<(UserId, SessionId)>,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<LogoutConfirmed, StoreError>> {
        Box::pin(oauth_logout::confirm(self, id, session, now))
    }
}
