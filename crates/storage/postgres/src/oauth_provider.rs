//! `OAuthProviderStore` on Postgres (OAP-11, STO-3, STO-15).
//!
//! Each batch that writes the resources of a client takes the locks in this sequence: the row of
//! the client, and then the resources in the sequence of their identifiers. A deletion of a
//! resource waits for these locks. Thus a link to a deleted resource cannot occur.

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
use sqlx::types::Uuid;
use sqlx::{PgConnection, PgExecutor};
use time::OffsetDateTime;

use crate::convert::{count, id, time as time_value, timestamp, uuid};
use crate::error::store_error;
use crate::store::PgStore;
use crate::{oauth_authorization, oauth_logout, oauth_token};

/// The value of `kind` for a redirect URI.
const REDIRECT: &str = "redirect";
/// The value of `kind` for a post-logout URI.
const POST_LOGOUT: &str = "post_logout";

/// The columns of the statements that give a client. Each row has one entry of one list.
struct ClientRow {
    id: Uuid,
    name: String,
    auth_method: String,
    grant_authorization_code: bool,
    grant_refresh_token: bool,
    grant_client_credentials: bool,
    consent_policy: String,
    subject_type: String,
    token_format: Option<String>,
    token_lifetime: Option<i64>,
    created_at: OffsetDateTime,
    updated_at: OffsetDateTime,
    kind: Option<String>,
    value: Option<String>,
}

/// The columns of the statements that give a resource. Each row has one scope.
struct ResourceRow {
    id: Uuid,
    identifier: String,
    name: String,
    token_format: String,
    token_lifetime: Option<i64>,
    created_at: OffsetDateTime,
    updated_at: OffsetDateTime,
    scope: Option<String>,
}

/// Reads a value from its text.
fn parsed<T: core::str::FromStr>(text: &str) -> Result<T, StoreError> {
    text.parse().map_err(|_| StoreError::InvalidRow)
}

/// Gives the client of a row with no entry in its lists.
fn client(row: &ClientRow) -> Result<StoredClient, StoreError> {
    Ok(StoredClient {
        id: id(row.id)?,
        name: row.name.clone(),
        auth_method: parsed(&row.auth_method)?,
        grants: Grants {
            authorization_code: row.grant_authorization_code,
            refresh_token: row.grant_refresh_token,
            client_credentials: row.grant_client_credentials,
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
            Some(last) if uuid(last.id)? == row.id => last,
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
        let resource: OAuthResourceId = id(row.id)?;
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
    executor: impl PgExecutor<'_>,
    id: Uuid,
) -> Result<Option<StoredClient>, StoreError> {
    let rows = sqlx::query_file_as!(ClientRow, "sql/oauth_provider/client_find.sql", id)
        .fetch_all(executor)
        .await
        .map_err(|e| store_error(&e))?;
    Ok(clients(rows)?.pop())
}

async fn find_resource(
    executor: impl PgExecutor<'_>,
    id: Uuid,
) -> Result<Option<StoredResource>, StoreError> {
    let rows = sqlx::query_file_as!(ResourceRow, "sql/oauth_provider/resource_find.sql", id)
        .fetch_all(executor)
        .await
        .map_err(|e| store_error(&e))?;
    Ok(resources(rows)?.pop())
}

/// Locks the resources `ids`. Gives `false` if one of them does not exist.
async fn lock_resources(
    transaction: &mut PgConnection,
    ids: &[OAuthResourceId],
) -> Result<bool, StoreError> {
    let ids = uuids(ids)?;
    let found = sqlx::query_file_scalar!("sql/oauth_provider/resources_share.sql", &ids)
        .fetch_all(transaction)
        .await
        .map_err(|e| store_error(&e))?;
    Ok(found.len() == ids.len())
}

fn uuids(ids: &[OAuthResourceId]) -> Result<Vec<Uuid>, StoreError> {
    ids.iter().map(|id| uuid(*id)).collect()
}

/// Writes the four lists of `client` as the lists of the client `id`.
async fn insert_client_lists(
    transaction: &mut PgConnection,
    id: Uuid,
    client: &StoredClient,
) -> Result<(), StoreError> {
    for (kind, uris) in [
        (REDIRECT, &client.redirect_uris),
        (POST_LOGOUT, &client.post_logout_redirect_uris),
    ] {
        sqlx::query_file!("sql/oauth_provider/client_uris_create.sql", id, kind, uris)
            .execute(&mut *transaction)
            .await
            .map_err(|e| store_error(&e))?;
    }
    sqlx::query_file!(
        "sql/oauth_provider/client_scopes_create.sql",
        id,
        &client.scopes
    )
    .execute(&mut *transaction)
    .await
    .map_err(|e| store_error(&e))?;
    sqlx::query_file!(
        "sql/oauth_provider/client_resources_create.sql",
        id,
        &uuids(&client.resources)?
    )
    .execute(transaction)
    .await
    .map_err(|e| store_error(&e))?;
    Ok(())
}

async fn delete_client_lists(transaction: &mut PgConnection, id: Uuid) -> Result<(), StoreError> {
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
    transaction: &mut PgConnection,
    id: Uuid,
    scopes: &[String],
) -> Result<(), StoreError> {
    sqlx::query_file!("sql/oauth_provider/resource_scopes_create.sql", id, scopes)
        .execute(transaction)
        .await
        .map_err(|e| store_error(&e))?;
    Ok(())
}

impl OAuthProviderStore for PgStore {
    fn create_client<'a>(
        &'a self,
        client: &'a StoredClient,
        secret: Option<&'a TokenDigest>,
    ) -> BoxFuture<'a, Result<bool, StoreError>> {
        Box::pin(async move {
            // One batch: the client, the locks of its resources, then its lists (STO-3). An
            // early return drops the transaction.
            let mut transaction = self.pool.begin().await.map_err(|e| store_error(&e))?;
            sqlx::query_file!(
                "sql/oauth_provider/client_create.sql",
                uuid(client.id)?,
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
                time_value(client.created_at)?,
                time_value(client.updated_at)?,
            )
            .execute(&mut *transaction)
            .await
            .map_err(|e| store_error(&e))?;
            if !lock_resources(&mut transaction, &client.resources).await? {
                return Ok(false);
            }
            insert_client_lists(&mut transaction, uuid(client.id)?, client).await?;
            transaction.commit().await.map_err(|e| store_error(&e))?;
            Ok(true)
        })
    }

    fn find_client(
        &self,
        id: OAuthClientId,
    ) -> BoxFuture<'_, Result<Option<StoredClient>, StoreError>> {
        Box::pin(async move { find_client(&self.pool, uuid(id)?).await })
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
                after.map(uuid).transpose()?,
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
                uuid(id)?,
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
            // One batch: the lock, the locks of the resources, the comparison, the client, then
            // its lists (STO-3). An early return drops the transaction.
            let mut transaction = self.pool.begin().await.map_err(|e| store_error(&e))?;
            let id = uuid(seen.id)?;
            sqlx::query_file!("sql/oauth_provider/client_lock.sql", id)
                .fetch_optional(&mut *transaction)
                .await
                .map_err(|e| store_error(&e))?;
            // The comparison comes after the locks of the resources. Thus it sees each removal of
            // a resource that the feature read in the client (OAP-11).
            let known = lock_resources(&mut transaction, &new.resources).await?;
            if find_client(&mut *transaction, id).await?.as_ref() != Some(seen) {
                return Ok(Written::Stale);
            }
            if !known {
                return Ok(Written::UnknownResource);
            }
            sqlx::query_file!(
                "sql/oauth_provider/client_update.sql",
                id,
                new.name,
                new.auth_method.as_str(),
                new.grants.authorization_code,
                new.grants.refresh_token,
                new.grants.client_credentials,
                new.consent_policy.as_str(),
                new.token_format.map(TokenFormat::as_str),
                new.token_lifetime.map(i64::from),
                time_value(new.updated_at)?,
            )
            .execute(&mut *transaction)
            .await
            .map_err(|e| store_error(&e))?;
            delete_client_lists(&mut transaction, id).await?;
            insert_client_lists(&mut transaction, id, new).await?;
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
                uuid(seen.id)?,
                time_value(seen.updated_at)?,
                secret.as_bytes().as_slice(),
                time_value(at)?,
            )
            .execute(&self.pool)
            .await
            .map_err(|e| store_error(&e))?;
            Ok(result.rows_affected() == 1)
        })
    }

    fn delete_client(&self, id: OAuthClientId) -> BoxFuture<'_, Result<bool, StoreError>> {
        Box::pin(async move {
            let result = sqlx::query_file!("sql/oauth_provider/client_delete.sql", uuid(id)?)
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
            let mut transaction = self.pool.begin().await.map_err(|e| store_error(&e))?;
            let id = uuid(resource.id)?;
            let result = sqlx::query_file!(
                "sql/oauth_provider/resource_create.sql",
                id,
                resource.identifier,
                resource.name,
                resource.token_format.as_str(),
                resource.token_lifetime.map(i64::from),
                time_value(resource.created_at)?,
                time_value(resource.updated_at)?,
            )
            .execute(&mut *transaction)
            .await
            .map_err(|e| store_error(&e))?;
            if result.rows_affected() != 1 {
                return Ok(false);
            }
            insert_resource_scopes(&mut transaction, id, &resource.scopes).await?;
            transaction.commit().await.map_err(|e| store_error(&e))?;
            Ok(true)
        })
    }

    fn find_resource(
        &self,
        id: OAuthResourceId,
    ) -> BoxFuture<'_, Result<Option<StoredResource>, StoreError>> {
        Box::pin(async move { find_resource(&self.pool, uuid(id)?).await })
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
                after.map(uuid).transpose()?,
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
            // One batch: the lock, the comparison, the resource, then its scopes (STO-3).
            let mut transaction = self.pool.begin().await.map_err(|e| store_error(&e))?;
            let id = uuid(seen.id)?;
            sqlx::query_file!("sql/oauth_provider/resource_lock.sql", id)
                .fetch_optional(&mut *transaction)
                .await
                .map_err(|e| store_error(&e))?;
            if find_resource(&mut *transaction, id).await?.as_ref() != Some(seen) {
                return Ok(Written::Stale);
            }
            sqlx::query_file!(
                "sql/oauth_provider/resource_update.sql",
                id,
                new.name,
                new.token_format.as_str(),
                new.token_lifetime.map(i64::from),
                time_value(new.updated_at)?,
            )
            .execute(&mut *transaction)
            .await
            .map_err(|e| store_error(&e))?;
            sqlx::query_file!("sql/oauth_provider/resource_scopes_delete.sql", id)
                .execute(&mut *transaction)
                .await
                .map_err(|e| store_error(&e))?;
            insert_resource_scopes(&mut transaction, id, &new.scopes).await?;
            transaction.commit().await.map_err(|e| store_error(&e))?;
            Ok(Written::Done)
        })
    }

    fn delete_resource(&self, id: OAuthResourceId) -> BoxFuture<'_, Result<bool, StoreError>> {
        Box::pin(async move {
            let result = sqlx::query_file!("sql/oauth_provider/resource_delete.sql", uuid(id)?)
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
