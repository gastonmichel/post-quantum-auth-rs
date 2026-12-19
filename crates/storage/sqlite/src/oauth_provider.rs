//! The lists of `OAuthProviderStore` for SQLite and D1 (OAP-11, STO-3, STO-15, STO-18).
//!
//! This module has the clients and the resources. The modules `oauth_authorization`, `oauth_token`
//! and `oauth_logout` have the other functions. The macro
//! [`oauth_provider_store!`](crate::oauth_provider_store) makes the implementation of the trait for
//! a store that runs lists.

use pqauth_core::store::{StoreError, TokenDigest};
#[doc(hidden)]
pub use pqauth_oauth_provider::store as types;
use pqauth_oauth_provider::store::{Grants, StoredClient, StoredResource, TokenFormat, Written};
use pqauth_types::{OAuthClientId, OAuthResourceId, Timestamp};

use crate::convert::{count, flag, id, text, timestamp};
use crate::list::{List, ListStore, Query, changes_one, row, statement};

/// The value of `kind` for a redirect URI.
const REDIRECT: &str = "redirect";
/// The value of `kind` for a post-logout URI.
const POST_LOGOUT: &str = "post_logout";

row! {
    /// The columns of the statements that give a client. Each row has one entry of one list.
    ClientRow {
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
}
row! {
    /// The columns of the statements that give a resource. Each row has one scope.
    ResourceRow {
        id: String,
        identifier: String,
        name: String,
        token_format: String,
        token_lifetime: Option<i64>,
        created_at: i64,
        updated_at: i64,
        scope: Option<String>,
    }
}
row! { FoundRow { found: i64 } }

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

async fn read_clients(
    store: &impl ListStore,
    query: Query<ClientRow>,
) -> Result<Vec<StoredClient>, StoreError> {
    let mut list = List::default();
    let rows = list.read(query);
    list.run(store, |mut results| clients(results.all(&rows)?))
        .await
}

async fn read_resources(
    store: &impl ListStore,
    query: Query<ResourceRow>,
) -> Result<Vec<StoredResource>, StoreError> {
    let mut list = List::default();
    let rows = list.read(query);
    list.run(store, |mut results| resources(results.all(&rows)?))
        .await
}

/// The URIs of `client` with the kind of each one.
fn uris(client: &StoredClient) -> impl Iterator<Item = (&'static str, &str)> {
    let redirect = client.redirect_uris.iter().map(|uri| (REDIRECT, uri));
    let logout = client.post_logout_redirect_uris.iter();
    let all = redirect.chain(logout.map(|uri| (POST_LOGOUT, uri)));
    all.map(|(kind, uri)| (kind, uri.as_str()))
}

/// Writes the lists of `client` as the lists of the client `id`, one statement for each row. The
/// function gives `unknown` if a resource does not exist.
fn write_client_lists<T: Clone>(
    list: &mut List<T>,
    id: OAuthClientId,
    client: &StoredClient,
    unknown: &T,
) {
    let id = text(id);
    for (kind, uri) in uris(client) {
        list.write(statement!(
            "sql/oauth_provider/client_uri_create.sql",
            id.as_str(),
            kind,
            uri
        ));
    }
    for scope in &client.scopes {
        list.write(statement!(
            "sql/oauth_provider/client_scope_create.sql",
            id.as_str(),
            scope.as_str()
        ));
    }
    for resource in &client.resources {
        list.write_one(
            statement!(
                "sql/oauth_provider/client_resource_create.sql",
                id.as_str(),
                text(*resource)
            ),
            Ok(unknown.clone()),
        );
    }
}

/// Deletes each entry of the lists of `seen`. The function gives [`Written::Stale`] if an entry is
/// not there, or if a different entry stays. Thus the lists are the lists of `seen`.
fn delete_client_lists(list: &mut List<Written>, seen: &StoredClient) {
    let id = text(seen.id);
    for (kind, uri) in uris(seen) {
        list.write_one(
            statement!(
                "sql/oauth_provider/client_uri_delete.sql",
                id.as_str(),
                kind,
                uri
            ),
            Ok(Written::Stale),
        );
    }
    for scope in &seen.scopes {
        list.write_one(
            statement!(
                "sql/oauth_provider/client_scope_delete.sql",
                id.as_str(),
                scope.as_str()
            ),
            Ok(Written::Stale),
        );
    }
    for resource in &seen.resources {
        list.write_one(
            statement!(
                "sql/oauth_provider/client_resource_delete.sql",
                id.as_str(),
                text(*resource)
            ),
            Ok(Written::Stale),
        );
    }
    list.must_exist(
        statement!(
            "sql/oauth_provider/client_lists_empty.sql" => exists,
            id.as_str(),
            id.as_str(),
            id.as_str()
        ),
        Ok(Written::Stale),
    );
}

/// Writes `scopes` as the scopes of the resource `id`, one statement for each row.
fn write_resource_scopes<T>(list: &mut List<T>, id: OAuthResourceId, scopes: &[String]) {
    for scope in scopes {
        list.write(statement!(
            "sql/oauth_provider/resource_scope_create.sql",
            text(id),
            scope.as_str()
        ));
    }
}

pub async fn create_client(
    store: &impl ListStore,
    client: &StoredClient,
    secret: Option<&TokenDigest>,
) -> Result<bool, StoreError> {
    // The client, then its lists (STO-3).
    let mut list = List::default();
    list.write(statement!(
        "sql/oauth_provider/client_create.sql",
        text(client.id),
        client.name.as_str(),
        client.auth_method.as_str(),
        secret.map(|digest| digest.as_bytes().as_slice()),
        i64::from(client.grants.authorization_code),
        i64::from(client.grants.refresh_token),
        i64::from(client.grants.client_credentials),
        client.consent_policy.as_str(),
        client.subject_type.as_str(),
        client.token_format.map(TokenFormat::as_str),
        client.token_lifetime.map(i64::from),
        client.created_at.unix_micros(),
        client.updated_at.unix_micros(),
    ));
    write_client_lists(&mut list, client.id, client, &false);
    list.run(store, |_| Ok(true)).await
}

pub async fn find_client(
    store: &impl ListStore,
    id: OAuthClientId,
) -> Result<Option<StoredClient>, StoreError> {
    let find = statement!("sql/oauth_provider/client_find.sql" => ClientRow, text(id));
    Ok(read_clients(store, find).await?.pop())
}

pub async fn list_clients(
    store: &impl ListStore,
    after: Option<OAuthClientId>,
    limit: u32,
) -> Result<Vec<StoredClient>, StoreError> {
    let find = statement!(
        "sql/oauth_provider/clients_list.sql" => ClientRow,
        after.map_or_else(String::new, text),
        i64::from(limit),
    );
    read_clients(store, find).await
}

pub async fn has_client_secret(
    store: &impl ListStore,
    id: OAuthClientId,
    secret: &TokenDigest,
) -> Result<bool, StoreError> {
    let mut list = List::default();
    let rows = list.read(statement!(
        "sql/oauth_provider/client_secret_exists.sql" => FoundRow,
        text(id),
        secret.as_bytes().as_slice(),
    ));
    list.run(store, |mut results| {
        let row = results.first(&rows)?.ok_or(StoreError::InvalidRow)?;
        flag(row.found)
    })
    .await
}

pub async fn update_client(
    store: &impl ListStore,
    seen: &StoredClient,
    new: &StoredClient,
) -> Result<Written, StoreError> {
    // The store gives each list in its sequence. Thus no client has the lists of such a `seen`.
    let is_sorted = seen.redirect_uris.is_sorted()
        && seen.post_logout_redirect_uris.is_sorted()
        && seen.scopes.is_sorted()
        && seen.resources.is_sorted();
    if !is_sorted {
        return Ok(Written::Stale);
    }
    // The comparison of the lists, the client with the comparison of its values, then the new lists
    // (STO-3, ARC-6).
    let mut list = List::default();
    delete_client_lists(&mut list, seen);
    list.write_one(
        statement!(
            "sql/oauth_provider/client_update.sql",
            new.name.as_str(),
            new.auth_method.as_str(),
            i64::from(new.grants.authorization_code),
            i64::from(new.grants.refresh_token),
            i64::from(new.grants.client_credentials),
            new.consent_policy.as_str(),
            new.token_format.map(TokenFormat::as_str),
            new.token_lifetime.map(i64::from),
            new.updated_at.unix_micros(),
            text(seen.id),
            seen.name.as_str(),
            seen.auth_method.as_str(),
            i64::from(seen.grants.authorization_code),
            i64::from(seen.grants.refresh_token),
            i64::from(seen.grants.client_credentials),
            seen.consent_policy.as_str(),
            seen.subject_type.as_str(),
            seen.token_format.map(TokenFormat::as_str),
            seen.token_lifetime.map(i64::from),
            seen.created_at.unix_micros(),
            seen.updated_at.unix_micros(),
        ),
        Ok(Written::Stale),
    );
    write_client_lists(&mut list, seen.id, new, &Written::UnknownResource);
    list.run(store, |_| Ok(Written::Done)).await
}

pub async fn rotate_client_secret(
    store: &impl ListStore,
    seen: &StoredClient,
    secret: &TokenDigest,
    at: Timestamp,
) -> Result<bool, StoreError> {
    let rotate = statement!(
        "sql/oauth_provider/client_secret_rotate.sql",
        secret.as_bytes().as_slice(),
        at.unix_micros(),
        text(seen.id),
        seen.updated_at.unix_micros(),
    );
    changes_one(store, rotate).await
}

pub async fn delete_client(store: &impl ListStore, id: OAuthClientId) -> Result<bool, StoreError> {
    let delete = statement!("sql/oauth_provider/client_delete.sql", text(id));
    changes_one(store, delete).await
}

pub async fn create_resource(
    store: &impl ListStore,
    resource: &StoredResource,
) -> Result<bool, StoreError> {
    // The resource, then its scopes (STO-3). The guard is false if a resource has the identifier.
    let mut list = List::default();
    list.write_one(
        statement!(
            "sql/oauth_provider/resource_create.sql",
            text(resource.id),
            resource.identifier.as_str(),
            resource.name.as_str(),
            resource.token_format.as_str(),
            resource.token_lifetime.map(i64::from),
            resource.created_at.unix_micros(),
            resource.updated_at.unix_micros(),
        ),
        Ok(false),
    );
    write_resource_scopes(&mut list, resource.id, &resource.scopes);
    list.run(store, |_| Ok(true)).await
}

pub async fn find_resource(
    store: &impl ListStore,
    id: OAuthResourceId,
) -> Result<Option<StoredResource>, StoreError> {
    let find = statement!("sql/oauth_provider/resource_find.sql" => ResourceRow, text(id));
    Ok(read_resources(store, find).await?.pop())
}

pub async fn list_resources(
    store: &impl ListStore,
    after: Option<OAuthResourceId>,
    limit: u32,
) -> Result<Vec<StoredResource>, StoreError> {
    let find = statement!(
        "sql/oauth_provider/resources_list.sql" => ResourceRow,
        after.map_or_else(String::new, text),
        i64::from(limit),
    );
    read_resources(store, find).await
}

pub async fn update_resource(
    store: &impl ListStore,
    seen: &StoredResource,
    new: &StoredResource,
) -> Result<Written, StoreError> {
    // The store gives the scopes in their sequence. Thus no resource has the scopes of such a
    // `seen`.
    if !seen.scopes.is_sorted() {
        return Ok(Written::Stale);
    }
    // The comparison of the scopes, the resource with the comparison of its values, then the new
    // scopes (STO-3, ARC-6).
    let id = text(seen.id);
    let mut list = List::default();
    for scope in &seen.scopes {
        list.write_one(
            statement!(
                "sql/oauth_provider/resource_scope_delete.sql",
                id.as_str(),
                scope.as_str()
            ),
            Ok(Written::Stale),
        );
    }
    list.must_exist(
        statement!("sql/oauth_provider/resource_scopes_empty.sql" => exists, id.as_str()),
        Ok(Written::Stale),
    );
    list.write_one(
        statement!(
            "sql/oauth_provider/resource_update.sql",
            new.name.as_str(),
            new.token_format.as_str(),
            new.token_lifetime.map(i64::from),
            new.updated_at.unix_micros(),
            id.as_str(),
            seen.identifier.as_str(),
            seen.name.as_str(),
            seen.token_format.as_str(),
            seen.token_lifetime.map(i64::from),
            seen.created_at.unix_micros(),
            seen.updated_at.unix_micros(),
        ),
        Ok(Written::Stale),
    );
    write_resource_scopes(&mut list, seen.id, &new.scopes);
    list.run(store, |_| Ok(Written::Done)).await
}

pub async fn delete_resource(
    store: &impl ListStore,
    id: OAuthResourceId,
) -> Result<bool, StoreError> {
    let delete = statement!("sql/oauth_provider/resource_delete.sql", text(id));
    changes_one(store, delete).await
}

pub async fn find_resource_by_identifier(
    store: &impl ListStore,
    identifier: &str,
) -> Result<Option<StoredResource>, StoreError> {
    let find = statement!(
        "sql/oauth_provider/resource_find_by_identifier.sql" => ResourceRow,
        identifier
    );
    Ok(read_resources(store, find).await?.pop())
}

/// Implements `OAuthProviderStore` for a store that implements
/// [`ListStore`](crate::list::ListStore) (STO-2, STO-18).
#[doc(hidden)]
#[macro_export]
macro_rules! oauth_provider_store {
    ($store:ty) => {
        const _: () = {
            use $crate::oauth_provider::reexport::{
                BoxFuture, Challenge, ChallengeId, OAuthClientId, OAuthConsentId, OAuthGrantId,
                OAuthResourceId, SessionId, StoreError, Timestamp, TokenDigest, UserId,
            };
            use $crate::oauth_provider::types::{
                Approval, Approved, AuthorizationCode, AuthorizationRequest, Exchange,
                ListedConsent, LiveAccessToken, LogoutConfirmed, LogoutRequest, NewAccessToken,
                OAuthProviderStore, Refresh, StoredClient, StoredConsent, StoredGrant,
                StoredRefreshToken, StoredResource, UserProfile, Written,
            };
            use $crate::{
                oauth_authorization as authorizations, oauth_logout as logouts,
                oauth_provider as lists, oauth_token as tokens,
            };

            impl OAuthProviderStore for $store {
                fn create_client<'a>(
                    &'a self,
                    client: &'a StoredClient,
                    secret: Option<&'a TokenDigest>,
                ) -> BoxFuture<'a, Result<bool, StoreError>> {
                    Box::pin(lists::create_client(self, client, secret))
                }

                fn find_client(
                    &self,
                    id: OAuthClientId,
                ) -> BoxFuture<'_, Result<Option<StoredClient>, StoreError>> {
                    Box::pin(lists::find_client(self, id))
                }

                fn list_clients(
                    &self,
                    after: Option<OAuthClientId>,
                    limit: u32,
                ) -> BoxFuture<'_, Result<Vec<StoredClient>, StoreError>> {
                    Box::pin(lists::list_clients(self, after, limit))
                }

                fn has_client_secret<'a>(
                    &'a self,
                    id: OAuthClientId,
                    secret: &'a TokenDigest,
                ) -> BoxFuture<'a, Result<bool, StoreError>> {
                    Box::pin(lists::has_client_secret(self, id, secret))
                }

                fn update_client<'a>(
                    &'a self,
                    seen: &'a StoredClient,
                    new: &'a StoredClient,
                ) -> BoxFuture<'a, Result<Written, StoreError>> {
                    Box::pin(lists::update_client(self, seen, new))
                }

                fn rotate_client_secret<'a>(
                    &'a self,
                    seen: &'a StoredClient,
                    secret: &'a TokenDigest,
                    at: Timestamp,
                ) -> BoxFuture<'a, Result<bool, StoreError>> {
                    Box::pin(lists::rotate_client_secret(self, seen, secret, at))
                }

                fn delete_client(
                    &self,
                    id: OAuthClientId,
                ) -> BoxFuture<'_, Result<bool, StoreError>> {
                    Box::pin(lists::delete_client(self, id))
                }

                fn create_resource<'a>(
                    &'a self,
                    resource: &'a StoredResource,
                ) -> BoxFuture<'a, Result<bool, StoreError>> {
                    Box::pin(lists::create_resource(self, resource))
                }

                fn find_resource(
                    &self,
                    id: OAuthResourceId,
                ) -> BoxFuture<'_, Result<Option<StoredResource>, StoreError>> {
                    Box::pin(lists::find_resource(self, id))
                }

                fn list_resources(
                    &self,
                    after: Option<OAuthResourceId>,
                    limit: u32,
                ) -> BoxFuture<'_, Result<Vec<StoredResource>, StoreError>> {
                    Box::pin(lists::list_resources(self, after, limit))
                }

                fn update_resource<'a>(
                    &'a self,
                    seen: &'a StoredResource,
                    new: &'a StoredResource,
                ) -> BoxFuture<'a, Result<Written, StoreError>> {
                    Box::pin(lists::update_resource(self, seen, new))
                }

                fn delete_resource(
                    &self,
                    id: OAuthResourceId,
                ) -> BoxFuture<'_, Result<bool, StoreError>> {
                    Box::pin(lists::delete_resource(self, id))
                }

                fn find_resource_by_identifier<'a>(
                    &'a self,
                    identifier: &'a str,
                ) -> BoxFuture<'a, Result<Option<StoredResource>, StoreError>> {
                    Box::pin(lists::find_resource_by_identifier(self, identifier))
                }

                fn create_authorization_request<'a>(
                    &'a self,
                    challenge: &'a Challenge,
                    request: &'a AuthorizationRequest,
                ) -> BoxFuture<'a, Result<(), StoreError>> {
                    Box::pin(authorizations::create_request(self, challenge, request))
                }

                fn find_authorization_request(
                    &self,
                    id: ChallengeId,
                ) -> BoxFuture<'_, Result<Option<(Challenge, AuthorizationRequest)>, StoreError>>
                {
                    Box::pin(authorizations::find_request(self, id))
                }

                fn find_consent(
                    &self,
                    user: UserId,
                    client: OAuthClientId,
                    resource: Option<OAuthResourceId>,
                ) -> BoxFuture<'_, Result<Option<StoredConsent>, StoreError>> {
                    Box::pin(authorizations::find_consent(self, user, client, resource))
                }

                fn approve_request<'a>(
                    &'a self,
                    approval: Approval<'a>,
                ) -> BoxFuture<'a, Result<Approved, StoreError>> {
                    Box::pin(authorizations::approve(self, approval))
                }

                fn find_authorization_code<'a>(
                    &'a self,
                    digest: &'a TokenDigest,
                ) -> BoxFuture<'a, Result<Option<(Challenge, AuthorizationCode)>, StoreError>>
                {
                    Box::pin(authorizations::find_code(self, digest))
                }

                fn list_consents(
                    &self,
                    user: UserId,
                    after: Option<OAuthConsentId>,
                    limit: u32,
                ) -> BoxFuture<'_, Result<Vec<ListedConsent>, StoreError>> {
                    Box::pin(authorizations::list_consents(self, user, after, limit))
                }

                fn delete_consent(
                    &self,
                    user: UserId,
                    id: OAuthConsentId,
                ) -> BoxFuture<'_, Result<Option<StoredConsent>, StoreError>> {
                    Box::pin(authorizations::delete_consent(self, user, id))
                }

                fn exchange_code<'a>(
                    &'a self,
                    exchange: Exchange<'a>,
                ) -> BoxFuture<'a, Result<bool, StoreError>> {
                    Box::pin(tokens::exchange_code(self, exchange))
                }

                fn find_refresh_token<'a>(
                    &'a self,
                    digest: &'a TokenDigest,
                ) -> BoxFuture<'a, Result<Option<(StoredRefreshToken, StoredGrant)>, StoreError>>
                {
                    Box::pin(tokens::find_refresh_token(self, digest))
                }

                fn refresh_grant<'a>(
                    &'a self,
                    refresh: Refresh<'a>,
                ) -> BoxFuture<'a, Result<bool, StoreError>> {
                    Box::pin(tokens::refresh_grant(self, refresh))
                }

                fn create_client_token<'a>(
                    &'a self,
                    client: &'a StoredClient,
                    resource: &'a StoredResource,
                    token: Option<&'a NewAccessToken>,
                ) -> BoxFuture<'a, Result<bool, StoreError>> {
                    Box::pin(tokens::create_client_token(self, client, resource, token))
                }

                fn find_access_token<'a>(
                    &'a self,
                    digest: &'a TokenDigest,
                    now: Timestamp,
                ) -> BoxFuture<'a, Result<Option<LiveAccessToken>, StoreError>> {
                    Box::pin(tokens::find_access_token(self, digest, now))
                }

                fn find_user_profile(
                    &self,
                    user: UserId,
                ) -> BoxFuture<'_, Result<Option<UserProfile>, StoreError>> {
                    Box::pin(tokens::find_user_profile(self, user))
                }

                fn delete_access_token<'a>(
                    &'a self,
                    digest: &'a TokenDigest,
                    client: OAuthClientId,
                ) -> BoxFuture<'a, Result<bool, StoreError>> {
                    Box::pin(tokens::delete_access_token(self, digest, client))
                }

                fn revoke_grant(
                    &self,
                    id: OAuthGrantId,
                    now: Timestamp,
                ) -> BoxFuture<'_, Result<bool, StoreError>> {
                    Box::pin(tokens::revoke_grant(self, id, now))
                }

                fn revoke_code_grant(
                    &self,
                    code: ChallengeId,
                    now: Timestamp,
                ) -> BoxFuture<'_, Result<bool, StoreError>> {
                    Box::pin(tokens::revoke_code_grant(self, code, now))
                }

                fn revoke_user_grants(
                    &self,
                    user: UserId,
                    now: Timestamp,
                ) -> BoxFuture<'_, Result<u64, StoreError>> {
                    Box::pin(tokens::revoke_user_grants(self, user, now))
                }

                fn delete_expired_access_tokens(
                    &self,
                    before: Timestamp,
                    limit: u32,
                ) -> BoxFuture<'_, Result<u64, StoreError>> {
                    Box::pin(tokens::delete_expired_access_tokens(self, before, limit))
                }

                fn delete_expired_refresh_tokens(
                    &self,
                    before: Timestamp,
                    limit: u32,
                ) -> BoxFuture<'_, Result<u64, StoreError>> {
                    Box::pin(tokens::delete_expired_refresh_tokens(self, before, limit))
                }

                fn delete_ended_grants(
                    &self,
                    before: Timestamp,
                    limit: u32,
                ) -> BoxFuture<'_, Result<u64, StoreError>> {
                    Box::pin(tokens::delete_ended_grants(self, before, limit))
                }

                fn count_successor_key_version(
                    &self,
                    version: u32,
                    used_after: Timestamp,
                ) -> BoxFuture<'_, Result<u64, StoreError>> {
                    Box::pin(tokens::count_successor_key_version(
                        self, version, used_after,
                    ))
                }

                fn create_logout_request<'a>(
                    &'a self,
                    challenge: &'a Challenge,
                    request: &'a LogoutRequest,
                ) -> BoxFuture<'a, Result<(), StoreError>> {
                    Box::pin(logouts::create(self, challenge, request))
                }

                fn find_logout_request(
                    &self,
                    id: ChallengeId,
                ) -> BoxFuture<'_, Result<Option<(Challenge, LogoutRequest)>, StoreError>> {
                    Box::pin(logouts::find(self, id))
                }

                fn confirm_logout_request(
                    &self,
                    id: ChallengeId,
                    session: Option<(UserId, SessionId)>,
                    now: Timestamp,
                ) -> BoxFuture<'_, Result<LogoutConfirmed, StoreError>> {
                    Box::pin(logouts::confirm(self, id, session, now))
                }
            }
        };
    };
}

/// The types of the signatures, for the macro `oauth_provider_store!`.
#[doc(hidden)]
pub mod reexport {
    pub use pqauth_core::challenge::Challenge;
    pub use pqauth_core::ports::BoxFuture;
    pub use pqauth_core::store::{StoreError, TokenDigest};
    pub use pqauth_types::{
        ChallengeId, OAuthClientId, OAuthConsentId, OAuthGrantId, OAuthResourceId, SessionId,
        Timestamp, UserId,
    };
}

#[cfg(not(target_arch = "wasm32"))]
oauth_provider_store!(crate::SqliteStore);
