//! `OAuthProviderStore` in memory (OAP-11).

use std::collections::BTreeMap;

use pqauth_core::challenge::Challenge;
use pqauth_core::ports::BoxFuture;
use pqauth_core::store::{StoreError, TokenDigest};
use pqauth_oauth_provider::store::{
    Approval, Approved, AuthorizationCode, AuthorizationRequest, Exchange, ListedConsent,
    LiveAccessToken, LogoutConfirmed, LogoutRequest, NewAccessToken, OAuthProviderStore, Refresh,
    StoredClient, StoredConsent, StoredGrant, StoredRefreshToken, StoredResource, UserProfile,
    Written,
};
use pqauth_types::{
    ChallengeId, OAuthClientId, OAuthConsentId, OAuthGrantId, OAuthResourceId, SessionId,
    Timestamp, UserId,
};

use super::oauth_authorization::Rows;
use super::snapshot::Builder;
use super::{MemoryStore, ready};
use super::{oauth_logout, oauth_token};

/// A row of `pqauth_oauth_clients` with its lists.
#[derive(Debug)]
struct ClientRow {
    client: StoredClient,
    secret: Option<[u8; 32]>,
}

/// The tables of the OAuth provider.
#[derive(Debug, Default)]
pub(super) struct Tables {
    clients: BTreeMap<OAuthClientId, ClientRow>,
    resources: BTreeMap<OAuthResourceId, StoredResource>,
    /// The requests, the codes and the consents (OAP-7).
    pub(super) authorizations: Rows,
    /// The grants and their tokens (OAP-12).
    pub(super) tokens: oauth_token::Rows,
    /// The logout requests (OAP-14).
    pub(super) logouts: oauth_logout::Rows,
}

impl Tables {
    /// Adds the tables of the provider to a snapshot (API-6).
    #[deny(unused_variables)]
    pub(super) fn snapshot(&self, out: &mut Builder) {
        let Self {
            clients,
            resources,
            authorizations,
            tokens,
            logouts,
        } = self;
        out.table("oauth_clients", clients);
        out.table("oauth_resources", resources);
        authorizations.snapshot(out);
        tokens.snapshot(out);
        logouts.snapshot(out);
    }

    pub(super) fn has_client(&self, id: OAuthClientId) -> bool {
        self.clients.contains_key(&id)
    }

    pub(super) fn has_resource(&self, id: OAuthResourceId) -> bool {
        self.resources.contains_key(&id)
    }

    /// Gives `true` if the two rows have the same time of the last change.
    pub(super) fn is_same(&self, client: &StoredClient, resource: Option<&StoredResource>) -> bool {
        let row = self.clients.get(&client.id);
        row.is_some_and(|row| row.client.updated_at == client.updated_at)
            && resource.is_none_or(|resource| {
                let row = self.resources.get(&resource.id);
                row.is_some_and(|row| row.updated_at == resource.updated_at)
            })
    }

    /// Gives a consent with its names.
    pub(super) fn listed(&self, consent: &StoredConsent) -> Option<ListedConsent> {
        let resource = match consent.resource_id {
            None => None,
            Some(id) => {
                let row = self.resources.get(&id)?;
                Some((row.identifier.clone(), row.name.clone()))
            }
        };
        Some(ListedConsent {
            consent: consent.clone(),
            client_name: self.clients.get(&consent.client_id)?.client.name.clone(),
            resource,
        })
    }

    fn has_resources(&self, client: &StoredClient) -> bool {
        let mut resources = client.resources.iter();
        resources.all(|id| self.resources.contains_key(id))
    }
}

/// Gives the rows after `after`.
fn page<K: Ord, R, T>(
    rows: &BTreeMap<K, R>,
    after: Option<&K>,
    limit: u32,
    value: impl Fn(&R) -> T,
) -> Vec<T> {
    rows.iter()
        .filter(|(id, _)| after.is_none_or(|after| *id > after))
        .take(usize::try_from(limit).unwrap_or(usize::MAX))
        .map(|(_, row)| value(row))
        .collect()
}

impl OAuthProviderStore for MemoryStore {
    fn create_client<'a>(
        &'a self,
        client: &'a StoredClient,
        secret: Option<&'a TokenDigest>,
    ) -> BoxFuture<'a, Result<bool, StoreError>> {
        let tables = &mut self.lock().oauth_provider;
        let secret = secret.map(|digest| *digest.as_bytes());
        let same_secret = |row: &ClientRow| secret.is_some() && row.secret == secret;
        if tables.clients.contains_key(&client.id)
            || tables.clients.values().any(same_secret)
            || client.auth_method.is_confidential() != secret.is_some()
        {
            return ready(Err(StoreError::Constraint));
        }
        if !tables.has_resources(client) {
            return ready(Ok(false));
        }
        let row = ClientRow {
            client: client.clone(),
            secret,
        };
        tables.clients.insert(client.id, row);
        ready(Ok(true))
    }

    fn find_client(
        &self,
        id: OAuthClientId,
    ) -> BoxFuture<'_, Result<Option<StoredClient>, StoreError>> {
        let state = self.lock();
        let row = state.oauth_provider.clients.get(&id);
        ready(Ok(row.map(|row| row.client.clone())))
    }

    fn list_clients(
        &self,
        after: Option<OAuthClientId>,
        limit: u32,
    ) -> BoxFuture<'_, Result<Vec<StoredClient>, StoreError>> {
        let clients = &self.lock().oauth_provider.clients;
        ready(Ok(page(clients, after.as_ref(), limit, |row| {
            row.client.clone()
        })))
    }

    fn has_client_secret<'a>(
        &'a self,
        id: OAuthClientId,
        secret: &'a TokenDigest,
    ) -> BoxFuture<'a, Result<bool, StoreError>> {
        let state = self.lock();
        let row = state.oauth_provider.clients.get(&id);
        ready(Ok(
            row.is_some_and(|row| row.secret == Some(*secret.as_bytes()))
        ))
    }

    fn update_client<'a>(
        &'a self,
        seen: &'a StoredClient,
        new: &'a StoredClient,
    ) -> BoxFuture<'a, Result<Written, StoreError>> {
        let tables = &mut self.lock().oauth_provider;
        let has_resources = tables.has_resources(new);
        let row = tables.clients.get_mut(&seen.id);
        let Some(row) = row.filter(|row| row.client == *seen) else {
            return ready(Ok(Written::Stale));
        };
        if !has_resources {
            return ready(Ok(Written::UnknownResource));
        }
        row.client = StoredClient {
            id: seen.id,
            subject_type: seen.subject_type,
            created_at: seen.created_at,
            ..new.clone()
        };
        ready(Ok(Written::Done))
    }

    fn rotate_client_secret<'a>(
        &'a self,
        seen: &'a StoredClient,
        secret: &'a TokenDigest,
        at: Timestamp,
    ) -> BoxFuture<'a, Result<bool, StoreError>> {
        let tables = &mut self.lock().oauth_provider;
        let digest = Some(*secret.as_bytes());
        let mut rows = tables.clients.iter();
        let same_secret = rows.any(|(id, row)| *id != seen.id && row.secret == digest);
        let row = tables.clients.get_mut(&seen.id);
        let row =
            row.filter(|row| row.secret.is_some() && row.client.updated_at == seen.updated_at);
        let Some(row) = row else {
            return ready(Ok(false));
        };
        // The digest of a secret is unique (CRY-5).
        if same_secret {
            return ready(Err(StoreError::Constraint));
        }
        row.secret = digest;
        row.client.updated_at = at;
        ready(Ok(true))
    }

    fn delete_client(&self, id: OAuthClientId) -> BoxFuture<'_, Result<bool, StoreError>> {
        let tables = &mut self.lock().oauth_provider;
        tables.authorizations.delete_client(id);
        tables.tokens.delete_client(id);
        tables.logouts.delete_client(id);
        ready(Ok(tables.clients.remove(&id).is_some()))
    }

    fn create_resource<'a>(
        &'a self,
        resource: &'a StoredResource,
    ) -> BoxFuture<'a, Result<bool, StoreError>> {
        let resources = &mut self.lock().oauth_provider.resources;
        if resources.contains_key(&resource.id) {
            return ready(Err(StoreError::Constraint));
        }
        let mut rows = resources.values();
        if rows.any(|row| row.identifier == resource.identifier) {
            return ready(Ok(false));
        }
        resources.insert(resource.id, resource.clone());
        ready(Ok(true))
    }

    fn find_resource(
        &self,
        id: OAuthResourceId,
    ) -> BoxFuture<'_, Result<Option<StoredResource>, StoreError>> {
        ready(Ok(self.lock().oauth_provider.resources.get(&id).cloned()))
    }

    fn list_resources(
        &self,
        after: Option<OAuthResourceId>,
        limit: u32,
    ) -> BoxFuture<'_, Result<Vec<StoredResource>, StoreError>> {
        let resources = &self.lock().oauth_provider.resources;
        ready(Ok(page(resources, after.as_ref(), limit, Clone::clone)))
    }

    fn update_resource<'a>(
        &'a self,
        seen: &'a StoredResource,
        new: &'a StoredResource,
    ) -> BoxFuture<'a, Result<Written, StoreError>> {
        let resources = &mut self.lock().oauth_provider.resources;
        let row = resources.get_mut(&seen.id);
        let Some(row) = row.filter(|row| *row == seen) else {
            return ready(Ok(Written::Stale));
        };
        *row = StoredResource {
            id: seen.id,
            identifier: seen.identifier.clone(),
            created_at: seen.created_at,
            ..new.clone()
        };
        ready(Ok(Written::Done))
    }

    fn delete_resource(&self, id: OAuthResourceId) -> BoxFuture<'_, Result<bool, StoreError>> {
        let tables = &mut self.lock().oauth_provider;
        // The cascade deletes the link to each client (STO-14).
        for row in tables.clients.values_mut() {
            row.client.resources.retain(|resource| *resource != id);
        }
        tables.authorizations.delete_resource(id);
        tables.tokens.delete_resource(id);
        ready(Ok(tables.resources.remove(&id).is_some()))
    }

    fn find_resource_by_identifier<'a>(
        &'a self,
        identifier: &'a str,
    ) -> BoxFuture<'a, Result<Option<StoredResource>, StoreError>> {
        let state = self.lock();
        let mut rows = state.oauth_provider.resources.values();
        let found = rows.find(|row| row.identifier == identifier);
        ready(Ok(found.cloned()))
    }

    fn create_authorization_request<'a>(
        &'a self,
        challenge: &'a Challenge,
        request: &'a AuthorizationRequest,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        ready(self.lock().create_request(challenge, request))
    }

    fn find_authorization_request(
        &self,
        id: ChallengeId,
    ) -> BoxFuture<'_, Result<Option<(Challenge, AuthorizationRequest)>, StoreError>> {
        ready(Ok(self.lock().request(id)))
    }

    fn find_consent(
        &self,
        user: UserId,
        client: OAuthClientId,
        resource: Option<OAuthResourceId>,
    ) -> BoxFuture<'_, Result<Option<StoredConsent>, StoreError>> {
        ready(Ok(self.lock().consent(user, client, resource)))
    }

    fn approve_request<'a>(
        &'a self,
        approval: Approval<'a>,
    ) -> BoxFuture<'a, Result<Approved, StoreError>> {
        ready(self.lock().approve(approval))
    }

    fn find_authorization_code<'a>(
        &'a self,
        digest: &'a TokenDigest,
    ) -> BoxFuture<'a, Result<Option<(Challenge, AuthorizationCode)>, StoreError>> {
        ready(Ok(self.lock().code(digest)))
    }

    fn list_consents(
        &self,
        user: UserId,
        after: Option<OAuthConsentId>,
        limit: u32,
    ) -> BoxFuture<'_, Result<Vec<ListedConsent>, StoreError>> {
        ready(Ok(self.lock().consents(user, after, limit)))
    }

    fn delete_consent(
        &self,
        user: UserId,
        id: OAuthConsentId,
    ) -> BoxFuture<'_, Result<Option<StoredConsent>, StoreError>> {
        ready(Ok(self.lock().remove_consent(user, id)))
    }

    fn exchange_code<'a>(
        &'a self,
        exchange: Exchange<'a>,
    ) -> BoxFuture<'a, Result<bool, StoreError>> {
        ready(self.lock().exchange_code(exchange))
    }

    fn find_refresh_token<'a>(
        &'a self,
        digest: &'a TokenDigest,
    ) -> BoxFuture<'a, Result<Option<(StoredRefreshToken, StoredGrant)>, StoreError>> {
        ready(Ok(self.lock().find_refresh_token(digest)))
    }

    fn refresh_grant<'a>(
        &'a self,
        refresh: Refresh<'a>,
    ) -> BoxFuture<'a, Result<bool, StoreError>> {
        ready(self.lock().refresh_grant(refresh))
    }

    fn create_client_token<'a>(
        &'a self,
        client: &'a StoredClient,
        resource: &'a StoredResource,
        token: Option<&'a NewAccessToken>,
    ) -> BoxFuture<'a, Result<bool, StoreError>> {
        ready(self.lock().create_client_token(client, resource, token))
    }

    fn find_access_token<'a>(
        &'a self,
        digest: &'a TokenDigest,
        now: Timestamp,
    ) -> BoxFuture<'a, Result<Option<LiveAccessToken>, StoreError>> {
        ready(Ok(self.lock().find_access_token(digest, now)))
    }

    fn find_user_profile(
        &self,
        user: UserId,
    ) -> BoxFuture<'_, Result<Option<UserProfile>, StoreError>> {
        ready(Ok(self.lock().find_user_profile(user)))
    }

    fn delete_access_token<'a>(
        &'a self,
        digest: &'a TokenDigest,
        client: OAuthClientId,
    ) -> BoxFuture<'a, Result<bool, StoreError>> {
        ready(Ok(self.lock().delete_access_token(digest, client)))
    }

    fn revoke_grant(
        &self,
        id: OAuthGrantId,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<bool, StoreError>> {
        ready(Ok(self.lock().revoke_grant(id, now)))
    }

    fn revoke_code_grant(
        &self,
        code: ChallengeId,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<bool, StoreError>> {
        ready(Ok(self.lock().revoke_code_grant(code, now)))
    }

    fn revoke_user_grants(
        &self,
        user: UserId,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<u64, StoreError>> {
        ready(Ok(self.lock().revoke_user_grants(user, now)))
    }

    fn delete_expired_access_tokens(
        &self,
        before: Timestamp,
        limit: u32,
    ) -> BoxFuture<'_, Result<u64, StoreError>> {
        ready(Ok(self.lock().delete_expired_access_tokens(before, limit)))
    }

    fn delete_expired_refresh_tokens(
        &self,
        before: Timestamp,
        limit: u32,
    ) -> BoxFuture<'_, Result<u64, StoreError>> {
        ready(Ok(self.lock().delete_expired_refresh_tokens(before, limit)))
    }

    fn delete_ended_grants(
        &self,
        before: Timestamp,
        limit: u32,
    ) -> BoxFuture<'_, Result<u64, StoreError>> {
        ready(Ok(self.lock().delete_ended_grants(before, limit)))
    }

    fn count_successor_key_version(
        &self,
        version: u32,
        used_after: Timestamp,
    ) -> BoxFuture<'_, Result<u64, StoreError>> {
        ready(Ok(self
            .lock()
            .count_successor_key_version(version, used_after)))
    }

    fn create_logout_request<'a>(
        &'a self,
        challenge: &'a Challenge,
        request: &'a LogoutRequest,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        ready(self.lock().create_logout(challenge, request))
    }

    fn find_logout_request(
        &self,
        id: ChallengeId,
    ) -> BoxFuture<'_, Result<Option<(Challenge, LogoutRequest)>, StoreError>> {
        ready(Ok(self.lock().logout(id)))
    }

    fn confirm_logout_request(
        &self,
        id: ChallengeId,
        session: Option<(UserId, SessionId)>,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<LogoutConfirmed, StoreError>> {
        ready(Ok(self.lock().confirm_logout(id, session, now)))
    }
}
