//! `OAuthProviderStore` in memory (OAP-11).

use std::collections::BTreeMap;

use pqauth_core::ports::BoxFuture;
use pqauth_core::store::{StoreError, TokenDigest};
use pqauth_oauth_provider::store::{OAuthProviderStore, StoredClient, StoredResource, Written};
use pqauth_types::{OAuthClientId, OAuthResourceId, Timestamp};

use super::{MemoryStore, ready};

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
}

impl Tables {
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
        let removed = self.lock().oauth_provider.clients.remove(&id);
        ready(Ok(removed.is_some()))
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
        ready(Ok(tables.resources.remove(&id).is_some()))
    }
}
