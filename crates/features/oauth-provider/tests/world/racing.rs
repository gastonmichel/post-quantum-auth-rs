//! The store in memory, with a change that a different request does between the read and the
//! write of a request, and with a count of the writes (OAP-11).

use std::sync::{Arc, Mutex};

use pqauth_core::ports::BoxFuture;
use pqauth_core::store::{StoreError, TokenDigest};
use pqauth_oauth_provider::store::{OAuthProviderStore, StoredClient, StoredResource, Written};
use pqauth_testkit::MemoryStore;
use pqauth_types::{OAuthClientId, OAuthResourceId, Timestamp};

type Change = Box<dyn FnMut(&MemoryStore) + Send>;
type Stored<'a, T> = BoxFuture<'a, Result<T, StoreError>>;

#[derive(Clone)]
pub struct Racing {
    pub store: MemoryStore,
    before_write: Arc<Mutex<Option<Change>>>,
    writes: Arc<Mutex<usize>>,
    failed: Arc<Mutex<bool>>,
}

impl Racing {
    pub fn new(store: MemoryStore) -> Self {
        Self {
            store,
            before_write: Arc::default(),
            writes: Arc::default(),
            failed: Arc::default(),
        }
    }

    /// Runs `change` before each write, after the read of the feature.
    pub fn before_write(&self, change: impl FnMut(&MemoryStore) + Send + 'static) {
        *self.before_write.lock().unwrap() = Some(Box::new(change));
    }

    /// Makes each write fail.
    pub fn fail_writes(&self) {
        *self.failed.lock().unwrap() = true;
    }

    /// Gives the count of the writes.
    pub fn writes(&self) -> usize {
        *self.writes.lock().unwrap()
    }

    fn write<'a, T: Send + 'a>(
        &'a self,
        write: impl FnOnce(&'a MemoryStore) -> Stored<'a, T>,
    ) -> Stored<'a, T> {
        *self.writes.lock().unwrap() += 1;
        if let Some(change) = self.before_write.lock().unwrap().as_mut() {
            change(&self.store);
        }
        if *self.failed.lock().unwrap() {
            return Box::pin(async { Err(StoreError::Unavailable) });
        }
        write(&self.store)
    }
}

impl OAuthProviderStore for Racing {
    fn create_client<'a>(
        &'a self,
        client: &'a StoredClient,
        secret: Option<&'a TokenDigest>,
    ) -> Stored<'a, bool> {
        self.write(|store| store.create_client(client, secret))
    }
    fn find_client(&self, id: OAuthClientId) -> Stored<'_, Option<StoredClient>> {
        self.store.find_client(id)
    }
    fn list_clients(
        &self,
        after: Option<OAuthClientId>,
        limit: u32,
    ) -> Stored<'_, Vec<StoredClient>> {
        self.store.list_clients(after, limit)
    }
    fn has_client_secret<'a>(
        &'a self,
        id: OAuthClientId,
        secret: &'a TokenDigest,
    ) -> Stored<'a, bool> {
        self.store.has_client_secret(id, secret)
    }
    fn update_client<'a>(
        &'a self,
        seen: &'a StoredClient,
        new: &'a StoredClient,
    ) -> Stored<'a, Written> {
        self.write(|store| store.update_client(seen, new))
    }
    fn rotate_client_secret<'a>(
        &'a self,
        seen: &'a StoredClient,
        secret: &'a TokenDigest,
        at: Timestamp,
    ) -> Stored<'a, bool> {
        self.write(|store| store.rotate_client_secret(seen, secret, at))
    }
    fn delete_client(&self, id: OAuthClientId) -> Stored<'_, bool> {
        self.write(|store| store.delete_client(id))
    }
    fn create_resource<'a>(&'a self, resource: &'a StoredResource) -> Stored<'a, bool> {
        self.write(|store| store.create_resource(resource))
    }
    fn find_resource(&self, id: OAuthResourceId) -> Stored<'_, Option<StoredResource>> {
        self.store.find_resource(id)
    }
    fn list_resources(
        &self,
        after: Option<OAuthResourceId>,
        limit: u32,
    ) -> Stored<'_, Vec<StoredResource>> {
        self.store.list_resources(after, limit)
    }
    fn update_resource<'a>(
        &'a self,
        seen: &'a StoredResource,
        new: &'a StoredResource,
    ) -> Stored<'a, Written> {
        self.write(|store| store.update_resource(seen, new))
    }
    fn delete_resource(&self, id: OAuthResourceId) -> Stored<'_, bool> {
        self.write(|store| store.delete_resource(id))
    }
}
