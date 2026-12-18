//! The store in memory, with a change that a different request does between the read and the
//! write of a request, and with a count of the writes (OAP-11).

use std::sync::{Arc, Mutex};

use pqauth_core::challenge::Challenge;
use pqauth_core::ports::BoxFuture;
use pqauth_core::store::{StoreError, TokenDigest};
use pqauth_oauth_provider::store::{
    Approval, Approved, AuthorizationCode, AuthorizationRequest, Exchange, ListedConsent,
    LiveAccessToken, LogoutConfirmed, LogoutRequest, NewAccessToken, OAuthProviderStore, Refresh,
    StoredClient, StoredConsent, StoredGrant, StoredRefreshToken, StoredResource, UserProfile,
    Written,
};
use pqauth_testkit::{MemoryStore, StoreSnapshot};
use pqauth_types::{
    ChallengeId, OAuthClientId, OAuthConsentId, OAuthGrantId, OAuthResourceId, SessionId,
    Timestamp, UserId,
};

type Change = Box<dyn FnMut(&MemoryStore) + Send>;
/// The state of the store immediately before a write and immediately after it.
pub type Recorded = (StoreSnapshot, StoreSnapshot);
type Stored<'a, T> = BoxFuture<'a, Result<T, StoreError>>;

#[derive(Clone)]
pub struct Racing {
    pub store: MemoryStore,
    before_write: Arc<Mutex<Option<Change>>>,
    writes: Arc<Mutex<usize>>,
    failed: Arc<Mutex<bool>>,
    no_reads: Arc<Mutex<bool>>,
    /// The state at each write, after the call of [`Racing::record_writes`].
    recorded: Arc<Mutex<Option<Vec<Recorded>>>>,
}

impl Racing {
    pub fn new(store: MemoryStore) -> Self {
        Self {
            store,
            before_write: Arc::default(),
            writes: Arc::default(),
            failed: Arc::default(),
            no_reads: Arc::default(),
            recorded: Arc::default(),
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

    /// Makes each read of a client fail.
    pub fn fail_reads(&self) {
        *self.no_reads.lock().unwrap() = true;
    }

    /// Starts to record the state of the store at each write.
    pub fn record_writes(&self) {
        *self.recorded.lock().unwrap() = Some(Vec::new());
    }

    /// Gives the state at each write after the last call, and continues to record.
    pub fn take_recorded(&self) -> Vec<Recorded> {
        let mut recorded = self.recorded.lock().unwrap();
        std::mem::take(recorded.as_mut().expect("the test records the writes"))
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
        let mut recorded = self.recorded.lock().unwrap();
        let Some(recorded) = recorded.as_mut() else {
            return write(&self.store);
        };
        // The store in memory writes before it gives the future.
        let before = self.store.snapshot();
        let written = write(&self.store);
        recorded.push((before, self.store.snapshot()));
        written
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
        if *self.no_reads.lock().unwrap() {
            return Box::pin(async { Err(StoreError::Unavailable) });
        }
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
    fn find_resource_by_identifier<'a>(
        &'a self,
        identifier: &'a str,
    ) -> Stored<'a, Option<StoredResource>> {
        // Postgres refuses this character in a text.
        if identifier.contains('\0') {
            return Box::pin(async { Err(StoreError::Unavailable) });
        }
        self.store.find_resource_by_identifier(identifier)
    }
    fn create_authorization_request<'a>(
        &'a self,
        challenge: &'a Challenge,
        request: &'a AuthorizationRequest,
    ) -> Stored<'a, ()> {
        self.write(|store| store.create_authorization_request(challenge, request))
    }
    fn find_authorization_request(
        &self,
        id: ChallengeId,
    ) -> Stored<'_, Option<(Challenge, AuthorizationRequest)>> {
        self.store.find_authorization_request(id)
    }
    fn find_consent(
        &self,
        user: UserId,
        client: OAuthClientId,
        resource: Option<OAuthResourceId>,
    ) -> Stored<'_, Option<StoredConsent>> {
        self.store.find_consent(user, client, resource)
    }
    fn approve_request<'a>(&'a self, approval: Approval<'a>) -> Stored<'a, Approved> {
        self.write(|store| store.approve_request(approval))
    }
    fn find_authorization_code<'a>(
        &'a self,
        digest: &'a TokenDigest,
    ) -> Stored<'a, Option<(Challenge, AuthorizationCode)>> {
        self.store.find_authorization_code(digest)
    }
    fn list_consents(
        &self,
        user: UserId,
        after: Option<OAuthConsentId>,
        limit: u32,
    ) -> Stored<'_, Vec<ListedConsent>> {
        self.store.list_consents(user, after, limit)
    }
    fn delete_consent(
        &self,
        user: UserId,
        id: OAuthConsentId,
    ) -> Stored<'_, Option<StoredConsent>> {
        self.write(|store| store.delete_consent(user, id))
    }

    fn exchange_code<'a>(&'a self, exchange: Exchange<'a>) -> Stored<'a, bool> {
        self.write(|store| store.exchange_code(exchange))
    }

    fn find_refresh_token<'a>(
        &'a self,
        digest: &'a TokenDigest,
    ) -> Stored<'a, Option<(StoredRefreshToken, StoredGrant)>> {
        self.store.find_refresh_token(digest)
    }

    fn refresh_grant<'a>(&'a self, refresh: Refresh<'a>) -> Stored<'a, bool> {
        self.write(|store| store.refresh_grant(refresh))
    }

    fn create_client_token<'a>(
        &'a self,
        client: &'a StoredClient,
        resource: &'a StoredResource,
        token: Option<&'a NewAccessToken>,
    ) -> Stored<'a, bool> {
        self.write(|store| store.create_client_token(client, resource, token))
    }

    fn find_access_token<'a>(
        &'a self,
        digest: &'a TokenDigest,
        now: Timestamp,
    ) -> Stored<'a, Option<LiveAccessToken>> {
        self.store.find_access_token(digest, now)
    }

    fn find_user_profile(&self, user: UserId) -> Stored<'_, Option<UserProfile>> {
        self.store.find_user_profile(user)
    }

    fn delete_access_token<'a>(
        &'a self,
        digest: &'a TokenDigest,
        client: OAuthClientId,
    ) -> Stored<'a, bool> {
        self.write(|store| store.delete_access_token(digest, client))
    }

    fn revoke_grant(&self, id: OAuthGrantId, now: Timestamp) -> Stored<'_, bool> {
        self.write(|store| store.revoke_grant(id, now))
    }

    fn revoke_code_grant(&self, code: ChallengeId, now: Timestamp) -> Stored<'_, bool> {
        self.write(|store| store.revoke_code_grant(code, now))
    }

    fn revoke_user_grants(&self, user: UserId, now: Timestamp) -> Stored<'_, u64> {
        self.write(|store| store.revoke_user_grants(user, now))
    }

    fn delete_expired_access_tokens(&self, before: Timestamp, limit: u32) -> Stored<'_, u64> {
        self.write(|store| store.delete_expired_access_tokens(before, limit))
    }

    fn delete_expired_refresh_tokens(&self, before: Timestamp, limit: u32) -> Stored<'_, u64> {
        self.write(|store| store.delete_expired_refresh_tokens(before, limit))
    }

    fn delete_ended_grants(&self, before: Timestamp, limit: u32) -> Stored<'_, u64> {
        self.write(|store| store.delete_ended_grants(before, limit))
    }

    fn count_successor_key_version(&self, version: u32, used_after: Timestamp) -> Stored<'_, u64> {
        self.store.count_successor_key_version(version, used_after)
    }

    fn create_logout_request<'a>(
        &'a self,
        challenge: &'a Challenge,
        request: &'a LogoutRequest,
    ) -> Stored<'a, ()> {
        self.write(|store| store.create_logout_request(challenge, request))
    }

    fn find_logout_request(
        &self,
        id: ChallengeId,
    ) -> Stored<'_, Option<(Challenge, LogoutRequest)>> {
        self.store.find_logout_request(id)
    }

    fn confirm_logout_request(
        &self,
        id: ChallengeId,
        session: Option<(UserId, SessionId)>,
        now: Timestamp,
    ) -> Stored<'_, LogoutConfirmed> {
        self.write(|store| store.confirm_logout_request(id, session, now))
    }
}
