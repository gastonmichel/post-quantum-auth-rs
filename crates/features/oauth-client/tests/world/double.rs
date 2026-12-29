//! A store that can run a step of the test before or after one call. It shows what occurs when a
//! different request changes the rows between two calls of the feature.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use pqauth_core::challenge::Challenge;
use pqauth_core::ports::BoxFuture;
use pqauth_core::store::StoreError;
use pqauth_core::user::User;
use pqauth_crypto::seal::Sealed;
use pqauth_crypto::token::TokenDigest;
use pqauth_oauth_client::store::{Identity, LinkGuard, OAuthClientStore, OAuthFlow, SealedTokens};
use pqauth_testkit::MemoryStore;
use pqauth_types::{Email, IdentityId, Timestamp, UserId};

type Step = Box<dyn FnOnce(&MemoryStore) + Send>;

/// A step of the test that runs after one call.
type After = Box<dyn FnOnce() + Send>;

#[derive(Clone)]
pub struct Double {
    inner: MemoryStore,
    steps: Arc<Mutex<BTreeMap<&'static str, Vec<Step>>>>,
    after: Arc<Mutex<BTreeMap<&'static str, After>>>,
}

impl Double {
    pub fn new(inner: MemoryStore) -> Self {
        Self {
            inner,
            steps: Arc::default(),
            after: Arc::default(),
        }
    }

    /// Runs `step` before the next call of `method`. A second step runs before the call
    /// after it.
    pub fn before(&self, method: &'static str, step: impl FnOnce(&MemoryStore) + Send + 'static) {
        let mut steps = self.steps.lock().unwrap();
        steps.entry(method).or_default().push(Box::new(step));
    }

    /// Runs `step` after the next call of `method`, before the feature gets the result.
    pub fn after(&self, method: &'static str, step: impl FnOnce() + Send + 'static) {
        self.after.lock().unwrap().insert(method, Box::new(step));
    }

    /// Runs the step of `after` for `method`, if it exists, when `call` completes.
    fn leave<'a, T: Send + 'a>(&self, method: &'static str, call: Reply<'a, T>) -> Reply<'a, T> {
        let step = self.after.lock().unwrap().remove(method);
        Box::pin(async move {
            let result = call.await;
            if let Some(step) = step {
                step();
            }
            result
        })
    }

    fn enter(&self, method: &'static str) -> &MemoryStore {
        let step = {
            let mut steps = self.steps.lock().unwrap();
            let queue = steps.entry(method).or_default();
            (!queue.is_empty()).then(|| queue.remove(0))
        };
        if let Some(step) = step {
            step(&self.inner);
        }
        &self.inner
    }
}

type Reply<'a, T> = BoxFuture<'a, Result<T, StoreError>>;

impl OAuthClientStore for Double {
    fn create_flow<'a>(&'a self, c: &'a Challenge, f: &'a OAuthFlow) -> Reply<'a, ()> {
        self.enter("create_flow").create_flow(c, f)
    }

    fn find_flow<'a>(
        &'a self,
        digest: &'a TokenDigest,
    ) -> Reply<'a, Option<(Challenge, OAuthFlow)>> {
        self.enter("find_flow").find_flow(digest)
    }

    fn find_id_token_challenge<'a>(
        &'a self,
        digest: &'a TokenDigest,
    ) -> Reply<'a, Option<Challenge>> {
        let call = self
            .enter("find_id_token_challenge")
            .find_id_token_challenge(digest);
        self.leave("find_id_token_challenge", call)
    }

    fn find_identity<'a>(
        &'a self,
        provider: &'a str,
        subject: &'a str,
    ) -> Reply<'a, Option<Identity>> {
        self.enter("find_identity").find_identity(provider, subject)
    }

    fn find_user_by_email<'a>(&'a self, email: &'a Email) -> Reply<'a, Option<User>> {
        let store = self.enter("find_user_by_email");
        OAuthClientStore::find_user_by_email(store, email)
    }

    fn find_deleted_user_by_email<'a>(&'a self, email: &'a Email) -> Reply<'a, Option<UserId>> {
        let store = self.enter("find_deleted_user_by_email");
        OAuthClientStore::find_deleted_user_by_email(store, email)
    }

    fn create_user_with_identity<'a>(
        &'a self,
        user: &'a User,
        identity: &'a Identity,
        scopes: &'a [String],
        created_at: Timestamp,
    ) -> Reply<'a, ()> {
        self.enter("create_user_with_identity")
            .create_user_with_identity(user, identity, scopes, created_at)
    }

    fn link_identity<'a>(
        &'a self,
        identity: &'a Identity,
        scopes: &'a [String],
        guard: LinkGuard<'a>,
    ) -> Reply<'a, bool> {
        self.enter("link_identity")
            .link_identity(identity, scopes, guard)
    }

    fn update_identity<'a>(
        &'a self,
        identity: &'a Identity,
        scopes: &'a [String],
    ) -> Reply<'a, bool> {
        self.enter("update_identity")
            .update_identity(identity, scopes)
    }

    fn list_identities(&self, user: UserId) -> Reply<'_, Vec<(Identity, Vec<String>)>> {
        self.enter("list_identities").list_identities(user)
    }

    fn delete_identity(
        &self,
        user: UserId,
        id: IdentityId,
        other: Option<IdentityId>,
    ) -> Reply<'_, bool> {
        self.enter("delete_identity")
            .delete_identity(user, id, other)
    }

    fn claim_refresh<'a>(
        &'a self,
        id: IdentityId,
        refresh: &'a Sealed,
        now: Timestamp,
        until: Timestamp,
    ) -> Reply<'a, bool> {
        self.enter("claim_refresh")
            .claim_refresh(id, refresh, now, until)
    }

    fn finish_refresh<'a>(
        &'a self,
        id: IdentityId,
        refresh: &'a Sealed,
        tokens: &'a SealedTokens,
        scopes: Option<&'a [String]>,
        now: Timestamp,
    ) -> Reply<'a, bool> {
        self.enter("finish_refresh")
            .finish_refresh(id, refresh, tokens, scopes, now)
    }

    fn release_refresh<'a>(
        &'a self,
        id: IdentityId,
        refresh: &'a Sealed,
        until: Timestamp,
    ) -> Reply<'a, ()> {
        self.enter("release_refresh")
            .release_refresh(id, refresh, until)
    }

    fn count_sealed_with_key_version(&self, version: u32) -> Reply<'_, u64> {
        let store = self.enter("count_sealed_with_key_version");
        OAuthClientStore::count_sealed_with_key_version(store, version)
    }
}
