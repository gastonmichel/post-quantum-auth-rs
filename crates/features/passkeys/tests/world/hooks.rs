//! A `PasskeyStore` that runs a step of a test between two calls of the feature, as a request
//! at the same time does.

use std::sync::{Arc, Mutex, PoisonError};

use pqauth_core::challenge::Challenge;
use pqauth_core::ports::BoxFuture;
use pqauth_core::store::{Committed, StoreError, TokenDigest};
use pqauth_core::user::User;
use pqauth_passkeys::store::{
    PasskeyCreated, PasskeySignUp, PasskeyStore, PasskeyUse, Revoked, StoredPasskey,
};
use pqauth_testkit::MemoryStore;
use pqauth_types::{ChallengeId, PasskeyId, Timestamp, UserId};

/// A step that runs one time.
type Step = Box<dyn FnOnce() + Send>;

/// The steps that the store runs one time, each one at its point.
#[derive(Clone, Default)]
pub struct Hooks {
    before_write: Arc<Mutex<Option<Step>>>,
    after_find_challenge: Arc<Mutex<Option<Step>>>,
    after_rename: Arc<Mutex<Option<Step>>>,
    after_use: Arc<Mutex<Option<Step>>>,
    after_delete: Arc<Mutex<Option<Step>>>,
    before_conditional_delete: Arc<Mutex<Option<Step>>>,
    before_use: Arc<Mutex<Option<Step>>>,
}

impl Hooks {
    /// Runs `step` one time, immediately before the next write of a passkey.
    pub fn before_write(&self, step: impl FnOnce() + Send + 'static) {
        set(&self.before_write, step);
    }

    /// Runs `step` one time, immediately after the next find of a registration challenge, of a
    /// sign-in challenge or of a sign-up challenge.
    pub fn after_find_challenge(&self, step: impl FnOnce() + Send + 'static) {
        set(&self.after_find_challenge, step);
    }

    /// Runs `step` one time, immediately after the next new name of a passkey.
    pub fn after_rename(&self, step: impl FnOnce() + Send + 'static) {
        set(&self.after_rename, step);
    }

    /// Runs `step` one time, immediately after the next record of a use of a passkey.
    pub fn after_use(&self, step: impl FnOnce() + Send + 'static) {
        set(&self.after_use, step);
    }

    /// Runs `step` one time, immediately before the next record of a use of a passkey, also of a
    /// use that keeps the counter.
    pub fn before_use(&self, step: impl FnOnce() + Send + 'static) {
        set(&self.before_use, step);
    }

    /// Runs `step` one time, immediately after the next deletion of one passkey or of the new
    /// passkeys of a deny (PKY-11).
    pub fn after_delete(&self, step: impl FnOnce() + Send + 'static) {
        set(&self.after_delete, step);
    }

    /// Runs `step` one time, immediately before the next deletion that examines the other
    /// passkeys of the user (PKY-10, PKY-14).
    pub fn before_conditional_delete(&self, step: impl FnOnce() + Send + 'static) {
        set(&self.before_conditional_delete, step);
    }
}

fn set(slot: &Mutex<Option<Step>>, step: impl FnOnce() + Send + 'static) {
    *slot.lock().unwrap_or_else(PoisonError::into_inner) = Some(Box::new(step));
}

fn run(slot: &Mutex<Option<Step>>) {
    let step = slot.lock().unwrap_or_else(PoisonError::into_inner).take();
    if let Some(step) = step {
        step();
    }
}

/// The memory store with the steps of [`Hooks`].
pub struct HookedStore {
    pub inner: MemoryStore,
    pub hooks: Hooks,
}

impl PasskeyStore for HookedStore {
    fn create_passkey<'a>(
        &'a self,
        passkey: &'a StoredPasskey,
        max: u32,
    ) -> BoxFuture<'a, Result<PasskeyCreated, StoreError>> {
        run(&self.hooks.before_write);
        self.inner.create_passkey(passkey, max)
    }

    fn register_passkey<'a>(
        &'a self,
        passkey: &'a StoredPasskey,
        max: u32,
        challenge: ChallengeId,
        now: Timestamp,
    ) -> BoxFuture<'a, Result<PasskeyCreated, StoreError>> {
        run(&self.hooks.before_write);
        self.inner.register_passkey(passkey, max, challenge, now)
    }

    fn sign_up_with_passkey<'a>(
        &'a self,
        user: &'a User,
        passkey: &'a StoredPasskey,
        link: ChallengeId,
        challenge: ChallengeId,
        now: Timestamp,
    ) -> BoxFuture<'a, Result<PasskeySignUp, StoreError>> {
        run(&self.hooks.before_write);
        self.inner
            .sign_up_with_passkey(user, passkey, link, challenge, now)
    }

    fn find_passkey<'a>(
        &'a self,
        credential_id: &'a [u8],
    ) -> BoxFuture<'a, Result<Option<StoredPasskey>, StoreError>> {
        self.inner.find_passkey(credential_id)
    }

    fn list_passkeys(&self, user: UserId) -> BoxFuture<'_, Result<Vec<StoredPasskey>, StoreError>> {
        self.inner.list_passkeys(user)
    }

    fn rename_passkey<'a>(
        &'a self,
        user: UserId,
        id: PasskeyId,
        name: &'a str,
    ) -> BoxFuture<'a, Result<bool, StoreError>> {
        let renamed = pqauth_testkit::now_or_never(self.inner.rename_passkey(user, id, name));
        let renamed = renamed.expect("the memory store waits for nothing");
        run(&self.hooks.after_rename);
        Box::pin(async move { renamed })
    }

    fn delete_passkey(
        &self,
        user: UserId,
        id: PasskeyId,
    ) -> BoxFuture<'_, Result<bool, StoreError>> {
        let deleted = pqauth_testkit::now_or_never(self.inner.delete_passkey(user, id));
        let deleted = deleted.expect("the memory store waits for nothing");
        run(&self.hooks.after_delete);
        Box::pin(async move { deleted })
    }

    fn record_passkey_use(
        &self,
        id: PasskeyId,
        sign_count: u32,
        backed_up: bool,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<PasskeyUse, StoreError>> {
        run(&self.hooks.before_use);
        let used = pqauth_testkit::now_or_never(
            self.inner
                .record_passkey_use(id, sign_count, backed_up, now),
        );
        let used = used.expect("the memory store waits for nothing");
        run(&self.hooks.after_use);
        Box::pin(async move { used })
    }

    fn record_passkey_use_keeping_counter(
        &self,
        id: PasskeyId,
        backed_up: bool,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<bool, StoreError>> {
        run(&self.hooks.before_use);
        self.inner
            .record_passkey_use_keeping_counter(id, backed_up, now)
    }

    fn find_registration_challenge<'a>(
        &'a self,
        digest: &'a TokenDigest,
    ) -> BoxFuture<'a, Result<Option<Challenge>, StoreError>> {
        let found = pqauth_testkit::now_or_never(self.inner.find_registration_challenge(digest));
        let found = found.expect("the memory store waits for nothing");
        run(&self.hooks.after_find_challenge);
        Box::pin(async move { found })
    }

    fn find_sign_in_challenge<'a>(
        &'a self,
        digest: &'a TokenDigest,
    ) -> BoxFuture<'a, Result<Option<Challenge>, StoreError>> {
        let found = pqauth_testkit::now_or_never(self.inner.find_sign_in_challenge(digest));
        let found = found.expect("the memory store waits for nothing");
        run(&self.hooks.after_find_challenge);
        Box::pin(async move { found })
    }

    fn find_sign_up_challenge<'a>(
        &'a self,
        digest: &'a TokenDigest,
    ) -> BoxFuture<'a, Result<Option<Challenge>, StoreError>> {
        let found = pqauth_testkit::now_or_never(self.inner.find_sign_up_challenge(digest));
        let found = found.expect("the memory store waits for nothing");
        run(&self.hooks.after_find_challenge);
        Box::pin(async move { found })
    }

    fn find_factor_challenge<'a>(
        &'a self,
        digest: &'a TokenDigest,
    ) -> BoxFuture<'a, Result<Option<Challenge>, StoreError>> {
        self.inner.find_factor_challenge(digest)
    }

    fn delete_passkey_if_other(
        &self,
        user: UserId,
        id: PasskeyId,
    ) -> BoxFuture<'_, Result<bool, StoreError>> {
        run(&self.hooks.before_conditional_delete);
        self.inner.delete_passkey_if_other(user, id)
    }

    fn delete_passkey_if_any_other(
        &self,
        user: UserId,
        id: PasskeyId,
    ) -> BoxFuture<'_, Result<bool, StoreError>> {
        run(&self.hooks.before_conditional_delete);
        self.inner.delete_passkey_if_any_other(user, id)
    }

    fn revoke_passkeys_added_since(
        &self,
        user: UserId,
        since: Timestamp,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<Committed<Revoked>, StoreError>> {
        let revoked = self.inner.revoke_passkeys_added_since(user, since, now);
        let revoked = pqauth_testkit::now_or_never(revoked);
        let revoked = revoked.expect("the memory store waits for nothing");
        run(&self.hooks.after_delete);
        Box::pin(async move { revoked })
    }
}
