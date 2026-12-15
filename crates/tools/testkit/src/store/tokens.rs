//! `TokenStore` in memory (CRY-4, TOK-2).

use pqauth_core::keys::SigningKeyState;
use pqauth_core::ports::BoxFuture;
use pqauth_core::store::StoreError;
use pqauth_crypto::seal::Sealed;
use pqauth_tokens::store::{PrivateKey, StoredSigningKey, TokenStore};
use pqauth_types::Timestamp;

use super::{MemoryStore, State, ready};

/// Gives the keys in the sequence of their creation.
fn sorted<'a>(keys: impl Iterator<Item = &'a StoredSigningKey>) -> Vec<StoredSigningKey> {
    let mut keys: Vec<_> = keys.cloned().collect();
    keys.sort_by(|a, b| (a.created_at, &a.kid).cmp(&(b.created_at, &b.kid)));
    keys
}

impl State {
    fn has_key(&self, state: SigningKeyState) -> bool {
        self.signing_keys.values().any(|key| key.state == state)
    }

    /// Writes `key`, or nothing if its `kid` or the state exists, as the unique indexes do.
    fn insert_key(&mut self, key: &StoredSigningKey) -> bool {
        if self.has_key(key.state) || self.signing_keys.contains_key(&key.kid) {
            return false;
        }
        self.signing_keys.insert(key.kid.clone(), key.clone());
        true
    }
}

/// Stops the key `key` at `now`, and erases its sealed seed.
fn stop(key: &mut StoredSigningKey, state: SigningKeyState, now: Timestamp, remove_at: Timestamp) {
    key.state = state;
    key.retire_at = Some(key.retire_at.unwrap_or(now));
    key.remove_at = Some(remove_at);
    if matches!(key.private_key, PrivateKey::Sealed(_)) {
        key.private_key = PrivateKey::Erased;
    }
}

impl TokenStore for MemoryStore {
    fn list_live_signing_keys(&self) -> BoxFuture<'_, Result<Vec<StoredSigningKey>, StoreError>> {
        let state = self.lock();
        let live = state.signing_keys.values();
        ready(Ok(sorted(
            live.filter(|key| key.state != SigningKeyState::Retired),
        )))
    }

    fn list_signing_keys(&self) -> BoxFuture<'_, Result<Vec<StoredSigningKey>, StoreError>> {
        ready(Ok(sorted(self.lock().signing_keys.values())))
    }

    fn insert_active_signing_key<'a>(
        &'a self,
        key: &'a StoredSigningKey,
    ) -> BoxFuture<'a, Result<bool, StoreError>> {
        ready(Ok(self.lock().insert_key(key)))
    }

    fn insert_published_signing_key<'a>(
        &'a self,
        key: &'a StoredSigningKey,
        active: &'a str,
    ) -> BoxFuture<'a, Result<bool, StoreError>> {
        let mut state = self.lock();
        let expected = state
            .signing_keys
            .get(active)
            .is_some_and(|key| key.state == SigningKeyState::Active);
        ready(Ok(expected && state.insert_key(key)))
    }

    fn activate_signing_key<'a>(
        &'a self,
        kid: &'a str,
        now: Timestamp,
        remove_at: Timestamp,
    ) -> BoxFuture<'a, Result<bool, StoreError>> {
        let mut state = self.lock();
        let published = state
            .signing_keys
            .get(kid)
            .is_some_and(|key| key.state == SigningKeyState::Published);
        if !published {
            return ready(Ok(false));
        }
        for key in state.signing_keys.values_mut() {
            if key.state == SigningKeyState::Active {
                stop(key, SigningKeyState::Retiring, now, remove_at);
            }
        }
        if let Some(key) = state.signing_keys.get_mut(kid) {
            key.state = SigningKeyState::Active;
            key.activate_at = now;
        }
        ready(Ok(true))
    }

    fn revoke_signing_key<'a>(
        &'a self,
        kid: &'a str,
        now: Timestamp,
    ) -> BoxFuture<'a, Result<bool, StoreError>> {
        let mut state = self.lock();
        let live = state
            .signing_keys
            .get_mut(kid)
            .filter(|key| key.state != SigningKeyState::Retired);
        let Some(key) = live else {
            return ready(Ok(false));
        };
        stop(key, SigningKeyState::Retired, now, now);
        ready(Ok(true))
    }

    fn retire_signing_keys(&self, now: Timestamp) -> BoxFuture<'_, Result<u64, StoreError>> {
        let mut count = 0;
        for key in self.lock().signing_keys.values_mut() {
            if key.state == SigningKeyState::Retiring && key.remove_at.is_some_and(|at| at <= now) {
                key.state = SigningKeyState::Retired;
                count += 1;
            }
        }
        ready(Ok(count))
    }

    fn reseal_signing_key<'a>(
        &'a self,
        kid: &'a str,
        expected: u32,
        seed: &'a Sealed,
    ) -> BoxFuture<'a, Result<bool, StoreError>> {
        let mut state = self.lock();
        let key = state.signing_keys.get_mut(kid);
        if let Some(PrivateKey::Sealed(sealed)) = key.map(|key| &mut key.private_key)
            && sealed.key_version() == Some(expected)
        {
            *sealed = seed.clone();
            return ready(Ok(true));
        }
        ready(Ok(false))
    }

    fn count_signing_keys_with_key_version(
        &self,
        version: u32,
    ) -> BoxFuture<'_, Result<u64, StoreError>> {
        let state = self.lock();
        let count = state.signing_keys.values().filter(|key| {
            matches!(&key.private_key, PrivateKey::Sealed(seed) if seed.key_version() == Some(version))
        });
        ready(Ok(u64::try_from(count.count()).unwrap_or(u64::MAX)))
    }
}
