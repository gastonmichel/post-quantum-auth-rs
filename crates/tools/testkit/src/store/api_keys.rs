//! `ApiKeyStore` in memory (AKY-1, AKY-3).

use pqauth_api_keys::store::{ApiKeyStore, ExpiringKey, KeyChanges, StoredApiKey};
use pqauth_core::contracts::KeyOwner;
use pqauth_core::ports::BoxFuture;
use pqauth_core::store::{StoreError, TokenDigest};
use pqauth_types::{ApiKeyId, PrincipalId, Timestamp, UserId};

use super::{MemoryStore, State, count, ready};

/// A row of `pqauth_api_keys` with its scopes.
#[derive(Debug)]
pub(super) struct KeyRow {
    key: StoredApiKey,
    digest: [u8; 32],
    notice_at: Option<Timestamp>,
}

impl State {
    /// Deletes the keys of `owner`, as `ON DELETE CASCADE` does (STO-14).
    pub(super) fn delete_keys_of(&mut self, owner: PrincipalId) {
        self.api_keys.retain(|_, row| row.key.owner_id != owner);
    }

    /// Clears the creator `user`, as `ON DELETE SET NULL` does (AKY-3).
    pub(super) fn clear_key_creator(&mut self, user: UserId) {
        for row in self.api_keys.values_mut() {
            row.key.created_by = row.key.created_by.filter(|creator| *creator != user);
        }
    }

    pub(super) fn key_count(&self, owner: PrincipalId) -> usize {
        self.keys_of(owner).count()
    }

    pub(super) fn key_scope_count(&self, owner: PrincipalId) -> usize {
        self.keys_of(owner).map(|row| row.key.scopes.len()).sum()
    }

    fn keys_of(&self, owner: PrincipalId) -> impl Iterator<Item = &KeyRow> {
        let rows = self.api_keys.values();
        rows.filter(move |row| row.key.owner_id == owner)
    }

    /// Gives the principal `id` if it is not deleted (STO-19).
    fn key_owner(&self, id: PrincipalId) -> Option<KeyOwner> {
        let row = self.principals.get(&id).filter(|row| !row.deleted)?;
        Some(KeyOwner {
            id,
            kind: row.kind.clone(),
        })
    }
}

fn sorted(mut scopes: Vec<String>) -> Vec<String> {
    scopes.sort_unstable();
    scopes
}

impl ApiKeyStore for MemoryStore {
    fn find_key_owner(
        &self,
        id: PrincipalId,
    ) -> BoxFuture<'_, Result<Option<KeyOwner>, StoreError>> {
        ready(Ok(self.lock().key_owner(id)))
    }

    fn create_api_key<'a>(
        &'a self,
        key: &'a StoredApiKey,
        digest: &'a TokenDigest,
        max: u32,
    ) -> BoxFuture<'a, Result<bool, StoreError>> {
        let mut state = self.lock();
        if state.key_owner(key.owner_id).is_none() {
            return ready(Err(StoreError::Deleted));
        }
        if count(state.key_count(key.owner_id)) >= u64::from(max) {
            return ready(Ok(false));
        }
        let digest = *digest.as_bytes();
        let duplicate = state.api_keys.contains_key(&key.id)
            || state.api_keys.values().any(|row| row.digest == digest);
        let creator = key.created_by;
        if duplicate || creator.is_some_and(|user| !state.users.contains_key(&user)) {
            return ready(Err(StoreError::Constraint));
        }
        let mut key = key.clone();
        key.scopes = sorted(key.scopes);
        let row = KeyRow {
            key,
            digest,
            notice_at: None,
        };
        state.api_keys.insert(row.key.id, row);
        ready(Ok(true))
    }

    fn find_api_key_by_digest<'a>(
        &'a self,
        digest: &'a TokenDigest,
    ) -> BoxFuture<'a, Result<Option<(StoredApiKey, KeyOwner)>, StoreError>> {
        let state = self.lock();
        let mut rows = state.api_keys.values();
        let row = rows.find(|row| row.digest == *digest.as_bytes());
        ready(Ok(row.and_then(|row| {
            Some((row.key.clone(), state.key_owner(row.key.owner_id)?))
        })))
    }

    fn touch_api_key(
        &self,
        id: ApiKeyId,
        now: Timestamp,
        older_than: Timestamp,
    ) -> BoxFuture<'_, Result<bool, StoreError>> {
        let mut state = self.lock();
        let row = state.api_keys.get_mut(&id);
        let row = row.filter(|row| row.key.last_used_at.is_none_or(|at| at <= older_than));
        ready(Ok(row
            .map(|row| row.key.last_used_at = Some(now))
            .is_some()))
    }

    fn list_api_keys(
        &self,
        owner: PrincipalId,
    ) -> BoxFuture<'_, Result<Vec<StoredApiKey>, StoreError>> {
        let state = self.lock();
        if state.key_owner(owner).is_none() {
            return ready(Ok(Vec::new()));
        }
        let mut keys: Vec<_> = state.keys_of(owner).map(|row| row.key.clone()).collect();
        keys.sort_by_key(|key| (key.created_at, key.id));
        ready(Ok(keys))
    }

    fn find_api_key(
        &self,
        owner: PrincipalId,
        id: ApiKeyId,
    ) -> BoxFuture<'_, Result<Option<StoredApiKey>, StoreError>> {
        let state = self.lock();
        let row = state.api_keys.get(&id);
        let row = row.filter(|row| row.key.owner_id == owner && state.key_owner(owner).is_some());
        ready(Ok(row.map(|row| row.key.clone())))
    }

    fn update_api_key<'a>(
        &'a self,
        owner: PrincipalId,
        id: ApiKeyId,
        changes: &'a KeyChanges,
        now: Timestamp,
    ) -> BoxFuture<'a, Result<bool, StoreError>> {
        let mut state = self.lock();
        let live = state.key_owner(owner).is_some();
        let row = state.api_keys.get_mut(&id).filter(|row| {
            live && row.key.owner_id == owner && row.key.expires_at.is_none_or(|at| at > now)
        });
        let Some(row) = row else {
            return ready(Ok(false));
        };
        let changes = changes.clone();
        if let Some(name) = changes.name {
            row.key.name = name;
        }
        if let Some(scopes) = changes.scopes {
            row.key.scopes = sorted(scopes);
        }
        if let Some(limit) = changes.rate_limit {
            row.key.rate_limit = limit;
        }
        if let Some(expires_at) = changes.expires_at.filter(|at| *at != row.key.expires_at) {
            row.key.expires_at = expires_at;
            row.notice_at = None;
        }
        ready(Ok(true))
    }

    fn delete_api_key(
        &self,
        owner: PrincipalId,
        id: ApiKeyId,
    ) -> BoxFuture<'_, Result<bool, StoreError>> {
        let mut state = self.lock();
        let found = state.key_owner(owner).is_some()
            && state
                .api_keys
                .get(&id)
                .is_some_and(|row| row.key.owner_id == owner);
        if found {
            state.api_keys.remove(&id);
        }
        ready(Ok(found))
    }

    fn count_active_api_keys(
        &self,
        owner: PrincipalId,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<u64, StoreError>> {
        let state = self.lock();
        if state.key_owner(owner).is_none() {
            return ready(Ok(0));
        }
        let active = state
            .keys_of(owner)
            .filter(|row| row.key.expires_at.is_none_or(|at| at > now));
        ready(Ok(count(active.count())))
    }

    fn list_expiring_api_keys(
        &self,
        now: Timestamp,
        until: Timestamp,
        after: Option<ApiKeyId>,
        limit: u32,
    ) -> BoxFuture<'_, Result<Vec<ExpiringKey>, StoreError>> {
        let state = self.lock();
        let notice_time = until.unix_micros() - now.unix_micros();
        let keys = state.api_keys.values().filter_map(|row| {
            let key = &row.key;
            let expires_at = key.expires_at?;
            let life = expires_at.unix_micros() - key.created_at.unix_micros();
            let due = row.notice_at.is_none()
                && expires_at > now
                && expires_at <= until
                && life > notice_time
                && after.is_none_or(|after| key.id > after);
            due.then_some(())?;
            Some(ExpiringKey {
                id: key.id,
                owner: state.key_owner(key.owner_id)?,
                created_by: key.created_by,
                name: key.name.clone(),
                display_prefix: key.display_prefix.clone(),
                expires_at,
            })
        });
        let limit = usize::try_from(limit).unwrap_or(usize::MAX);
        ready(Ok(keys.take(limit).collect()))
    }

    fn claim_expiry_notice(
        &self,
        id: ApiKeyId,
        expires_at: Timestamp,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<bool, StoreError>> {
        let mut state = self.lock();
        let owner = state.api_keys.get(&id).map(|row| row.key.owner_id);
        let live = owner.is_some_and(|owner| state.key_owner(owner).is_some());
        let row = state.api_keys.get_mut(&id).filter(|row| {
            live && row.notice_at.is_none() && row.key.expires_at == Some(expires_at)
        });
        ready(Ok(row.map(|row| row.notice_at = Some(now)).is_some()))
    }

    fn delete_expired_api_keys(
        &self,
        before: Timestamp,
        limit: u32,
    ) -> BoxFuture<'_, Result<u64, StoreError>> {
        let mut state = self.lock();
        let limit = usize::try_from(limit).unwrap_or(usize::MAX);
        let rows = state.api_keys.values();
        let old = rows.filter(|row| row.key.expires_at.is_some_and(|at| at <= before));
        let old: Vec<_> = old.take(limit).map(|row| row.key.id).collect();
        for id in &old {
            state.api_keys.remove(id);
        }
        ready(Ok(count(old.len())))
    }
}
