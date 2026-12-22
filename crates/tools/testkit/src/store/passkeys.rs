//! `PasskeyStore` in memory (PKY-4, STO-11).

use pqauth_core::challenge::{Challenge, ChallengePurpose};
use pqauth_core::ports::BoxFuture;
use pqauth_core::store::{StoreError, TokenDigest};
use pqauth_passkeys::store::{
    PasskeyCreated, PasskeyStore, PasskeyUse, StoredPasskey, name_fits, sign_count_accepted,
};
use pqauth_types::{PasskeyId, Timestamp, UserId};

use super::{MemoryStore, State, ready};

impl State {
    /// Gives the passkey `id` if its user is not deleted (STO-19).
    fn live_passkey(&mut self, id: PasskeyId) -> Option<&mut StoredPasskey> {
        let user = self.passkeys.get(&id)?.user_id;
        self.live_user(user)?;
        self.passkeys.get_mut(&id)
    }

    /// Gives the passkeys of `user` and the count of their transports (STO-19).
    pub(super) fn passkey_counts(&self, user: UserId) -> (usize, usize) {
        let passkeys = self.passkeys.values().filter(|p| p.user_id == user);
        let transports = passkeys.clone().map(|p| p.transports.len()).sum();
        (passkeys.count(), transports)
    }
}

impl PasskeyStore for MemoryStore {
    fn create_passkey<'a>(
        &'a self,
        passkey: &'a StoredPasskey,
        max: u32,
    ) -> BoxFuture<'a, Result<PasskeyCreated, StoreError>> {
        let mut state = self.lock();
        if !passkey.fits_the_columns() {
            return ready(Err(StoreError::Constraint));
        }
        if state.live_user(passkey.user_id).is_none() {
            return ready(Err(StoreError::Deleted));
        }
        let mut rows = state.passkeys.values();
        if rows.any(|row| row.credential_id == passkey.credential_id) {
            return ready(Ok(PasskeyCreated::CredentialTaken));
        }
        let (count, _) = state.passkey_counts(passkey.user_id);
        if u32::try_from(count).is_ok_and(|count| count >= max) {
            return ready(Ok(PasskeyCreated::LimitReached));
        }
        if state.passkeys.contains_key(&passkey.id) {
            return ready(Err(StoreError::Constraint));
        }
        state.passkeys.insert(passkey.id, passkey.clone());
        ready(Ok(PasskeyCreated::Created))
    }

    fn find_passkey<'a>(
        &'a self,
        credential_id: &'a [u8],
    ) -> BoxFuture<'a, Result<Option<StoredPasskey>, StoreError>> {
        let state = self.lock();
        let mut rows = state.passkeys.values();
        let row = rows.find(|row| row.credential_id == credential_id);
        let row = row.filter(|row| state.live_user(row.user_id).is_some());
        ready(Ok(row.cloned()))
    }

    fn list_passkeys(&self, user: UserId) -> BoxFuture<'_, Result<Vec<StoredPasskey>, StoreError>> {
        let state = self.lock();
        if state.live_user(user).is_none() {
            return ready(Ok(Vec::new()));
        }
        let rows = state.passkeys.values().filter(|row| row.user_id == user);
        let mut rows: Vec<StoredPasskey> = rows.cloned().collect();
        rows.sort_by_key(|row| (row.created_at, row.id));
        ready(Ok(rows))
    }

    fn rename_passkey<'a>(
        &'a self,
        user: UserId,
        id: PasskeyId,
        name: &'a str,
    ) -> BoxFuture<'a, Result<bool, StoreError>> {
        if !name_fits(name) {
            return ready(Err(StoreError::Constraint));
        }
        let mut state = self.lock();
        let Some(row) = state.live_passkey(id).filter(|row| row.user_id == user) else {
            return ready(Ok(false));
        };
        name.clone_into(&mut row.name);
        ready(Ok(true))
    }

    fn delete_passkey(
        &self,
        user: UserId,
        id: PasskeyId,
    ) -> BoxFuture<'_, Result<bool, StoreError>> {
        let mut state = self.lock();
        let found = state
            .live_passkey(id)
            .is_some_and(|row| row.user_id == user);
        if found {
            state.passkeys.remove(&id);
        }
        ready(Ok(found))
    }

    fn record_passkey_use(
        &self,
        id: PasskeyId,
        sign_count: u32,
        backed_up: bool,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<PasskeyUse, StoreError>> {
        let mut state = self.lock();
        let Some(row) = state.live_passkey(id) else {
            return ready(Ok(PasskeyUse::NotFound));
        };
        if !sign_count_accepted(row.sign_count, sign_count) {
            return ready(Ok(PasskeyUse::PossibleClone));
        }
        row.sign_count = sign_count;
        row.backed_up = backed_up;
        row.last_used_at = Some(now);
        ready(Ok(PasskeyUse::Accepted))
    }

    fn find_registration_challenge<'a>(
        &'a self,
        digest: &'a TokenDigest,
    ) -> BoxFuture<'a, Result<Option<Challenge>, StoreError>> {
        let state = self.lock();
        let found = state.challenges.values().find(|c| {
            c.purpose == ChallengePurpose::PasskeyRegistration
                && c.secret_digest.map(|d| *d.as_bytes()) == Some(*digest.as_bytes())
                && c.user_id
                    .is_some_and(|user| state.live_user(user).is_some())
        });
        ready(Ok(found.cloned()))
    }
}
