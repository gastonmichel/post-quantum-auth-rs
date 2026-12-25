//! `PasskeyStore` in memory (PKY-4, STO-11).

use pqauth_core::challenge::{Challenge, ChallengePurpose};
use pqauth_core::ports::BoxFuture;
use pqauth_core::store::{Committed, StoreError, TokenDigest};
use pqauth_core::user::User;
use pqauth_passkeys::store::{
    ML_DSA_ALGORITHMS, PasskeyCreated, PasskeySignUp, PasskeyStore, PasskeyUse, Revoked,
    RevokedPasskey, StoredPasskey, name_fits, sign_count_accepted,
};
use pqauth_types::{ChallengeId, PasskeyId, Timestamp, UserId};

use super::{MemoryStore, State, deny_user_sign_ins, open, ready};

impl State {
    /// Gives the passkey `id` if its user is not deleted (STO-19).
    fn live_passkey(&mut self, id: PasskeyId) -> Option<&mut StoredPasskey> {
        let user = self.passkeys.get(&id)?.user_id;
        self.live_user(user)?;
        self.passkeys.get_mut(&id)
    }

    /// Writes the passkey if the user has fewer than `max` passkeys, with the results of
    /// `create_passkey` (PKY-4).
    fn create_passkey(
        &mut self,
        passkey: &StoredPasskey,
        max: u32,
    ) -> Result<PasskeyCreated, StoreError> {
        if !passkey.fits_the_columns() {
            return Err(StoreError::Constraint);
        }
        if self.live_user(passkey.user_id).is_none() {
            return Err(StoreError::Deleted);
        }
        let mut rows = self.passkeys.values();
        if rows.any(|row| row.credential_id == passkey.credential_id) {
            return Ok(PasskeyCreated::CredentialTaken);
        }
        let (count, _) = self.passkey_counts(passkey.user_id);
        if u32::try_from(count).is_ok_and(|count| count >= max) {
            return Ok(PasskeyCreated::LimitReached);
        }
        if self.passkeys.contains_key(&passkey.id) {
            return Err(StoreError::Constraint);
        }
        self.passkeys.insert(passkey.id, passkey.clone());
        Ok(PasskeyCreated::Created)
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
        ready(self.lock().create_passkey(passkey, max))
    }

    fn register_passkey<'a>(
        &'a self,
        passkey: &'a StoredPasskey,
        max: u32,
        challenge: ChallengeId,
        now: Timestamp,
    ) -> BoxFuture<'a, Result<PasskeyCreated, StoreError>> {
        let mut state = self.lock();
        if !passkey.fits_the_columns() {
            return ready(Err(StoreError::Constraint));
        }
        if state.live_user(passkey.user_id).is_none() {
            return ready(Err(StoreError::Deleted));
        }
        // The rules of `claim_challenge` (PKY-9).
        let found = state.challenges.get(&challenge);
        if !found.is_some_and(|c| state.challenge_user_is_live(c) && open(c, now)) {
            return ready(Ok(PasskeyCreated::ChallengeNotClaimed));
        }
        let created = state.create_passkey(passkey, max);
        if created == Ok(PasskeyCreated::Created)
            && let Some(claimed) = state.challenges.get_mut(&challenge)
        {
            claimed.consumed_at = Some(now);
        }
        ready(created)
    }

    fn sign_up_with_passkey<'a>(
        &'a self,
        user: &'a User,
        passkey: &'a StoredPasskey,
        link: ChallengeId,
        challenge: ChallengeId,
        now: Timestamp,
    ) -> BoxFuture<'a, Result<PasskeySignUp, StoreError>> {
        let mut state = self.lock();
        if !passkey.fits_the_columns() || passkey.user_id != user.id {
            return ready(Err(StoreError::Constraint));
        }
        // The rules of `claim_challenge` (PKY-13).
        let claimable = |id: &ChallengeId| {
            let found = state.challenges.get(id);
            found.is_some_and(|c| state.challenge_user_is_live(c) && open(c, now))
        };
        if !claimable(&link) {
            return ready(Ok(PasskeySignUp::LinkNotClaimed));
        }
        // The claim of the link uses the link. Thus the same challenge cannot be claimed again.
        if challenge == link || !claimable(&challenge) {
            return ready(Ok(PasskeySignUp::ChallengeNotClaimed));
        }
        if state.user_is_duplicate(user) {
            return ready(Err(StoreError::Constraint));
        }
        let mut rows = state.passkeys.values();
        if rows.any(|row| row.credential_id == passkey.credential_id) {
            return ready(Ok(PasskeySignUp::CredentialTaken));
        }
        if state.passkeys.contains_key(&passkey.id) {
            return ready(Err(StoreError::Constraint));
        }
        state.insert_user_rows(user.clone());
        state.user_created_at.insert(user.id, now);
        state.user_updated_at.insert(user.id, now);
        state.passkeys.insert(passkey.id, passkey.clone());
        for id in [link, challenge] {
            if let Some(claimed) = state.challenges.get_mut(&id) {
                claimed.consumed_at = Some(now);
            }
        }
        ready(Ok(PasskeySignUp::Created))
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

    fn record_passkey_use_keeping_counter(
        &self,
        id: PasskeyId,
        backed_up: bool,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<bool, StoreError>> {
        let mut state = self.lock();
        let Some(row) = state.live_passkey(id) else {
            return ready(Ok(false));
        };
        row.backed_up = backed_up;
        row.last_used_at = Some(now);
        ready(Ok(true))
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

    fn find_sign_in_challenge<'a>(
        &'a self,
        digest: &'a TokenDigest,
    ) -> BoxFuture<'a, Result<Option<Challenge>, StoreError>> {
        let state = self.lock();
        let found = state.challenges.values().find(|c| {
            c.purpose == ChallengePurpose::PasskeySignIn
                && c.secret_digest.map(|d| *d.as_bytes()) == Some(*digest.as_bytes())
                && c.user_id.is_none()
        });
        ready(Ok(found.cloned()))
    }

    fn find_sign_up_challenge<'a>(
        &'a self,
        digest: &'a TokenDigest,
    ) -> BoxFuture<'a, Result<Option<Challenge>, StoreError>> {
        let state = self.lock();
        let found = state.challenges.values().find(|c| {
            c.purpose == ChallengePurpose::PasskeySignUp
                && c.secret_digest.map(|d| *d.as_bytes()) == Some(*digest.as_bytes())
                && c.user_id.is_none()
        });
        ready(Ok(found.cloned()))
    }

    fn find_factor_challenge<'a>(
        &'a self,
        digest: &'a TokenDigest,
    ) -> BoxFuture<'a, Result<Option<Challenge>, StoreError>> {
        let state = self.lock();
        let found = state.challenges.values().find(|c| {
            matches!(
                c.purpose,
                ChallengePurpose::PasskeySecondFactor | ChallengePurpose::PasskeyStepUp
            ) && c.secret_digest.map(|d| *d.as_bytes()) == Some(*digest.as_bytes())
                && c.user_id
                    .is_some_and(|user| state.live_user(user).is_some())
        });
        ready(Ok(found.cloned()))
    }

    fn delete_passkey_if_other(
        &self,
        user: UserId,
        id: PasskeyId,
    ) -> BoxFuture<'_, Result<bool, StoreError>> {
        let mut state = self.lock();
        let found = state
            .live_passkey(id)
            .is_some_and(|row| row.user_id == user);
        let other = state.passkeys.values().any(|row| {
            row.user_id == user && row.id != id && ML_DSA_ALGORITHMS.contains(&row.algorithm)
        });
        if found && other {
            state.passkeys.remove(&id);
        }
        ready(Ok(found && other))
    }

    fn delete_passkey_if_any_other(
        &self,
        user: UserId,
        id: PasskeyId,
    ) -> BoxFuture<'_, Result<bool, StoreError>> {
        let mut state = self.lock();
        let found = state
            .live_passkey(id)
            .is_some_and(|row| row.user_id == user);
        let other = state
            .passkeys
            .values()
            .any(|row| row.user_id == user && row.id != id);
        if found && other {
            state.passkeys.remove(&id);
        }
        ready(Ok(found && other))
    }

    fn revoke_passkeys_added_since(
        &self,
        user: UserId,
        since: Timestamp,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<Committed<Revoked>, StoreError>> {
        // PKY-11, STO-3: one lock runs the batch.
        let mut state = self.lock();
        if state.live_user(user).is_none() {
            return ready(Ok(Committed::readable(Revoked::default())));
        }
        deny_user_sign_ins(&mut state, user, now);
        let added = state
            .passkeys
            .values()
            .filter(|row| row.user_id == user && row.created_at >= since);
        let mut added: Vec<StoredPasskey> = added.cloned().collect();
        added.sort_by_key(|row| (row.created_at, row.id));
        for row in &added {
            state.passkeys.remove(&row.id);
        }
        let sessions = state.sessions.values();
        let sessions = sessions.filter(|row| row.session.user_id == user);
        let sessions: Vec<_> = sessions.map(|row| row.session.id).collect();
        for id in &sessions {
            state.sessions.remove(id);
        }
        let passkeys = added.into_iter().map(|row| RevokedPasskey {
            id: row.id,
            algorithm: row.algorithm,
            name: row.name,
        });
        let revoked = Revoked {
            passkeys: passkeys.collect(),
            sessions,
        };
        ready(Ok(Committed::readable(revoked)))
    }
}
