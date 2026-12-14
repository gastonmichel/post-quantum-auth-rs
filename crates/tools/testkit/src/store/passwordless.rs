//! `PasswordlessStore` in memory (PWL-1, PWL-3, STO-12).

use pqauth_core::challenge::Challenge;
use pqauth_core::ports::BoxFuture;
use pqauth_core::store::{StoreError, TokenDigest};
use pqauth_core::user::User;
use pqauth_passwordless::store::{PasswordlessStore, PendingEmailSignIn};
use pqauth_types::{ChallengeId, Email, Timestamp, UserId};

use super::{MemoryStore, State, normalized, ready};

impl State {
    /// Gives the challenge `id` and its email sign-in row, if the user of the challenge is
    /// not deleted (STO-19).
    fn email_sign_in(&self, id: ChallengeId) -> Option<(Challenge, PendingEmailSignIn)> {
        let challenge = self
            .challenges
            .get(&id)
            .filter(|c| self.challenge_user_is_live(c))?;
        let pending = self.email_sign_ins.get(&id)?;
        Some((challenge.clone(), pending.clone()))
    }
}

impl PasswordlessStore for MemoryStore {
    fn find_user_by_email<'a>(
        &'a self,
        email: &'a Email,
    ) -> BoxFuture<'a, Result<Option<User>, StoreError>> {
        let state = self.lock();
        let wanted = normalized(Some(email));
        let found = state
            .users
            .values()
            .find(|row| normalized(row.user.email.as_ref()) == wanted)
            .and_then(|row| state.live_user(row.user.id))
            .cloned();
        ready(Ok(found))
    }

    fn find_deleted_user_by_email<'a>(
        &'a self,
        email: &'a Email,
    ) -> BoxFuture<'a, Result<Option<UserId>, StoreError>> {
        let state = self.lock();
        let wanted = normalized(Some(email));
        let found = state
            .users
            .values()
            .find(|row| normalized(row.user.email.as_ref()) == wanted)
            .map(|row| row.user.id)
            .filter(|id| state.user_is_deleted(*id));
        ready(Ok(found))
    }

    fn replace_email_sign_in<'a>(
        &'a self,
        challenge: &'a Challenge,
        pending: &'a PendingEmailSignIn,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        let mut state = self.lock();
        if !state.challenge_is_valid(challenge) {
            return ready(Err(StoreError::Constraint));
        }
        // PWL-1: the batch runs under one lock. Thus no concurrent batch comes between the
        // end of the earlier challenges and the write.
        let wanted = normalized(Some(&pending.email));
        let now = challenge.created_at;
        let ids: Vec<ChallengeId> = state
            .email_sign_ins
            .iter()
            .filter(|(_, row)| normalized(Some(&row.email)) == wanted)
            .map(|(id, _)| *id)
            .collect();
        for id in ids {
            // PWL-1: the expiry is the time of creation. Thus no claim time can undo the end.
            if let Some(earlier) = state.challenges.get_mut(&id).filter(|c| c.expires_at > now) {
                earlier.expires_at = earlier.created_at;
            }
        }
        state.challenges.insert(challenge.id, challenge.clone());
        state.email_sign_ins.insert(challenge.id, pending.clone());
        ready(Ok(()))
    }

    fn find_email_sign_in_by_token<'a>(
        &'a self,
        digest: &'a TokenDigest,
    ) -> BoxFuture<'a, Result<Option<(Challenge, PendingEmailSignIn)>, StoreError>> {
        let state = self.lock();
        let found = state
            .challenges
            .values()
            .find(|c| c.secret_digest.map(|d| *d.as_bytes()) == Some(*digest.as_bytes()))
            .and_then(|c| state.email_sign_in(c.id));
        ready(Ok(found))
    }

    fn find_email_sign_in(
        &self,
        id: ChallengeId,
    ) -> BoxFuture<'_, Result<Option<(Challenge, PendingEmailSignIn)>, StoreError>> {
        ready(Ok(self.lock().email_sign_in(id)))
    }

    fn mark_email_verified<'a>(
        &'a self,
        user: UserId,
        email: &'a Email,
        at: Timestamp,
    ) -> BoxFuture<'a, Result<bool, StoreError>> {
        let mut state = self.lock();
        // PWL-1: the store verifies only the address of the challenge.
        let same = state
            .live_user(user)
            .is_some_and(|row| normalized(row.email.as_ref()) == normalized(Some(email)));
        if same && let Some(row) = state.users.get_mut(&user) {
            row.user.email_verified_at.get_or_insert(at);
        }
        ready(Ok(same))
    }
}
