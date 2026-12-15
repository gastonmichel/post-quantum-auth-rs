//! `PasswordlessStore` in memory (PWL-1, PWL-3, STO-12).

use pqauth_core::challenge::Challenge;
use pqauth_core::ports::BoxFuture;
use pqauth_core::session::{Rotation, Session, SessionRows};
use pqauth_core::store::{StoreError, TokenDigest};
use pqauth_core::user::User;
use pqauth_passwordless::store::{Handoff, OpenHandoff, PasswordlessStore, PendingEmailSignIn};
use pqauth_types::{ChallengeId, Email, SessionId, Timestamp, UserId};

use super::{MemoryStore, State, live, normalized, open, ready};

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

    /// Counts the handoff rows of `user` for the plan of a purge (PWL-7, STO-19).
    pub(super) fn handoff_count(&self, user: UserId) -> usize {
        self.handoffs
            .values()
            .filter_map(|row| self.sessions.get(&row.session_id))
            .filter(|row| row.session.user_id == user)
            .count()
    }

    /// Counts the step-up rows of `user` for the plan of a purge (SES-5, STO-19).
    pub(super) fn step_up_count(&self, user: UserId) -> usize {
        self.step_ups
            .values()
            .filter_map(|session| self.sessions.get(session))
            .filter(|row| row.session.user_id == user)
            .count()
    }

    /// Gives `true` if `source` is a valid session of `user` at `now` (PWL-7, SES-2, STO-19).
    fn source_is_valid(&self, source: SessionId, user: UserId, now: Timestamp) -> bool {
        self.live_user(user).is_some()
            && self
                .sessions
                .get(&source)
                .is_some_and(|row| row.session.user_id == user && live(&row.session, now))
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

    fn replace_handoff<'a>(
        &'a self,
        challenge: &'a Challenge,
        handoff: &'a Handoff,
    ) -> BoxFuture<'a, Result<bool, StoreError>> {
        let mut state = self.lock();
        let Some(user) = challenge.user_id else {
            return ready(Err(StoreError::Constraint));
        };
        if !state.source_is_valid(handoff.session_id, user, challenge.created_at) {
            return ready(Ok(false));
        }
        if !state.challenge_is_valid(challenge) {
            return ready(Err(StoreError::Constraint));
        }
        let earlier: Vec<ChallengeId> = state
            .handoffs
            .iter()
            .filter(|(_, row)| row.session_id == handoff.session_id)
            .map(|(id, _)| *id)
            .collect();
        for id in earlier {
            state.challenges.remove(&id);
            state.skip_refused.remove(&id);
            state.handoffs.remove(&id);
        }
        state.challenges.insert(challenge.id, challenge.clone());
        state.handoffs.insert(challenge.id, *handoff);
        ready(Ok(true))
    }

    fn find_handoff<'a>(
        &'a self,
        digest: &'a TokenDigest,
        now: Timestamp,
    ) -> BoxFuture<'a, Result<Option<OpenHandoff>, StoreError>> {
        let state = self.lock();
        let find = || {
            let challenge = state.challenges.values().find(|c| {
                c.secret_digest.map(|d| *d.as_bytes()) == Some(*digest.as_bytes()) && open(c, now)
            })?;
            let handoff = state.handoffs.get(&challenge.id)?;
            let row = state
                .sessions
                .get(&handoff.session_id)
                .filter(|row| live(&row.session, now))?;
            Some(OpenHandoff {
                challenge_id: challenge.id,
                code_challenge: handoff.code_challenge,
                session: row.session.clone(),
                methods: row.methods.clone(),
                user: state.live_user(row.session.user_id)?.clone(),
            })
        };
        ready(Ok(find()))
    }

    fn exchange_handoff<'a>(
        &'a self,
        challenge: ChallengeId,
        source: SessionId,
        rows: &'a SessionRows,
        now: Timestamp,
    ) -> BoxFuture<'a, Result<bool, StoreError>> {
        let mut state = self.lock();
        let claimable = state.source_is_valid(source, rows.session.user_id, now)
            && state
                .challenges
                .get(&challenge)
                .is_some_and(|c| open(c, now) && state.challenge_user_is_live(c));
        if !claimable {
            return ready(Ok(false));
        }
        // STO-3: each check comes before the first write.
        if let Err(error) = state.insert_session(rows) {
            return ready(Err(error));
        }
        if let Some(row) = state.challenges.get_mut(&challenge) {
            row.consumed_at = Some(now);
        }
        ready(Ok(true))
    }

    fn replace_step_up<'a>(
        &'a self,
        challenge: &'a Challenge,
        session: SessionId,
        email: &'a Email,
    ) -> BoxFuture<'a, Result<bool, StoreError>> {
        let mut state = self.lock();
        let Some(user) = challenge.user_id else {
            return ready(Err(StoreError::Constraint));
        };
        let verified = state.live_user(user).is_some_and(|row| {
            row.email_verified_at.is_some()
                && normalized(row.email.as_ref()) == normalized(Some(email))
        });
        if !verified || !state.source_is_valid(session, user, challenge.created_at) {
            return ready(Ok(false));
        }
        if !state.challenge_is_valid(challenge) {
            return ready(Err(StoreError::Constraint));
        }
        let earlier: Vec<ChallengeId> = state
            .step_ups
            .iter()
            .filter(|(_, row)| **row == session)
            .map(|(id, _)| *id)
            .collect();
        for id in earlier {
            state.challenges.remove(&id);
            state.step_ups.remove(&id);
        }
        state.challenges.insert(challenge.id, challenge.clone());
        state.step_ups.insert(challenge.id, session);
        ready(Ok(true))
    }

    fn find_step_up<'a>(
        &'a self,
        digest: &'a TokenDigest,
    ) -> BoxFuture<'a, Result<Option<(Challenge, SessionId)>, StoreError>> {
        let state = self.lock();
        let find = || {
            let challenge = state
                .challenges
                .values()
                .find(|c| c.secret_digest.map(|d| *d.as_bytes()) == Some(*digest.as_bytes()))
                .filter(|c| state.challenge_user_is_live(c))?;
            let session = state
                .step_ups
                .get(&challenge.id)
                .filter(|session| state.sessions.contains_key(session))?;
            Some((challenge.clone(), *session))
        };
        ready(Ok(find()))
    }

    fn complete_step_up<'a>(
        &'a self,
        challenge: ChallengeId,
        session: &'a Session,
        old: &'a TokenDigest,
        rotation: &'a Rotation,
        now: Timestamp,
    ) -> BoxFuture<'a, Result<bool, StoreError>> {
        let mut state = self.lock();
        let claimable = state.source_is_valid(session.id, session.user_id, now)
            && state
                .challenges
                .get(&challenge)
                .is_some_and(|c| open(c, now) && state.challenge_user_is_live(c));
        if !claimable {
            return ready(Ok(false));
        }
        // STO-3: the rotation does not apply, or it applies and the claim applies too.
        match state.rotate(session.id, old, rotation) {
            Ok(true) => {}
            other => return ready(other),
        }
        if let Some(row) = state.challenges.get_mut(&challenge) {
            row.consumed_at = Some(now);
        }
        ready(Ok(true))
    }
}
