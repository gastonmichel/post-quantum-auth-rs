//! `OAuthClientStore` in memory (OAC-1, OAC-5, OAC-6).

use pqauth_core::challenge::{Challenge, ChallengePurpose};
use pqauth_core::ports::BoxFuture;
use pqauth_core::store::{StoreError, TokenDigest};
use pqauth_core::user::User;
use pqauth_crypto::seal::Sealed;
use pqauth_oauth_client::store::{Identity, LinkGuard, OAuthClientStore, OAuthFlow, SealedTokens};
use pqauth_types::{ChallengeId, Email, IdentityId, Timestamp, UserId};

use super::{MemoryStore, State, normalized, ready};

/// A row of the table `pqauth_identities` with its rows of `pqauth_identity_scopes`.
#[derive(Debug)]
pub(super) struct IdentityRow {
    pub(super) identity: Identity,
    pub(super) scopes: Vec<String>,
    /// The end of the claim of a refresh (OAC-6).
    refresh_until: Option<Timestamp>,
}

impl IdentityRow {
    fn new(identity: &Identity, scopes: &[String]) -> Self {
        Self {
            identity: identity.clone(),
            scopes: sorted(scopes),
            refresh_until: None,
        }
    }

    /// Deletes the sealed tokens (OAC-6).
    pub(super) fn erase_tokens(&mut self) {
        self.identity.tokens = None;
        self.refresh_until = None;
    }

    fn has_refresh(&self, refresh: &Sealed) -> bool {
        let tokens = self.identity.tokens.as_ref();
        tokens.and_then(|tokens| tokens.refresh.as_ref()) == Some(refresh)
    }
}

fn sorted(scopes: &[String]) -> Vec<String> {
    let mut scopes = scopes.to_vec();
    scopes.sort_unstable();
    scopes
}

impl State {
    /// The constraints of a new identity: a new identifier, a new pair `(provider, subject)`
    /// and a user that exists (STO-14).
    fn identity_is_valid(&self, new: &Identity) -> bool {
        !self.identities.contains_key(&new.id)
            && !self.identities.values().any(|row| {
                row.identity.provider == new.provider && row.identity.subject == new.subject
            })
    }

    /// Gives `true` if the flow row of `id` exists: no cascade deleted it (STO-14).
    pub(super) fn oauth_flow(&self, id: ChallengeId) -> Option<&OAuthFlow> {
        self.oauth_flows.get(&id).filter(|flow| {
            flow.link.is_none_or(|link| {
                self.users.contains_key(&link.user_id)
                    && self.sessions.contains_key(&link.session_id)
            }) && flow
                .step_up
                .is_none_or(|session| self.sessions.contains_key(&session))
        })
    }

    fn user_with_address(&self, email: &Email) -> Option<UserId> {
        let wanted = normalized(Some(email));
        self.users
            .values()
            .find(|row| normalized(row.user.email.as_ref()) == wanted)
            .map(|row| row.user.id)
    }
}

impl OAuthClientStore for MemoryStore {
    fn create_flow<'a>(
        &'a self,
        challenge: &'a Challenge,
        flow: &'a OAuthFlow,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        let mut state = self.lock();
        let owner_exists = flow.link.is_none_or(|link| {
            state.users.contains_key(&link.user_id) && state.sessions.contains_key(&link.session_id)
        }) && flow
            .step_up
            .is_none_or(|session| state.sessions.contains_key(&session));
        if !state.challenge_is_valid(challenge) || !owner_exists {
            return ready(Err(StoreError::Constraint));
        }
        state.challenges.insert(challenge.id, challenge.clone());
        let flow = OAuthFlow {
            scopes: sorted(&flow.scopes),
            ..flow.clone()
        };
        state.oauth_flows.insert(challenge.id, flow);
        ready(Ok(()))
    }

    fn find_flow<'a>(
        &'a self,
        digest: &'a TokenDigest,
    ) -> BoxFuture<'a, Result<Option<(Challenge, OAuthFlow)>, StoreError>> {
        let state = self.lock();
        let found = state
            .challenges
            .values()
            .find(|c| c.secret_digest.map(|d| *d.as_bytes()) == Some(*digest.as_bytes()))
            .and_then(|c| Some((c.clone(), state.oauth_flow(c.id)?.clone())));
        ready(Ok(found))
    }

    fn find_id_token_challenge<'a>(
        &'a self,
        digest: &'a TokenDigest,
    ) -> BoxFuture<'a, Result<Option<Challenge>, StoreError>> {
        let state = self.lock();
        let found = state.challenges.values().find(|c| {
            c.purpose == ChallengePurpose::IdTokenSignIn
                && c.secret_digest.map(|d| *d.as_bytes()) == Some(*digest.as_bytes())
                && c.user_id.is_none()
        });
        ready(Ok(found.cloned()))
    }

    fn find_identity<'a>(
        &'a self,
        provider: &'a str,
        subject: &'a str,
    ) -> BoxFuture<'a, Result<Option<Identity>, StoreError>> {
        let state = self.lock();
        let found = state
            .identities
            .values()
            .map(|row| &row.identity)
            .find(|row| row.provider == provider && row.subject == subject)
            .filter(|row| state.live_user(row.user_id).is_some())
            .cloned();
        ready(Ok(found))
    }

    fn find_user_by_email<'a>(
        &'a self,
        email: &'a Email,
    ) -> BoxFuture<'a, Result<Option<User>, StoreError>> {
        let state = self.lock();
        let found = state
            .user_with_address(email)
            .and_then(|id| state.live_user(id))
            .cloned();
        ready(Ok(found))
    }

    fn find_deleted_user_by_email<'a>(
        &'a self,
        email: &'a Email,
    ) -> BoxFuture<'a, Result<Option<UserId>, StoreError>> {
        let state = self.lock();
        let found = state
            .user_with_address(email)
            .filter(|id| state.user_is_deleted(*id));
        ready(Ok(found))
    }

    fn create_user_with_identity<'a>(
        &'a self,
        user: &'a User,
        identity: &'a Identity,
        scopes: &'a [String],
        created_at: Timestamp,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        let mut state = self.lock();
        let valid = identity.user_id == user.id
            && !state.user_is_duplicate(user)
            && state.identity_is_valid(identity);
        if !valid {
            return ready(Err(StoreError::Constraint));
        }
        state.insert_user_rows(user.clone());
        state.user_created_at.insert(user.id, created_at);
        let row = IdentityRow::new(identity, scopes);
        state.identities.insert(identity.id, row);
        ready(Ok(()))
    }

    fn link_identity<'a>(
        &'a self,
        identity: &'a Identity,
        scopes: &'a [String],
        guard: LinkGuard<'a>,
    ) -> BoxFuture<'a, Result<bool, StoreError>> {
        let mut state = self.lock();
        let permitted = state
            .live_user(identity.user_id)
            .is_some_and(|user| match guard {
                LinkGuard::Session(session) => state
                    .sessions
                    .get(&session)
                    .is_some_and(|row| row.session.user_id == user.id),
                LinkGuard::VerifiedEmail(email) => {
                    user.email_verified_at.is_some()
                        && normalized(user.email.as_ref()) == normalized(Some(email))
                }
            });
        if !permitted {
            return ready(Ok(false));
        }
        if !state.identity_is_valid(identity) {
            return ready(Err(StoreError::Constraint));
        }
        let row = IdentityRow::new(identity, scopes);
        state.identities.insert(identity.id, row);
        ready(Ok(true))
    }

    fn update_identity<'a>(
        &'a self,
        identity: &'a Identity,
        scopes: &'a [String],
    ) -> BoxFuture<'a, Result<bool, StoreError>> {
        let mut state = self.lock();
        let live = state
            .identities
            .get(&identity.id)
            .is_some_and(|row| state.live_user(row.identity.user_id).is_some());
        let Some(row) = state.identities.get_mut(&identity.id).filter(|_| live) else {
            return ready(Ok(false));
        };
        row.identity.email.clone_from(&identity.email);
        row.identity.email_verified = identity.email_verified;
        row.identity.tokens.clone_from(&identity.tokens);
        row.identity.updated_at = identity.updated_at;
        row.scopes = sorted(scopes);
        row.refresh_until = None;
        ready(Ok(true))
    }

    fn list_identities(
        &self,
        user: UserId,
    ) -> BoxFuture<'_, Result<Vec<(Identity, Vec<String>)>, StoreError>> {
        let state = self.lock();
        let mut rows: Vec<_> = state
            .identities
            .values()
            .filter(|row| row.identity.user_id == user)
            .filter(|_| state.live_user(user).is_some())
            .map(|row| (row.identity.clone(), row.scopes.clone()))
            .collect();
        rows.sort_by_key(|(row, _)| (row.created_at, row.id));
        ready(Ok(rows))
    }

    fn delete_identity(
        &self,
        user: UserId,
        id: IdentityId,
        other: Option<IdentityId>,
    ) -> BoxFuture<'_, Result<bool, StoreError>> {
        let mut state = self.lock();
        let owned = |id: &IdentityId| {
            state
                .identities
                .get(id)
                .is_some_and(|row| row.identity.user_id == user)
        };
        let live = state.live_user(user).is_some();
        let permitted =
            live && owned(&id) && other.is_none_or(|other| other != id && owned(&other));
        if permitted {
            state.identities.remove(&id);
        }
        ready(Ok(permitted))
    }

    fn claim_refresh<'a>(
        &'a self,
        id: IdentityId,
        refresh: &'a Sealed,
        now: Timestamp,
        until: Timestamp,
    ) -> BoxFuture<'a, Result<bool, StoreError>> {
        let mut state = self.lock();
        let free = state.identities.get_mut(&id).filter(|row| {
            row.has_refresh(refresh) && row.refresh_until.is_none_or(|claimed| claimed <= now)
        });
        let claimed = free.is_some();
        if let Some(row) = free {
            row.refresh_until = Some(until);
        }
        ready(Ok(claimed))
    }

    fn finish_refresh<'a>(
        &'a self,
        id: IdentityId,
        refresh: &'a Sealed,
        tokens: &'a SealedTokens,
        scopes: Option<&'a [String]>,
        now: Timestamp,
    ) -> BoxFuture<'a, Result<bool, StoreError>> {
        let mut state = self.lock();
        let Some(row) = state
            .identities
            .get_mut(&id)
            .filter(|row| row.has_refresh(refresh))
        else {
            return ready(Ok(false));
        };
        row.identity.tokens = Some(tokens.clone());
        row.identity.updated_at = now;
        row.refresh_until = None;
        if let Some(scopes) = scopes {
            row.scopes = sorted(scopes);
        }
        ready(Ok(true))
    }

    fn release_refresh<'a>(
        &'a self,
        id: IdentityId,
        refresh: &'a Sealed,
        until: Timestamp,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        let mut state = self.lock();
        if let Some(row) = state
            .identities
            .get_mut(&id)
            .filter(|row| row.has_refresh(refresh) && row.refresh_until == Some(until))
        {
            row.refresh_until = None;
        }
        ready(Ok(()))
    }

    fn count_sealed_with_key_version(
        &self,
        version: u32,
    ) -> BoxFuture<'_, Result<u64, StoreError>> {
        let state = self.lock();
        let identities = state.identities.values().filter(|row| {
            let tokens = row.identity.tokens.as_ref();
            tokens.and_then(|tokens| tokens.access.key_version()) == Some(version)
        });
        let flows = state.oauth_flows.keys().filter(|id| {
            let flow = state.oauth_flow(**id);
            flow.and_then(|flow| flow.verifier.key_version()) == Some(version)
        });
        ready(Ok(super::count(identities.count() + flows.count())))
    }
}
