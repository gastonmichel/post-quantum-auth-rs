//! The requests, the codes and the consents of `OAuthProviderStore` in memory (OAP-7).

use std::collections::BTreeMap;

use pqauth_core::challenge::Challenge;
use pqauth_core::store::{StoreError, TokenDigest};
use pqauth_oauth_provider::store::{
    Approval, Approved, AuthorizationCode, AuthorizationRequest, ConsentStep, ListedConsent,
    StoredConsent,
};
use pqauth_types::{ChallengeId, OAuthClientId, OAuthConsentId, OAuthResourceId, UserId};

use super::snapshot::Builder;
use super::{State, live, open};

/// The rows of the authorizations.
#[derive(Debug, Default)]
pub(super) struct Rows {
    requests: BTreeMap<ChallengeId, AuthorizationRequest>,
    /// A row with a challenge or a session that does not exist is not used, as a row of
    /// `handoffs`.
    codes: BTreeMap<ChallengeId, AuthorizationCode>,
    consents: BTreeMap<OAuthConsentId, StoredConsent>,
}

impl Rows {
    /// Adds the requests, the codes and the consents to a snapshot (API-6).
    #[deny(unused_variables)]
    pub(super) fn snapshot(&self, out: &mut Builder) {
        let Self {
            requests,
            codes,
            consents,
        } = self;
        out.revealed("oauth_requests", requests);
        out.revealed("oauth_codes", codes);
        out.table("oauth_consents", consents);
    }

    fn consent(
        &self,
        user: UserId,
        client: OAuthClientId,
        resource: Option<OAuthResourceId>,
    ) -> Option<&StoredConsent> {
        self.consents.values().find(|row| {
            row.user_id == user && row.client_id == client && row.resource_id == resource
        })
    }

    /// Deletes the rows of a client, as `ON DELETE CASCADE` does (STO-14).
    pub(super) fn delete_client(&mut self, id: OAuthClientId) {
        self.requests.retain(|_, row| row.client_id != id);
        self.codes.retain(|_, row| row.client_id != id);
        self.consents.retain(|_, row| row.client_id != id);
    }

    /// Deletes the rows of a resource, as `ON DELETE CASCADE` does (STO-14).
    pub(super) fn delete_resource(&mut self, id: OAuthResourceId) {
        self.requests.retain(|_, row| row.resource_id != Some(id));
        self.codes.retain(|_, row| row.resource_id != Some(id));
        self.consents.retain(|_, row| row.resource_id != Some(id));
    }

    /// Deletes the requests and the codes of each challenge that does not stay, as `ON DELETE
    /// CASCADE` does (STO-14).
    pub(super) fn retain_challenges(&mut self, stays: impl Fn(&ChallengeId) -> bool) {
        self.requests.retain(|id, _| stays(id));
        self.codes.retain(|id, _| stays(id));
    }

    /// Deletes the consents of a user, as `ON DELETE CASCADE` does (STO-14).
    pub(super) fn delete_user(&mut self, id: UserId) {
        self.consents.retain(|_, row| row.user_id != id);
    }
}

impl State {
    fn parents_exist(&self, client: OAuthClientId, resource: Option<OAuthResourceId>) -> bool {
        let tables = &self.oauth_provider;
        tables.has_client(client) && resource.is_none_or(|id| tables.has_resource(id))
    }

    pub(super) fn create_request(
        &mut self,
        challenge: &Challenge,
        request: &AuthorizationRequest,
    ) -> Result<(), StoreError> {
        if !self.challenge_is_valid(challenge)
            || !self.parents_exist(request.client_id, request.resource_id)
        {
            return Err(StoreError::Constraint);
        }
        self.challenges.insert(challenge.id, challenge.clone());
        let rows = &mut self.oauth_provider.authorizations;
        rows.requests.insert(challenge.id, request.clone());
        Ok(())
    }

    pub(super) fn request(&self, id: ChallengeId) -> Option<(Challenge, AuthorizationRequest)> {
        let request = self.oauth_provider.authorizations.requests.get(&id)?;
        Some((self.challenges.get(&id)?.clone(), request.clone()))
    }

    pub(super) fn consent(
        &self,
        user: UserId,
        client: OAuthClientId,
        resource: Option<OAuthResourceId>,
    ) -> Option<StoredConsent> {
        let rows = &self.oauth_provider.authorizations;
        rows.consent(user, client, resource).cloned()
    }

    pub(super) fn approve(&mut self, approval: Approval<'_>) -> Result<Approved, StoreError> {
        let (code, now) = (approval.code, approval.challenge.created_at);
        let user = approval.challenge.user_id.ok_or(StoreError::Constraint)?;
        let request = self.challenges.get(&approval.request);
        let session = self.sessions.get(&code.session_id).map(|row| &row.session);
        if self.live_user(user).is_none()
            || !request.is_some_and(|challenge| open(challenge, now))
            || !session.is_some_and(|session| session.user_id == user && live(session, now))
        {
            return Ok(Approved::Gone);
        }
        let tables = &self.oauth_provider;
        let consent = tables
            .authorizations
            .consent(user, code.client_id, code.resource_id);
        let is_same = tables.is_same(approval.client, approval.resource)
            && (approval.consent != ConsentStep::Examine
                || consent.is_some_and(|consent| consent.has_scopes(&code.scopes)));
        if !is_same {
            return Ok(Approved::Stale);
        }
        if !self.challenge_is_valid(approval.challenge) {
            return Err(StoreError::Constraint);
        }
        let mut consent_changed = false;
        if let ConsentStep::Write(id) = approval.consent {
            let mut row = consent.cloned().unwrap_or(StoredConsent {
                id,
                user_id: user,
                client_id: code.client_id,
                resource_id: code.resource_id,
                scopes: Vec::new(),
                created_at: now,
                updated_at: now,
            });
            let count = row.scopes.len();
            row.scopes.extend_from_slice(&code.scopes);
            row.scopes.sort_unstable();
            row.scopes.dedup();
            if consent.is_none() || row.scopes.len() > count {
                consent_changed = true;
                row.updated_at = now;
                let rows = &mut self.oauth_provider.authorizations;
                rows.consents.insert(row.id, row);
            }
        }
        if let Some(request) = self.challenges.get_mut(&approval.request) {
            request.consumed_at = Some(now);
        }
        let challenge = approval.challenge;
        self.challenges.insert(challenge.id, challenge.clone());
        let rows = &mut self.oauth_provider.authorizations;
        rows.codes.insert(challenge.id, code.clone());
        Ok(Approved::Done { consent_changed })
    }

    fn codes(&self) -> impl Iterator<Item = (&Challenge, &AuthorizationCode)> {
        let rows = self.oauth_provider.authorizations.codes.iter();
        rows.filter(|(_, code)| self.sessions.contains_key(&code.session_id))
            .filter_map(|(id, code)| Some((self.challenges.get(id)?, code)))
    }

    pub(super) fn code(&self, digest: &TokenDigest) -> Option<(Challenge, AuthorizationCode)> {
        let is_wanted = |challenge: &Challenge| {
            let found = challenge.secret_digest.map(|digest| *digest.as_bytes());
            found == Some(*digest.as_bytes())
        };
        self.codes()
            .find(|(challenge, _)| is_wanted(challenge) && self.challenge_user_is_live(challenge))
            .map(|(challenge, code)| (challenge.clone(), code.clone()))
    }

    pub(super) fn consents(
        &self,
        user: UserId,
        after: Option<OAuthConsentId>,
        limit: u32,
    ) -> Vec<ListedConsent> {
        let tables = &self.oauth_provider;
        let rows = tables.authorizations.consents.values();
        rows.filter(|row| row.user_id == user && after.is_none_or(|after| row.id > after))
            .take(usize::try_from(limit).unwrap_or(usize::MAX))
            .filter_map(|row| tables.listed(row))
            .collect()
    }

    pub(super) fn remove_consent(
        &mut self,
        user: UserId,
        id: OAuthConsentId,
    ) -> Option<StoredConsent> {
        self.live_user(user)?;
        let rows = &mut self.oauth_provider.authorizations;
        rows.consents.get(&id).filter(|row| row.user_id == user)?;
        let consent = rows.consents.remove(&id)?;
        let challenges = &mut self.challenges;
        let sessions = &self.sessions;
        rows.codes.retain(|challenge, code| {
            let is_open = challenges.get(challenge).is_some_and(|challenge| {
                challenge.user_id == Some(user) && challenge.consumed_at.is_none()
            });
            // The end of a session deletes its codes, but not their challenges (STO-14).
            let is_removed = is_open
                && sessions.contains_key(&code.session_id)
                && code.client_id == consent.client_id
                && code.resource_id == consent.resource_id;
            if is_removed {
                challenges.remove(challenge);
            }
            !is_removed
        });
        let (client, resource) = (consent.client_id, consent.resource_id);
        let tokens = &mut self.oauth_provider.tokens;
        tokens.delete_consented(user, client, resource);
        Some(consent)
    }

    /// The counts of the codes, their scopes, the consents and their scopes of a user (STO-19).
    pub(super) fn count_authorizations(&self, user: UserId) -> [usize; 4] {
        let codes: Vec<_> = self
            .codes()
            .filter(|(challenge, _)| challenge.user_id == Some(user))
            .map(|(_, code)| code.scopes.len())
            .collect();
        let consents = self.oauth_provider.authorizations.consents.values();
        let consents: Vec<_> = consents
            .filter(|row| row.user_id == user)
            .map(|row| row.scopes.len())
            .collect();
        [
            codes.len(),
            codes.iter().sum(),
            consents.len(),
            consents.iter().sum(),
        ]
    }
}
