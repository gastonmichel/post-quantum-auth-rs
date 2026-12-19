//! The logout requests of `OAuthProviderStore` in memory (OAP-14).

use std::collections::BTreeMap;

use pqauth_core::challenge::Challenge;
use pqauth_core::store::StoreError;
use pqauth_oauth_provider::store::{LogoutConfirmed, LogoutRequest};
use pqauth_types::{ChallengeId, OAuthClientId, SessionId, Timestamp, UserId};

use super::snapshot::Builder;
use super::{State, open};

/// The rows of the logout requests.
#[derive(Debug, Default)]
pub(super) struct Rows(BTreeMap<ChallengeId, LogoutRequest>);

impl Rows {
    /// Adds the logout requests to a snapshot (API-6).
    pub(super) fn snapshot(&self, out: &mut Builder) {
        out.revealed("oauth_logouts", &self.0);
    }

    /// Deletes the rows of a client, as `ON DELETE CASCADE` does (STO-14).
    pub(super) fn delete_client(&mut self, id: OAuthClientId) {
        self.0.retain(|_, row| row.client_id != Some(id));
    }
}

impl State {
    /// Removes each session that does not exist from the rows, as `ON DELETE SET NULL` does. Also
    /// deletes each row whose challenge does not exist, as `ON DELETE CASCADE` does (STO-14).
    pub(super) fn clean_logout_requests(&mut self) {
        let (sessions, challenges) = (&self.sessions, &self.challenges);
        let rows = &mut self.oauth_provider.logouts.0;
        rows.retain(|challenge, _| challenges.contains_key(challenge));
        for row in rows.values_mut() {
            row.session_id = row.session_id.filter(|id| sessions.contains_key(id));
        }
    }

    pub(super) fn create_logout(
        &mut self,
        challenge: &Challenge,
        request: &LogoutRequest,
    ) -> Result<(), StoreError> {
        let client = request.client_id;
        if !self.challenge_is_valid(challenge)
            || !client.is_none_or(|id| self.oauth_provider.has_client(id))
        {
            return Err(StoreError::Constraint);
        }
        self.challenges.insert(challenge.id, challenge.clone());
        let rows = &mut self.oauth_provider.logouts.0;
        rows.insert(challenge.id, request.clone());
        Ok(())
    }

    pub(super) fn logout(&self, id: ChallengeId) -> Option<(Challenge, LogoutRequest)> {
        let request = self.oauth_provider.logouts.0.get(&id)?;
        Some((self.challenges.get(&id)?.clone(), request.clone()))
    }

    pub(super) fn confirm_logout(
        &mut self,
        id: ChallengeId,
        session: Option<(UserId, SessionId)>,
        now: Timestamp,
    ) -> LogoutConfirmed {
        // The deletion of the client deletes the request, but not its challenge (STO-14).
        if !self.oauth_provider.logouts.0.contains_key(&id) {
            return LogoutConfirmed::Gone;
        }
        let challenge = self.challenges.get_mut(&id);
        let Some(challenge) = challenge.filter(|challenge| open(challenge, now)) else {
            return LogoutConfirmed::Gone;
        };
        challenge.consumed_at = Some(now);
        let session_ended = session.is_some_and(|(user, session)| {
            let row = self.sessions.get(&session);
            row.is_some_and(|row| row.session.user_id == user)
                && self.sessions.remove(&session).is_some()
        });
        LogoutConfirmed::Done { session_ended }
    }
}
