//! The grants and the tokens of `OAuthProviderStore` in memory (OAP-12).

use std::collections::BTreeMap;

use pqauth_core::store::{StoreError, TokenDigest};
use pqauth_oauth_provider::store::{
    Exchange, LiveAccessToken, NewAccessToken, NewRefreshToken, Parents, Refresh, RefreshStep,
    StoredClient, StoredGrant, StoredRefreshToken, StoredResource, TokenGrant, UserProfile,
};
use pqauth_types::{ChallengeId, OAuthClientId, OAuthGrantId, OAuthResourceId, Timestamp, UserId};

use super::snapshot::Builder;
use super::{State, live, open};

/// A row of `pqauth_oauth_refresh_tokens`.
#[derive(Debug)]
struct RefreshRow {
    grant_id: OAuthGrantId,
    token: StoredRefreshToken,
}

/// A row of `pqauth_oauth_access_tokens` with its scopes.
#[derive(Debug)]
struct AccessRow {
    client_id: OAuthClientId,
    grant_id: Option<OAuthGrantId>,
    resource_id: Option<OAuthResourceId>,
    scopes: Vec<String>,
    created_at: Timestamp,
    expires_at: Timestamp,
}

/// The rows of the token endpoint. [`State::delete_grants_of_ended_sessions`] deletes a grant with
/// its session.
#[derive(Debug, Default)]
pub(super) struct Rows {
    grants: BTreeMap<OAuthGrantId, StoredGrant>,
    refresh: BTreeMap<[u8; 32], RefreshRow>,
    access: BTreeMap<[u8; 32], AccessRow>,
}

impl Rows {
    /// Adds the grants and the tokens to a snapshot (API-6).
    #[deny(unused_variables)]
    pub(super) fn snapshot(&self, out: &mut Builder) {
        let Self {
            grants,
            refresh,
            access,
        } = self;
        out.table("oauth_grants", grants);
        out.table("oauth_refresh_tokens", refresh);
        out.table("oauth_access_tokens", access);
    }

    /// Deletes the tokens that have no grant, as `ON DELETE CASCADE` does (STO-14).
    fn cascade(&mut self) {
        let grants = &self.grants;
        self.refresh
            .retain(|_, row| grants.contains_key(&row.grant_id));
        self.access
            .retain(|_, row| row.grant_id.is_none_or(|id| grants.contains_key(&id)));
    }

    pub(super) fn delete_client(&mut self, id: OAuthClientId) {
        self.grants.retain(|_, row| row.client_id != id);
        self.access.retain(|_, row| row.client_id != id);
        self.cascade();
    }

    pub(super) fn delete_resource(&mut self, id: OAuthResourceId) {
        self.grants.retain(|_, row| row.resource_id != Some(id));
        self.access.retain(|_, row| row.resource_id != Some(id));
        self.cascade();
    }

    pub(super) fn delete_user(&mut self, id: UserId) {
        self.grants.retain(|_, row| row.user_id != id);
        self.cascade();
    }

    pub(super) fn delete_consented(
        &mut self,
        user: UserId,
        client: OAuthClientId,
        resource: Option<OAuthResourceId>,
    ) {
        self.grants.retain(|_, row| {
            row.user_id != user || row.client_id != client || row.resource_id != resource
        });
        self.cascade();
    }

    /// The digest of each new token is unique (CRY-5).
    fn is_new(&self, refresh: Option<&NewRefreshToken>, access: Option<&NewAccessToken>) -> bool {
        !refresh.is_some_and(|token| self.refresh.contains_key(token.digest.as_bytes()))
            && !access.is_some_and(|token| self.access.contains_key(token.digest.as_bytes()))
    }

    fn insert_refresh(&mut self, grant_id: OAuthGrantId, new: &NewRefreshToken) {
        let token = StoredRefreshToken {
            created_at: new.created_at,
            expires_at: new.expires_at,
            used_at: None,
            repeated_at: None,
            successor_key_version: None,
        };
        let row = RefreshRow { grant_id, token };
        self.refresh.insert(*new.digest.as_bytes(), row);
    }

    fn insert_access(
        &mut self,
        client_id: OAuthClientId,
        grant_id: Option<OAuthGrantId>,
        new: &NewAccessToken,
    ) {
        let row = AccessRow {
            client_id,
            grant_id,
            resource_id: new.resource_id,
            scopes: new.scopes.clone(),
            created_at: new.created_at,
            expires_at: new.expires_at,
        };
        self.access.insert(*new.digest.as_bytes(), row);
    }

    fn revoke(&mut self, now: Timestamp, is_wanted: impl Fn(&StoredGrant) -> bool) -> u64 {
        let grants = self.grants.values_mut();
        let mut count = 0;
        for grant in grants.filter(|row| row.revoked_at.is_none() && is_wanted(row)) {
            grant.revoked_at = Some(now);
            count += 1;
        }
        count
    }
}

/// Deletes a maximum of `limit` rows that `is_ended` selects, in the sequence of `time`.
fn delete_some<K: Ord + Clone, R>(
    rows: &mut BTreeMap<K, R>,
    limit: u32,
    time: impl Fn(&R) -> Timestamp,
    is_ended: impl Fn(&K, &R) -> bool,
) -> u64 {
    let ended = rows.iter().filter(|(key, row)| is_ended(key, row));
    let mut ended: Vec<(Timestamp, K)> = ended.map(|(key, row)| (time(row), key.clone())).collect();
    ended.sort_unstable();
    ended.truncate(usize::try_from(limit).unwrap_or(usize::MAX));
    for (_, key) in &ended {
        rows.remove(key);
    }
    ended.len() as u64
}

impl State {
    /// Deletes each grant whose session does not exist, as `ON DELETE CASCADE` does (STO-14).
    pub(super) fn delete_grants_of_ended_sessions(&mut self) {
        let sessions = &self.sessions;
        let rows = &mut self.oauth_provider.tokens;
        rows.grants
            .retain(|_, row| row.session_id.is_none_or(|id| sessions.contains_key(&id)));
        rows.cascade();
    }

    /// Gives the grant, only if its user is not deleted.
    fn grant(&self, id: OAuthGrantId) -> Option<&StoredGrant> {
        let grant = self.oauth_provider.tokens.grants.get(&id)?;
        self.live_user(grant.user_id).is_some().then_some(grant)
    }

    /// Examines the rows of a batch again.
    fn parents_are_same(&self, parents: &Parents<'_>, grant: &StoredGrant, now: Timestamp) -> bool {
        let tables = &self.oauth_provider;
        let session = parents.session.is_none_or(|id| {
            let row = self.sessions.get(&id).map(|row| &row.session);
            row.is_some_and(|session| session.user_id == grant.user_id && live(session, now))
        });
        let consent = || self.consent(grant.user_id, grant.client_id, grant.resource_id);
        self.live_user(grant.user_id).is_some()
            && session
            && tables.is_same(parents.client, parents.resource)
            && (!parents.consent || consent().is_some_and(|row| row.has_scopes(&grant.scopes)))
    }

    pub(super) fn exchange_code(&mut self, exchange: Exchange<'_>) -> Result<bool, StoreError> {
        let (grant, now) = (exchange.grant, exchange.grant.created_at);
        let code = self.challenges.get(&grant.code_id);
        if !code.is_some_and(|challenge| open(challenge, now))
            || !self.parents_are_same(&exchange.parents, grant, now)
        {
            return Ok(false);
        }
        let rows = &mut self.oauth_provider.tokens;
        // The identifier and the code of each grant are unique.
        let mut grants = rows.grants.values();
        if grants.any(|row| row.id == grant.id || row.code_id == grant.code_id)
            || !rows.is_new(exchange.refresh, exchange.access)
        {
            return Err(StoreError::Constraint);
        }
        rows.grants.insert(grant.id, grant.clone());
        if let Some(token) = exchange.refresh {
            rows.insert_refresh(grant.id, token);
        }
        if let Some(token) = exchange.access {
            rows.insert_access(grant.client_id, Some(grant.id), token);
        }
        if let Some(code) = self.challenges.get_mut(&grant.code_id) {
            code.consumed_at = Some(now);
        }
        Ok(true)
    }

    pub(super) fn find_refresh_token(
        &self,
        digest: &TokenDigest,
    ) -> Option<(StoredRefreshToken, StoredGrant)> {
        let rows = &self.oauth_provider.tokens;
        let row = rows.refresh.get(digest.as_bytes())?;
        Some((row.token.clone(), self.grant(row.grant_id)?.clone()))
    }

    pub(super) fn refresh_grant(&mut self, refresh: Refresh<'_>) -> Result<bool, StoreError> {
        let (id, now) = (refresh.grant.id, refresh.now);
        let is_open = self.grant(id).is_some_and(|row| row.revoked_at.is_none());
        if !is_open || !self.parents_are_same(&refresh.parents, refresh.grant, now) {
            return Ok(false);
        }
        let rows = &mut self.oauth_provider.tokens;
        let successor = rows.refresh.get(refresh.successor.digest.as_bytes());
        let successor_is_open = successor.is_some_and(|row| {
            row.grant_id == id && row.token.used_at.is_none() && row.token.expires_at > now
        });
        let is_new = rows.is_new(
            matches!(refresh.step, RefreshStep::Use { .. }).then_some(refresh.successor),
            refresh.access,
        );
        let row = rows.refresh.get_mut(refresh.token.as_bytes());
        let Some(row) = row.filter(|row| row.grant_id == id) else {
            return Ok(false);
        };
        let applies = match refresh.step {
            RefreshStep::Use { .. } => row.token.used_at.is_none() && row.token.expires_at > now,
            RefreshStep::Repeat { used_after } => {
                successor_is_open
                    && row.token.repeated_at.is_none()
                    && row.token.used_at.is_some_and(|at| at > used_after)
            }
        };
        if !applies {
            return Ok(false);
        }
        if !is_new {
            return Err(StoreError::Constraint);
        }
        match refresh.step {
            RefreshStep::Use { key_version } => {
                row.token.used_at = Some(now);
                row.token.successor_key_version = Some(key_version);
                rows.insert_refresh(id, refresh.successor);
            }
            RefreshStep::Repeat { .. } => row.token.repeated_at = Some(now),
        }
        if let Some(token) = refresh.access {
            rows.insert_access(refresh.grant.client_id, Some(id), token);
        }
        Ok(true)
    }

    pub(super) fn create_client_token(
        &mut self,
        client: &StoredClient,
        resource: &StoredResource,
        token: Option<&NewAccessToken>,
    ) -> Result<bool, StoreError> {
        if !self.oauth_provider.is_same(client, Some(resource)) {
            return Ok(false);
        }
        let rows = &mut self.oauth_provider.tokens;
        if !rows.is_new(None, token) {
            return Err(StoreError::Constraint);
        }
        if let Some(token) = token {
            rows.insert_access(client.id, None, token);
        }
        Ok(true)
    }

    pub(super) fn find_access_token(
        &self,
        digest: &TokenDigest,
        now: Timestamp,
    ) -> Option<LiveAccessToken> {
        let rows = &self.oauth_provider.tokens;
        let row = rows.access.get(digest.as_bytes())?;
        let grant = match row.grant_id {
            None => None,
            Some(id) => {
                let grant = self.grant(id).filter(|row| row.revoked_at.is_none())?;
                let rows = &self.sessions;
                let is_live = |id| rows.get(&id).is_some_and(|row| live(&row.session, now));
                if !grant.session_id.is_none_or(is_live) {
                    return None;
                }
                Some(TokenGrant {
                    id,
                    user_id: grant.user_id,
                    session_id: grant.session_id,
                    authenticated_at: grant.authenticated_at,
                })
            }
        };
        (row.expires_at > now).then(|| LiveAccessToken {
            client_id: row.client_id,
            resource_id: row.resource_id,
            scopes: row.scopes.clone(),
            created_at: row.created_at,
            expires_at: row.expires_at,
            grant,
        })
    }

    pub(super) fn find_user_profile(&self, id: UserId) -> Option<UserProfile> {
        let user = self.live_user(id)?;
        let updated_at = self.user_updated_at.get(&id).copied();
        let updated_at = updated_at.or_else(|| Timestamp::from_unix_micros(0).ok())?;
        Some(UserProfile {
            email: user.email.clone(),
            email_verified: user.email_verified_at.is_some(),
            name: user.name.clone(),
            image_url: self.user_images.get(&id).cloned(),
            updated_at,
        })
    }

    pub(super) fn delete_access_token(
        &mut self,
        digest: &TokenDigest,
        client: OAuthClientId,
    ) -> bool {
        let rows = &mut self.oauth_provider.tokens.access;
        let is_own = |row: &AccessRow| row.client_id == client;
        rows.get(digest.as_bytes()).is_some_and(is_own) && rows.remove(digest.as_bytes()).is_some()
    }

    pub(super) fn revoke_grant(&mut self, id: OAuthGrantId, now: Timestamp) -> bool {
        let rows = &mut self.oauth_provider.tokens;
        rows.revoke(now, |grant| grant.id == id) > 0
    }

    pub(super) fn revoke_code_grant(&mut self, code: ChallengeId, now: Timestamp) -> bool {
        let rows = &mut self.oauth_provider.tokens;
        rows.revoke(now, |grant| grant.code_id == code) > 0
    }

    pub(super) fn revoke_user_grants(&mut self, user: UserId, now: Timestamp) -> u64 {
        let rows = &mut self.oauth_provider.tokens;
        rows.revoke(now, |grant| grant.user_id == user)
    }

    pub(super) fn delete_expired_access_tokens(&mut self, before: Timestamp, limit: u32) -> u64 {
        let rows = &mut self.oauth_provider.tokens.access;
        let time = |row: &AccessRow| row.expires_at;
        delete_some(rows, limit, time, |_, row| row.expires_at <= before)
    }

    pub(super) fn delete_expired_refresh_tokens(&mut self, before: Timestamp, limit: u32) -> u64 {
        let rows = &mut self.oauth_provider.tokens.refresh;
        let time = |row: &RefreshRow| row.token.expires_at;
        delete_some(rows, limit, time, |_, row| row.token.expires_at <= before)
    }

    pub(super) fn delete_ended_grants(&mut self, before: Timestamp, limit: u32) -> u64 {
        let rows = &mut self.oauth_provider.tokens;
        let (refresh, access) = (&rows.refresh, &rows.access);
        let has_token = |id: OAuthGrantId| {
            refresh.values().any(|row| row.grant_id == id)
                || access.values().any(|row| row.grant_id == Some(id))
        };
        let time = |row: &StoredGrant| row.created_at;
        let count = delete_some(&mut rows.grants, limit, time, |id, row| {
            row.created_at <= before
                && (row.revoked_at.is_some_and(|at| at <= before) || !has_token(*id))
        });
        rows.cascade();
        count
    }

    pub(super) fn count_successor_key_version(&self, version: u32, used_after: Timestamp) -> u64 {
        let rows = self.oauth_provider.tokens.refresh.values();
        rows.filter(|row| {
            row.token.successor_key_version == Some(version)
                && row.token.used_at.is_some_and(|at| at > used_after)
        })
        .count() as u64
    }

    /// The counts of the grants, their scopes, the refresh tokens, the access tokens and their
    /// scopes of a user (STO-19).
    pub(super) fn count_grants(&self, user: UserId) -> [usize; 5] {
        let rows = &self.oauth_provider.tokens;
        let is_wanted = |id: &OAuthGrantId| {
            let grant = rows.grants.get(id);
            grant.is_some_and(|row| row.user_id == user)
        };
        let grants = rows.grants.values().filter(|row| is_wanted(&row.id));
        let refresh = rows.refresh.values().filter(|row| is_wanted(&row.grant_id));
        let access = rows.access.values();
        let access = access.filter(|row| row.grant_id.as_ref().is_some_and(is_wanted));
        [
            grants.clone().count(),
            grants.map(|row| row.scopes.len()).sum(),
            refresh.count(),
            access.clone().count(),
            access.map(|row| row.scopes.len()).sum(),
        ]
    }
}
