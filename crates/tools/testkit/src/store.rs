//! The kernel store in memory (STO-2, ARC-6).
//!
//! Each method takes one lock for its complete work. Thus a conditional
//! update is atomic, as one SQL statement is. The store is deterministic: it
//! reads no clock and no entropy.

use core::net::IpAddr;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use pqauth_core::challenge::{Challenge, ChallengePurpose, ChallengeStore, PendingSignIn};
use pqauth_core::contracts::FactorKind;
use pqauth_core::device::{DeviceStore, KnownDevice};
use pqauth_core::maintenance::MaintenanceStore;
use pqauth_core::ports::BoxFuture;
use pqauth_core::session::{MethodRecord, Rotation, Session, SessionRows, SessionStore};
use pqauth_core::store::{StoreError, TokenDigest};
use pqauth_core::user::{ProfileChange, ProfileUpdate, TableRows, User, UserProfile, UserStore};
use pqauth_credentials::store::{
    CompletedReset, CredentialStore, EmailChangeStep, PendingEmailChange, PendingSignUp,
    StoredPassword,
};
use pqauth_crypto::password::PasswordHash;
use pqauth_types::{
    ChallengeId, DeviceId, Email, PrincipalId, PrincipalKind, SessionId, Timestamp, UserId,
};

mod admin;
mod api_keys;
mod invitations;
mod oauth_authorization;
mod oauth_client;
mod oauth_logout;
mod oauth_provider;
mod oauth_token;
mod organizations;
mod passkeys;
mod passwordless;
mod snapshot;
mod tokens;
mod two_factor;

pub use snapshot::{StoreSnapshot, TableState, changed_tables};

#[derive(Debug)]
struct UserRow {
    user: User,
}

/// The row of a principal (STO-20). The soft delete is on this row (STO-19).
#[derive(Debug)]
struct PrincipalRow {
    kind: PrincipalKind,
    deleted: bool,
    /// The time of the soft delete, if the store knows it (STO-9).
    deleted_at: Option<Timestamp>,
}

#[derive(Debug)]
struct SessionRow {
    session: Session,
    digest: [u8; 32],
    methods: Vec<MethodRecord>,
}

/// A second request that the store does one time (API-9).
struct SecondRequest(Box<dyn FnOnce(&MemoryStore) + Send>);

impl core::fmt::Debug for SecondRequest {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SecondRequest")
    }
}

#[derive(Debug, Default)]
struct State {
    /// The second request that runs before the next write of a profile (API-9).
    before_profile_write: Option<SecondRequest>,
    principals: BTreeMap<PrincipalId, PrincipalRow>,
    users: BTreeMap<UserId, UserRow>,
    /// The column `created_at` of `pqauth_users`. A user of a test fixture has no entry.
    user_created_at: BTreeMap<UserId, Timestamp>,
    /// The column `updated_at` of `pqauth_users`. A user of a test fixture has no entry.
    user_updated_at: BTreeMap<UserId, Timestamp>,
    /// The column `image_url` of `pqauth_users` (API-9, OAP-13). A user with no image has no entry.
    user_images: BTreeMap<UserId, String>,
    /// The global roles, in alphabetical sequence (ADM-1).
    global_roles: BTreeMap<UserId, Vec<String>>,
    /// The bans (ADM-2).
    bans: BTreeMap<UserId, pqauth_admin::store::StoredBan>,
    sessions: BTreeMap<SessionId, SessionRow>,
    challenges: BTreeMap<ChallengeId, Challenge>,
    pending: BTreeMap<ChallengeId, PendingSignIn>,
    devices: BTreeMap<DeviceId, KnownDevice>,
    /// The challenges with the mark `skip_refused`: a factor of the user changed after the
    /// sign-in started (TFA-5).
    skip_refused: BTreeSet<ChallengeId>,
    sign_ups: BTreeMap<ChallengeId, PendingSignUp>,
    /// The column `newest_for` of the pending sign-ups: the newest sign-up of each address, in
    /// its lowercase form (CRD-4).
    newest_sign_ups: BTreeMap<String, ChallengeId>,
    passwords: BTreeMap<UserId, StoredPassword>,
    /// The flow rows of the passwordless feature (PWL-1). A delete of the challenge removes
    /// its row, as `ON DELETE CASCADE` does (STO-12).
    email_sign_ins: BTreeMap<ChallengeId, pqauth_passwordless::store::PendingEmailSignIn>,
    /// The flow rows of the handoff codes (PWL-7). A row with a source session that does not
    /// exist is not used, because `ON DELETE CASCADE` deletes it in the schema.
    handoffs: BTreeMap<ChallengeId, pqauth_passwordless::store::Handoff>,
    /// The session of each step-up link (SES-5). A row with a session that does not exist is
    /// not used, as a row of `handoffs`.
    step_ups: BTreeMap<ChallengeId, SessionId>,
    /// The email codes as a second factor, with the session of a step-up (TFA-6).
    second_factor_codes:
        BTreeMap<ChallengeId, (Option<SessionId>, pqauth_passwordless::store::StoredCode)>,
    /// The pending email change of each user (CRD-6).
    email_changes: BTreeMap<UserId, PendingEmailChange>,
    /// The owners of the rows of an application table with `ON DELETE RESTRICT` (STO-19).
    restricting: Vec<PrincipalId>,
    /// The principals whose purge in the maintenance call fails as a database that is
    /// not available fails (STO-9).
    unavailable_purges: Vec<PrincipalId>,
    /// The count of the next deletions of the known devices that fail with
    /// [`StoreError::Unavailable`] and change nothing (STO-3).
    unavailable_device_deletions: u32,
    /// The count of the next deletions of the sessions of a user that fail with
    /// [`StoreError::Unavailable`] and change nothing (STO-3).
    unavailable_session_deletions: u32,
    /// The end of the window of each counter of the table `pqauth_counters` (STO-8).
    counters: BTreeMap<String, Timestamp>,
    /// The TOTP factor of each user (TFA-3).
    totp: BTreeMap<UserId, pqauth_two_factor::store::StoredTotp>,
    /// The recovery code rows (TFA-4).
    recovery_codes: BTreeMap<pqauth_types::RecoveryCodeId, two_factor::RecoveryRow>,
    /// The time of the choice of each user to use a passkey as a second factor (PKY-12).
    passkey_factors: BTreeMap<UserId, Timestamp>,
    /// The flow rows of the provider sign-in (OAC-1).
    oauth_flows: BTreeMap<ChallengeId, pqauth_oauth_client::store::OAuthFlow>,
    /// The identities of the users at the providers (OAC-5).
    identities: BTreeMap<pqauth_types::IdentityId, oauth_client::IdentityRow>,
    /// The signing keys of the deployment (CRY-4).
    signing_keys: BTreeMap<String, pqauth_tokens::store::StoredSigningKey>,
    /// The API keys of the principals (AKY-1).
    api_keys: BTreeMap<pqauth_types::ApiKeyId, api_keys::KeyRow>,
    /// The organizations (ORG-1).
    organizations: BTreeMap<pqauth_types::OrganizationId, organizations::OrganizationRow>,
    /// The memberships with their roles (ORG-1).
    members: BTreeMap<(pqauth_types::OrganizationId, UserId), organizations::MemberRow>,
    /// The invitations with their roles (ORG-3).
    invitations: BTreeMap<pqauth_types::InvitationId, invitations::InvitationRow>,
    /// The preferred organization of each session (ORG-2). A row with a session that does not
    /// exist is not used, as a row of `handoffs`.
    session_organizations: BTreeMap<SessionId, pqauth_types::OrganizationId>,
    /// The clients and the resources of the OAuth provider (OAP-11).
    oauth_provider: oauth_provider::Tables,
    /// The passkeys of the users with their transports (PKY-4, STO-11).
    passkeys: BTreeMap<pqauth_types::PasskeyId, pqauth_passkeys::store::StoredPasskey>,
}

impl State {
    fn live_user(&self, id: UserId) -> Option<&User> {
        self.users
            .get(&id)
            .filter(|_| {
                self.principals
                    .get(&PrincipalId::from(id))
                    .is_some_and(|principal| !principal.deleted)
            })
            .map(|row| &row.user)
    }

    /// Gives the user `id` with its image, if the user is not deleted (API-9).
    fn user_profile(&self, id: UserId) -> Option<UserProfile> {
        self.live_user(id).map(|user| UserProfile {
            user: user.clone(),
            image_url: self.user_images.get(&id).cloned(),
        })
    }

    /// Gives `true` if the principal of `id` has the mark of a soft delete (STO-19).
    /// A store refuses a session or a known device for this user, with no row written.
    fn user_is_deleted(&self, id: UserId) -> bool {
        self.principals
            .get(&PrincipalId::from(id))
            .is_some_and(|principal| principal.deleted)
    }

    /// Gives `false` if the challenge has a user that is deleted (STO-19).
    /// Writes the principal of `user` and then the user row, as one batch (STO-3, STO-20).
    fn insert_user_rows(&mut self, user: User) {
        self.principals.insert(
            PrincipalId::from(user.id),
            PrincipalRow {
                kind: PrincipalKind::USER,
                deleted: false,
                deleted_at: None,
            },
        );
        self.users.insert(user.id, UserRow { user });
    }

    /// Deletes the principal `id` and each row that it owns, as `ON DELETE CASCADE` does (STO-14).
    fn delete_principal(&mut self, id: PrincipalId) {
        self.principals.remove(&id);
        self.delete_keys_of(id);
        self.delete_organization_of(id);
        let Some(user) = self
            .users
            .keys()
            .copied()
            .find(|user| PrincipalId::from(*user) == id)
        else {
            return;
        };
        self.users.remove(&user);
        self.user_images.remove(&user);
        self.delete_admin_rows_of(user);
        self.clear_key_creator(user);
        self.delete_memberships_of(user);
        self.clear_inviter(user);
        self.sessions.retain(|_, row| row.session.user_id != user);
        self.challenges
            .retain(|_, challenge| challenge.user_id != Some(user));
        self.devices.retain(|_, device| device.user_id != user);
        self.passwords.remove(&user);
        self.email_changes.remove(&user);
        self.totp.remove(&user);
        self.recovery_codes.retain(|_, row| row.user_id != user);
        self.passkey_factors.remove(&user);
        self.passkeys.retain(|_, row| row.user_id != user);
        self.identities
            .retain(|_, row| row.identity.user_id != user);
        self.oauth_provider.authorizations.delete_user(user);
        self.oauth_provider.tokens.delete_user(user);
        let challenges = &self.challenges;
        self.skip_refused
            .retain(|challenge| challenges.contains_key(challenge));
        self.sign_ups
            .retain(|challenge, _| challenges.contains_key(challenge));
        self.email_sign_ins
            .retain(|challenge, _| challenges.contains_key(challenge));
        self.handoffs
            .retain(|challenge, _| challenges.contains_key(challenge));
        self.step_ups
            .retain(|challenge, _| challenges.contains_key(challenge));
        self.second_factor_codes
            .retain(|challenge, _| challenges.contains_key(challenge));
        let authorizations = &mut self.oauth_provider.authorizations;
        authorizations.retain_challenges(|challenge| challenges.contains_key(challenge));
        let (challenges, devices) = (&self.challenges, &self.devices);
        self.pending.retain(|challenge, pending| {
            challenges.contains_key(challenge)
                && pending
                    .known_device
                    .is_none_or(|device| devices.contains_key(&device))
        });
    }

    /// Replaces the token digest `old` of the session `id` and applies `rotation`, as one batch
    /// (SES-3, STO-3).
    fn rotate(
        &mut self,
        id: SessionId,
        old: &TokenDigest,
        rotation: &Rotation,
    ) -> Result<bool, StoreError> {
        let new_digest = *rotation.new_digest.as_bytes();
        // The conditional update examines the old digest first: a wrong one gives `false` (ARC-6).
        let found = self
            .sessions
            .get(&id)
            .is_some_and(|row| row.digest == *old.as_bytes());
        if !found {
            return Ok(false);
        }
        if self.sessions.values().any(|row| row.digest == new_digest) {
            return Err(StoreError::Constraint);
        }
        let Some(row) = self
            .sessions
            .get_mut(&id)
            .filter(|row| row.digest == *old.as_bytes())
        else {
            return Ok(false);
        };
        row.digest = new_digest;
        row.session.authenticated_at = rotation.authenticated_at;
        row.session.assurance = rotation.assurance;
        row.session.fresh_assurance = rotation.fresh_assurance;
        row.session.classical = rotation.classical;
        if let Some(method) = rotation.method {
            match row.methods.iter_mut().find(|m| m.method == method.method) {
                Some(existing) => *existing = method,
                None => row.methods.push(method),
            }
        }
        Ok(true)
    }

    /// Writes a session and its methods, as one batch (STO-3).
    fn insert_session(&mut self, rows: &SessionRows) -> Result<(), StoreError> {
        if self.user_is_deleted(rows.session.user_id) {
            return Err(StoreError::Deleted);
        }
        let digest = *rows.token_digest.as_bytes();
        let duplicate = self.sessions.contains_key(&rows.session.id)
            || self.sessions.values().any(|row| row.digest == digest);
        if duplicate || !self.users.contains_key(&rows.session.user_id) {
            return Err(StoreError::Constraint);
        }
        self.sessions.insert(
            rows.session.id,
            SessionRow {
                session: rows.session.clone(),
                digest,
                methods: rows.methods.clone(),
            },
        );
        Ok(())
    }

    /// The constraints of a new user row: a new identifier and a new address (STO-3).
    /// The schema keeps the lowercase form of the address in the unique column `email_normalized`.
    fn user_is_duplicate(&self, user: &User) -> bool {
        self.principals.contains_key(&PrincipalId::from(user.id))
            || self.users.contains_key(&user.id)
            || self.users.values().any(|row| {
                user.email.is_some()
                    && normalized(row.user.email.as_ref()) == normalized(user.email.as_ref())
            })
    }

    fn challenge_user_is_live(&self, challenge: &Challenge) -> bool {
        challenge
            .user_id
            .is_none_or(|user| self.live_user(user).is_some())
    }

    /// The constraints of a new challenge row: a new identifier, a new secret digest
    /// (STO-3), and a user that exists, as the foreign key of the schema (STO-14).
    fn challenge_is_valid(&self, challenge: &Challenge) -> bool {
        let digest = challenge.secret_digest.map(|d| *d.as_bytes());
        !self.challenges.contains_key(&challenge.id)
            && (digest.is_none()
                || !self
                    .challenges
                    .values()
                    .any(|c| c.secret_digest.map(|d| *d.as_bytes()) == digest))
            && challenge
                .user_id
                .is_none_or(|user| self.users.contains_key(&user))
    }
}

/// Gives the lowercase form of an address, as the column `email_normalized` keeps it.
fn normalized(email: Option<&Email>) -> Option<String> {
    email.map(|email| email.as_str().to_lowercase())
}

fn live(session: &Session, now: Timestamp) -> bool {
    session.idle_expires_at > now && session.absolute_expires_at > now
}

fn open(challenge: &Challenge, now: Timestamp) -> bool {
    challenge.consumed_at.is_none() && challenge.expires_at > now
}

/// Ends the earlier sign-ups of the address, and writes the challenge and its pending sign-up
/// row as the newest one (CRD-4).
fn replace_sign_up(
    state: &mut State,
    challenge: &Challenge,
    pending: &PendingSignUp,
) -> Result<(), StoreError> {
    if !state.challenge_is_valid(challenge) {
        return Err(StoreError::Constraint);
    }
    // CRD-4: the memory store runs the batch under one lock. Thus no concurrent batch
    // comes between the end of the earlier challenges and the write.
    let wanted = pending.email.as_str().to_lowercase();
    let now = challenge.created_at;
    let ids: Vec<ChallengeId> = state
        .sign_ups
        .iter()
        .filter(|(_, row)| row.email.as_str().to_lowercase() == wanted)
        .map(|(id, _)| *id)
        .collect();
    for id in ids {
        if let Some(earlier) = state.challenges.get_mut(&id).filter(|c| c.expires_at > now) {
            earlier.expires_at = now;
        }
    }
    state.newest_sign_ups.insert(wanted, challenge.id);
    state.challenges.insert(challenge.id, challenge.clone());
    state.sign_ups.insert(challenge.id, pending.clone());
    Ok(())
}

/// The kernel repository traits in memory. A clone shares the rows with the original.
#[derive(Debug, Clone, Default)]
pub struct MemoryStore(Arc<Mutex<State>>);

impl MemoryStore {
    /// Makes an empty store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Gives the rows. Each method calls this function before it reads the rows. Thus the cascade
    /// of each session that an earlier method deleted is complete (STO-14).
    fn lock(&self) -> MutexGuard<'_, State> {
        let mut state = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        state.delete_grants_of_ended_sessions();
        state.clean_logout_requests();
        state
    }

    /// Writes a principal of the kind `kind` with no user, as a later feature does (STO-20).
    pub fn insert_principal(&self, id: PrincipalId, kind: PrincipalKind) {
        let row = PrincipalRow {
            kind,
            deleted: false,
            deleted_at: None,
        };
        self.lock().principals.insert(id, row);
    }

    /// Writes a user row. The credentials feature creates users. A test uses this function.
    pub fn insert_user(&self, user: User) {
        self.lock().insert_user_rows(user);
    }

    /// Marks the principal of the user as deleted (STO-19, STO-20).
    pub fn soft_delete_user(&self, id: UserId) {
        if let Some(row) = self.lock().principals.get_mut(&PrincipalId::from(id)) {
            row.deleted = true;
        }
    }

    /// Writes a row of an application table that references the principal `owner` with
    /// `ON DELETE RESTRICT` (STO-19, STO-20). A purge of `owner` then gives
    /// [`StoreError::Constraint`] and changes nothing.
    pub fn add_restricting_row(&self, owner: PrincipalId) {
        self.lock().restricting.push(owner);
    }

    /// Makes the purge of the maintenance call fail for `owner` with
    /// [`StoreError::Unavailable`], as a database that is not available fails (STO-9).
    pub fn add_unavailable_purge(&self, owner: PrincipalId) {
        self.lock().unavailable_purges.push(owner);
    }

    /// Makes the next deletion of the known devices of a user fail with
    /// [`StoreError::Unavailable`]. The deletion changes nothing (STO-3).
    pub fn fail_next_device_deletion(&self) {
        self.lock().unavailable_device_deletions += 1;
    }

    /// Makes the next deletion of the sessions of a user fail with
    /// [`StoreError::Unavailable`]. The deletion changes nothing (STO-3).
    pub fn fail_next_session_deletion(&self) {
        self.lock().unavailable_session_deletions += 1;
    }

    /// Runs `request` one time, immediately before the next write of a profile. Thus a test
    /// can change the user between the read and the write of a flow, as a concurrent request
    /// does (API-9).
    pub fn before_next_profile_write(&self, request: impl FnOnce(&Self) + Send + 'static) {
        self.lock().before_profile_write = Some(SecondRequest(Box::new(request)));
    }

    /// Gives a copy of the challenge `id`, if it exists.
    #[must_use]
    pub fn challenge(&self, id: ChallengeId) -> Option<Challenge> {
        self.lock().challenges.get(&id).cloned()
    }

    /// Gives a copy of each challenge, in the sequence of the identifiers.
    #[must_use]
    pub fn challenges(&self) -> Vec<Challenge> {
        self.lock().challenges.values().cloned().collect()
    }

    /// Gives the count of session rows of `user`, also the rows past a limit.
    #[must_use]
    pub fn session_count(&self, user: UserId) -> usize {
        self.lock()
            .sessions
            .values()
            .filter(|row| row.session.user_id == user)
            .count()
    }

    /// Gives the methods of the session `id`.
    #[must_use]
    pub fn session_methods(&self, id: SessionId) -> Vec<MethodRecord> {
        self.lock()
            .sessions
            .get(&id)
            .map_or_else(Vec::new, |row| row.methods.clone())
    }

    /// Changes the stored algorithm of the passkey with the credential identifier `credential`,
    /// as a defect of the database can do (PKY-14).
    pub fn set_passkey_algorithm(&self, credential: &[u8], algorithm: i32) {
        let mut state = self.lock();
        let rows = state.passkeys.values_mut();
        for row in rows.filter(|row| row.credential_id == credential) {
            row.algorithm = algorithm;
        }
    }

    /// Gives a copy of each device of `user`, also the expired devices.
    #[must_use]
    pub fn devices(&self, user: UserId) -> Vec<KnownDevice> {
        self.lock()
            .devices
            .values()
            .filter(|device| device.user_id == user)
            .cloned()
            .collect()
    }
}

fn ready<'a, T: Send + 'a>(value: T) -> BoxFuture<'a, T> {
    Box::pin(async move { value })
}

impl crate::conformance::ConformanceStore for MemoryStore {
    type Store = Self;

    fn store(&self) -> &Self {
        self
    }

    fn mark_user_deleted(&self, id: UserId, at: Timestamp) -> BoxFuture<'_, ()> {
        self.soft_delete_user(id);
        if let Some(row) = self.lock().principals.get_mut(&PrincipalId::from(id)) {
            row.deleted_at = Some(at);
        }
        ready(())
    }

    fn set_user_image<'a>(&'a self, id: UserId, url: &'a str) -> BoxFuture<'a, ()> {
        self.lock().user_images.insert(id, url.to_owned());
        ready(())
    }

    fn challenge_attempts(&self, id: ChallengeId) -> BoxFuture<'_, Option<u32>> {
        ready(self.challenge(id).map(|challenge| challenge.attempts))
    }

    fn recovery_code_rows(
        &self,
        user: UserId,
    ) -> BoxFuture<'_, Vec<crate::conformance::RecoveryCodeRow>> {
        ready(two_factor::code_rows(&self.lock(), user))
    }

    fn principal_kind(&self, id: PrincipalId) -> BoxFuture<'_, Option<PrincipalKind>> {
        ready(self.lock().principals.get(&id).map(|row| row.kind.clone()))
    }

    /// The store in memory takes part with the rule of the composite foreign key: a user
    /// row must have a principal of the kind `user` with the same identifier (STO-20).
    fn insert_user_row_of_kind<'a>(
        &'a self,
        id: UserId,
        kind: &'a PrincipalKind,
    ) -> BoxFuture<'a, bool> {
        let mut state = self.lock();
        state
            .principals
            .entry(PrincipalId::from(id))
            .or_insert_with(|| PrincipalRow {
                kind: kind.clone(),
                deleted: false,
                deleted_at: None,
            });
        let principal_is_a_user = state
            .principals
            .get(&PrincipalId::from(id))
            .is_some_and(|row| row.kind == PrincipalKind::USER);
        if !principal_is_a_user || state.users.contains_key(&id) {
            return ready(false);
        }
        let user = User {
            id,
            email: None,
            email_verified_at: None,
            name: None,
        };
        state.users.insert(id, UserRow { user });
        ready(true)
    }

    fn insert_counter<'a>(&'a self, key: &'a str, window_end: Timestamp) -> BoxFuture<'a, ()> {
        self.lock().counters.insert(key.to_owned(), window_end);
        ready(())
    }

    fn counter_exists<'a>(&'a self, key: &'a str) -> BoxFuture<'a, bool> {
        ready(self.lock().counters.contains_key(key))
    }

    fn delete_principal(&self, id: PrincipalId) -> BoxFuture<'_, ()> {
        self.lock().delete_principal(id);
        ready(())
    }
}

impl UserStore for MemoryStore {
    fn find_user_profile(
        &self,
        id: UserId,
    ) -> BoxFuture<'_, Result<Option<UserProfile>, StoreError>> {
        ready(Ok(self.lock().user_profile(id)))
    }

    fn change_user_profile<'a>(
        &'a self,
        id: UserId,
        update: ProfileUpdate<'a>,
        at: Timestamp,
    ) -> BoxFuture<'a, Result<Option<ProfileChange>, StoreError>> {
        let second = self.lock().before_profile_write.take();
        if let Some(SecondRequest(request)) = second {
            request(self);
        }
        let mut state = self.lock();
        let Some(current) = state.user_profile(id) else {
            return ready(Ok(None));
        };
        let update = update.changes_of(&current);
        let fields = update.fields();
        if let (Some(name), Some(row)) = (update.name, state.users.get_mut(&id)) {
            row.user.name = name.map(str::to_owned);
        }
        match update.image_url {
            Some(Some(url)) => {
                state.user_images.insert(id, url.to_owned());
            }
            Some(None) => {
                state.user_images.remove(&id);
            }
            None => {}
        }
        if !fields.is_empty() {
            state.user_updated_at.insert(id, at);
        }
        let profile = state.user_profile(id);
        ready(Ok(profile.map(|profile| ProfileChange { profile, fields })))
    }

    fn find_user(&self, id: UserId) -> BoxFuture<'_, Result<Option<User>, StoreError>> {
        ready(Ok(self.lock().live_user(id).cloned()))
    }

    fn create_user<'a>(
        &'a self,
        user: &'a User,
        created_at: Timestamp,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        let mut state = self.lock();
        // The schema keeps the lowercase form of the address in the unique column `email_normalized`.
        let normalized = |email: &Option<pqauth_types::Email>| {
            email.as_ref().map(|email| email.as_str().to_lowercase())
        };
        let duplicate = state.principals.contains_key(&PrincipalId::from(user.id))
            || state.users.contains_key(&user.id)
            || state.users.values().any(|row| {
                user.email.is_some() && normalized(&row.user.email) == normalized(&user.email)
            });
        if duplicate {
            return ready(Err(StoreError::Constraint));
        }
        state.insert_user_rows(user.clone());
        state.user_created_at.insert(user.id, created_at);
        state.user_updated_at.insert(user.id, created_at);
        ready(Ok(()))
    }

    fn delete_user(&self, id: UserId, at: Timestamp) -> BoxFuture<'_, Result<bool, StoreError>> {
        let mut guard = self.lock();
        let state = &mut *guard;
        if state.live_user(id).is_none() {
            return ready(Ok(false));
        }
        // ORG-4: an active organization always has an active owner.
        if state.is_last_owner(id) {
            return ready(Err(StoreError::LastOwner));
        }
        state.count_owner(id, -1);
        if let Some(row) = state.principals.get_mut(&PrincipalId::from(id)) {
            row.deleted = true;
            row.deleted_at = Some(at);
        }
        state.sessions.retain(|_, row| row.session.user_id != id);
        state.devices.retain(|_, device| device.user_id != id);
        // OAC-6: the batch erases the sealed tokens of the providers.
        for row in state.identities.values_mut() {
            if row.identity.user_id == id {
                row.erase_tokens();
            }
        }
        // SES-11, PWL-1: the batch writes the deny mark, as `deny_sign_ins` does.
        for challenge in state.challenges.values_mut().filter(|c| {
            c.user_id == Some(id)
                && deniable(c, at)
                && matches!(
                    c.purpose,
                    ChallengePurpose::SignInPending
                        | ChallengePurpose::DeviceConfirmation
                        | ChallengePurpose::EmailSignIn
                        | ChallengePurpose::Handoff
                        | ChallengePurpose::StepUp
                        | ChallengePurpose::PasskeyRegistration
                        | ChallengePurpose::PasskeySecondFactor
                        | ChallengePurpose::PasskeyStepUp
                )
        }) {
            deny(challenge, at);
        }
        let devices = &state.devices;
        state.pending.retain(|_, pending| {
            pending
                .known_device
                .is_none_or(|device| devices.contains_key(&device))
        });
        ready(Ok(true))
    }

    fn restore_user(&self, id: UserId) -> BoxFuture<'_, Result<bool, StoreError>> {
        let mut state = self.lock();
        let deleted = state.users.contains_key(&id)
            && state
                .principals
                .get(&PrincipalId::from(id))
                .is_some_and(|principal| principal.deleted);
        if deleted {
            state.count_owner(id, 1);
        }
        if deleted && let Some(row) = state.principals.get_mut(&PrincipalId::from(id)) {
            row.deleted = false;
            row.deleted_at = None;
        }
        ready(Ok(deleted))
    }

    // One entry for each table.
    #[allow(clippy::too_many_lines)]
    fn count_purge(&self, id: UserId) -> BoxFuture<'_, Result<Option<Vec<TableRows>>, StoreError>> {
        let state = self.lock();
        let deleted = state.users.contains_key(&id)
            && state
                .principals
                .get(&PrincipalId::from(id))
                .is_some_and(|principal| principal.deleted);
        if !deleted {
            return ready(Ok(None));
        }
        let sessions = state
            .sessions
            .values()
            .filter(|row| row.session.user_id == id);
        let methods: usize = sessions.clone().map(|row| row.methods.len()).sum();
        let challenges = |challenge: &ChallengeId| {
            state
                .challenges
                .get(challenge)
                .is_some_and(|row| row.user_id == Some(id))
        };
        let devices = |device: &DeviceId| {
            state
                .devices
                .get(device)
                .is_some_and(|row| row.user_id == id)
        };
        let pending = state.pending.iter().filter(|(challenge, pending)| {
            challenges(challenge) || pending.known_device.as_ref().is_some_and(devices)
        });
        let (members, member_roles, session_organizations) = state.count_memberships_of(id);
        let (passkeys, passkey_transports) = state.passkey_counts(id);
        let [codes, code_scopes, consents, consent_scopes] = state.count_authorizations(id);
        let [
            grants,
            grant_scopes,
            refresh_tokens,
            access_tokens,
            access_scopes,
        ] = state.count_grants(id);
        let identities = state
            .identities
            .values()
            .filter(|row| row.identity.user_id == id);
        let link_flows = state
            .oauth_flows
            .keys()
            .filter_map(|flow| state.oauth_flow(*flow))
            .filter(|flow| flow.link.is_some_and(|link| link.user_id == id));
        let rows = [
            ("pqauth_principals", 1),
            ("pqauth_users", 1),
            ("pqauth_sessions", count(sessions.count())),
            ("pqauth_session_methods", count(methods)),
            (
                "pqauth_challenges",
                count(state.challenges.keys().filter(|c| challenges(c)).count()),
            ),
            ("pqauth_pending_sign_ins", count(pending.count())),
            (
                "pqauth_devices",
                count(state.devices.keys().filter(|d| devices(d)).count()),
            ),
            (
                "pqauth_passwords",
                count(usize::from(state.passwords.contains_key(&id))),
            ),
            (
                "pqauth_pending_email_sign_ins",
                count(
                    state
                        .email_sign_ins
                        .keys()
                        .filter(|c| challenges(c))
                        .count(),
                ),
            ),
            ("pqauth_handoffs", count(state.handoff_count(id))),
            ("pqauth_pending_step_ups", count(state.step_up_count(id))),
            (
                "pqauth_second_factor_codes",
                count(state.second_factor_code_count(id)),
            ),
            (
                "pqauth_pending_email_changes",
                count(usize::from(state.email_changes.contains_key(&id))),
            ),
            (
                "pqauth_totp",
                count(usize::from(state.totp.contains_key(&id))),
            ),
            (
                "pqauth_recovery_codes",
                count(
                    state
                        .recovery_codes
                        .values()
                        .filter(|row| row.user_id == id)
                        .count(),
                ),
            ),
            (
                "pqauth_passkey_factors",
                count(usize::from(state.passkey_factors.contains_key(&id))),
            ),
            ("pqauth_identities", count(identities.clone().count())),
            (
                "pqauth_identity_scopes",
                count(identities.map(|row| row.scopes.len()).sum()),
            ),
            ("pqauth_oauth_states", count(link_flows.clone().count())),
            (
                "pqauth_oauth_state_scopes",
                count(link_flows.map(|flow| flow.scopes.len()).sum()),
            ),
            ("pqauth_api_keys", count(state.key_count(id.into()))),
            (
                "pqauth_api_key_scopes",
                count(state.key_scope_count(id.into())),
            ),
            ("pqauth_memberships", count(members)),
            ("pqauth_membership_roles", count(member_roles)),
            ("pqauth_session_organizations", count(session_organizations)),
            // The purge keeps the invitations of the user, with no inviter (ORG-3).
            ("pqauth_invitations", 0),
            ("pqauth_invitation_roles", 0),
            ("pqauth_global_roles", count(state.global_role_count(id))),
            (
                "pqauth_bans",
                count(usize::from(state.bans.contains_key(&id))),
            ),
            ("pqauth_oauth_authorization_codes", count(codes)),
            ("pqauth_oauth_authorization_code_scopes", count(code_scopes)),
            ("pqauth_oauth_consents", count(consents)),
            ("pqauth_oauth_consent_scopes", count(consent_scopes)),
            ("pqauth_oauth_grants", count(grants)),
            ("pqauth_oauth_grant_scopes", count(grant_scopes)),
            ("pqauth_oauth_refresh_tokens", count(refresh_tokens)),
            ("pqauth_oauth_access_tokens", count(access_tokens)),
            ("pqauth_oauth_access_token_scopes", count(access_scopes)),
            // The purge keeps the logout requests, with no session (OAP-14).
            ("pqauth_oauth_logout_requests", 0),
            ("pqauth_passkeys", count(passkeys)),
            ("pqauth_passkey_transports", count(passkey_transports)),
        ];
        ready(Ok(Some(
            rows.map(|(table, rows)| TableRows { table, rows }).to_vec(),
        )))
    }

    fn purge_user(&self, id: UserId) -> BoxFuture<'_, Result<bool, StoreError>> {
        let mut state = self.lock();
        let deleted = state.users.contains_key(&id)
            && state
                .principals
                .get(&PrincipalId::from(id))
                .is_some_and(|principal| principal.deleted);
        if deleted && state.restricting.contains(&PrincipalId::from(id)) {
            return ready(Err(StoreError::Constraint));
        }
        if deleted {
            state.delete_principal(PrincipalId::from(id));
        }
        ready(Ok(deleted))
    }

    fn set_user_email<'a>(
        &'a self,
        id: UserId,
        email: &'a Email,
        at: Timestamp,
    ) -> BoxFuture<'a, Result<Option<pqauth_core::user::EmailReplaced>, StoreError>> {
        ready(replace_user_email(&mut self.lock(), id, email, at))
    }
}

impl CredentialStore for MemoryStore {
    fn cancel_email_change(
        &self,
        user: UserId,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<(), StoreError>> {
        let mut state = self.lock();
        state.email_changes.remove(&user);
        expire_user_challenges(&mut state, user, ChallengePurpose::EmailChangeVerify, now);
        expire_user_challenges(&mut state, user, ChallengePurpose::EmailChangeApprove, now);
        ready(Ok(()))
    }

    fn find_newest_pending_sign_up<'a>(
        &'a self,
        email: &'a Email,
    ) -> BoxFuture<'a, Result<Option<(Challenge, PendingSignUp)>, StoreError>> {
        let state = self.lock();
        let newest = state.newest_sign_ups.get(&email.as_str().to_lowercase());
        let found = newest.and_then(|id| {
            let challenge = state.challenges.get(id)?.clone();
            Some((challenge, state.sign_ups.get(id)?.clone()))
        });
        ready(Ok(found))
    }

    fn find_user_by_email<'a>(
        &'a self,
        email: &'a Email,
    ) -> BoxFuture<'a, Result<Option<User>, StoreError>> {
        let state = self.lock();
        let wanted = Some(email.as_str().to_lowercase());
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
        let wanted = Some(email.as_str().to_lowercase());
        let found = state
            .users
            .values()
            .find(|row| normalized(row.user.email.as_ref()) == wanted)
            .map(|row| row.user.id)
            .filter(|id| state.user_is_deleted(*id));
        ready(Ok(found))
    }

    fn create_pending_sign_up<'a>(
        &'a self,
        challenge: &'a Challenge,
        pending: &'a PendingSignUp,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        let mut state = self.lock();
        if !state.challenge_is_valid(challenge) {
            return ready(Err(StoreError::Constraint));
        }
        state.challenges.insert(challenge.id, challenge.clone());
        state.sign_ups.insert(challenge.id, pending.clone());
        ready(Ok(()))
    }

    fn replace_pending_sign_up<'a>(
        &'a self,
        challenge: &'a Challenge,
        pending: &'a PendingSignUp,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        ready(replace_sign_up(&mut self.lock(), challenge, pending))
    }

    fn renew_pending_sign_up<'a>(
        &'a self,
        earlier: ChallengeId,
        challenge: &'a Challenge,
        pending: &'a PendingSignUp,
    ) -> BoxFuture<'a, Result<bool, StoreError>> {
        let mut state = self.lock();
        let address = normalized(Some(&pending.email));
        let newest = address.as_ref().and_then(|a| state.newest_sign_ups.get(a));
        let is_open = newest == Some(&earlier)
            && state
                .challenges
                .get(&earlier)
                .is_some_and(|row| row.consumed_at.is_none());
        // CRD-1: a deleted account also has its address.
        let mut users = state.users.values();
        let has_account = users.any(|row| normalized(row.user.email.as_ref()) == address);
        if !is_open || has_account {
            return ready(Ok(false));
        }
        ready(replace_sign_up(&mut state, challenge, pending).map(|()| true))
    }

    fn find_pending_sign_up<'a>(
        &'a self,
        digest: &'a TokenDigest,
    ) -> BoxFuture<'a, Result<Option<(Challenge, PendingSignUp)>, StoreError>> {
        let state = self.lock();
        let found = state
            .challenges
            .values()
            .find(|c| c.secret_digest.map(|d| *d.as_bytes()) == Some(*digest.as_bytes()))
            .filter(|c| state.challenge_user_is_live(c))
            .and_then(|c| {
                state
                    .sign_ups
                    .get(&c.id)
                    .map(|pending| (c.clone(), pending.clone()))
            });
        ready(Ok(found))
    }

    fn expire_pending_sign_ups<'a>(
        &'a self,
        email: &'a Email,
        now: Timestamp,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        let mut state = self.lock();
        let wanted = email.as_str().to_lowercase();
        let ids: Vec<ChallengeId> = state
            .sign_ups
            .iter()
            .filter(|(_, pending)| pending.email.as_str().to_lowercase() == wanted)
            .map(|(id, _)| *id)
            .collect();
        for id in ids {
            if let Some(challenge) = state.challenges.get_mut(&id).filter(|c| c.expires_at > now) {
                challenge.expires_at = now;
            }
        }
        ready(Ok(()))
    }

    fn create_user_with_password<'a>(
        &'a self,
        user: &'a User,
        password: &'a StoredPassword,
        created_at: Timestamp,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        let mut state = self.lock();
        if state.user_is_duplicate(user) {
            return ready(Err(StoreError::Constraint));
        }
        state.insert_user_rows(user.clone());
        state.user_created_at.insert(user.id, created_at);
        state.passwords.insert(user.id, password.clone());
        ready(Ok(()))
    }

    fn find_password(
        &self,
        user: UserId,
    ) -> BoxFuture<'_, Result<Option<StoredPassword>, StoreError>> {
        let state = self.lock();
        let found = state
            .live_user(user)
            .and_then(|_| state.passwords.get(&user))
            .cloned();
        ready(Ok(found))
    }

    fn create_password<'a>(
        &'a self,
        user: UserId,
        password: &'a StoredPassword,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        let mut state = self.lock();
        if !state.users.contains_key(&user) || state.passwords.contains_key(&user) {
            return ready(Err(StoreError::Constraint));
        }
        state.passwords.insert(user, password.clone());
        ready(Ok(()))
    }

    fn require_password_reset(
        &self,
        user: UserId,
        at: Timestamp,
    ) -> BoxFuture<'_, Result<(), StoreError>> {
        let mut state = self.lock();
        if let Some(password) = state.passwords.get_mut(&user) {
            password.reset_required_at.get_or_insert(at);
        }
        ready(Ok(()))
    }

    fn rehash_password<'a>(
        &'a self,
        user: UserId,
        old: &'a PasswordHash,
        new: &'a StoredPassword,
    ) -> BoxFuture<'a, Result<bool, StoreError>> {
        let mut state = self.lock();
        let Some(password) = state.passwords.get_mut(&user).filter(|p| p.hash == *old) else {
            return ready(Ok(false));
        };
        password.hash = new.hash.clone();
        password.pepper_version = new.pepper_version;
        password.updated_at = new.updated_at;
        ready(Ok(true))
    }

    fn find_user_challenge<'a>(
        &'a self,
        digest: &'a TokenDigest,
        purpose: ChallengePurpose,
    ) -> BoxFuture<'a, Result<Option<Challenge>, StoreError>> {
        let state = self.lock();
        let found = state
            .challenges
            .values()
            .find(|c| {
                c.purpose == purpose
                    && c.secret_digest.map(|d| *d.as_bytes()) == Some(*digest.as_bytes())
            })
            .filter(|c| {
                c.user_id
                    .is_some_and(|user| state.live_user(user).is_some())
            })
            .cloned();
        ready(Ok(found))
    }

    fn mark_email_verified(
        &self,
        user: UserId,
        at: Timestamp,
    ) -> BoxFuture<'_, Result<bool, StoreError>> {
        let mut state = self.lock();
        if state.live_user(user).is_some()
            && let Some(row) = state.users.get_mut(&user)
            && row.user.email_verified_at.is_none()
        {
            row.user.email_verified_at = Some(at);
            state.user_updated_at.insert(user, at);
            return ready(Ok(true));
        }
        ready(Ok(false))
    }

    fn replace_password<'a>(
        &'a self,
        user: UserId,
        new: &'a StoredPassword,
    ) -> BoxFuture<'a, Result<bool, StoreError>> {
        let mut state = self.lock();
        let Some(password) = state.passwords.get_mut(&user) else {
            return ready(Ok(false));
        };
        *password = new.clone();
        ready(Ok(true))
    }

    fn replace_unchanged_password<'a>(
        &'a self,
        user: UserId,
        old: &'a PasswordHash,
        new: &'a StoredPassword,
    ) -> BoxFuture<'a, Result<bool, StoreError>> {
        let mut state = self.lock();
        let Some(password) = state
            .passwords
            .get_mut(&user)
            .filter(|p| p.hash == *old && p.reset_required_at.is_none())
        else {
            return ready(Ok(false));
        };
        *password = new.clone();
        ready(Ok(true))
    }

    fn complete_password_reset<'a>(
        &'a self,
        challenge: ChallengeId,
        user: UserId,
        password: &'a StoredPassword,
        now: Timestamp,
    ) -> BoxFuture<'a, Result<Option<CompletedReset>, StoreError>> {
        let mut state = self.lock();
        // CRD-5, STO-3: the memory store runs the batch under one lock. Each check comes
        // before the first write. Thus a step that fails writes no row.
        let claimable = state
            .challenges
            .get(&challenge)
            .is_some_and(|c| state.challenge_user_is_live(c) && open(c, now));
        if !claimable {
            return ready(Ok(None));
        }
        // STO-14: a password row needs its user.
        if !state.users.contains_key(&user) {
            return ready(Err(StoreError::Constraint));
        }
        if let Some(claimed) = state.challenges.get_mut(&challenge) {
            claimed.consumed_at = Some(now);
        }
        state.passwords.insert(user, password.clone());
        // ADM-4: the link went to the address. The batch keeps an earlier time.
        let mut email_verified = false;
        if let Some(row) = state.users.get_mut(&user)
            && row.user.email_verified_at.is_none()
        {
            row.user.email_verified_at = Some(now);
            state.user_updated_at.insert(user, now);
            email_verified = true;
        }
        for sign_in in state.challenges.values_mut().filter(|c| {
            c.user_id == Some(user)
                && deniable(c, now)
                && matches!(
                    c.purpose,
                    ChallengePurpose::SignInPending
                        | ChallengePurpose::DeviceConfirmation
                        | ChallengePurpose::EmailSignIn
                        | ChallengePurpose::Handoff
                        | ChallengePurpose::StepUp
                        | ChallengePurpose::PasskeyRegistration
                        | ChallengePurpose::PasskeySecondFactor
                        | ChallengePurpose::PasskeyStepUp
                )
        }) {
            deny(sign_in, now);
        }
        // CRD-5: the reset ends each other open reset link of the user.
        expire_user_challenges(&mut state, user, ChallengePurpose::PasswordReset, now);
        let revoked: Vec<SessionId> = state
            .sessions
            .values()
            .filter(|row| row.session.user_id == user)
            .map(|row| row.session.id)
            .collect();
        for id in &revoked {
            state.sessions.remove(id);
        }
        state.devices.retain(|_, device| device.user_id != user);
        // SES-10: the pending sign-ins of the deleted devices go with them, as `ON DELETE CASCADE` does.
        let State {
            devices, pending, ..
        } = &mut *state;
        pending.retain(|_, row| row.known_device.is_none_or(|id| devices.contains_key(&id)));
        ready(Ok(Some(CompletedReset {
            revoked,
            email_verified,
        })))
    }

    fn count_passwords_with_pepper_version(
        &self,
        version: u32,
    ) -> BoxFuture<'_, Result<u64, StoreError>> {
        let state = self.lock();
        let count = state
            .passwords
            .values()
            .filter(|row| row.pepper_version == Some(version))
            .count();
        ready(Ok(u64::try_from(count).unwrap_or(u64::MAX)))
    }

    fn complete_password_change<'a>(
        &'a self,
        user: UserId,
        old: &'a PasswordHash,
        new: &'a StoredPassword,
        keep: Option<SessionId>,
    ) -> BoxFuture<'a, Result<Option<Vec<SessionId>>, StoreError>> {
        let mut state = self.lock();
        // CRD-6, STO-3: the memory store runs the batch under one lock. The conditional write
        // comes first. Thus a write that does not apply changes no row.
        let Some(password) = state
            .passwords
            .get_mut(&user)
            .filter(|p| p.hash == *old && p.reset_required_at.is_none())
        else {
            return ready(Ok(None));
        };
        *password = new.clone();
        let now = new.updated_at;
        for challenge in state
            .challenges
            .values_mut()
            .filter(|c| c.user_id == Some(user) && deniable(c, now))
        {
            match challenge.purpose {
                ChallengePurpose::SignInPending
                | ChallengePurpose::DeviceConfirmation
                | ChallengePurpose::EmailSignIn
                | ChallengePurpose::Handoff
                | ChallengePurpose::StepUp
                | ChallengePurpose::PasskeyRegistration
                | ChallengePurpose::PasskeySecondFactor
                | ChallengePurpose::PasskeyStepUp => {
                    deny(challenge, now);
                }
                ChallengePurpose::PasswordReset if challenge.expires_at > now => {
                    challenge.expires_at = now;
                }
                _ => {}
            }
        }
        let revoked: Vec<SessionId> = state
            .sessions
            .values()
            .filter(|row| row.session.user_id == user && Some(row.session.id) != keep)
            .map(|row| row.session.id)
            .collect();
        for id in &revoked {
            state.sessions.remove(id);
        }
        ready(Ok(Some(revoked)))
    }

    fn complete_first_password<'a>(
        &'a self,
        user: UserId,
        password: &'a StoredPassword,
        keep: Option<SessionId>,
    ) -> BoxFuture<'a, Result<Vec<SessionId>, StoreError>> {
        let mut state = self.lock();
        // CRD-6, STO-3: the check comes before the first write. Thus a batch that fails
        // writes no row.
        if !state.users.contains_key(&user) || state.passwords.contains_key(&user) {
            return ready(Err(StoreError::Constraint));
        }
        state.passwords.insert(user, password.clone());
        // PWL-1: an old message in the mailbox is of no use after the first password.
        deny_user_sign_ins(&mut state, user, password.updated_at);
        // ADM-4, CRD-5: the batch also ends each open link to set a password.
        let now = password.updated_at;
        expire_user_challenges(&mut state, user, ChallengePurpose::PasswordReset, now);
        let revoked: Vec<SessionId> = state
            .sessions
            .values()
            .filter(|row| row.session.user_id == user && Some(row.session.id) != keep)
            .map(|row| row.session.id)
            .collect();
        for id in &revoked {
            state.sessions.remove(id);
        }
        ready(Ok(revoked))
    }

    fn replace_user_challenge<'a>(
        &'a self,
        challenge: &'a Challenge,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        let mut state = self.lock();
        let Some(user) = challenge.user_id else {
            return ready(Err(StoreError::Constraint));
        };
        if !state.challenge_is_valid(challenge) {
            return ready(Err(StoreError::Constraint));
        }
        expire_user_challenges(&mut state, user, challenge.purpose, challenge.created_at);
        state.challenges.insert(challenge.id, challenge.clone());
        ready(Ok(()))
    }

    fn end_reset_links(
        &self,
        user: UserId,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<(), StoreError>> {
        let mut state = self.lock();
        expire_user_challenges(&mut state, user, ChallengePurpose::PasswordReset, now);
        ready(Ok(()))
    }

    fn renew_verification_link<'a>(
        &'a self,
        challenge: &'a Challenge,
        email: &'a Email,
    ) -> BoxFuture<'a, Result<bool, StoreError>> {
        let mut state = self.lock();
        let Some(user) = challenge.user_id else {
            return ready(Err(StoreError::Constraint));
        };
        let is_necessary = state.live_user(user).is_some_and(|row| {
            row.email.as_ref() == Some(email) && row.email_verified_at.is_none()
        });
        if !is_necessary {
            return ready(Ok(false));
        }
        if !state.challenge_is_valid(challenge) {
            return ready(Err(StoreError::Constraint));
        }
        expire_user_challenges(&mut state, user, challenge.purpose, challenge.created_at);
        state.challenges.insert(challenge.id, challenge.clone());
        ready(Ok(true))
    }

    fn create_email_change<'a>(
        &'a self,
        pending: &'a PendingEmailChange,
        verify: &'a Challenge,
        approve: Option<&'a Challenge>,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        let mut state = self.lock();
        // CRD-6, STO-3: each check comes before the first write. Thus a batch that fails
        // writes no row.
        let distinct = approve.is_none_or(|approve| {
            approve.id != verify.id
                && approve.secret_digest.map(|d| *d.as_bytes())
                    != verify.secret_digest.map(|d| *d.as_bytes())
        });
        let valid = state.users.contains_key(&pending.user_id)
            && pending
                .session
                .is_none_or(|session| state.sessions.contains_key(&session))
            && state.challenge_is_valid(verify)
            && approve.is_none_or(|approve| state.challenge_is_valid(approve))
            && distinct;
        if !valid {
            return ready(Err(StoreError::Constraint));
        }
        state.email_changes.remove(&pending.user_id);
        state.challenges.insert(verify.id, verify.clone());
        if let Some(approve) = approve {
            state.challenges.insert(approve.id, approve.clone());
        }
        state.email_changes.insert(pending.user_id, pending.clone());
        ready(Ok(()))
    }

    fn find_email_change<'a>(
        &'a self,
        digest: &'a TokenDigest,
    ) -> BoxFuture<'a, Result<Option<(Challenge, PendingEmailChange)>, StoreError>> {
        let state = self.lock();
        let found = state
            .challenges
            .values()
            .find(|c| c.secret_digest.map(|d| *d.as_bytes()) == Some(*digest.as_bytes()))
            .filter(|c| {
                c.user_id
                    .is_some_and(|user| state.live_user(user).is_some())
            })
            .and_then(|c| {
                state
                    .email_changes
                    .values()
                    .find(|row| row.verify == c.id || row.approve == Some(c.id))
                    .map(|row| (c.clone(), row.clone()))
            });
        ready(Ok(found))
    }

    fn answer_email_change(
        &self,
        user: UserId,
        challenge: ChallengeId,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<EmailChangeStep, StoreError>> {
        let mut state = self.lock();
        // CRD-6, STO-3: the memory store runs the batch under one lock. Each check comes
        // before the first write.
        let Some(row) = state
            .email_changes
            .get(&user)
            .filter(|row| row.verify == challenge || row.approve == Some(challenge))
            .cloned()
        else {
            return ready(Ok(EmailChangeStep::Replaced));
        };
        let claimable = state
            .challenges
            .get(&challenge)
            .is_some_and(|c| state.challenge_user_is_live(c) && open(c, now));
        if !claimable {
            return ready(Ok(EmailChangeStep::NotClaimed));
        }
        let consumed = |id: ChallengeId| {
            id == challenge
                || state
                    .challenges
                    .get(&id)
                    .is_some_and(|c| c.consumed_at.is_some())
        };
        let ready_to_apply = consumed(row.verify) && row.approve.is_none_or(consumed);
        let wanted = Some(row.email.as_str().to_lowercase());
        let taken = state
            .users
            .values()
            .any(|other| other.user.id != user && normalized(other.user.email.as_ref()) == wanted);
        if ready_to_apply && taken {
            return ready(Err(StoreError::Constraint));
        }
        if let Some(claimed) = state.challenges.get_mut(&challenge) {
            claimed.consumed_at = Some(now);
        }
        if !ready_to_apply {
            return ready(Ok(EmailChangeStep::Waiting));
        }
        let Some(found) = state.users.get_mut(&user) else {
            return ready(Err(StoreError::Constraint));
        };
        let old = found.user.email.replace(row.email.clone());
        found.user.email_verified_at = Some(now);
        state.user_updated_at.insert(user, now);
        state.email_changes.remove(&user);
        let revoked: Vec<SessionId> = state
            .sessions
            .values()
            .filter(|s| s.session.user_id == user && Some(s.session.id) != row.session)
            .map(|s| s.session.id)
            .collect();
        for id in &revoked {
            state.sessions.remove(id);
        }
        // CRD-5: the batch also ends each open reset link of the user.
        expire_user_challenges(&mut state, user, ChallengePurpose::PasswordReset, now);
        // SES-11: the batch also marks each pending sign-in of the user.
        deny_user_sign_ins(&mut state, user, now);
        // CRD-4: the batch also ends each open verification link of the user.
        expire_user_challenges(&mut state, user, ChallengePurpose::EmailVerification, now);
        ready(Ok(EmailChangeStep::Applied {
            old,
            new: row.email,
            revoked,
        }))
    }
}

/// Does the work of `set_user_email` in one lock (CRD-6). A batch of a feature that also writes
/// the address uses it.
fn replace_user_email(
    state: &mut State,
    id: UserId,
    email: &Email,
    at: Timestamp,
) -> Result<Option<pqauth_core::user::EmailReplaced>, StoreError> {
    if state.live_user(id).is_none() {
        return Ok(None);
    }
    // CRD-6, STO-3: the check of the unique address comes before the first write.
    let wanted = Some(email.as_str().to_lowercase());
    let taken = state
        .users
        .values()
        .any(|other| other.user.id != id && normalized(other.user.email.as_ref()) == wanted);
    if taken {
        return Err(StoreError::Constraint);
    }
    let mut replaced = None;
    if let Some(row) = state.users.get_mut(&id) {
        replaced = row.user.email.replace(email.clone());
        row.user.email_verified_at = Some(at);
    }
    state.user_updated_at.insert(id, at);
    // CRD-5: the batch also ends each open reset link of the user.
    for link in [
        ChallengePurpose::EmailChangeVerify,
        ChallengePurpose::EmailChangeApprove,
        ChallengePurpose::PasswordReset,
        ChallengePurpose::EmailVerification,
    ] {
        expire_user_challenges(state, id, link, at);
    }
    // SES-11: the batch also marks each pending sign-in of the user.
    deny_user_sign_ins(state, id, at);
    let revoked: Vec<SessionId> = state
        .sessions
        .values()
        .filter(|row| row.session.user_id == id)
        .map(|row| row.session.id)
        .collect();
    for session in &revoked {
        state.sessions.remove(session);
    }
    state.devices.retain(|_, device| device.user_id != id);
    let devices = &state.devices;
    state.pending.retain(|_, pending| {
        pending
            .known_device
            .is_none_or(|device| devices.contains_key(&device))
    });
    Ok(Some((replaced, revoked)))
}

/// Writes the deny mark on each sign-in challenge of `user` at `now`, as the statement
/// `challenges_deny_user.sql` does (SES-11). An email sign-in is a sign-in challenge too
/// (PWL-1).
fn deny_user_sign_ins(state: &mut State, user: UserId, now: Timestamp) {
    for challenge in state.challenges.values_mut().filter(|c| {
        c.user_id == Some(user)
            && deniable(c, now)
            && matches!(
                c.purpose,
                ChallengePurpose::SignInPending
                    | ChallengePurpose::DeviceConfirmation
                    | ChallengePurpose::EmailSignIn
                    | ChallengePurpose::Handoff
                    | ChallengePurpose::StepUp
                    | ChallengePurpose::PasskeyRegistration
                    | ChallengePurpose::PasskeySecondFactor
                    | ChallengePurpose::PasskeyStepUp
            )
    }) {
        deny(challenge, now);
    }
}

/// Ends at `now` each challenge of `user` with the purpose `purpose`, as the statement
/// `user_challenges_expire.sql` does (CRD-4, CRD-5).
fn expire_user_challenges(
    state: &mut State,
    user: UserId,
    purpose: ChallengePurpose,
    now: Timestamp,
) {
    for challenge in state
        .challenges
        .values_mut()
        .filter(|c| c.user_id == Some(user) && c.purpose == purpose && c.expires_at > now)
    {
        challenge.expires_at = now;
    }
}

impl SessionStore for MemoryStore {
    fn find_session<'a>(
        &'a self,
        digest: &'a TokenDigest,
        now: Timestamp,
    ) -> BoxFuture<'a, Result<Option<(Session, User)>, StoreError>> {
        let state = self.lock();
        let found = state
            .sessions
            .values()
            .find(|row| row.digest == *digest.as_bytes() && live(&row.session, now))
            .and_then(|row| {
                let user = state.live_user(row.session.user_id)?;
                Some((row.session.clone(), user.clone()))
            });
        ready(Ok(found))
    }

    fn find_session_by_id(
        &self,
        id: SessionId,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<Option<(Session, User, TokenDigest)>, StoreError>> {
        let state = self.lock();
        let found = state
            .sessions
            .get(&id)
            .filter(|row| live(&row.session, now))
            .and_then(|row| {
                let user = state.live_user(row.session.user_id)?;
                let digest = TokenDigest::from_bytes(row.digest);
                Some((row.session.clone(), user.clone(), digest))
            });
        ready(Ok(found))
    }

    fn create_session<'a>(
        &'a self,
        rows: &'a SessionRows,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        ready(self.lock().insert_session(rows))
    }

    fn touch_session(
        &self,
        id: SessionId,
        seen_at: Timestamp,
        idle_expires_at: Timestamp,
        older_than: Timestamp,
    ) -> BoxFuture<'_, Result<bool, StoreError>> {
        let mut state = self.lock();
        let Some(row) = state
            .sessions
            .get_mut(&id)
            .filter(|row| row.session.last_seen_at < older_than)
        else {
            return ready(Ok(false));
        };
        row.session.last_seen_at = seen_at;
        row.session.idle_expires_at = idle_expires_at;
        ready(Ok(true))
    }

    fn rotate_session<'a>(
        &'a self,
        id: SessionId,
        old: &'a TokenDigest,
        rotation: &'a Rotation,
    ) -> BoxFuture<'a, Result<bool, StoreError>> {
        ready(self.lock().rotate(id, old, rotation))
    }

    fn list_sessions(
        &self,
        user: UserId,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<Vec<(Session, Vec<MethodRecord>)>, StoreError>> {
        let state = self.lock();
        let found = if state.live_user(user).is_some() {
            state
                .sessions
                .values()
                .filter(|row| row.session.user_id == user && live(&row.session, now))
                .map(|row| (row.session.clone(), row.methods.clone()))
                .collect()
        } else {
            Vec::new()
        };
        ready(Ok(found))
    }

    fn delete_session(
        &self,
        user: UserId,
        id: SessionId,
    ) -> BoxFuture<'_, Result<bool, StoreError>> {
        let mut state = self.lock();
        let owned = state
            .sessions
            .get(&id)
            .is_some_and(|row| row.session.user_id == user);
        if owned {
            state.sessions.remove(&id);
        }
        ready(Ok(owned))
    }

    fn delete_sessions(
        &self,
        user: UserId,
        except: Option<SessionId>,
    ) -> BoxFuture<'_, Result<Vec<SessionId>, StoreError>> {
        let mut state = self.lock();
        if state.unavailable_session_deletions > 0 {
            state.unavailable_session_deletions -= 1;
            return ready(Err(StoreError::Unavailable));
        }
        let ids: Vec<SessionId> = state
            .sessions
            .values()
            .filter(|row| row.session.user_id == user && Some(row.session.id) != except)
            .map(|row| row.session.id)
            .collect();
        for id in &ids {
            state.sessions.remove(id);
        }
        ready(Ok(ids))
    }
}

impl ChallengeStore for MemoryStore {
    fn replace_challenge<'a>(
        &'a self,
        challenge: &'a Challenge,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        // CRD-5, SES-11: the batch of `replace_user_challenge`. One lock runs it.
        CredentialStore::replace_user_challenge(self, challenge)
    }

    fn create_challenge<'a>(
        &'a self,
        challenge: &'a Challenge,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        let mut state = self.lock();
        if !state.challenge_is_valid(challenge) {
            return ready(Err(StoreError::Constraint));
        }
        state.challenges.insert(challenge.id, challenge.clone());
        ready(Ok(()))
    }

    fn create_pending_sign_in<'a>(
        &'a self,
        challenge: &'a Challenge,
        pending: &'a PendingSignIn,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        let mut state = self.lock();
        let unknown_device = pending
            .known_device
            .is_some_and(|id| !state.devices.contains_key(&id));
        if !state.challenge_is_valid(challenge) || unknown_device {
            return ready(Err(StoreError::Constraint));
        }
        state.challenges.insert(challenge.id, challenge.clone());
        state.pending.insert(challenge.id, pending.clone());
        ready(Ok(()))
    }

    fn find_pending_sign_in(
        &self,
        id: ChallengeId,
    ) -> BoxFuture<'_, Result<Option<(Challenge, PendingSignIn)>, StoreError>> {
        let state = self.lock();
        let found = state
            .challenges
            .get(&id)
            .filter(|c| state.challenge_user_is_live(c))
            .zip(state.pending.get(&id))
            .map(|(challenge, pending)| (challenge.clone(), pending.clone()));
        ready(Ok(found))
    }

    fn claim_challenge(
        &self,
        id: ChallengeId,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<bool, StoreError>> {
        let mut state = self.lock();
        let live = state
            .challenges
            .get(&id)
            .is_some_and(|c| state.challenge_user_is_live(c));
        let Some(challenge) = state
            .challenges
            .get_mut(&id)
            .filter(|c| live && open(c, now))
        else {
            return ready(Ok(false));
        };
        challenge.consumed_at = Some(now);
        ready(Ok(true))
    }

    fn expire_challenge(
        &self,
        id: ChallengeId,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<bool, StoreError>> {
        let mut state = self.lock();
        let Some(challenge) = state.challenges.get_mut(&id).filter(|c| c.expires_at > now) else {
            return ready(Ok(false));
        };
        challenge.expires_at = now;
        ready(Ok(true))
    }

    fn deny_challenge(
        &self,
        id: ChallengeId,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<Option<bool>, StoreError>> {
        let mut state = self.lock();
        let mark = state
            .challenges
            .get_mut(&id)
            .filter(|c| c.expires_at > now)
            .map(|c| deny(c, now));
        ready(Ok(mark))
    }

    fn deny_sign_ins(&self, user: UserId, now: Timestamp) -> BoxFuture<'_, Result<(), StoreError>> {
        let mut state = self.lock();
        for challenge in state.challenges.values_mut().filter(|c| {
            c.user_id == Some(user)
                && deniable(c, now)
                && matches!(
                    c.purpose,
                    ChallengePurpose::SignInPending
                        | ChallengePurpose::DeviceConfirmation
                        | ChallengePurpose::EmailSignIn
                        | ChallengePurpose::Handoff
                        | ChallengePurpose::StepUp
                        | ChallengePurpose::PasskeyRegistration
                        | ChallengePurpose::PasskeySecondFactor
                        | ChallengePurpose::PasskeyStepUp
                )
        }) {
            deny(challenge, now);
        }
        ready(Ok(()))
    }

    fn deny_email_sign_ins(
        &self,
        user: UserId,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<(), StoreError>> {
        let state = &mut *self.lock();
        let pending = &state.pending;
        // SES-12: a provider sign-in that waits for its same-site request. TFA-8: a sign-in that
        // waits for the enrollment of a factor.
        let no_further_proof = |c: &Challenge| {
            c.purpose == ChallengePurpose::SignInPending
                && pending.get(&c.id).is_some_and(|row| {
                    row.factors == [FactorKind::ProviderSignIn]
                        || row.factors == [FactorKind::TotpEnrollment]
                })
        };
        for challenge in state.challenges.values_mut().filter(|c| {
            c.user_id == Some(user)
                && deniable(c, now)
                && (matches!(
                    c.purpose,
                    ChallengePurpose::EmailSignIn | ChallengePurpose::StepUp
                ) || no_further_proof(c))
        }) {
            deny(challenge, now);
        }
        ready(Ok(()))
    }

    fn count_failure(
        &self,
        id: ChallengeId,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<bool, StoreError>> {
        let mut state = self.lock();
        // A challenge of a deleted user counts nothing (STO-19).
        let user_is_live = state
            .challenges
            .get(&id)
            .is_some_and(|c| state.challenge_user_is_live(c));
        let Some(challenge) = state
            .challenges
            .get_mut(&id)
            .filter(|c| user_is_live && open(c, now) && c.attempts < c.max_attempts)
        else {
            return ready(Ok(false));
        };
        challenge.attempts += 1;
        if challenge.attempts >= challenge.max_attempts {
            challenge.consumed_at = Some(now);
        }
        ready(Ok(true))
    }
}

/// Gives `true` if a deny of the sign-ins of a user marks `challenge` at `now` (SES-11). A
/// claimed challenge also gets the mark after its expiry, because its sign-in can still be
/// in progress.
fn deniable(challenge: &Challenge, now: Timestamp) -> bool {
    challenge.expires_at > now || challenge.consumed_at.is_some()
}

/// Writes the deny mark of SES-11 on `challenge`, and gives the mark.
fn deny(challenge: &mut Challenge, now: Timestamp) -> bool {
    let mark = *challenge
        .denied_after_sign_in
        .get_or_insert(challenge.consumed_at.is_some());
    challenge.consumed_at.get_or_insert(now);
    mark
}

impl DeviceStore for MemoryStore {
    fn find_device<'a>(
        &'a self,
        user: UserId,
        digest: &'a TokenDigest,
        now: Timestamp,
    ) -> BoxFuture<'a, Result<Option<KnownDevice>, StoreError>> {
        let found = self
            .lock()
            .devices
            .values()
            .find(|device| {
                device.user_id == user
                    && device.token_digest.as_bytes() == digest.as_bytes()
                    && device.expires_at > now
            })
            .cloned();
        ready(Ok(found))
    }

    fn create_device<'a>(
        &'a self,
        device: &'a KnownDevice,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        let mut state = self.lock();
        if state.user_is_deleted(device.user_id) {
            return ready(Err(StoreError::Deleted));
        }
        let digest = device.token_digest.as_bytes();
        let duplicate = state.devices.contains_key(&device.id)
            || state
                .devices
                .values()
                .any(|row| row.token_digest.as_bytes() == digest);
        if duplicate || !state.users.contains_key(&device.user_id) {
            return ready(Err(StoreError::Constraint));
        }
        state.devices.insert(device.id, device.clone());
        ready(Ok(()))
    }

    fn touch_device(
        &self,
        id: DeviceId,
        used_at: Timestamp,
        expires_at: Timestamp,
        ip: Option<IpAddr>,
    ) -> BoxFuture<'_, Result<(), StoreError>> {
        if let Some(device) = self.lock().devices.get_mut(&id) {
            device.last_used_at = used_at;
            device.expires_at = expires_at;
            device.ip = ip;
        }
        ready(Ok(()))
    }

    fn list_devices(
        &self,
        user: UserId,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<Vec<KnownDevice>, StoreError>> {
        let found = self
            .lock()
            .devices
            .values()
            .filter(|device| device.user_id == user && device.expires_at > now)
            .cloned()
            .collect();
        ready(Ok(found))
    }

    fn delete_device(&self, user: UserId, id: DeviceId) -> BoxFuture<'_, Result<bool, StoreError>> {
        let mut state = self.lock();
        let owned = state
            .devices
            .get(&id)
            .is_some_and(|device| device.user_id == user);
        if owned {
            state.devices.remove(&id);
            // SES-10: the pending sign-ins of the device go with it, as `ON DELETE CASCADE` does.
            state
                .pending
                .retain(|_, pending| pending.known_device != Some(id));
        }
        ready(Ok(owned))
    }

    fn delete_devices(&self, user: UserId) -> BoxFuture<'_, Result<(), StoreError>> {
        let mut state = self.lock();
        if state.unavailable_device_deletions > 0 {
            state.unavailable_device_deletions -= 1;
            return ready(Err(StoreError::Unavailable));
        }
        state.devices.retain(|_, device| device.user_id != user);
        // SES-10: the pending sign-ins of the deleted devices go with them, as `ON DELETE CASCADE` does.
        let State {
            devices, pending, ..
        } = &mut *state;
        pending.retain(|_, row| row.known_device.is_none_or(|id| devices.contains_key(&id)));
        ready(Ok(()))
    }

    fn set_device_skip(
        &self,
        user: UserId,
        device: DeviceId,
        sign_in: ChallengeId,
        until: Timestamp,
    ) -> BoxFuture<'_, Result<bool, StoreError>> {
        let mut state = self.lock();
        let of_device = |row: &PendingSignIn| row.known_device.is_none_or(|id| id == device);
        let completed = state.pending.get(&sign_in).is_some_and(of_device)
            && !state.skip_refused.contains(&sign_in)
            && state.challenges.get(&sign_in).is_some_and(|c| {
                c.user_id == Some(user)
                    && c.purpose == ChallengePurpose::SignInPending
                    && c.consumed_at.is_some()
                    && c.denied_after_sign_in.is_none()
            });
        let Some(row) = state
            .devices
            .get_mut(&device)
            .filter(|row| completed && row.user_id == user)
        else {
            return ready(Ok(false));
        };
        row.skip_second_factor_until = Some(until);
        ready(Ok(true))
    }

    fn clear_device_skip(
        &self,
        user: UserId,
        device: DeviceId,
    ) -> BoxFuture<'_, Result<bool, StoreError>> {
        let cleared = self
            .lock()
            .devices
            .get_mut(&device)
            .filter(|row| row.user_id == user)
            .and_then(|row| row.skip_second_factor_until.take());
        ready(Ok(cleared.is_some()))
    }
}

/// Gives the first `limit` keys of `keys`.
fn first<K>(keys: impl Iterator<Item = K>, limit: u32) -> Vec<K> {
    keys.take(usize::try_from(limit).unwrap_or(usize::MAX))
        .collect()
}

fn count(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}

impl MaintenanceStore for MemoryStore {
    fn delete_expired_sessions(
        &self,
        now: Timestamp,
        limit: u32,
    ) -> BoxFuture<'_, Result<u64, StoreError>> {
        let mut state = self.lock();
        let expired = first(
            state
                .sessions
                .iter()
                .filter(|(_, row)| !live(&row.session, now))
                .map(|(id, _)| *id),
            limit,
        );
        for id in &expired {
            state.sessions.remove(id);
        }
        ready(Ok(count(expired.len())))
    }

    fn delete_expired_challenges(
        &self,
        now: Timestamp,
        limit: u32,
    ) -> BoxFuture<'_, Result<u64, StoreError>> {
        let mut state = self.lock();
        let expired = first(
            state
                .challenges
                .iter()
                .filter(|(_, challenge)| challenge.expires_at <= now)
                .map(|(id, _)| *id),
            limit,
        );
        for id in &expired {
            // The flow rows go with the challenge, as `ON DELETE CASCADE` does (STO-12).
            state.challenges.remove(id);
            state.pending.remove(id);
            state.skip_refused.remove(id);
            state.sign_ups.remove(id);
            state.email_sign_ins.remove(id);
            state.oauth_flows.remove(id);
            state.handoffs.remove(id);
            state.step_ups.remove(id);
            state.second_factor_codes.remove(id);
            state
                .email_changes
                .retain(|_, row| row.verify != *id && row.approve != Some(*id));
        }
        let authorizations = &mut state.oauth_provider.authorizations;
        authorizations.retain_challenges(|id| !expired.contains(id));
        ready(Ok(count(expired.len())))
    }

    fn delete_expired_counters(
        &self,
        now: Timestamp,
        limit: u32,
    ) -> BoxFuture<'_, Result<u64, StoreError>> {
        let mut state = self.lock();
        let expired = first(
            state
                .counters
                .iter()
                .filter(|(_, window_end)| **window_end <= now)
                .map(|(key, _)| key.clone()),
            limit,
        );
        for key in &expired {
            state.counters.remove(key);
        }
        ready(Ok(count(expired.len())))
    }

    fn list_deleted_users(
        &self,
        before: Timestamp,
        after: Option<UserId>,
        limit: u32,
    ) -> BoxFuture<'_, Result<Vec<UserId>, StoreError>> {
        let state = self.lock();
        let deleted = state.users.keys().copied().filter(|user| {
            after.is_none_or(|after| *user > after)
                && state
                    .principals
                    .get(&PrincipalId::from(*user))
                    .is_some_and(|row| row.deleted && row.deleted_at.is_some_and(|at| at < before))
        });
        ready(Ok(first(deleted, limit)))
    }

    fn purge_deleted_user(
        &self,
        id: UserId,
        before: Timestamp,
    ) -> BoxFuture<'_, Result<bool, StoreError>> {
        let mut state = self.lock();
        if state.unavailable_purges.contains(&PrincipalId::from(id)) {
            return ready(Err(StoreError::Unavailable));
        }
        let deleted = state.users.contains_key(&id)
            && state
                .principals
                .get(&PrincipalId::from(id))
                .is_some_and(|row| row.deleted && row.deleted_at.is_some_and(|at| at < before));
        if deleted && state.restricting.contains(&PrincipalId::from(id)) {
            return ready(Err(StoreError::Constraint));
        }
        if deleted {
            state.delete_principal(PrincipalId::from(id));
        }
        ready(Ok(deleted))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::now_or_never;
    use pqauth_core::session::{AuthMethod, Strength};

    fn at(seconds: i64) -> Timestamp {
        Timestamp::from_unix_micros(1_796_460_191_000_000 + seconds * 1_000_000).unwrap()
    }

    fn challenge(n: u8) -> Challenge {
        Challenge {
            id: ChallengeId::new(at(0), [n; 10]).unwrap(),
            purpose: ChallengePurpose::SignInPending,
            user_id: None,
            secret_digest: None,
            attempts: 0,
            max_attempts: 2,
            created_at: at(0),
            expires_at: at(600),
            consumed_at: None,
            denied_after_sign_in: None,
        }
    }

    fn pending() -> PendingSignIn {
        PendingSignIn {
            first: MethodRecord {
                method: AuthMethod::Password,
                strength: Strength::Symmetric,
                at: at(0),
            },
            persistent: true,
            known_device: None,
            binding_digest: TokenDigest::from_bytes([7; 32]),
            factors: vec![pqauth_core::contracts::FactorKind::Totp],
            identity: None,
        }
    }

    fn new_user(n: u8, email: &str) -> User {
        User {
            id: pqauth_types::UserId::new(at(0), [n; 10]).unwrap(),
            email: Some(pqauth_types::Email::new(email)),
            email_verified_at: None,
            name: None,
        }
    }

    fn email_sign_in(n: u8, user: Option<UserId>) -> Challenge {
        Challenge {
            purpose: ChallengePurpose::EmailSignIn,
            user_id: user,
            secret_digest: Some(TokenDigest::from_bytes([n; 32])),
            ..challenge(n)
        }
    }

    fn flow_row(email: &str) -> pqauth_passwordless::store::PendingEmailSignIn {
        pqauth_passwordless::store::PendingEmailSignIn {
            email: pqauth_types::Email::new(email),
            name: None,
            persistent: true,
            binding_digest: TokenDigest::from_bytes([9; 32]),
            code: None,
        }
    }

    #[test]
    fn sto_14_the_cleanup_and_the_purge_remove_the_email_sign_in_rows() {
        use pqauth_passwordless::store::PasswordlessStore as _;

        let store = MemoryStore::new();
        let ada = new_user(1, "ada@example.com");
        now_or_never(store.create_user(&ada, at(0)))
            .unwrap()
            .unwrap();
        let expired = email_sign_in(1, None);
        now_or_never(store.replace_email_sign_in(&expired, &flow_row("bob@example.com")))
            .unwrap()
            .unwrap();
        let owned = email_sign_in(2, Some(ada.id));
        now_or_never(store.replace_email_sign_in(&owned, &flow_row("ada@example.com")))
            .unwrap()
            .unwrap();
        // STO-9: the cleanup of the expired challenge removes its flow row.
        assert_eq!(
            now_or_never(store.delete_expired_challenges(at(600), 1)).unwrap(),
            Ok(1)
        );
        assert!(!store.lock().email_sign_ins.contains_key(&expired.id));
        // STO-19: the purge of the user removes the flow row of its challenge.
        now_or_never(store.delete_user(ada.id, at(1)))
            .unwrap()
            .unwrap();
        assert_eq!(now_or_never(store.purge_user(ada.id)).unwrap(), Ok(true));
        assert!(store.lock().email_sign_ins.is_empty());
    }

    #[test]
    fn tfa_5_each_deletion_of_a_challenge_removes_its_skip_mark() {
        use pqauth_passwordless::store::{Handoff, PasswordlessStore as _};

        let store = MemoryStore::new();
        let ada = new_user(1, "ada@example.com");
        now_or_never(store.create_user(&ada, at(0)))
            .unwrap()
            .unwrap();
        let owned = |n| Challenge {
            user_id: Some(ada.id),
            ..challenge(n)
        };
        let marks = || -> Vec<ChallengeId> { store.lock().skip_refused.iter().copied().collect() };
        let expired = Challenge {
            expires_at: at(10),
            ..owned(1)
        };
        for row in [&expired, &owned(2)] {
            now_or_never(store.create_pending_sign_in(row, &pending()))
                .unwrap()
                .unwrap();
            store.lock().skip_refused.insert(row.id);
        }

        // STO-9: the cleanup of the expired challenges.
        let deleted = now_or_never(store.delete_expired_challenges(at(10), 1)).unwrap();
        assert_eq!(deleted, Ok(1));
        assert_eq!(marks(), [owned(2).id]);

        // PWL-7: a new handoff code deletes the earlier code of the session.
        let session = Session {
            id: SessionId::new(at(0), [1; 10]).unwrap(),
            user_id: ada.id,
            created_at: at(0),
            last_seen_at: at(0),
            idle_expires_at: at(600),
            absolute_expires_at: at(600),
            authenticated_at: at(0),
            assurance: 1,
            fresh_assurance: 1,
            classical: false,
            persistent: true,
            ip: None,
            user_agent: None,
        };
        let handoff = Handoff {
            session_id: session.id,
            code_challenge: [7; 32],
        };
        let rows = SessionRows {
            session,
            token_digest: TokenDigest::from_bytes([1; 32]),
            methods: Vec::new(),
        };
        now_or_never(store.create_session(&rows)).unwrap().unwrap();
        let replace = |n| now_or_never(store.replace_handoff(&owned(n), &handoff)).unwrap();
        assert_eq!(replace(3), Ok(true));
        store.lock().skip_refused.insert(owned(3).id);
        assert_eq!(replace(4), Ok(true));
        assert_eq!(marks(), [owned(2).id]);

        // STO-19: the purge of the user deletes its challenges with a cascade.
        now_or_never(store.delete_user(ada.id, at(1)))
            .unwrap()
            .unwrap();
        assert_eq!(now_or_never(store.purge_user(ada.id)).unwrap(), Ok(true));
        assert_eq!(marks(), []);
    }

    #[test]
    fn arc_13_the_store_creates_a_user_and_refuses_a_second_user_with_the_same_address() {
        let store = MemoryStore::new();
        let ada = new_user(1, "ada@example.com");
        now_or_never(store.create_user(&ada, at(0)))
            .unwrap()
            .unwrap();
        assert_eq!(
            now_or_never(store.find_user(ada.id)).unwrap(),
            Ok(Some(ada.clone()))
        );
        let copy = new_user(2, "ada@example.com");
        assert_eq!(
            now_or_never(store.create_user(&copy, at(0))).unwrap(),
            Err(StoreError::Constraint)
        );
        assert_eq!(
            now_or_never(store.create_user(&ada, at(0))).unwrap(),
            Err(StoreError::Constraint)
        );
        assert_eq!(now_or_never(store.find_user(copy.id)).unwrap(), Ok(None));
    }

    #[test]
    fn arc_13_the_store_compares_the_lowercase_form_of_the_address() {
        let store = MemoryStore::new();
        now_or_never(store.create_user(&new_user(1, "Ada@example.com"), at(0)))
            .unwrap()
            .unwrap();
        assert_eq!(
            now_or_never(store.create_user(&new_user(2, "ada@example.com"), at(0))).unwrap(),
            Err(StoreError::Constraint)
        );
    }

    #[test]
    fn arc_6_when_n_callers_claim_one_challenge_at_the_same_time_exactly_one_wins() {
        let store = MemoryStore::new();
        let row = challenge(1);
        now_or_never(store.create_challenge(&row)).unwrap().unwrap();
        let barrier = std::sync::Barrier::new(16);
        let wins: usize = std::thread::scope(|scope| {
            let handles: Vec<_> = (0..16)
                .map(|_| {
                    scope.spawn(|| {
                        barrier.wait();
                        now_or_never(store.claim_challenge(row.id, at(1)))
                            .unwrap()
                            .unwrap()
                    })
                })
                .collect();
            handles
                .into_iter()
                .map(|handle| usize::from(handle.join().unwrap()))
                .sum()
        });
        assert_eq!(wins, 1);
        assert_eq!(store.challenge(row.id).unwrap().consumed_at, Some(at(1)));
    }

    #[test]
    fn arc_6_a_claim_fails_after_the_expiry() {
        let store = MemoryStore::new();
        let row = challenge(2);
        now_or_never(store.create_challenge(&row)).unwrap().unwrap();
        assert!(
            !now_or_never(store.claim_challenge(row.id, at(600)))
                .unwrap()
                .unwrap()
        );
        assert!(
            now_or_never(store.claim_challenge(row.id, at(599)))
                .unwrap()
                .unwrap()
        );
    }

    #[test]
    fn arc_6_the_attempt_counter_never_counts_too_low_and_stops_at_its_limit() {
        let store = MemoryStore::new();
        let row = challenge(3);
        now_or_never(store.create_challenge(&row)).unwrap().unwrap();
        let counted: usize = std::thread::scope(|scope| {
            let handles: Vec<_> = (0..8)
                .map(|_| scope.spawn(|| now_or_never(store.count_failure(row.id, at(1)))))
                .collect();
            handles
                .into_iter()
                .map(|handle| usize::from(handle.join().unwrap().unwrap().unwrap()))
                .sum()
        });
        assert_eq!(counted, 2);
        let stored = store.challenge(row.id).unwrap();
        assert_eq!(stored.attempts, 2);
        assert_eq!(stored.consumed_at, Some(at(1)));
    }

    #[test]
    fn sto_12_one_batch_writes_the_challenge_and_its_pending_sign_in() {
        let store = MemoryStore::new();
        let row = challenge(4);
        now_or_never(store.create_pending_sign_in(&row, &pending()))
            .unwrap()
            .unwrap();
        let (found, flow) = now_or_never(store.find_pending_sign_in(row.id))
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(found.id, row.id);
        assert_eq!(flow.binding_digest.as_bytes(), &[7; 32]);
        assert!(
            now_or_never(store.create_pending_sign_in(&row, &pending()))
                .unwrap()
                .is_err()
        );
    }
}
