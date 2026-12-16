//! `OrganizationStore` in memory (ORG-1, ORG-2, ORG-4).

use pqauth_core::ports::BoxFuture;
use pqauth_core::store::StoreError;
use pqauth_core::user::{TableRows, User};
use pqauth_organizations::store::{
    Authority, Created, MemberPosition, MemberUpdate, Membership, OWNER, OrganizationChanges,
    OrganizationStore, StoredMember, StoredOrganization, Written,
};
use pqauth_types::{OrganizationId, PrincipalId, PrincipalKind, SessionId, Timestamp, UserId};

use super::{MemoryStore, PrincipalRow, State, count, first, ready};
use crate::conformance::OrganizationFixture;

/// A row of `pqauth_organizations`.
#[derive(Debug)]
pub(super) struct OrganizationRow {
    organization: StoredOrganization,
    owner_count: u64,
}

/// A row of `pqauth_memberships` with its roles, in alphabetical sequence.
#[derive(Debug)]
pub(super) struct MemberRow {
    pub(super) roles: Vec<String>,
    pub(super) created_at: Timestamp,
    /// The column `source` (ORG-3).
    pub(super) source: &'static str,
}

pub(super) fn sorted(roles: &[String]) -> Vec<String> {
    let mut roles = roles.to_vec();
    roles.sort_unstable();
    roles.dedup();
    roles
}

pub(super) fn is_owner(roles: &[String]) -> bool {
    roles.iter().any(|role| role == OWNER)
}

impl State {
    /// Deletes the organization of the principal `id`, as `ON DELETE CASCADE` does (STO-14).
    pub(super) fn delete_organization_of(&mut self, id: PrincipalId) {
        let is_other = |organization: &OrganizationId| PrincipalId::from(*organization) != id;
        self.organizations.retain(|key, _| is_other(key));
        self.members.retain(|(key, _), _| is_other(key));
        self.session_organizations.retain(|_, key| is_other(key));
        self.delete_invitations_of(id);
    }

    /// Deletes the memberships of `user`, as `ON DELETE CASCADE` does (STO-14).
    pub(super) fn delete_memberships_of(&mut self, user: UserId) {
        self.members.retain(|(_, member), _| *member != user);
    }

    pub(super) fn is_active(&self, id: OrganizationId) -> bool {
        self.organizations.contains_key(&id)
            && self
                .principals
                .get(&PrincipalId::from(id))
                .is_some_and(|row| !row.deleted)
    }

    /// Gives each organization where `user` has the role owner, also the deleted ones.
    fn owned_by(&self, user: UserId) -> Vec<OrganizationId> {
        let rows = self.members.iter();
        rows.filter(|((_, member), row)| *member == user && is_owner(&row.roles))
            .map(|((id, _), _)| *id)
            .collect()
    }

    /// Gives `true` if `user` is the last owner of an active organization (ORG-4).
    pub(super) fn is_last_owner(&self, user: UserId) -> bool {
        self.owned_by(user).into_iter().any(|id| {
            let row = self.organizations.get(&id);
            self.is_active(id) && row.is_some_and(|row| row.owner_count <= 1)
        })
    }

    /// Changes the count of the owners in each organization of the owner `user` (ORG-4).
    pub(super) fn count_owner(&mut self, user: UserId, change: i8) {
        for id in self.owned_by(user) {
            self.add_owners(id, change);
        }
    }

    pub(super) fn add_owners(&mut self, id: OrganizationId, change: i8) {
        if let Some(row) = self.organizations.get_mut(&id) {
            row.owner_count = row.owner_count.saturating_add_signed(change.into());
        }
    }

    /// Gives the membership of a user who is not deleted in an active organization.
    pub(super) fn member(&self, id: OrganizationId, user: UserId) -> Option<(&MemberRow, &User)> {
        let user_row = self.live_user(user).filter(|_| self.is_active(id))?;
        Some((self.members.get(&(id, user))?, user_row))
    }

    pub(super) fn has_roles(&self, id: OrganizationId, user: UserId, roles: &[String]) -> bool {
        self.member(id, user)
            .is_some_and(|(row, _)| row.roles == roles)
    }

    pub(super) fn membership(&self, id: OrganizationId, user: UserId) -> Option<Membership> {
        let (row, _) = self.member(id, user)?;
        Some(Membership {
            organization: self.organizations.get(&id)?.organization.clone(),
            roles: row.roles.clone(),
        })
    }

    /// Gives the members of an active organization in the sequence of the list.
    fn members_of(&self, id: OrganizationId) -> Vec<StoredMember> {
        let keys = self.members.keys().filter(|(key, _)| *key == id);
        let members = keys.filter_map(|(_, user)| {
            let (row, user) = self.member(id, *user)?;
            Some(StoredMember {
                user_id: user.id,
                name: user.name.clone(),
                email: user.email.clone(),
                roles: row.roles.clone(),
                created_at: row.created_at,
            })
        });
        let mut members: Vec<_> = members.collect();
        members.sort_by_key(|member| (member.created_at, member.user_id));
        members
    }

    /// Gives `true` if an organization other than `id` has the slug.
    fn slug_taken(&self, slug: &str, id: Option<OrganizationId>) -> bool {
        let mut rows = self.organizations.values();
        rows.any(|row| row.organization.slug == slug && Some(row.organization.id) != id)
    }

    fn deleted_before(&self, id: OrganizationId, before: Option<Timestamp>) -> bool {
        self.organizations.contains_key(&id)
            && self
                .principals
                .get(&PrincipalId::from(id))
                .is_some_and(|row| {
                    row.deleted
                        && before.is_none_or(|before| row.deleted_at.is_some_and(|at| at < before))
                })
    }

    /// Gives the count of the memberships and of the roles that agree with `filter`.
    fn count_members(&self, filter: impl Fn(OrganizationId, UserId) -> bool) -> (usize, usize) {
        let rows = self.members.iter();
        let rows = rows.filter(|((id, user), _)| filter(*id, *user));
        let roles = rows.clone().map(|(_, row)| row.roles.len()).sum();
        (rows.count(), roles)
    }

    /// Gives the count of the memberships, the roles and the preferred organizations that the
    /// purge of `user` removes (STO-19).
    pub(super) fn count_memberships_of(&self, user: UserId) -> (usize, usize, usize) {
        let (members, roles) = self.count_members(|_, member| member == user);
        let sessions = self.session_organizations.keys().filter(|session| {
            let row = self.sessions.get(session);
            row.is_some_and(|row| row.session.user_id == user)
        });
        (members, roles, sessions.count())
    }
}

impl MemoryStore {
    /// Writes a membership with the roles `roles`. A person becomes a member only with an
    /// invitation (ORG-3). A test uses this function.
    pub fn insert_membership(
        &self,
        organization: OrganizationId,
        user: UserId,
        roles: &[&str],
        at: Timestamp,
    ) {
        let roles: Vec<String> = roles.iter().map(|role| (*role).to_owned()).collect();
        let roles = sorted(&roles);
        let mut state = self.lock();
        state.add_owners(organization, i8::from(is_owner(&roles)));
        let row = MemberRow {
            roles,
            created_at: at,
            source: "manual",
        };
        state.members.insert((organization, user), row);
    }

    /// Replaces the roles of a member, as a different request does at the same time.
    pub fn replace_roles(&self, organization: OrganizationId, user: UserId, roles: &[&str]) {
        let found = self.lock().members.remove(&(organization, user));
        if let Some(row) = found {
            let change = -i8::from(is_owner(&row.roles));
            self.lock().add_owners(organization, change);
            self.insert_membership(organization, user, roles, row.created_at);
        }
    }
}

impl OrganizationFixture for MemoryStore {
    fn insert_member<'a>(
        &'a self,
        organization: OrganizationId,
        user: UserId,
        roles: &'a [&'a str],
        at: Timestamp,
    ) -> BoxFuture<'a, ()> {
        self.insert_membership(organization, user, roles, at);
        ready(())
    }

    fn owner_count(&self, organization: OrganizationId) -> BoxFuture<'_, Option<u64>> {
        let state = self.lock();
        let row = state.organizations.get(&organization);
        ready(row.map(|row| row.owner_count))
    }
}

impl OrganizationStore for MemoryStore {
    fn create_organization<'a>(
        &'a self,
        organization: &'a StoredOrganization,
        owner: UserId,
        max_owned: u32,
    ) -> BoxFuture<'a, Result<Created, StoreError>> {
        let mut state = self.lock();
        if state.live_user(owner).is_none() {
            return ready(Err(StoreError::Deleted));
        }
        let all = state.owned_by(owner).into_iter();
        let active = all.filter(|id| state.is_active(*id)).count();
        if count(active) >= u64::from(max_owned) {
            return ready(Ok(Created::MaximumOwned));
        }
        let principal = PrincipalId::from(organization.id);
        if state.principals.contains_key(&principal) {
            return ready(Err(StoreError::Constraint));
        }
        if state.slug_taken(&organization.slug, None) {
            return ready(Ok(Created::SlugTaken));
        }
        let row = PrincipalRow {
            kind: PrincipalKind::ORGANIZATION,
            deleted: false,
            deleted_at: None,
        };
        state.principals.insert(principal, row);
        let row = OrganizationRow {
            organization: organization.clone(),
            owner_count: 1,
        };
        state.organizations.insert(organization.id, row);
        let row = MemberRow {
            roles: vec![OWNER.to_owned()],
            created_at: organization.created_at,
            source: "manual",
        };
        state.members.insert((organization.id, owner), row);
        ready(Ok(Created::Done))
    }

    fn slug_exists<'a>(&'a self, slug: &'a str) -> BoxFuture<'a, Result<bool, StoreError>> {
        ready(Ok(self.lock().slug_taken(slug, None)))
    }

    fn list_organizations(
        &self,
        user: UserId,
        after: Option<OrganizationId>,
        limit: u32,
    ) -> BoxFuture<'_, Result<Vec<Membership>, StoreError>> {
        let state = self.lock();
        let ids = state.organizations.keys().copied();
        let ids = ids.filter(|id| after.is_none_or(|after| *id > after));
        let rows = ids.filter_map(|id| state.membership(id, user));
        ready(Ok(first(rows, limit)))
    }

    fn find_membership(
        &self,
        organization: OrganizationId,
        user: UserId,
    ) -> BoxFuture<'_, Result<Option<Membership>, StoreError>> {
        ready(Ok(self.lock().membership(organization, user)))
    }

    fn list_members(
        &self,
        organization: OrganizationId,
        after: Option<MemberPosition>,
        limit: u32,
    ) -> BoxFuture<'_, Result<Vec<StoredMember>, StoreError>> {
        let members = self.lock().members_of(organization).into_iter();
        let members = members.filter(|member| {
            after.is_none_or(|after| {
                (member.created_at, member.user_id) > (after.created_at, after.user_id)
            })
        });
        ready(Ok(first(members, limit)))
    }

    fn count_members(
        &self,
        organization: OrganizationId,
    ) -> BoxFuture<'_, Result<u64, StoreError>> {
        ready(Ok(count(self.lock().members_of(organization).len())))
    }

    fn find_member(
        &self,
        organization: OrganizationId,
        user: UserId,
    ) -> BoxFuture<'_, Result<Option<StoredMember>, StoreError>> {
        let members = self.lock().members_of(organization);
        let mut members = members.into_iter();
        ready(Ok(members.find(|member| member.user_id == user)))
    }

    fn list_owners(
        &self,
        organization: OrganizationId,
    ) -> BoxFuture<'_, Result<Vec<User>, StoreError>> {
        let state = self.lock();
        let members = state.members_of(organization).into_iter();
        let owners = members.filter(|member| is_owner(&member.roles));
        let owners = owners.filter_map(|member| state.live_user(member.user_id).cloned());
        let mut owners: Vec<_> = owners.collect();
        owners.sort_by_key(|user| user.id);
        ready(Ok(owners))
    }

    fn update_organization<'a>(
        &'a self,
        organization: OrganizationId,
        authority: Authority<'a>,
        changes: &'a OrganizationChanges,
        now: Timestamp,
    ) -> BoxFuture<'a, Result<Written, StoreError>> {
        let mut state = self.lock();
        if !state.has_roles(organization, authority.caller, authority.roles) {
            return ready(Ok(Written::Stale));
        }
        let slug = changes.slug.as_deref();
        if slug.is_some_and(|slug| state.slug_taken(slug, Some(organization))) {
            return ready(Ok(Written::SlugTaken));
        }
        if let Some(row) = state.organizations.get_mut(&organization) {
            let row = &mut row.organization;
            let changes = changes.clone();
            row.name = changes.name.unwrap_or_else(|| row.name.clone());
            row.slug = changes.slug.unwrap_or_else(|| row.slug.clone());
            row.logo_url = changes.logo_url.unwrap_or_else(|| row.logo_url.clone());
            row.updated_at = now;
        }
        ready(Ok(Written::Done))
    }

    fn update_member<'a>(
        &'a self,
        update: &'a MemberUpdate<'a>,
    ) -> BoxFuture<'a, Result<Written, StoreError>> {
        let mut state = self.lock();
        let organization = update.organization;
        let authority = update.authority;
        if !state.has_roles(organization, authority.caller, authority.roles)
            || !state.has_roles(organization, update.member, update.roles)
        {
            return ready(Ok(Written::Stale));
        }
        let change = update.owner_change();
        let owners = state.organizations.get(&organization);
        if change < 0 && owners.is_none_or(|row| row.owner_count <= 1) {
            return ready(Ok(Written::LastOwner));
        }
        state.add_owners(organization, change);
        let key = (organization, update.member);
        match update.new_roles {
            None => {
                state.members.remove(&key);
            }
            Some(roles) => {
                if let Some(row) = state.members.get_mut(&key) {
                    row.roles = sorted(roles);
                }
            }
        }
        ready(Ok(Written::Done))
    }

    fn delete_organization<'a>(
        &'a self,
        organization: OrganizationId,
        authority: Option<Authority<'a>>,
        now: Timestamp,
    ) -> BoxFuture<'a, Result<Written, StoreError>> {
        let mut state = self.lock();
        let permitted =
            authority.is_none_or(|by| state.has_roles(organization, by.caller, by.roles));
        if !state.is_active(organization) || !permitted {
            return ready(Ok(Written::Stale));
        }
        if let Some(row) = state.principals.get_mut(&PrincipalId::from(organization)) {
            row.deleted = true;
            row.deleted_at = Some(now);
        }
        ready(Ok(Written::Done))
    }

    fn restore_organization(
        &self,
        organization: OrganizationId,
    ) -> BoxFuture<'_, Result<bool, StoreError>> {
        let mut state = self.lock();
        if !state.deleted_before(organization, None) {
            return ready(Ok(false));
        }
        let owners = state.organizations.get(&organization);
        if owners.is_none_or(|row| row.owner_count == 0) {
            return ready(Err(StoreError::LastOwner));
        }
        if let Some(row) = state.principals.get_mut(&PrincipalId::from(organization)) {
            row.deleted = false;
            row.deleted_at = None;
        }
        ready(Ok(true))
    }

    fn organization_is_active(
        &self,
        organization: OrganizationId,
    ) -> BoxFuture<'_, Result<bool, StoreError>> {
        ready(Ok(self.lock().is_active(organization)))
    }

    fn count_organization_purge(
        &self,
        organization: OrganizationId,
    ) -> BoxFuture<'_, Result<Option<Vec<TableRows>>, StoreError>> {
        let state = self.lock();
        if !state.deleted_before(organization, None) {
            return ready(Ok(None));
        }
        let (members, roles) = state.count_members(|id, _| id == organization);
        let sessions = state.session_organizations.iter();
        let sessions = sessions
            .filter(|(session, id)| **id == organization && state.sessions.contains_key(session));
        let (invitations, invitation_roles) = state.count_invitations_of(organization);
        let principal = PrincipalId::from(organization);
        let rows = [
            ("pqauth_principals", 1),
            ("pqauth_organizations", 1),
            ("pqauth_memberships", members),
            ("pqauth_membership_roles", roles),
            ("pqauth_session_organizations", sessions.count()),
            ("pqauth_invitations", invitations),
            ("pqauth_invitation_roles", invitation_roles),
            ("pqauth_api_keys", state.key_count(principal)),
            ("pqauth_api_key_scopes", state.key_scope_count(principal)),
        ];
        let rows = rows.map(|(table, rows)| TableRows {
            table,
            rows: count(rows),
        });
        ready(Ok(Some(rows.to_vec())))
    }

    fn purge_organization(
        &self,
        organization: OrganizationId,
        deleted_before: Option<Timestamp>,
    ) -> BoxFuture<'_, Result<bool, StoreError>> {
        let mut state = self.lock();
        let principal = PrincipalId::from(organization);
        if state.unavailable_purges.contains(&principal) {
            return ready(Err(StoreError::Unavailable));
        }
        if !state.deleted_before(organization, deleted_before) {
            return ready(Ok(false));
        }
        if state.restricting.contains(&principal) {
            return ready(Err(StoreError::Constraint));
        }
        state.delete_principal(principal);
        ready(Ok(true))
    }

    fn list_deleted_organizations(
        &self,
        before: Timestamp,
        after: Option<OrganizationId>,
        limit: u32,
    ) -> BoxFuture<'_, Result<Vec<OrganizationId>, StoreError>> {
        let state = self.lock();
        let ids = state.organizations.keys().copied();
        let ids = ids.filter(|id| {
            after.is_none_or(|after| *id > after) && state.deleted_before(*id, Some(before))
        });
        ready(Ok(first(ids, limit)))
    }

    fn set_session_organization(
        &self,
        session: SessionId,
        organization: OrganizationId,
    ) -> BoxFuture<'_, Result<bool, StoreError>> {
        let mut state = self.lock();
        let user = state.sessions.get(&session).map(|row| row.session.user_id);
        let member = user.is_some_and(|user| state.member(organization, user).is_some());
        if member {
            state.session_organizations.insert(session, organization);
        }
        ready(Ok(member))
    }

    fn clear_session_organization(
        &self,
        session: SessionId,
    ) -> BoxFuture<'_, Result<(), StoreError>> {
        self.lock().session_organizations.remove(&session);
        ready(Ok(()))
    }

    fn find_session_organization(
        &self,
        session: SessionId,
    ) -> BoxFuture<'_, Result<Option<OrganizationId>, StoreError>> {
        let state = self.lock();
        let user = state.sessions.get(&session).map(|row| row.session.user_id);
        let id = state.session_organizations.get(&session).copied();
        let found = id.zip(user);
        let found = found.filter(|(id, user)| state.member(*id, *user).is_some());
        ready(Ok(found.map(|(id, _)| id)))
    }
}
