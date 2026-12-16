//! `InvitationStore` in memory (ORG-3).

use pqauth_core::ports::BoxFuture;
use pqauth_core::store::{StoreError, TokenDigest};
use pqauth_organizations::store::{
    Acceptance, Answered, Authority, InvitationKey, InvitationStatus, InvitationStore, Invited,
    NewInvitation, OpenInvitation, StoredInvitation,
};
use pqauth_types::{Email, InvitationId, OrganizationId, PrincipalId, Timestamp, UserId};

use super::organizations::{MemberRow, is_owner, sorted};
use super::{MemoryStore, State, count, first, normalized, ready};
use crate::conformance::InvitationFixture;

/// A row of `pqauth_invitations` with its roles.
#[derive(Debug)]
pub(super) struct InvitationRow {
    invitation: StoredInvitation,
    digest: TokenDigest,
}

impl InvitationRow {
    fn is_open(&self, now: Timestamp) -> bool {
        self.invitation.status == InvitationStatus::Pending && self.invitation.expires_at > now
    }
}

impl State {
    /// Deletes the invitations of the principal `id`, as `ON DELETE CASCADE` does (STO-14).
    pub(super) fn delete_invitations_of(&mut self, id: PrincipalId) {
        let of = |row: &InvitationRow| PrincipalId::from(row.invitation.organization_id);
        self.invitations.retain(|_, row| of(row) != id);
    }

    /// Removes the inviter `user`, as `ON DELETE SET NULL` does (STO-14).
    pub(super) fn clear_inviter(&mut self, user: UserId) {
        for row in self.invitations.values_mut() {
            row.invitation.inviter_id = row.invitation.inviter_id.filter(|id| *id != user);
        }
    }

    /// Gives the count of the invitations of `id`, and of their roles (STO-19).
    pub(super) fn count_invitations_of(&self, id: OrganizationId) -> (usize, usize) {
        let rows = self.invitations_of(id);
        (rows.len(), rows.iter().map(|row| row.roles.len()).sum())
    }

    fn invitations_of(&self, id: OrganizationId) -> Vec<&StoredInvitation> {
        let rows = self.invitations.values().map(|row| &row.invitation);
        rows.filter(|row| row.organization_id == id).collect()
    }

    /// Gives `true` if `email` is the verified address of an active member.
    fn is_member_address(&self, organization: OrganizationId, email: &Email) -> bool {
        let address = normalized(Some(email));
        let mut members = self.members.keys().filter(|(id, _)| *id == organization);
        members.any(|(_, user)| {
            self.member(organization, *user).is_some_and(|(_, user)| {
                user.email_verified_at.is_some() && normalized(user.email.as_ref()) == address
            })
        })
    }

    /// Gives the data of an open invitation with an active inviter and an active organization.
    fn open_invitation(&self, row: &InvitationRow, now: Timestamp) -> Option<OpenInvitation> {
        let invitation = &row.invitation;
        let inviter_id = invitation.inviter_id.filter(|_| row.is_open(now))?;
        let inviter = self.membership(invitation.organization_id, inviter_id)?;
        Some(OpenInvitation {
            id: invitation.id,
            organization: inviter.organization,
            email: invitation.email.clone(),
            roles: invitation.roles.clone(),
            inviter_id,
            inviter_name: self.live_user(inviter_id)?.name.clone(),
            inviter_roles: inviter.roles,
            created_at: invitation.created_at,
            expires_at: invitation.expires_at,
        })
    }

    /// Gives the open invitation, if its address is the verified address of `user`.
    fn claim(
        &mut self,
        id: InvitationId,
        user: UserId,
        now: Timestamp,
    ) -> Option<&mut StoredInvitation> {
        let user = self.live_user(user)?;
        let address = normalized(user.email.as_ref()).filter(|_| user.email_verified_at.is_some());
        let row = self.invitations.get_mut(&id)?;
        let is_for = Some(row.invitation.email.as_str()) == address.as_deref();
        (row.is_open(now) && is_for).then_some(&mut row.invitation)
    }
}

impl InvitationFixture for MemoryStore {
    fn member_source(
        &self,
        organization: OrganizationId,
        user: UserId,
    ) -> BoxFuture<'_, Option<String>> {
        let state = self.lock();
        let row = state.members.get(&(organization, user));
        ready(row.map(|row| row.source.to_owned()))
    }
}

impl InvitationStore for MemoryStore {
    fn create_invitation<'a>(
        &'a self,
        new: &'a NewInvitation<'a>,
    ) -> BoxFuture<'a, Result<Invited, StoreError>> {
        let mut state = self.lock();
        if !state.has_roles(new.organization, new.inviter.caller, new.inviter.roles) {
            return ready(Ok(Invited::Stale));
        }
        if new.can_read_members && state.is_member_address(new.organization, new.email) {
            return ready(Ok(Invited::AlreadyMember));
        }
        let mut digests = state.invitations.values().map(|row| row.digest);
        let duplicate = digests.any(|digest| digest.as_bytes() == new.token_digest.as_bytes());
        if duplicate || state.invitations.contains_key(&new.id) {
            return ready(Err(StoreError::Constraint));
        }
        let email = Email::new(new.email.as_str().to_lowercase());
        let rows = state.invitations.values();
        let mut rows = rows.filter(|row| row.invitation.organization_id == new.organization);
        let is_pending = |row: &&InvitationRow| {
            row.invitation.status == InvitationStatus::Pending && row.invitation.email == email
        };
        let replaced = rows.clone().find(is_pending).map(|row| row.invitation.id);
        let open = rows
            .by_ref()
            .filter(|row| row.is_open(new.created_at) && Some(row.invitation.id) != replaced);
        if count(open.count()) >= u64::from(new.max_open) {
            return ready(Ok(Invited::MaximumOpen));
        }
        if let Some(row) = replaced.and_then(|id| state.invitations.get_mut(&id)) {
            row.invitation.status = InvitationStatus::Canceled;
        }
        let invitation = StoredInvitation {
            id: new.id,
            organization_id: new.organization,
            email,
            roles: sorted(new.roles),
            inviter_id: Some(new.inviter.caller),
            status: InvitationStatus::Pending,
            created_at: new.created_at,
            expires_at: new.expires_at,
        };
        let digest = *new.token_digest;
        let row = InvitationRow { invitation, digest };
        state.invitations.insert(new.id, row);
        ready(Ok(Invited::Done { replaced }))
    }

    fn list_invitations(
        &self,
        organization: OrganizationId,
        after: Option<InvitationId>,
        limit: u32,
    ) -> BoxFuture<'_, Result<Vec<StoredInvitation>, StoreError>> {
        let state = self.lock();
        let rows = state.invitations_of(organization).into_iter();
        let rows = rows.filter(|row| {
            state.is_active(organization) && after.is_none_or(|after| row.id > after)
        });
        ready(Ok(first(rows.cloned(), limit)))
    }

    fn find_invitation(
        &self,
        organization: OrganizationId,
        invitation: InvitationId,
    ) -> BoxFuture<'_, Result<Option<StoredInvitation>, StoreError>> {
        let state = self.lock();
        let mut rows = state.invitations_of(organization).into_iter();
        let found = rows.find(|row| row.id == invitation && state.is_active(organization));
        ready(Ok(found.cloned()))
    }

    fn cancel_invitation<'a>(
        &'a self,
        organization: OrganizationId,
        invitation: InvitationId,
        authority: Authority<'a>,
    ) -> BoxFuture<'a, Result<Answered, StoreError>> {
        let mut state = self.lock();
        if !state.has_roles(organization, authority.caller, authority.roles) {
            return ready(Ok(Answered::Stale));
        }
        let row = state.invitations.get_mut(&invitation);
        let row = row.map(|row| &mut row.invitation);
        let row = row.filter(|row| {
            row.organization_id == organization && row.status == InvitationStatus::Pending
        });
        let Some(row) = row else {
            return ready(Ok(Answered::Closed));
        };
        row.status = InvitationStatus::Canceled;
        ready(Ok(Answered::Done))
    }

    fn find_open_invitation<'a>(
        &'a self,
        key: InvitationKey<'a>,
        now: Timestamp,
    ) -> BoxFuture<'a, Result<Option<OpenInvitation>, StoreError>> {
        let state = self.lock();
        let mut rows = state.invitations.values();
        let row = rows.find(|row| match key {
            InvitationKey::Token(digest) => row.digest.as_bytes() == digest.as_bytes(),
            InvitationKey::Id(id) => row.invitation.id == id,
        });
        ready(Ok(row.and_then(|row| state.open_invitation(row, now))))
    }

    fn list_open_invitations<'a>(
        &'a self,
        email: &'a Email,
        now: Timestamp,
        after: Option<InvitationId>,
        limit: u32,
    ) -> BoxFuture<'a, Result<Vec<OpenInvitation>, StoreError>> {
        let state = self.lock();
        let address = normalized(Some(email));
        let rows = state.invitations.values();
        let rows = rows.filter(|row| {
            Some(row.invitation.email.as_str()) == address.as_deref()
                && after.is_none_or(|after| row.invitation.id > after)
        });
        let rows = rows.filter_map(|row| state.open_invitation(row, now));
        ready(Ok(first(rows, limit)))
    }

    fn accept_invitation<'a>(
        &'a self,
        acceptance: &'a Acceptance<'a>,
    ) -> BoxFuture<'a, Result<Answered, StoreError>> {
        let mut state = self.lock();
        let Acceptance {
            organization, user, ..
        } = *acceptance;
        let inviter = acceptance.inviter;
        if state.live_user(user).is_none()
            || !state.has_roles(organization, inviter.caller, inviter.roles)
        {
            return ready(Ok(Answered::Stale));
        }
        let is_member = state.members.contains_key(&(organization, user));
        let row = state.claim(acceptance.invitation, user, acceptance.now);
        let Some(row) = row.filter(|row| row.organization_id == organization) else {
            return ready(Ok(Answered::Closed));
        };
        if is_member {
            return ready(Ok(Answered::AlreadyMember));
        }
        row.status = InvitationStatus::Accepted;
        let row = MemberRow {
            roles: sorted(acceptance.roles),
            created_at: acceptance.now,
            source: "invitation",
        };
        state.add_owners(organization, i8::from(is_owner(&row.roles)));
        state.members.insert((organization, user), row);
        ready(Ok(Answered::Done))
    }

    fn reject_invitation(
        &self,
        invitation: InvitationId,
        user: UserId,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<bool, StoreError>> {
        let mut state = self.lock();
        let row = state.invitations.get(&invitation);
        if row.is_none_or(|row| state.open_invitation(row, now).is_none()) {
            return ready(Ok(false));
        }
        let row = state.claim(invitation, user, now);
        let found = row.map(|row| row.status = InvitationStatus::Rejected);
        ready(Ok(found.is_some()))
    }

    fn delete_expired_invitations(
        &self,
        before: Timestamp,
        limit: u32,
    ) -> BoxFuture<'_, Result<u64, StoreError>> {
        let mut state = self.lock();
        let rows = state.invitations.values().map(|row| &row.invitation);
        let rows = rows.filter(|row| row.expires_at <= before);
        let ids = first(rows.map(|row| row.id), limit);
        for id in &ids {
            state.invitations.remove(id);
        }
        ready(Ok(count(ids.len())))
    }
}
