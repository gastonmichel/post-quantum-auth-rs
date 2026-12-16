//! The repository trait of the organizations (STO-2, ORG-1, ORG-4).
//!
//! # How the rules of ORG-4 hold in the batch
//!
//! The rules of the roles are in Rust, because the application defines the roles (ACC-1). A
//! change has these steps:
//!
//! 1. The feature reads the roles of the caller and of the member, and it examines the rules.
//! 2. The batch of the store gets the roles that the feature read. It locks the principals and
//!    the organization, reads the roles again, and compares them.
//! 3. If a role is different, the batch writes nothing and gives [`Written::Stale`]. The
//!    feature then starts again from step 1.
//!
//! Thus the rules always apply to the roles that the database has at the time of the write.
//!
//! The column `owner_count` has the count of the members with the role [`OWNER`] who are not
//! deleted. The batch decreases it only with the condition `owner_count > 1`. The deletion of a
//! user uses the same column. Thus two changes at the same time cannot remove the last owner.

use pqauth_core::ports::{BoxFuture, MaybeSend, MaybeSync};
use pqauth_core::store::StoreError;
use pqauth_core::user::{TableRows, User};
use pqauth_types::{Email, OrganizationId, SessionId, Timestamp, UserId};

mod invitations;

pub use invitations::{
    Acceptance, Answered, InvitationKey, InvitationStatus, InvitationStore, Invited, NewInvitation,
    OpenInvitation, StoredInvitation,
};

/// The name of the role that each organization has a minimum of one time (ORG-4, ACC-1).
pub const OWNER: &str = "owner";

/// An organization, as the store keeps it (ORG-1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredOrganization {
    /// The identifier. It is also the identifier of the principal (STO-20).
    pub id: OrganizationId,
    /// The name.
    pub name: String,
    /// The unique slug.
    pub slug: String,
    /// The address of the logo.
    pub logo_url: Option<String>,
    /// The time of creation.
    pub created_at: Timestamp,
    /// The time of the last change of the name, the slug or the logo.
    pub updated_at: Timestamp,
}

/// An organization and the roles of one of its members (ORG-1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Membership {
    /// The organization.
    pub organization: StoredOrganization,
    /// The names of the roles, in alphabetical sequence.
    pub roles: Vec<String>,
}

/// A member of an organization with the data of the user (ORG-1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredMember {
    /// The identifier of the user.
    pub user_id: UserId,
    /// The display name of the user.
    pub name: Option<String>,
    /// The email address of the user.
    pub email: Option<Email>,
    /// The names of the roles, in alphabetical sequence.
    pub roles: Vec<String>,
    /// The time at which the user became a member.
    pub created_at: Timestamp,
}

/// The position of a member in the list (API-8). The time of creation is not unique. Thus the
/// identifier of the user is the second part.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemberPosition {
    /// The time at which the user became a member.
    pub created_at: Timestamp,
    /// The identifier of the user.
    pub user_id: UserId,
}

/// The new values of an organization (ORG-1). `None` keeps the value.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OrganizationChanges {
    /// The new name.
    pub name: Option<String>,
    /// The new slug.
    pub slug: Option<String>,
    /// The new address of the logo. `Some(None)` removes it.
    pub logo_url: Option<Option<String>>,
}

/// The caller of a change, with the roles that the feature read (ORG-4).
///
/// The batch makes sure that the caller is a member with exactly these roles at the time of the
/// write.
#[derive(Debug, Clone, Copy)]
pub struct Authority<'a> {
    /// The user who calls.
    pub caller: UserId,
    /// The roles of the caller, in alphabetical sequence.
    pub roles: &'a [String],
}

/// A change of one member (ORG-4).
#[derive(Debug, Clone, Copy)]
pub struct MemberUpdate<'a> {
    /// The organization.
    pub organization: OrganizationId,
    /// The caller, with the roles that the feature read.
    pub authority: Authority<'a>,
    /// The member who changes. It can be the caller.
    pub member: UserId,
    /// The roles of the member that the feature read, in alphabetical sequence.
    pub roles: &'a [String],
    /// The new roles, or `None` to remove the member.
    ///
    /// The store does not examine this list. The feature gives a sorted list with no duplicate
    /// and a minimum of one role (ORG-4).
    pub new_roles: Option<&'a [String]>,
}

impl MemberUpdate<'_> {
    /// Gives the change of the count of the owners: 1, 0 or -1.
    #[must_use]
    pub fn owner_change(&self) -> i8 {
        let is_owner = |roles: &[String]| roles.iter().any(|role| role == OWNER);
        i8::from(self.new_roles.is_some_and(is_owner)) - i8::from(is_owner(self.roles))
    }
}

/// The result of the creation of an organization (ORG-4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Created {
    /// The store wrote the organization and its first owner.
    Done,
    /// The user owns the maximum count of active organizations.
    MaximumOwned,
    /// An organization has the slug. It can be a deleted organization.
    SlugTaken,
}

/// The result of a change of an organization or of a member (ORG-4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Written {
    /// The store wrote the change.
    Done,
    /// The organization, the caller or the member changed after the read. The store wrote
    /// nothing. Read the rows again, and examine the rules again.
    Stale,
    /// An organization has the slug. It can be a deleted organization.
    SlugTaken,
    /// The change removes the last owner.
    LastOwner,
}

/// The repository trait of the organizations feature (STO-2).
///
/// Each method is one SQL statement or one batch (STO-3). An organization is active while its
/// principal has no `deleted_at` time (STO-19, STO-20). If a method does not say a different
/// thing, it sees only active organizations and users who are not deleted.
pub trait OrganizationStore: InvitationStore + MaybeSend + MaybeSync {
    /// Writes the organization `organization` and its first member `owner` with the role
    /// [`OWNER`], in one batch.
    ///
    /// The batch locks the user. Thus two creations at the same time do not pass `max_owned`,
    /// the maximum count of active organizations where the user has the role owner (ORG-4).
    ///
    /// # Errors
    ///
    /// [`StoreError::Deleted`] if the user is deleted or unknown.
    fn create_organization<'a>(
        &'a self,
        organization: &'a StoredOrganization,
        owner: UserId,
        max_owned: u32,
    ) -> BoxFuture<'a, Result<Created, StoreError>>;

    /// Gives `true` if an organization has the slug, also a deleted organization (ORG-4).
    fn slug_exists<'a>(&'a self, slug: &'a str) -> BoxFuture<'a, Result<bool, StoreError>>;

    /// Lists the organizations of `user` with the roles of the user, in the sequence of the
    /// identifiers. Gives the organizations after `after`, and `limit` of them at maximum.
    fn list_organizations(
        &self,
        user: UserId,
        after: Option<OrganizationId>,
        limit: u32,
    ) -> BoxFuture<'_, Result<Vec<Membership>, StoreError>>;

    /// Finds the organization with the roles of its member `user`. Gives `None` for an unknown
    /// or a deleted organization, and also for a user who is not a member (ORG-1).
    fn find_membership(
        &self,
        organization: OrganizationId,
        user: UserId,
    ) -> BoxFuture<'_, Result<Option<Membership>, StoreError>>;

    /// Lists the members in the sequence of [`MemberPosition`]. Gives the members after
    /// `after`, and `limit` of them at maximum (API-8).
    fn list_members(
        &self,
        organization: OrganizationId,
        after: Option<MemberPosition>,
        limit: u32,
    ) -> BoxFuture<'_, Result<Vec<StoredMember>, StoreError>>;

    /// Counts the members that [`list_members`](Self::list_members) gives (API-8).
    fn count_members(&self, organization: OrganizationId)
    -> BoxFuture<'_, Result<u64, StoreError>>;

    /// Finds one member.
    fn find_member(
        &self,
        organization: OrganizationId,
        user: UserId,
    ) -> BoxFuture<'_, Result<Option<StoredMember>, StoreError>>;

    /// Lists the members with the role [`OWNER`], in the sequence of the identifiers (AKY-3).
    fn list_owners(
        &self,
        organization: OrganizationId,
    ) -> BoxFuture<'_, Result<Vec<User>, StoreError>>;

    /// Changes the name, the slug or the logo, if the caller has the roles of `authority`.
    ///
    /// Gives [`Written::Done`], [`Written::Stale`] or [`Written::SlugTaken`].
    fn update_organization<'a>(
        &'a self,
        organization: OrganizationId,
        authority: Authority<'a>,
        changes: &'a OrganizationChanges,
        now: Timestamp,
    ) -> BoxFuture<'a, Result<Written, StoreError>>;

    /// Changes the roles of a member or removes the member, in one batch (ORG-4).
    ///
    /// The module documentation shows the steps. Gives [`Written::Done`], [`Written::Stale`] or
    /// [`Written::LastOwner`].
    fn update_member<'a>(
        &'a self,
        update: &'a MemberUpdate<'a>,
    ) -> BoxFuture<'a, Result<Written, StoreError>>;

    /// Deletes the organization: a soft delete (STO-19). With `authority`, the caller must have
    /// those roles at the time of the write.
    ///
    /// The members, their roles and the API keys stay. Gives [`Written::Done`], or
    /// [`Written::Stale`] also for an unknown and a deleted organization.
    fn delete_organization<'a>(
        &'a self,
        organization: OrganizationId,
        authority: Option<Authority<'a>>,
        now: Timestamp,
    ) -> BoxFuture<'a, Result<Written, StoreError>>;

    /// Restores a deleted organization (STO-19). Gives `false` if no deleted organization has
    /// the identifier.
    ///
    /// # Errors
    ///
    /// [`StoreError::LastOwner`] if the organization has no owner who is not deleted (ORG-4).
    /// The organization then stays deleted.
    fn restore_organization(
        &self,
        organization: OrganizationId,
    ) -> BoxFuture<'_, Result<bool, StoreError>>;

    /// Gives `true` for an active organization.
    fn organization_is_active(
        &self,
        organization: OrganizationId,
    ) -> BoxFuture<'_, Result<bool, StoreError>>;

    /// Counts the rows that a purge of the deleted organization removes, for each table
    /// (STO-19). Gives `None` if no deleted organization has the identifier.
    fn count_organization_purge(
        &self,
        organization: OrganizationId,
    ) -> BoxFuture<'_, Result<Option<Vec<TableRows>>, StoreError>>;

    /// Deletes the principal of a deleted organization, and the foreign keys delete the rows
    /// that it owns (STO-14, STO-19). With `deleted_before`, the organization must be deleted
    /// before that time. Gives `false` if no organization agrees.
    ///
    /// # Errors
    ///
    /// [`StoreError::Constraint`] if a row of the application references the organization with
    /// `ON DELETE RESTRICT`.
    fn purge_organization(
        &self,
        organization: OrganizationId,
        deleted_before: Option<Timestamp>,
    ) -> BoxFuture<'_, Result<bool, StoreError>>;

    /// Lists the organizations that were deleted before `before`, in the sequence of the
    /// identifiers. Gives the organizations after `after`, and `limit` of them at maximum.
    fn list_deleted_organizations(
        &self,
        before: Timestamp,
        after: Option<OrganizationId>,
        limit: u32,
    ) -> BoxFuture<'_, Result<Vec<OrganizationId>, StoreError>>;

    /// Writes the preferred organization of the session, if the user of the session is a member
    /// (ORG-2). Gives `false` if the user is not a member.
    fn set_session_organization(
        &self,
        session: SessionId,
        organization: OrganizationId,
    ) -> BoxFuture<'_, Result<bool, StoreError>>;

    /// Removes the preferred organization of the session (ORG-2).
    fn clear_session_organization(
        &self,
        session: SessionId,
    ) -> BoxFuture<'_, Result<(), StoreError>>;

    /// Gives the preferred organization of the session, if the organization is active and the
    /// user of the session is a member (ORG-2).
    fn find_session_organization(
        &self,
        session: SessionId,
    ) -> BoxFuture<'_, Result<Option<OrganizationId>, StoreError>>;
}
