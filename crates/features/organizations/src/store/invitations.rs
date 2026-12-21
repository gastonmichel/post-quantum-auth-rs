//! The repository trait of the invitations (STO-2, ORG-3).
//!
//! # How the rules of ORG-3 hold in the batch
//!
//! The rules of the roles are in Rust, as for a change of a member. Thus a creation, a
//! cancellation and an acceptance have the same steps: the feature reads and examines the roles
//! of the inviter, and the batch compares them again. If they are different, the batch writes
//! nothing and gives `Stale`.
//!
//! An invitation is open while its state is [`InvitationStatus::Pending`] and its expiry time is
//! later than the time now. An open invitation gives an access only while its organization is
//! active and its inviter is an active member.

use pqauth_core::describe::{Describe, Schema};
use pqauth_core::ports::{BoxFuture, MaybeSend, MaybeSync};
use pqauth_core::store::{Committed, StoreError, TokenDigest};
use pqauth_types::{Email, InvitationId, OrganizationId, Timestamp, UserId};
use serde::Serialize;

use super::{Authority, StoredOrganization};

/// The state of an invitation (ORG-3). The expiry is not a state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum InvitationStatus {
    /// The invited person did not answer.
    Pending,
    /// The invited person is a member because of this invitation.
    Accepted,
    /// The invited person rejected the invitation.
    Rejected,
    /// A member canceled the invitation, or a new invitation replaced it.
    Canceled,
}

impl InvitationStatus {
    /// Gives the text of the column `status`.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Accepted => "accepted",
            Self::Rejected => "rejected",
            Self::Canceled => "canceled",
        }
    }

    /// Reads the text of the column `status`.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        [
            Self::Pending,
            Self::Accepted,
            Self::Rejected,
            Self::Canceled,
        ]
        .into_iter()
        .find(|status| status.as_str() == text)
    }
}

impl Describe for InvitationStatus {
    fn describe() -> Schema {
        Schema::String
    }
}

/// An invitation, as the store gives it (ORG-3). It never has the token or its digest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredInvitation {
    /// The identifier.
    pub id: InvitationId,
    /// The organization.
    pub organization_id: OrganizationId,
    /// The invited address in its lowercase form.
    pub email: Email,
    /// The names of the roles, in alphabetical sequence.
    pub roles: Vec<String>,
    /// The member who invited the person, or `None` after the purge of that user.
    pub inviter_id: Option<UserId>,
    /// The state.
    pub status: InvitationStatus,
    /// The time of creation.
    pub created_at: Timestamp,
    /// The expiry time.
    pub expires_at: Timestamp,
}

/// A new invitation (ORG-3).
#[derive(Debug, Clone, Copy)]
pub struct NewInvitation<'a> {
    /// The identifier.
    pub id: InvitationId,
    /// The organization.
    pub organization: OrganizationId,
    /// The inviter, with the roles that the feature read.
    pub inviter: Authority<'a>,
    /// Shows if the inviter can read the members. Only then the batch refuses the verified
    /// address of an active member.
    pub can_read_members: bool,
    /// The invited address. The store writes its lowercase form.
    pub email: &'a Email,
    /// The roles. The feature gives a sorted list with no duplicate and a minimum of one role.
    pub roles: &'a [String],
    /// The digest of the token in the message (CRY-5). The store never gets the token.
    pub token_digest: &'a TokenDigest,
    /// The time of creation.
    pub created_at: Timestamp,
    /// The expiry time.
    pub expires_at: Timestamp,
    /// The maximum count of open invitations of the organization.
    pub max_open: u32,
}

/// The result of the creation of an invitation (ORG-3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Invited {
    /// The store wrote the invitation.
    Done {
        /// The pending invitation to the same address that the batch canceled.
        replaced: Option<InvitationId>,
    },
    /// The organization or the roles of the inviter changed after the read. The store wrote
    /// nothing.
    Stale,
    /// The address is the verified address of an active member, and the inviter can read the
    /// members. The store wrote nothing.
    AlreadyMember,
    /// The organization has the maximum count of open invitations. The store wrote nothing.
    MaximumOpen,
}

/// The result of a batch that ends an invitation (ORG-3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Answered {
    /// The store wrote the new state.
    Done,
    /// The organization, the caller or the inviter changed after the read. The store wrote
    /// nothing.
    Stale,
    /// The batch cannot claim the invitation: it has a different state, it expired, or it is for
    /// a different address. The store wrote nothing.
    Closed,
    /// The user is a member. The store wrote nothing, and the roles did not change.
    AlreadyMember,
}

/// The value that names an invitation in the answer of the invited person (ORG-3).
#[derive(Debug, Clone, Copy)]
pub enum InvitationKey<'a> {
    /// The digest of the token in the message.
    Token(&'a TokenDigest),
    /// The identifier.
    Id(InvitationId),
}

/// An open invitation with the data that the rules and the invited person need (ORG-3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenInvitation {
    /// The identifier.
    pub id: InvitationId,
    /// The active organization.
    pub organization: StoredOrganization,
    /// The invited address in its lowercase form.
    pub email: Email,
    /// The names of the roles, in alphabetical sequence.
    pub roles: Vec<String>,
    /// The member who invited the person.
    pub inviter_id: UserId,
    /// The display name of the inviter.
    pub inviter_name: Option<String>,
    /// The names of the roles of the inviter at this time, in alphabetical sequence.
    pub inviter_roles: Vec<String>,
    /// The time of creation.
    pub created_at: Timestamp,
    /// The expiry time.
    pub expires_at: Timestamp,
}

/// The acceptance of an invitation by a user (ORG-3).
#[derive(Debug, Clone, Copy)]
pub struct Acceptance<'a> {
    /// The invitation.
    pub invitation: InvitationId,
    /// The organization of the invitation.
    pub organization: OrganizationId,
    /// The inviter, with the roles that the feature examined.
    pub inviter: Authority<'a>,
    /// The user who accepts.
    pub user: UserId,
    /// The roles of the invitation. They never change after the creation.
    pub roles: &'a [String],
    /// The time now. It is also the time at which the user becomes a member.
    pub now: Timestamp,
}

/// The repository trait of the invitations (STO-2, ORG-3). Each method is one SQL statement or
/// one batch (STO-3).
pub trait InvitationStore: MaybeSend + MaybeSync {
    /// Writes an invitation with its roles in one batch, if the inviter has the given roles.
    ///
    /// The batch cancels the pending invitation of the organization to the same address. It
    /// locks the organization. Thus two creations at the same time do not pass `max_open`, and
    /// they leave one pending invitation for one address. If the inviter can read the members, the
    /// batch examines after this lock if the address has a member. Thus an acceptance at the same
    /// time cannot leave a pending invitation to a member.
    fn create_invitation<'a>(
        &'a self,
        new: &'a NewInvitation<'a>,
    ) -> BoxFuture<'a, Result<Invited, StoreError>>;

    /// Does the batch of [`create_invitation`](Self::create_invitation), and gives the result of
    /// the commit also if a row is not readable (STO-3). Then `replaced` is `None`.
    ///
    /// An error means that the store did not confirm a commit. [`Committed`] gives the full rule.
    ///
    /// The default is correct for a store that reads the rows before its commit. A store that
    /// reads the rows after its commit must implement this function.
    fn create_invitation_committed<'a>(
        &'a self,
        new: &'a NewInvitation<'a>,
    ) -> BoxFuture<'a, Result<Committed<Invited>, StoreError>> {
        Box::pin(async move { self.create_invitation(new).await.map(Committed::readable) })
    }

    /// Lists the invitations of an active organization with each state, in the sequence of the
    /// identifiers. Gives the invitations after `after`, and `limit` of them at maximum.
    fn list_invitations(
        &self,
        organization: OrganizationId,
        after: Option<InvitationId>,
        limit: u32,
    ) -> BoxFuture<'_, Result<Vec<StoredInvitation>, StoreError>>;

    /// Finds one invitation of an active organization.
    fn find_invitation(
        &self,
        organization: OrganizationId,
        invitation: InvitationId,
    ) -> BoxFuture<'_, Result<Option<StoredInvitation>, StoreError>>;

    /// Cancels a pending invitation in one batch, if the caller has the roles of `authority`.
    ///
    /// Gives [`Answered::Done`], [`Answered::Stale`] or [`Answered::Closed`]. An invitation that
    /// expired can be canceled.
    fn cancel_invitation<'a>(
        &'a self,
        organization: OrganizationId,
        invitation: InvitationId,
        authority: Authority<'a>,
    ) -> BoxFuture<'a, Result<Answered, StoreError>>;

    /// Finds an open invitation. The organization is active, and the inviter is an active member.
    fn find_open_invitation<'a>(
        &'a self,
        key: InvitationKey<'a>,
        now: Timestamp,
    ) -> BoxFuture<'a, Result<Option<OpenInvitation>, StoreError>>;

    /// Lists the open invitations to `email`, as [`find_open_invitation`](Self::find_open_invitation)
    /// gives them, in the sequence of the identifiers.
    fn list_open_invitations<'a>(
        &'a self,
        email: &'a Email,
        now: Timestamp,
        after: Option<InvitationId>,
        limit: u32,
    ) -> BoxFuture<'a, Result<Vec<OpenInvitation>, StoreError>>;

    /// Accepts an open invitation in one batch.
    ///
    /// The batch locks the principals of the organization, the inviter and the user, and then
    /// the organization. It compares the roles of the inviter. It claims the invitation, if the
    /// invitation is open and its address is the verified address of the user. Then it writes
    /// the member with the source `invitation`, and increases the count of the owners for the
    /// role [`OWNER`](super::OWNER).
    ///
    /// A deleted user gets [`Answered::Stale`] or [`Answered::Closed`].
    fn accept_invitation<'a>(
        &'a self,
        acceptance: &'a Acceptance<'a>,
    ) -> BoxFuture<'a, Result<Answered, StoreError>>;

    /// Rejects an open invitation, if its address is the verified address of the active user
    /// `user`. The organization must be active, and the inviter must be an active member. Gives
    /// `false` if the statement changed nothing.
    fn reject_invitation(
        &self,
        invitation: InvitationId,
        user: UserId,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<bool, StoreError>>;

    /// Deletes the invitations with an expiry time that is not after `before`, also the closed
    /// ones, and `limit` of them at maximum (STO-9). Gives the count of the deleted invitations.
    fn delete_expired_invitations(
        &self,
        before: Timestamp,
        limit: u32,
    ) -> BoxFuture<'_, Result<u64, StoreError>>;
}
