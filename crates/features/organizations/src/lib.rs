//! Organizations, members and roles (ORG-1, ORG-2, ORG-4).
//!
//! A user creates an organization, and becomes its first owner. Each member has one or more
//! roles, and the permissions of the roles add together (ACC-1). The path of each route names
//! the organization. Thus no check depends on the state of a session.
//!
//! # The setup
//!
//! The default configuration has the roles `owner`, `admin` and `member`. An application can add
//! its own resources and roles with the access engine:
//!
//! ```
//! use pqauth_organizations::{AccessControl, ORGANIZATION_RESOURCES, OrganizationsConfig};
//!
//! let mut config = OrganizationsConfig::default();
//! config.max_owned = 10;
//! config.access = AccessControl::builder()
//!     .resources(ORGANIZATION_RESOURCES)
//!     .resource("project", ["create", "read"])
//!     .organization_roles()
//!     .role("guest", |r| r.allow("project", ["read"]))
//!     .build()?;
//! # Ok::<(), pqauth_organizations::AccessError>(())
//! ```
//!
//! # Who can see an organization
//!
//! A user who is not a member gets `not_found`, as for an organization that does not exist. A
//! member with no permission gets `permission_denied`. Each route must have a session. An API key
//! gets `permission_denied`.
//!
//! # The owners
//!
//! An active organization always has an owner who is not deleted. The server refuses each change
//! that breaks this rule with `conflict`: a role change, a removal, a leave, and the deletion of
//! the user. A caller must hold each permission of the roles that the member has and of the new
//! roles. Thus an administrator cannot change an owner. The module [`store`] shows how the batch
//! of the store protects these rules.
//!
//! # API keys
//!
//! With the feature of the API keys, an organization can own keys (AKY-3). A member with
//! `api_key:create` creates a key, and gives only scopes that the member holds. The key belongs
//! to the organization, and it stays when the member leaves.
//!
//! # The deletion, the restore and the purge
//!
//! A member with `organization:delete` deletes the organization: a soft delete. Only the
//! application can restore or purge it, with [`Auth::organizations`](AuthOrganizations).
//! The maintenance call purges each organization that is past the retention time (STO-9).
//!
//! # Invitations
//!
//! A person becomes a member with an invitation (ORG-3). A member with `invitation:create` gives
//! the address and the roles, and the server sends a link to the address. The inviter must hold
//! each permission of the roles. The user accepts with the token of the link or with the
//! identifier, and the verified address of the user must be the invited address.
//!
//! A person with no account can send the token with the password sign-up. The server then accepts
//! the invitation after it verifies the address. In the invitation-only sign-up mode, only a person
//! with an invitation can create an account (ARC-13).
//!
//! The server examines the inviter again at the acceptance. Thus an invitation does not operate
//! after the inviter leaves or loses a role. The feature must have a mailer. The maintenance call
//! deletes an invitation 30 days after its expiry time.
#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )
)]

mod api;
mod config;
mod feature;
mod invitations;
mod members;
mod organizations;
mod page;
mod policy;
mod preferred;
mod purge;
pub mod store;
mod support;
mod types;

pub use api::{AuthOrganizations, OrganizationPurgePlan, Organizations, PlannedRows};
pub use config::{
    Creators, DEFAULT_INVITATION_LIFETIME, DEFAULT_MAX_OPEN_INVITATIONS, DEFAULT_MAX_OWNED,
    DEFAULT_RESERVED_SLUGS, GlobalPermissions, GlobalPermissionsError, MAX_INVITATION_LIFETIME,
    MAX_SLUG_LEN, MIN_INVITATION_LIFETIME, MIN_SLUG_LEN, OrganizationsConfig,
};
pub use feature::{
    AcceptInvitation, CancelInvitation, ChangeMember, ChangeOrganization, CheckPermissions,
    CheckSlug, ClearPreferredOrganization, CountMembers, CreateInvitation, CreateOrganization,
    DeleteOrganization, GetInvitation, GetMember, GetOrganization, LeaveOrganization,
    ListInvitations, ListMembers, ListOrganizations, ListReceivedInvitations, OrganizationsFeature,
    RejectInvitation, RemoveMember, SetPreferredOrganization,
};
pub use pqauth_access::{
    AccessControl, AccessError, ORGANIZATION_RESOURCES, Permission, PermissionSet,
};
pub use support::SecretText;
pub use types::{
    AnswerInvitationInput, Change, ChangeMemberInput, ChangeOrganizationInput,
    CreateInvitationInput, CreateOrganizationInput, Given, InvitationInput, InvitationList,
    InvitationListInput, InvitationOutput, InvitingOrganization, Limit, ListInput, MemberCount,
    MemberInput, MemberList, MemberListInput, MemberOutput, OrganizationInput, OrganizationList,
    OrganizationOutput, PermissionsInput, PermissionsOutput, PreferredOrganizationInput,
    ReceivedInvitation, ReceivedInvitationList, SlugCheckInput, SlugCheckOutput,
};
