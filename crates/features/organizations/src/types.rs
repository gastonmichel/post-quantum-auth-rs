//! The inputs and the outputs of the routes (ORG-1, ORG-2, ORG-4, API-2, API-8).

use pqauth_core::describe::{Describe, Schema};
use pqauth_core::described;
use pqauth_types::{InvitationId, OrganizationId, Timestamp, UserId};
use serde::{Deserialize, Deserializer, Serialize};

use crate::store::{InvitationStatus, Membership, OpenInvitation, StoredInvitation, StoredMember};
use crate::support::SecretText;

/// A field of a change that the client can omit. The value cannot be null.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Given<T>(pub Option<T>);

impl<T> Default for Given<T> {
    fn default() -> Self {
        Self(None)
    }
}

impl<'de, T: Deserialize<'de>> Deserialize<'de> for Given<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        T::deserialize(deserializer).map(|value| Self(Some(value)))
    }
}

impl<T: Describe> Describe for Given<T> {
    fn describe() -> Schema {
        T::describe()
    }
}

/// A field of a change that the client can omit, set or clear. The value null clears the
/// field (API-2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Change<T> {
    /// The client omitted the field. The value stays.
    #[default]
    Keep,
    /// The client sent null.
    Clear,
    /// The client sent a value.
    Set(T),
}

impl<'de, T: Deserialize<'de>> Deserialize<'de> for Change<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Option::deserialize(deserializer).map(|value| value.map_or(Self::Clear, Self::Set))
    }
}

impl<T: Describe> Describe for Change<T> {
    fn describe() -> Schema {
        Schema::Optional(Box::new(T::describe()))
    }
}

/// The text of `limit` in the query string (API-8). The operation parses it.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Limit(pub String);

impl Describe for Limit {
    fn describe() -> Schema {
        Schema::Integer
    }
}

described! {
    /// The query of `GET /v1/organizations` (API-8).
    #[derive(Debug, Clone, Deserialize)]
    pub struct ListInput {
        /// The maximum count of items: 1 to 200. The default is 50.
        #[serde(default)]
        pub limit: Option<Limit>,
        /// The `next_cursor` of the page before.
        #[serde(default)]
        pub cursor: Option<String>,
    }
}

described! {
    /// The path and the query of `GET /v1/organizations/{org}/members` (API-8).
    #[derive(Debug, Clone, Deserialize)]
    pub struct MemberListInput {
        /// The identifier of the organization.
        pub org: String,
        /// The maximum count of items: 1 to 200. The default is 50.
        #[serde(default)]
        pub limit: Option<Limit>,
        /// The `next_cursor` of the page before.
        #[serde(default)]
        pub cursor: Option<String>,
    }
}

described! {
    /// The input of `POST /v1/organizations` (ORG-1, ORG-4).
    #[derive(Debug, Clone, Deserialize)]
    pub struct CreateOrganizationInput {
        /// The name: 1 to 100 characters.
        pub name: String,
        /// The slug: 3 to 48 lower-case letters, digits and hyphens. The first and the last
        /// character is not a hyphen.
        pub slug: String,
        /// The address of the logo. It uses `https`. The server does not fetch it.
        #[serde(default)]
        pub logo_url: Option<String>,
    }
}

described! {
    /// The input of `PATCH /v1/organizations/{org}` (ORG-1). A field that is not in the input
    /// does not change.
    #[derive(Debug, Clone, Deserialize)]
    pub struct ChangeOrganizationInput {
        /// The identifier of the organization.
        pub org: String,
        /// The new name.
        #[serde(default)]
        pub name: Given<String>,
        /// The new slug.
        #[serde(default)]
        pub slug: Given<String>,
        /// The new address of the logo. Null removes it.
        #[serde(default)]
        pub logo_url: Change<String>,
    }
}

described! {
    /// The path of one organization.
    #[derive(Debug, Clone, Deserialize)]
    pub struct OrganizationInput {
        /// The identifier of the organization.
        pub org: String,
    }
}

described! {
    /// The path of one member.
    #[derive(Debug, Clone, Deserialize)]
    pub struct MemberInput {
        /// The identifier of the organization.
        pub org: String,
        /// The identifier of the user.
        pub user: String,
    }
}

described! {
    /// The input of `PATCH /v1/organizations/{org}/members/{user}` (ORG-4).
    #[derive(Debug, Clone, Deserialize)]
    pub struct ChangeMemberInput {
        /// The identifier of the organization.
        pub org: String,
        /// The identifier of the user.
        pub user: String,
        /// The new roles. They replace each role of the member. One role is the minimum.
        pub roles: Vec<String>,
    }
}

described! {
    /// The input of `POST /v1/organizations/slug-check` (ORG-4).
    #[derive(Debug, Clone, Deserialize)]
    pub struct SlugCheckInput {
        /// The slug.
        pub slug: String,
    }
}

described! {
    /// The output of `POST /v1/organizations/slug-check` (ORG-4).
    #[derive(Debug, Clone, PartialEq, Eq, Serialize)]
    pub struct SlugCheckOutput {
        /// `true` if an organization can get the slug at this time.
        pub free: bool,
    }
}

described! {
    /// The input of `POST /v1/organizations/{org}/permissions/check` (ACC-1).
    #[derive(Debug, Clone, Deserialize)]
    pub struct PermissionsInput {
        /// The identifier of the organization.
        pub org: String,
        /// The permissions in the form `resource:action`: 1 to 100.
        pub permissions: Vec<String>,
    }
}

described! {
    /// The output of `POST /v1/organizations/{org}/permissions/check` (ACC-1).
    #[derive(Debug, Clone, PartialEq, Eq, Serialize)]
    pub struct PermissionsOutput {
        /// `true` if the caller has each permission of the input.
        pub allowed: bool,
        /// The permissions of the input that the caller has, in alphabetical sequence.
        pub granted: Vec<String>,
    }
}

described! {
    /// The input of `PUT /v1/session/organization` (ORG-2).
    #[derive(Debug, Clone, Deserialize)]
    pub struct PreferredOrganizationInput {
        /// The identifier of the organization.
        pub organization_id: String,
    }
}

described! {
    /// An organization in a response, with the roles of the caller (ORG-1).
    #[derive(Debug, Clone, PartialEq, Eq, Serialize)]
    pub struct OrganizationOutput {
        /// The identifier.
        pub id: OrganizationId,
        /// The name.
        pub name: String,
        /// The slug.
        pub slug: String,
        /// The address of the logo.
        #[serde(skip_serializing_if = "Option::is_none")]
        pub logo_url: Option<String>,
        /// The roles of the caller in this organization, in alphabetical sequence.
        pub roles: Vec<String>,
        /// The time of creation.
        pub created_at: Timestamp,
        /// The time of the last change of the name, the slug or the logo.
        pub updated_at: Timestamp,
    }
}

impl From<Membership> for OrganizationOutput {
    fn from(membership: Membership) -> Self {
        let organization = membership.organization;
        Self {
            id: organization.id,
            name: organization.name,
            slug: organization.slug,
            logo_url: organization.logo_url,
            roles: membership.roles,
            created_at: organization.created_at,
            updated_at: organization.updated_at,
        }
    }
}

described! {
    /// One page of the organizations of the caller (API-8).
    #[derive(Debug, Clone, PartialEq, Eq, Serialize)]
    pub struct OrganizationList {
        /// The organizations, from the oldest to the newest.
        pub items: Vec<OrganizationOutput>,
        /// The cursor of the next page, if there is one.
        #[serde(skip_serializing_if = "Option::is_none")]
        pub next_cursor: Option<String>,
    }
}

described! {
    /// A member in a response (ORG-1).
    #[derive(Debug, Clone, PartialEq, Eq, Serialize)]
    pub struct MemberOutput {
        /// The identifier of the user.
        pub user_id: UserId,
        /// The display name of the user.
        #[serde(skip_serializing_if = "Option::is_none")]
        pub name: Option<String>,
        /// The email address of the user.
        #[serde(skip_serializing_if = "Option::is_none")]
        pub email: Option<String>,
        /// The roles, in alphabetical sequence.
        pub roles: Vec<String>,
        /// The time at which the user became a member.
        pub created_at: Timestamp,
    }
}

impl From<StoredMember> for MemberOutput {
    fn from(member: StoredMember) -> Self {
        Self {
            user_id: member.user_id,
            name: member.name,
            email: member.email.map(|email| email.as_str().to_owned()),
            roles: member.roles,
            created_at: member.created_at,
        }
    }
}

described! {
    /// One page of the members (API-8).
    #[derive(Debug, Clone, PartialEq, Eq, Serialize)]
    pub struct MemberList {
        /// The members, from the oldest to the newest membership.
        pub items: Vec<MemberOutput>,
        /// The cursor of the next page, if there is one.
        #[serde(skip_serializing_if = "Option::is_none")]
        pub next_cursor: Option<String>,
    }
}

described! {
    /// The number of the members (API-8).
    #[derive(Debug, Clone, PartialEq, Eq, Serialize)]
    pub struct MemberCount {
        /// The count.
        pub count: u64,
    }
}

described! {
    /// The input of `POST /v1/organizations/{org}/invitations` (ORG-3).
    #[derive(Debug, Clone, Deserialize)]
    pub struct CreateInvitationInput {
        /// The identifier of the organization.
        pub org: String,
        /// The address of the person.
        pub email: String,
        /// The roles that the person gets. One role is the minimum.
        pub roles: Vec<String>,
    }
}

described! {
    /// The path and the query of `GET /v1/organizations/{org}/invitations` (ORG-3, API-8).
    #[derive(Debug, Clone, Deserialize)]
    pub struct InvitationListInput {
        /// The identifier of the organization.
        pub org: String,
        /// The maximum count of items: 1 to 200. The default is 50.
        #[serde(default)]
        pub limit: Option<Limit>,
        /// The `next_cursor` of the page before.
        #[serde(default)]
        pub cursor: Option<String>,
    }
}

described! {
    /// The path of one invitation of an organization (ORG-3).
    #[derive(Debug, Clone, Deserialize)]
    pub struct InvitationInput {
        /// The identifier of the organization.
        pub org: String,
        /// The identifier of the invitation.
        pub id: String,
    }
}

described! {
    /// The input of `POST /v1/invitations/accept` and `POST /v1/invitations/reject` (ORG-3). It
    /// has exactly one of the two fields.
    #[derive(Debug, Deserialize)]
    pub struct AnswerInvitationInput {
        /// The `pqc_` token of the link.
        #[serde(default)]
        pub token: Option<SecretText>,
        /// The identifier of the invitation.
        #[serde(default)]
        pub id: Option<String>,
    }
}

described! {
    /// An invitation in a response to a member (ORG-3). It never has the token.
    #[derive(Debug, Clone, PartialEq, Eq, Serialize)]
    pub struct InvitationOutput {
        /// The identifier.
        pub id: InvitationId,
        /// The invited address in its lowercase form.
        pub email: String,
        /// The roles, in alphabetical sequence.
        pub roles: Vec<String>,
        /// The state: `pending`, `accepted`, `rejected` or `canceled`.
        pub status: InvitationStatus,
        /// `true` for a pending invitation after its expiry time.
        pub expired: bool,
        /// The member who invited the person. The field is absent after the purge of that user.
        #[serde(skip_serializing_if = "Option::is_none")]
        pub inviter_id: Option<UserId>,
        /// The time of creation.
        pub created_at: Timestamp,
        /// The expiry time.
        pub expires_at: Timestamp,
    }
}

impl InvitationOutput {
    pub(crate) fn new(invitation: StoredInvitation, now: Timestamp) -> Self {
        Self {
            id: invitation.id,
            email: invitation.email.as_str().to_owned(),
            roles: invitation.roles,
            status: invitation.status,
            expired: invitation.status == InvitationStatus::Pending && invitation.expires_at <= now,
            inviter_id: invitation.inviter_id,
            created_at: invitation.created_at,
            expires_at: invitation.expires_at,
        }
    }
}

described! {
    /// One page of the invitations of an organization (ORG-3, API-8).
    #[derive(Debug, Clone, PartialEq, Eq, Serialize)]
    pub struct InvitationList {
        /// The invitations, from the oldest to the newest.
        pub items: Vec<InvitationOutput>,
        /// The cursor of the next page, if there is one.
        #[serde(skip_serializing_if = "Option::is_none")]
        pub next_cursor: Option<String>,
    }
}

described! {
    /// The organization of an invitation in a response to the invited person (ORG-3).
    #[derive(Debug, Clone, PartialEq, Eq, Serialize)]
    pub struct InvitingOrganization {
        /// The identifier.
        pub id: OrganizationId,
        /// The name.
        pub name: String,
        /// The slug.
        pub slug: String,
        /// The address of the logo.
        #[serde(skip_serializing_if = "Option::is_none")]
        pub logo_url: Option<String>,
    }
}

described! {
    /// An open invitation in a response to the invited person (ORG-3).
    #[derive(Debug, Clone, PartialEq, Eq, Serialize)]
    pub struct ReceivedInvitation {
        /// The identifier.
        pub id: InvitationId,
        /// The organization.
        pub organization: InvitingOrganization,
        /// The roles, in alphabetical sequence.
        pub roles: Vec<String>,
        /// The display name of the inviter.
        #[serde(skip_serializing_if = "Option::is_none")]
        pub inviter_name: Option<String>,
        /// The time of creation.
        pub created_at: Timestamp,
        /// The expiry time.
        pub expires_at: Timestamp,
    }
}

impl From<OpenInvitation> for ReceivedInvitation {
    fn from(open: OpenInvitation) -> Self {
        Self {
            id: open.id,
            organization: InvitingOrganization {
                id: open.organization.id,
                name: open.organization.name,
                slug: open.organization.slug,
                logo_url: open.organization.logo_url,
            },
            roles: open.roles,
            inviter_name: open.inviter_name,
            created_at: open.created_at,
            expires_at: open.expires_at,
        }
    }
}

described! {
    /// One page of the invitations to the caller (ORG-3, API-8).
    #[derive(Debug, Clone, PartialEq, Eq, Serialize)]
    pub struct ReceivedInvitationList {
        /// The open invitations, from the oldest to the newest. A page can have fewer items than
        /// the limit, also if there is a next page.
        pub items: Vec<ReceivedInvitation>,
        /// The cursor of the next page, if there is one.
        #[serde(skip_serializing_if = "Option::is_none")]
        pub next_cursor: Option<String>,
    }
}
