//! The inputs and the outputs of the routes (ADM-1, ADM-2, API-2, API-8).

use core::fmt;

use pqauth_core::deletion::CountedPlan;
use pqauth_core::describe::{Describe, Schema};
use pqauth_core::described;
use pqauth_types::{Timestamp, UserId};
use serde::{Deserialize, Deserializer, Serialize};

use crate::store::{StoredBan, StoredUser};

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

/// The text of a boolean in the query string. The operation parses it.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Flag(pub String);

impl Describe for Flag {
    fn describe() -> Schema {
        Schema::Boolean
    }
}

described! {
    /// The query of `GET /v1/admin/users` (ADM-1, API-8).
    #[derive(Debug, Clone, Deserialize)]
    pub struct ListUsersInput {
        /// The start of the address. No character has a special meaning.
        /// A domain with characters that are not ASCII must be complete (CRD-1).
        #[serde(default)]
        pub email: Option<String>,
        /// A global role that the user has.
        #[serde(default)]
        pub role: Option<String>,
        /// `true` for the banned users, and `false` for the others.
        #[serde(default)]
        pub banned: Option<Flag>,
        /// `true` for the deleted users. The default is `false`.
        #[serde(default)]
        pub deleted: Option<Flag>,
        /// The maximum count of items: 1 to 200. The default is 50.
        #[serde(default)]
        pub limit: Option<Limit>,
        /// The `next_cursor` of the page before.
        #[serde(default)]
        pub cursor: Option<String>,
    }
}

described! {
    /// The query of `GET /v1/admin/users/count` (ADM-1, API-8).
    #[derive(Debug, Clone, Deserialize)]
    pub struct CountUsersInput {
        /// The start of the address. No character has a special meaning.
        /// A domain with characters that are not ASCII must be complete (CRD-1).
        #[serde(default)]
        pub email: Option<String>,
        /// A global role that the user has.
        #[serde(default)]
        pub role: Option<String>,
        /// `true` for the banned users, and `false` for the others.
        #[serde(default)]
        pub banned: Option<Flag>,
        /// `true` for the deleted users. The default is `false`.
        #[serde(default)]
        pub deleted: Option<Flag>,
    }
}

described! {
    /// The path of one user.
    #[derive(Debug, Clone, Deserialize)]
    pub struct UserInput {
        /// The identifier of the user.
        pub id: String,
    }
}

described! {
    /// The input of `PATCH /v1/admin/users/{id}` (ADM-1). A field that is not in the input does
    /// not change.
    #[derive(Debug, Clone, Deserialize)]
    pub struct ChangeUserInput {
        /// The identifier of the user.
        pub id: String,
        /// The new name: 1 to 100 characters. Null removes it.
        #[serde(default)]
        pub name: Change<String>,
        /// The new address. It is then verified.
        #[serde(default)]
        pub email: Given<String>,
    }
}

described! {
    /// The input of `PUT /v1/admin/users/{id}/roles` (ADM-1).
    #[derive(Debug, Clone, Deserialize)]
    pub struct SetRolesInput {
        /// The identifier of the user.
        pub id: String,
        /// The new global roles. They replace each role of the user. An empty list removes them.
        pub roles: Vec<String>,
    }
}

described! {
    /// The input of `POST /v1/admin/users/{id}/ban` (ADM-2).
    #[derive(Clone, Deserialize)]
    pub struct BanUserInput {
        /// The identifier of the user.
        pub id: String,
        /// The reason: 1 to 500 characters. Only an administrator can read it.
        pub reason: String,
        /// The end time, in the future. With no end time, the ban stays until an administrator
        /// ends it.
        #[serde(default)]
        pub expires_at: Option<Timestamp>,
    }
}

impl fmt::Debug for BanUserInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BanUserInput")
            .field("id", &self.id)
            .field("reason", &"[REDACTED]")
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

described! {
    /// A ban in a response to an administrator (ADM-2).
    #[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct BanOutput {
        /// The reason.
        pub reason: String,
        /// The administrator who banned the user. It is absent for a ban of the application.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub banned_by: Option<UserId>,
        /// The time of the ban.
        pub created_at: Timestamp,
        /// The end time, if there is one.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub expires_at: Option<Timestamp>,
    }
}

impl fmt::Debug for BanOutput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BanOutput")
            .field("reason", &"[REDACTED]")
            .field("banned_by", &self.banned_by)
            .field("created_at", &self.created_at)
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

impl From<StoredBan> for BanOutput {
    fn from(ban: StoredBan) -> Self {
        Self {
            reason: ban.reason,
            banned_by: ban.banned_by,
            created_at: ban.created_at,
            expires_at: ban.expires_at,
        }
    }
}

described! {
    /// A user in the list (ADM-1).
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct UserItem {
        /// The identifier.
        pub id: UserId,
        /// The display name.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub name: Option<String>,
        /// The address.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub email: Option<String>,
        /// The time of the verification of the address.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub email_verified_at: Option<Timestamp>,
        /// The time of creation.
        pub created_at: Timestamp,
        /// The time of the soft delete.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub deleted_at: Option<Timestamp>,
        /// The global roles, in alphabetical sequence.
        pub roles: Vec<String>,
        /// The ban, if there is a ban in effect.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub ban: Option<BanOutput>,
    }
}

impl From<StoredUser> for UserItem {
    fn from(found: StoredUser) -> Self {
        Self {
            id: found.user.id,
            name: found.user.name,
            email: found.user.email.map(|email| email.as_str().to_owned()),
            email_verified_at: found.user.email_verified_at,
            created_at: found.created_at,
            deleted_at: found.deleted_at,
            roles: found.roles,
            ban: found.ban.map(BanOutput::from),
        }
    }
}

described! {
    /// The output of `GET /v1/admin/users/{id}` (ADM-1).
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct UserDetails {
        /// The user, as in the list.
        pub user: UserItem,
        /// `true` if the user has a second factor.
        pub second_factor: bool,
    }
}

described! {
    /// One page of the users (API-8).
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct UserList {
        /// The users, in the sequence of their identifiers.
        pub items: Vec<UserItem>,
        /// The cursor of the next page, if there is one.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub next_cursor: Option<String>,
    }
}

described! {
    /// The number of the users (API-8).
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct UserCount {
        /// The count.
        pub count: u64,
    }
}

/// The default of `send_link`.
const fn yes() -> bool {
    true
}

described! {
    /// The input of `POST /v1/admin/users` (ADM-4).
    #[derive(Debug, Clone, Deserialize)]
    pub struct CreateUserInput {
        /// The address. It is not verified before the user opens the link.
        pub email: String,
        /// The display name: 1 to 100 characters.
        #[serde(default)]
        pub name: Option<String>,
        /// The global roles. With a role, the caller must also have `user:set_role`.
        #[serde(default)]
        pub roles: Vec<String>,
        /// `false` for a user who must not have a password. The server then sends no link. The
        /// default is `true`.
        #[serde(default = "yes")]
        pub send_link: bool,
    }
}

described! {
    /// The output of `POST /v1/admin/users` (ADM-4).
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct CreatedUser {
        /// The identifier of the user.
        pub id: UserId,
    }
}

described! {
    /// The path of one organization.
    #[derive(Debug, Clone, Deserialize)]
    pub struct OrganizationInput {
        /// The identifier of the organization.
        pub id: String,
    }
}

described! {
    /// The count of the rows that a purge removes from one table (ADM-4, STO-19).
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct PlannedTable {
        /// The name of the table.
        pub table: String,
        /// The count of the rows.
        pub rows: u64,
    }
}

described! {
    /// The plan of a purge (ADM-4, STO-19). Show it to the administrator, and then send it back.
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct PlanOutput {
        /// The time of the plan. The server refuses the plan 5 minutes after it.
        pub made_at: Timestamp,
        /// The count of the rows in each table.
        pub rows: Vec<PlannedTable>,
    }
}

impl From<CountedPlan> for PlanOutput {
    fn from(plan: CountedPlan) -> Self {
        let rows = plan.rows.into_iter();
        Self {
            made_at: plan.made_at,
            rows: rows
                .map(|(table, rows)| PlannedTable { table, rows })
                .collect(),
        }
    }
}

described! {
    /// The input of a purge: the plan that the plan route gave (ADM-4, STO-19).
    #[derive(Debug, Clone, Deserialize)]
    pub struct PurgeInput {
        /// The identifier of the user or of the organization.
        pub id: String,
        /// The time of the plan.
        pub made_at: Timestamp,
        /// The count of the rows in each table.
        pub rows: Vec<PlannedTable>,
    }
}

impl PurgeInput {
    /// Gives the plan of the request.
    pub(crate) fn plan(self) -> CountedPlan {
        let rows = self.rows.into_iter();
        CountedPlan {
            made_at: self.made_at,
            rows: rows.map(|row| (row.table, row.rows)).collect(),
        }
    }
}
