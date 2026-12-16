//! The server-side functions of the feature: `auth.admin()` (ADM-1, ADM-2).

use core::fmt;

use pqauth_core::feature::{FeatureId, RawInput};
use pqauth_core::operation::{Operation, OperationId};
use pqauth_core::{Auth, AuthError, Cx, ErrorCode};
use pqauth_types::{Email, Timestamp, UserId};
use serde::de::DeserializeOwned;
use serde_json::{Map, Value, json};

use crate::feature::{
    BanUser, ChangeUser, CountUsers, GetUser, ListUsers, SetGlobalRoles, UnbanUser,
};
use crate::support::internal;
use crate::types::{Change, UserCount, UserDetails, UserList};

/// The filters and the page of [`Admin::list`] (ADM-1, API-8). A field with `None` has no effect.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UserQuery {
    /// The start of the address. No character has a special meaning. A domain with characters that
    /// are not ASCII must be complete (CRD-1).
    pub email: Option<String>,
    /// A global role that the user has.
    pub role: Option<String>,
    /// `true` for the banned users, and `false` for the others.
    pub banned: Option<bool>,
    /// `true` for the deleted users. The default is `false`.
    pub deleted: Option<bool>,
    /// The maximum count of items: 1 to 200. The default is 50. The count ignores it.
    pub limit: Option<u32>,
    /// The `next_cursor` of the page before. The count ignores it.
    pub cursor: Option<String>,
}

impl UserQuery {
    /// Gives the query in the form of the route. Each value is a text.
    fn body(&self) -> Value {
        let fields = [
            ("email", self.email.clone()),
            ("role", self.role.clone()),
            ("banned", self.banned.map(|value| value.to_string())),
            ("deleted", self.deleted.map(|value| value.to_string())),
            ("limit", self.limit.map(|value| value.to_string())),
            ("cursor", self.cursor.clone()),
        ];
        let given = fields
            .into_iter()
            .filter_map(|(name, value)| Some((name.to_owned(), Value::from(value?))));
        Value::Object(given.collect())
    }
}

/// The changes of [`Admin::change`] (ADM-1).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UserChanges {
    /// The name: 1 to 100 characters.
    pub name: Change<String>,
    /// The new address, or `None` to keep it. It is then verified.
    pub email: Option<Email>,
}

/// Gives the admin functions of an [`Auth`] value (ADM-1).
pub trait AuthAdmin {
    /// Gives the server-side functions of the admin feature.
    fn admin(&self) -> Admin<'_>;
}

impl AuthAdmin for Auth {
    fn admin(&self) -> Admin<'_> {
        Admin { auth: self }
    }
}

/// The server-side functions of the admin feature.
///
/// The functions do the same actions as the admin routes. They do not examine a permission, and
/// their events have the actor `system`. Call them only when all the conditions of the
/// application are true. Each function returns `unavailable` if the builder has no admin feature.
#[derive(Clone, Copy)]
pub struct Admin<'a> {
    auth: &'a Auth,
}

impl fmt::Debug for Admin<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Admin").finish_non_exhaustive()
    }
}

impl Admin<'_> {
    /// Lists the users of `query`, in the sequence of their identifiers (ADM-1, API-8).
    ///
    /// # Errors
    ///
    /// Returns `validation_failed` for a value that is not valid, or an internal error.
    pub async fn list(&self, query: &UserQuery) -> Result<UserList, AuthError> {
        self.call(ListUsers::ID, query.body()).await
    }

    /// Counts the users of `query` (ADM-1, API-8).
    ///
    /// # Errors
    ///
    /// Returns `validation_failed` for a value that is not valid, or an internal error.
    pub async fn count(&self, query: &UserQuery) -> Result<u64, AuthError> {
        let UserCount { count } = self.call(CountUsers::ID, query.body()).await?;
        Ok(count)
    }

    /// Gives one user, also a deleted user (ADM-1).
    ///
    /// # Errors
    ///
    /// Returns `not_found` for an unknown user, or an internal error.
    pub async fn get(&self, user: UserId) -> Result<UserDetails, AuthError> {
        self.call(GetUser::ID, json!({"id": user})).await
    }

    /// Changes the name and the address of a user (ADM-1). A new address has the effects of
    /// [`Users::set_email`](pqauth_core::deletion::Users::set_email).
    ///
    /// # Errors
    ///
    /// Returns `validation_failed` for a value that is not valid, `not_found` for an unknown or a
    /// deleted user, `already_exists` if a different user has the address, `unavailable` with no
    /// mailer, `conflict` if a different change occurred at the same time, or an internal error.
    pub async fn change(&self, user: UserId, changes: UserChanges) -> Result<(), AuthError> {
        let mut body = Map::new();
        body.insert(String::from("id"), json!(user));
        match changes.name {
            Change::Keep => {}
            Change::Clear => {
                body.insert(String::from("name"), Value::Null);
            }
            Change::Set(name) => {
                body.insert(String::from("name"), Value::from(name));
            }
        }
        if let Some(email) = changes.email {
            body.insert(String::from("email"), Value::from(email.as_str()));
        }
        self.call(ChangeUser::ID, Value::Object(body)).await
    }

    /// Replaces the global roles of a user (ADM-1). An empty list removes all the roles.
    ///
    /// # Errors
    ///
    /// Returns `validation_failed` for a role that is not in the configuration, `not_found` for an
    /// unknown or a deleted user, `conflict` if a different change occurred at the same time, or
    /// an internal error.
    pub async fn set_roles(&self, user: UserId, roles: &[&str]) -> Result<(), AuthError> {
        let body = json!({"id": user, "roles": roles});
        self.call(SetGlobalRoles::ID, body).await
    }

    /// Bans a user until `expires_at`, or until [`Admin::unban`] (ADM-2).
    ///
    /// The ban deletes the sessions of the user. `reason` has 1 to 500 characters. No response to
    /// the user shows it.
    ///
    /// # Errors
    ///
    /// Returns `validation_failed` for a value that is not valid, `not_found` for an unknown or a
    /// deleted user, `conflict` if a different change occurred at the same time, or an internal
    /// error.
    pub async fn ban(
        &self,
        user: UserId,
        reason: &str,
        expires_at: Option<Timestamp>,
    ) -> Result<(), AuthError> {
        let body = json!({"id": user, "reason": reason, "expires_at": expires_at});
        self.call(BanUser::ID, body).await
    }

    /// Ends the ban of a user (ADM-2).
    ///
    /// # Errors
    ///
    /// Returns `not_found` for an unknown or a deleted user and for a user with no ban in effect,
    /// `conflict` if a different change occurred at the same time, or an internal error.
    pub async fn unban(&self, user: UserId) -> Result<(), AuthError> {
        self.call(UnbanUser::ID, json!({"id": user})).await
    }

    /// Calls the operation `op` of the feature as a server-side call (PLT-2).
    async fn call<T: DeserializeOwned>(
        &self,
        op: OperationId,
        body: Value,
    ) -> Result<T, AuthError> {
        let mut features = self.auth.features();
        let feature = features
            .find(|feature| feature.id() == FeatureId::Admin)
            .ok_or_else(|| AuthError::new(ErrorCode::Unavailable))?;
        let body = serde_json::to_vec(&body).map_err(|_| internal())?;
        let cx = Cx::system(self.auth);
        let reply = feature.call(&cx, op, RawInput { body: &body }).await?;
        serde_json::from_slice(&reply.body).map_err(|_| internal())
    }
}
