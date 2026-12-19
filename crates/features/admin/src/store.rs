//! The repository trait of the admin feature (STO-2, ADM-1, ADM-2).
//!
//! # How the rules of ADM-1 hold in the batch
//!
//! The rules of the roles are in Rust, because the application defines the roles (ACC-1). A
//! change has these steps:
//!
//! 1. The feature reads the roles of the administrator and of the user, and it examines the rules.
//! 2. The batch of the store gets the roles that the feature read. It locks the two principals in
//!    the sequence of their identifiers, reads the roles again, and compares them.
//!    The batch also compares the name and the address of the user, if the change depends on them.
//! 3. If a value is different, the batch writes nothing and gives [`Written::Stale`]. The feature
//!    then starts again from step 1.
//!
//! Thus the rules always apply to the roles that the database has at the time of the write.

use core::fmt;

use pqauth_core::challenge::Challenge;
use pqauth_core::ports::{BoxFuture, MaybeSend, MaybeSync};
use pqauth_core::store::{Committed, StoreError};
use pqauth_core::user::{EmailReplaced, User};
use pqauth_types::{Email, SessionId, Timestamp, UserId};

/// The name of the role that the configuration must have, and that the command `admin create`
/// gives (ADM-1, ADM-4).
pub const ADMIN: &str = "admin";

/// A ban of a user (ADM-2).
///
/// The reason is a note for administrators. Thus the `Debug` form does not show it.
#[derive(Clone, PartialEq, Eq)]
pub struct StoredBan {
    /// The reason.
    pub reason: String,
    /// The administrator, or `None` for a ban of the application and after the purge of the
    /// administrator.
    pub banned_by: Option<UserId>,
    /// The time of the ban.
    pub created_at: Timestamp,
    /// The end time. The ban has no effect at this time and after it.
    pub expires_at: Option<Timestamp>,
}

impl fmt::Debug for StoredBan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoredBan")
            .field("reason", &"[REDACTED]")
            .field("banned_by", &self.banned_by)
            .field("created_at", &self.created_at)
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

/// A user for an administrator (ADM-1). The user can be deleted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredUser {
    /// The user row.
    pub user: User,
    /// The time of creation.
    pub created_at: Timestamp,
    /// The time of the soft delete, if the user is deleted (STO-19).
    pub deleted_at: Option<Timestamp>,
    /// The global roles, in alphabetical sequence.
    pub roles: Vec<String>,
    /// The ban, if there is a ban in effect.
    pub ban: Option<StoredBan>,
}

/// The filters of the user list and of the count (ADM-1).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UserFilter {
    /// The start of the address, in lower case. No character has a special meaning.
    pub email: Option<String>,
    /// A global role that the user has.
    pub role: Option<String>,
    /// `true` for the users with a ban in effect, and `false` for the users with none.
    pub banned: Option<bool>,
    /// `true` for the deleted users, and `false` for the users who are not deleted.
    pub deleted: bool,
}

/// The administrator of a change, with the roles that the feature read (ADM-1).
#[derive(Debug, Clone, Copy)]
pub struct Authority<'a> {
    /// The administrator.
    pub caller: UserId,
    /// The global roles of the administrator, in alphabetical sequence.
    pub roles: &'a [String],
}

/// The user of a change, with the roles that the feature read (ADM-1).
///
/// The batch makes sure that the two users are not deleted and have exactly these roles at the
/// time of the write. With [`Target::seen`], it also compares the row of the user.
#[derive(Debug, Clone, Copy)]
pub struct Target<'a> {
    /// The user who changes.
    pub user: UserId,
    /// The global roles of the user, in alphabetical sequence.
    pub roles: &'a [String],
    /// The administrator, or `None` for a server-side call.
    pub authority: Option<Authority<'a>>,
    /// The row of the user that the feature read, or `None` if the change does not depend on it.
    /// With a row, the batch also makes sure that the user still has this name, this address and
    /// this time of verification.
    pub seen: Option<&'a User>,
}

/// The new data of a user (ADM-1). `None` keeps the value.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct UserUpdate<'a> {
    /// The new name. `Some(None)` removes it.
    pub name: Option<Option<&'a str>>,
    /// The new address. The store writes it as verified.
    pub email: Option<&'a Email>,
}

/// A new user of an administrator (ADM-4).
#[derive(Debug, Clone, Copy)]
pub struct NewAccount<'a> {
    /// The user.
    pub user: &'a User,
    /// The global roles, with no duplicate.
    pub roles: &'a [String],
    /// The challenge of the link to set a first password, or `None` with no link.
    pub link: Option<&'a Challenge>,
    /// The administrator, or `None` for a server-side call. The batch makes sure that the
    /// administrator is active, has exactly these roles and has no ban.
    pub authority: Option<Authority<'a>>,
}

/// The result of a change (ADM-1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Written<T> {
    /// The store wrote the change.
    Done(T),
    /// The store wrote nothing, because a user is deleted or unknown, has different roles, or is
    /// different from [`Target::seen`].
    Stale,
}

/// The rows of the admin feature: the global roles and the bans (ADM-1, ADM-2).
///
/// A ban is in effect at `now` if it has no end time or if its end time is after `now`. Each
/// function that gives a ban gives only a ban in effect.
pub trait AdminStore: MaybeSend + MaybeSync {
    /// Gives the global roles of `user` in alphabetical sequence. The list is empty for a deleted
    /// user.
    fn find_global_roles(&self, user: UserId) -> BoxFuture<'_, Result<Vec<String>, StoreError>>;

    /// Lists the users of `filter` in the sequence of the identifiers, after `after` (API-8).
    fn list_users<'a>(
        &'a self,
        filter: &'a UserFilter,
        now: Timestamp,
        after: Option<UserId>,
        limit: u32,
    ) -> BoxFuture<'a, Result<Vec<StoredUser>, StoreError>>;

    /// Counts the users of `filter` (API-8).
    fn count_users<'a>(
        &'a self,
        filter: &'a UserFilter,
        now: Timestamp,
    ) -> BoxFuture<'a, Result<u64, StoreError>>;

    /// Gives the user `user`, also a deleted user (STO-19).
    fn find_any_user(
        &self,
        user: UserId,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<Option<StoredUser>, StoreError>>;

    /// Gives the identifier of the user with the address `email` who is not deleted (ADM-4).
    fn find_user_id_by_email<'a>(
        &'a self,
        email: &'a Email,
    ) -> BoxFuture<'a, Result<Option<UserId>, StoreError>>;

    /// Gives the identifier of the deleted user with the address `email` (ADM-4, STO-19). A
    /// deleted user keeps the address until the purge.
    fn find_deleted_user_id_by_email<'a>(
        &'a self,
        email: &'a Email,
    ) -> BoxFuture<'a, Result<Option<UserId>, StoreError>>;

    /// Writes a new user, the global roles and the challenge of the link (ADM-4). One batch
    /// (STO-3).
    ///
    /// The principal and the user row are as for
    /// [`UserStore::create_user`](pqauth_core::user::UserStore::create_user). Gives
    /// [`StoreError::Constraint`], and writes nothing, if a user has the address, also a deleted
    /// user (STO-19).
    fn create_account<'a>(
        &'a self,
        new: NewAccount<'a>,
        at: Timestamp,
    ) -> BoxFuture<'a, Result<Written<()>, StoreError>>;

    /// Replaces the global roles of the user at `now` (ADM-1). `roles` has no duplicate. One
    /// batch (STO-3).
    fn set_global_roles<'a>(
        &'a self,
        target: Target<'a>,
        roles: &'a [String],
        now: Timestamp,
    ) -> BoxFuture<'a, Result<Written<()>, StoreError>>;

    /// Changes the data of the user at `at` (ADM-1). One batch (STO-3).
    ///
    /// A new address has the effects of
    /// [`UserStore::set_user_email`](pqauth_core::user::UserStore::set_user_email) (CRD-6). The
    /// result then has the replaced address and the deleted sessions. Gives
    /// [`StoreError::Constraint`], and writes nothing, if a different user has the address.
    fn update_user<'a>(
        &'a self,
        target: Target<'a>,
        update: UserUpdate<'a>,
        at: Timestamp,
    ) -> BoxFuture<'a, Result<Written<EmailReplaced>, StoreError>>;

    /// Does the batch of [`update_user`](Self::update_user), and gives the result of the commit also if
    /// a row is not readable (STO-3).
    ///
    /// An error means that the store did not confirm a commit. [`Committed`] gives the full rule.
    ///
    /// The default is correct for a store that reads the rows before its commit. A store that
    /// reads the rows after its commit must implement this function.
    fn update_user_committed<'a>(
        &'a self,
        target: Target<'a>,
        update: UserUpdate<'a>,
        at: Timestamp,
    ) -> BoxFuture<'a, Result<Committed<Written<EmailReplaced>>, StoreError>> {
        Box::pin(async move {
            self.update_user(target, update, at)
                .await
                .map(Committed::readable)
        })
    }

    /// Writes the ban of the user (ADM-2). It replaces an earlier ban. One batch (STO-3).
    ///
    /// The batch also writes the deny mark of `deny_sign_ins` on each sign-in challenge of the
    /// user (SES-11), and it deletes the sessions. The known devices stay. Gives the identifiers
    /// of the deleted sessions.
    fn ban_user<'a>(
        &'a self,
        target: Target<'a>,
        ban: &'a StoredBan,
    ) -> BoxFuture<'a, Result<Written<Vec<SessionId>>, StoreError>>;

    /// Does the batch of [`ban_user`](Self::ban_user), and gives the result of the commit also if
    /// a row is not readable (STO-3).
    ///
    /// An error means that the store did not confirm a commit. [`Committed`] gives the full rule.
    ///
    /// The default is correct for a store that reads the rows before its commit. A store that
    /// reads the rows after its commit must implement this function.
    fn ban_user_committed<'a>(
        &'a self,
        target: Target<'a>,
        ban: &'a StoredBan,
    ) -> BoxFuture<'a, Result<Committed<Written<Vec<SessionId>>>, StoreError>> {
        Box::pin(async move { self.ban_user(target, ban).await.map(Committed::readable) })
    }

    /// Deletes the ban of the user (ADM-2). Gives `Done(false)` if no ban is in effect at `now`.
    /// One batch (STO-3).
    fn unban_user<'a>(
        &'a self,
        target: Target<'a>,
        now: Timestamp,
    ) -> BoxFuture<'a, Result<Written<bool>, StoreError>>;

    /// Gives the ban of `user` that is in effect at `now`.
    fn find_ban(
        &self,
        user: UserId,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<Option<StoredBan>, StoreError>>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adm_2_the_debug_form_of_a_ban_does_not_show_the_reason() {
        let at = Timestamp::from_unix_micros(0).unwrap();
        let ban = StoredBan {
            reason: String::from("a private note"),
            banned_by: None,
            created_at: at,
            expires_at: None,
        };
        let text = format!("{ban:?}");
        assert!(!text.contains("private"), "{text}");
        assert!(text.contains("[REDACTED]"), "{text}");
    }
}
