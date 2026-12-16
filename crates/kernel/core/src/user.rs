//! The user row of the kernel and its repository trait (STO-2).

use pqauth_types::{Email, SessionId, Timestamp, UserId};

use crate::ports::{BoxFuture, MaybeSend, MaybeSync};
use crate::store::StoreError;

/// A user that is not deleted (STO-19). The row holds only the data that pqauth must have (ARC-12).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct User {
    /// The identifier of the user.
    pub id: UserId,
    /// The email address, if the user has one.
    pub email: Option<Email>,
    /// The time of the verification of the address, if it is verified.
    pub email_verified_at: Option<Timestamp>,
    /// The display name, if the user has one.
    pub name: Option<String>,
}

/// A user and the data that only the user routes give (API-9).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserProfile {
    /// The user.
    pub user: User,
    /// The address of the image, if the user has one.
    pub image_url: Option<String>,
}

/// The new data of a user that the user changes (API-9). `None` keeps the value, and
/// `Some(None)` removes it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ProfileUpdate<'a> {
    /// The new name.
    pub name: Option<Option<&'a str>>,
    /// The new address of the image.
    pub image_url: Option<Option<&'a str>>,
}

/// The count of rows in one table that a purge removes (STO-19).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TableRows {
    /// The name of the table.
    pub table: &'static str,
    /// The count of rows.
    pub rows: u64,
}

/// The result of `set_user_email`: the address that the write replaced, and the identifiers
/// of the deleted sessions (CRD-6).
pub type EmailReplaced = (Option<Email>, Vec<SessionId>);

/// The repository trait of the user row for the kernel (STO-2).
pub trait UserStore: MaybeSend + MaybeSync {
    /// Finds the user `id`. One statement. Gives `None` for a deleted user (STO-19).
    fn find_user(&self, id: UserId) -> BoxFuture<'_, Result<Option<User>, StoreError>>;

    /// Writes the new user `user`, created at `created_at`. One statement (ARC-13).
    ///
    /// Gives [`StoreError::Constraint`] when a user with the same identifier
    /// or the same email address exists.
    fn create_user<'a>(
        &'a self,
        user: &'a User,
        created_at: Timestamp,
    ) -> BoxFuture<'a, Result<(), StoreError>>;

    /// Marks the user `id` as deleted at `at`, and deletes the sessions and the known
    /// devices of the user. One batch (STO-19, CRD-10).
    ///
    /// The batch sets `deleted_at` of the principal. Gives `false`, and writes nothing,
    /// if no user `id` that is not deleted exists.
    ///
    /// The batch also writes the deny mark on each sign-in challenge of the user, as
    /// `deny_sign_ins` does. Thus a restore does not open a sign-in again (SES-11, PWL-1).
    fn delete_user(&self, id: UserId, at: Timestamp) -> BoxFuture<'_, Result<bool, StoreError>>;

    /// Clears `deleted_at` of the user `id`. One statement (STO-19, CRD-10).
    ///
    /// Gives `false`, and writes nothing, if no deleted user `id` exists.
    fn restore_user(&self, id: UserId) -> BoxFuture<'_, Result<bool, StoreError>>;

    /// Counts the rows that a purge of the deleted user `id` removes, for each table that
    /// the store knows. One statement (STO-19).
    ///
    /// Gives `None` if no deleted user `id` exists.
    fn count_purge(&self, id: UserId) -> BoxFuture<'_, Result<Option<Vec<TableRows>>, StoreError>>;

    /// Deletes the principal of the deleted user `id`. One statement (STO-19, STO-20).
    ///
    /// The foreign keys delete each row that the user owns, and they set each actor
    /// column to null (STO-14). Gives `false`, and writes nothing, if no deleted user
    /// `id` exists. Gives [`StoreError::Constraint`], and writes nothing, if a foreign
    /// key with `ON DELETE RESTRICT` refuses the delete.
    fn purge_user(&self, id: UserId) -> BoxFuture<'_, Result<bool, StoreError>>;

    /// Writes `email` as the address of the user `id`, verified at `at` (CRD-6). One batch
    /// (STO-3).
    ///
    /// The batch also ends at `at` each open link of an email change, each open reset link
    /// and each open verification link of the user (CRD-4, CRD-5). It deletes the sessions
    /// and the known devices of the user. It writes the deny mark of `deny_sign_ins` on each
    /// sign-in challenge of the user (SES-11). Gives the address that the write replaced,
    /// and the identifiers of the deleted sessions. The batch reads the replaced address
    /// under the lock of its write. Thus a second call at the same time gives the address of
    /// the first call.
    /// Gives `None`, and writes nothing, if no user `id` that is not deleted exists. Gives
    /// [`StoreError::Constraint`], and writes nothing, when a different user has the
    /// address.
    fn set_user_email<'a>(
        &'a self,
        id: UserId,
        email: &'a Email,
        at: Timestamp,
    ) -> BoxFuture<'a, Result<Option<EmailReplaced>, StoreError>>;

    /// Finds the user `id` with its image (API-9). One statement. Gives `None` for a deleted
    /// user (STO-19).
    fn find_user_profile(
        &self,
        id: UserId,
    ) -> BoxFuture<'_, Result<Option<UserProfile>, StoreError>>;

    /// Writes the fields of `update` at `at`, and gives the new data of the user `id` (API-9).
    /// One statement (STO-3).
    ///
    /// Gives `None`, and writes nothing, if no user `id` that is not deleted exists.
    fn update_user_profile<'a>(
        &'a self,
        id: UserId,
        update: ProfileUpdate<'a>,
        at: Timestamp,
    ) -> BoxFuture<'a, Result<Option<UserProfile>, StoreError>>;
}
