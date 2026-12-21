//! The user row of the kernel and its repository trait (STO-2).

use pqauth_types::{Email, SessionId, Timestamp, UserId};

use crate::ports::{BoxFuture, MaybeSend, MaybeSync};
use crate::store::{Committed, StoreError};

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

impl ProfileUpdate<'_> {
    /// Keeps only the fields that change `current`. A value that is equal is not a change
    /// (PLT-2). Each store compares with this function, thus each store has the same rule.
    #[must_use]
    pub fn changes_of(self, current: &UserProfile) -> Self {
        Self {
            name: self
                .name
                .filter(|name| *name != current.user.name.as_deref()),
            image_url: self
                .image_url
                .filter(|url| *url != current.image_url.as_deref()),
        }
    }

    /// The names of the given fields, as the event `user_changed` gives them (PLT-2).
    #[must_use]
    pub fn fields(self) -> Vec<&'static str> {
        let given = [
            ("name", self.name.is_some()),
            ("image_url", self.image_url.is_some()),
        ];
        let given = given.into_iter().filter(|(_, given)| *given);
        given.map(|(field, _)| field).collect()
    }
}

/// The result of `change_user_profile`: the user after the batch, and the names of the fields
/// that the batch changed (API-9, PLT-2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfileChange {
    /// The user after the batch.
    pub profile: UserProfile,
    /// The names of the changed fields. It is empty if each given value was equal to the
    /// present value.
    pub fields: Vec<&'static str>,
}

/// The result of `change_user_profile_committed` (STO-3): the user after the batch, if its row is
/// readable, and the names of the changed fields.
pub type ProfileChanged = (Option<UserProfile>, Vec<&'static str>);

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

    /// Does the batch of [`set_user_email`](Self::set_user_email), and gives the result of the commit also if
    /// a row is not readable (STO-3).
    ///
    /// An error means that the store did not confirm a commit. [`Committed`] gives the full rule.
    ///
    /// The default is correct for a store that reads the rows before its commit. A store that
    /// reads the rows after its commit must implement this function.
    fn set_user_email_committed<'a>(
        &'a self,
        id: UserId,
        email: &'a Email,
        at: Timestamp,
    ) -> BoxFuture<'a, Result<Committed<Option<EmailReplaced>>, StoreError>> {
        Box::pin(async move {
            self.set_user_email(id, email, at)
                .await
                .map(Committed::readable)
        })
    }

    /// Finds the user `id` with its image (API-9). One statement. Gives `None` for a deleted
    /// user (STO-19).
    fn find_user_profile(
        &self,
        id: UserId,
    ) -> BoxFuture<'_, Result<Option<UserProfile>, StoreError>>;

    /// Writes at `at` the fields of `update` that change the user `id`, and tells which fields
    /// changed (API-9, PLT-2). One batch (STO-3).
    ///
    /// The batch compares each given value with the stored value under the lock of its write.
    /// Thus a second call at the same time compares with the write of the first call. A value
    /// that is equal is not a change. If no field changes, the batch writes nothing, and the
    /// time of the last change stays.
    ///
    /// Gives `None`, and writes nothing, if no user `id` that is not deleted exists.
    fn change_user_profile<'a>(
        &'a self,
        id: UserId,
        update: ProfileUpdate<'a>,
        at: Timestamp,
    ) -> BoxFuture<'a, Result<Option<ProfileChange>, StoreError>>;

    /// Does the batch of [`change_user_profile`], and gives the result of the commit also if a row
    /// is not readable (STO-3). The names of the changed fields are then also known.
    ///
    /// An error means that the store did not confirm a commit. [`Committed`] gives the full rule.
    ///
    /// The default is correct for a store that reads the rows before its commit. A store that
    /// reads the rows after its commit must implement this function.
    ///
    /// [`change_user_profile`]: Self::change_user_profile
    fn change_user_profile_committed<'a>(
        &'a self,
        id: UserId,
        update: ProfileUpdate<'a>,
        at: Timestamp,
    ) -> BoxFuture<'a, Result<Committed<Option<ProfileChanged>>, StoreError>> {
        Box::pin(async move {
            let change = self.change_user_profile(id, update, at).await?;
            let change = change.map(|change| (Some(change.profile), change.fields));
            Ok(Committed::readable(change))
        })
    }

    /// Does the batch of [`change_user_profile`], and gives only the new data of the user.
    ///
    /// [`change_user_profile`]: Self::change_user_profile
    fn update_user_profile<'a>(
        &'a self,
        id: UserId,
        update: ProfileUpdate<'a>,
        at: Timestamp,
    ) -> BoxFuture<'a, Result<Option<UserProfile>, StoreError>> {
        Box::pin(async move {
            let change = self.change_user_profile(id, update, at).await?;
            Ok(change.map(|change| change.profile))
        })
    }
}
