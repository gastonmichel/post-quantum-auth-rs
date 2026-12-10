//! The user row of the kernel and its repository trait (STO-2).

use pqauth_types::{Email, Timestamp, UserId};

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
}
