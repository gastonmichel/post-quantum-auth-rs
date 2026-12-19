//! The error of the repository traits (STO-2).
//!
//! The kernel repository traits are in the modules of their tables:
//! [`UserStore`](crate::user::UserStore), [`SessionStore`](crate::session::SessionStore),
//! [`ChallengeStore`](crate::challenge::ChallengeStore) and
//! [`DeviceStore`](crate::device::DeviceStore). A store crate implements each
//! method with one SQL statement or with one batch (STO-3).

use core::fmt;

pub use pqauth_crypto::token::TokenDigest;

use crate::error::{AuthError, ErrorCode};

/// The store cannot do the operation (STO-2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum StoreError {
    /// The server cannot connect to the database.
    Unavailable,
    /// A unique or a foreign-key constraint aborted the batch (STO-3).
    Constraint,
    /// A row failed the conversion to its domain type.
    InvalidRow,
    /// The user of the row is deleted. The store wrote no row (STO-19).
    Deleted,
    /// The change leaves an active organization with no active owner. The store wrote
    /// nothing (ORG-4).
    LastOwner,
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Unavailable => "the database is not available",
            Self::Constraint => "a constraint of the database aborted the batch",
            Self::InvalidRow => "a row of the database is not valid",
            Self::Deleted => "the user of the row is deleted",
            Self::LastOwner => "the user is the last owner of an active organization",
        })
    }
}

impl std::error::Error for StoreError {}

/// The result of a batch that the store committed, also if a row that the batch gave is not
/// readable (STO-3).
///
/// The store functions with the suffix `_committed` give this type. The caller does the steps after
/// the write for each `Committed` value. A step that fails does not stop the steps that follow it.
/// Then the caller gives the first error. The error of the rows comes before the error of a step.
///
/// An error of the function itself means that the store did not confirm a commit:
///
/// - For a false guard, for incorrect input and for an error of a statement, no row changed.
/// - If the store loses the answer to the commit, the function gives [`StoreError::Unavailable`].
///   The caller cannot know the result.
#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use = "the error of the rows is in this value"]
pub struct Committed<T> {
    value: T,
    rows: Result<(), StoreError>,
}

impl<T> Committed<T> {
    /// Makes the result with the data of the readable rows, and the error of the first row that is
    /// not readable.
    pub const fn new(value: T, rows: Result<(), StoreError>) -> Self {
        Self { value, rows }
    }

    /// Makes the result of a batch whose rows are all readable.
    pub const fn readable(value: T) -> Self {
        Self::new(value, Ok(()))
    }

    /// Gives the data of the readable rows, and the error of the rows. The caller gives the error
    /// after the steps.
    #[must_use = "the second value has the error of the rows"]
    pub fn into_parts(self) -> (T, Result<(), StoreError>) {
        (self.value, self.rows)
    }

    /// Gives the data only if all the rows are readable.
    ///
    /// # Errors
    ///
    /// The error of the rows. The store committed the writes also then.
    pub fn into_result(self) -> Result<T, StoreError> {
        self.rows.map(|()| self.value)
    }
}

impl From<StoreError> for AuthError {
    fn from(error: StoreError) -> Self {
        let code = match error {
            // ORG-4: the deletion of the last owner of an active organization.
            StoreError::LastOwner => ErrorCode::Conflict,
            _ => ErrorCode::Internal,
        };
        AuthError::new(code).with_source(error)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn org_4_the_last_owner_gives_conflict_and_each_other_error_gives_internal() {
        let code = |error: StoreError| AuthError::from(error).code();
        assert_eq!(code(StoreError::LastOwner), ErrorCode::Conflict);
        for error in [
            StoreError::Unavailable,
            StoreError::Constraint,
            StoreError::InvalidRow,
            StoreError::Deleted,
        ] {
            assert_eq!(code(error), ErrorCode::Internal, "{error}");
        }
    }
}
