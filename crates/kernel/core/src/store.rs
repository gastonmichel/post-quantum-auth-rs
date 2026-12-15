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
