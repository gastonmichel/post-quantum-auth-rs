//! The conversion of a sqlx error to the error of the repository traits (STO-2).

use pqauth_core::store::StoreError;
use sqlx::error::ErrorKind;

/// Gives the [`StoreError`] of a sqlx error.
///
/// A violated constraint is [`StoreError::Constraint`] (STO-3). A value that does not
/// decode is [`StoreError::InvalidRow`]. Each other error is [`StoreError::Unavailable`].
pub(crate) fn store_error(error: &sqlx::Error) -> StoreError {
    match error {
        sqlx::Error::Database(database) => match database.kind() {
            ErrorKind::UniqueViolation
            | ErrorKind::ForeignKeyViolation
            | ErrorKind::NotNullViolation
            | ErrorKind::CheckViolation => StoreError::Constraint,
            _ => StoreError::Unavailable,
        },
        sqlx::Error::Decode(_)
        | sqlx::Error::ColumnDecode { .. }
        | sqlx::Error::Encode(_)
        | sqlx::Error::ColumnNotFound(_)
        | sqlx::Error::ColumnIndexOutOfBounds { .. }
        | sqlx::Error::TypeNotFound { .. } => StoreError::InvalidRow,
        _ => StoreError::Unavailable,
    }
}
