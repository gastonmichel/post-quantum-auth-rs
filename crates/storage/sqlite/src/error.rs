//! The conversion of a sqlx error to the error of the repository traits (STO-2).

use pqauth_core::store::StoreError;
use sqlx::error::ErrorKind;

/// The extended result code that SQLite gives when a foreign key with
/// `ON DELETE RESTRICT` refuses a delete: `SQLITE_CONSTRAINT_TRIGGER`.
const RESTRICT_VIOLATION: &str = "1811";

/// Gives the [`StoreError`] of a sqlx error.
///
/// A violated constraint is [`StoreError::Constraint`] (STO-3, STO-19). A value that does not
/// decode is [`StoreError::InvalidRow`]. Each other error is [`StoreError::Unavailable`].
pub(crate) fn store_error(error: &sqlx::Error) -> StoreError {
    match error {
        sqlx::Error::Database(database) => match database.kind() {
            ErrorKind::UniqueViolation
            | ErrorKind::ForeignKeyViolation
            | ErrorKind::NotNullViolation
            | ErrorKind::CheckViolation => StoreError::Constraint,
            // A foreign key with ON DELETE RESTRICT refuses a purge (STO-19).
            _ if database.code().as_deref() == Some(RESTRICT_VIOLATION) => StoreError::Constraint,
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
