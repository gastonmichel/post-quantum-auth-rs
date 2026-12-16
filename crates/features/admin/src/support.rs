//! Small helpers of the feature: the time and the errors. The kernel has the same helpers, but
//! they are not public.

use pqauth_core::{Auth, AuthError, ErrorCode, FieldError};
use pqauth_types::{Timestamp, UserId};

pub(crate) fn internal() -> AuthError {
    AuthError::new(ErrorCode::Internal)
}

pub(crate) fn not_found() -> AuthError {
    AuthError::new(ErrorCode::NotFound)
}

pub(crate) fn denied() -> AuthError {
    AuthError::new(ErrorCode::PermissionDenied)
}

pub(crate) fn invalid(field: &'static str, code: &'static str) -> AuthError {
    AuthError::new(ErrorCode::ValidationFailed).with_field(FieldError::new(field, code))
}

/// Reads the identifier of a user in a path (API-2).
pub(crate) fn user_id(text: &str) -> Result<UserId, AuthError> {
    text.parse()
        .map_err(|_| AuthError::new(ErrorCode::MalformedRequest))
}

/// Gives the time of the clock port.
pub(crate) fn now(auth: &Auth) -> Result<Timestamp, AuthError> {
    let micros = i64::try_from(auth.clock().now().as_micros()).map_err(|_| internal())?;
    Timestamp::from_unix_micros(micros).map_err(|_| internal())
}
