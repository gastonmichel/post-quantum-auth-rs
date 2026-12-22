//! Small helpers of the feature: the time, new identifiers and the errors. The kernel has the
//! same helpers, but they are not public.

use core::time::Duration;

use pqauth_core::{Auth, AuthError, ErrorCode, FieldError};
use pqauth_types::{IdError, Timestamp};

use crate::PasskeyError;

pub(crate) fn internal() -> AuthError {
    AuthError::new(ErrorCode::Internal)
}

pub(crate) fn not_found() -> AuthError {
    AuthError::new(ErrorCode::NotFound)
}

/// The error of an identifier in a path that is not a `UUIDv7` (API-2).
pub(crate) fn malformed() -> AuthError {
    AuthError::new(ErrorCode::MalformedRequest)
}

pub(crate) fn invalid(field: &'static str, code: &'static str) -> AuthError {
    AuthError::new(ErrorCode::ValidationFailed).with_field(FieldError::new(field, code))
}

/// The error of a response that fails a check (PKY-9). The detail names the check, and it
/// contains no data of the request.
pub(crate) fn refused(check: &'static str) -> AuthError {
    AuthError::new(ErrorCode::ValidationFailed).with_detail(check)
}

/// The error of a check of a parser (PKY-9).
pub(crate) fn refused_by(error: PasskeyError) -> AuthError {
    AuthError::new(ErrorCode::ValidationFailed).with_detail(error.to_string())
}

/// The error of a challenge that is unknown, used, expired or of a different user (PKY-9).
pub(crate) fn invalid_token() -> AuthError {
    AuthError::new(ErrorCode::InvalidToken)
}

/// Gives the time of the clock port.
pub(crate) fn now(auth: &Auth) -> Result<Timestamp, AuthError> {
    let micros = i64::try_from(auth.clock().now().as_micros()).map_err(|_| internal())?;
    Timestamp::from_unix_micros(micros).map_err(|_| internal())
}

/// Gives `at` plus `by`.
pub(crate) fn after(at: Timestamp, by: Duration) -> Result<Timestamp, AuthError> {
    let by = i64::try_from(by.as_micros()).map_err(|_| internal())?;
    let micros = at.unix_micros().checked_add(by).ok_or_else(internal)?;
    Timestamp::from_unix_micros(micros).map_err(|_| internal())
}

/// Makes a new identifier from the clock port and the entropy port (STO-5).
pub(crate) fn new_id<T>(
    auth: &Auth,
    at: Timestamp,
    make: fn(Timestamp, [u8; 10]) -> Result<T, IdError>,
) -> Result<T, AuthError> {
    let mut random = [0; 10];
    auth.entropy().fill(&mut random).map_err(|_| internal())?;
    make(at, random).map_err(|_| internal())
}
