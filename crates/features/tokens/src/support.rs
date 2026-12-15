//! Small helpers of the feature: the time and the internal error. The kernel has the same
//! helpers, but they are not public.

use core::time::Duration;

use pqauth_core::{Auth, AuthError, ErrorCode, FieldError};
use pqauth_types::Timestamp;

pub(crate) fn internal() -> AuthError {
    AuthError::new(ErrorCode::Internal)
}

pub(crate) fn invalid(field: &'static str, code: &'static str) -> AuthError {
    AuthError::new(ErrorCode::ValidationFailed).with_field(FieldError::new(field, code))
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
