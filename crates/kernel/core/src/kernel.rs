//! Small helpers of the kernel: the time, new identifiers and new tokens.

use core::time::Duration;

use pqauth_crypto::token::{self, SecretToken, TokenKind};
use pqauth_types::{IdError, Timestamp};

use crate::auth::Auth;
use crate::error::{AuthError, ErrorCode};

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

/// Gives `at` minus `by`.
pub(crate) fn before(at: Timestamp, by: Duration) -> Result<Timestamp, AuthError> {
    let by = i64::try_from(by.as_micros()).map_err(|_| internal())?;
    let micros = at.unix_micros().checked_sub(by).ok_or_else(internal)?;
    Timestamp::from_unix_micros(micros).map_err(|_| internal())
}

/// Gives the duration from `from` to `to`, or zero if `to` is not after `from`.
pub(crate) fn until(from: Timestamp, to: Timestamp) -> Duration {
    let micros = to.unix_micros().saturating_sub(from.unix_micros());
    Duration::from_micros(u64::try_from(micros).unwrap_or(0))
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

/// Makes a new bearer secret of `kind` from the entropy port (CRY-5).
pub(crate) fn new_token(auth: &Auth, kind: TokenKind) -> Result<SecretToken, AuthError> {
    token::generate(kind, auth.entropy()).map_err(|_| internal())
}

pub(crate) fn internal() -> AuthError {
    AuthError::new(ErrorCode::Internal)
}
