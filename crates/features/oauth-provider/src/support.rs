//! Small helpers of the feature: the time, new identifiers and the errors. The kernel has the
//! same helpers, but they are not public.

use core::time::Duration;

use pqauth_core::store::TokenDigest;
use pqauth_core::{Auth, AuthError, ErrorCode, FieldError};
use pqauth_crypto::ct_eq;
use pqauth_crypto::token::{self, SecretToken, TokenKind};
use pqauth_types::{IdError, Timestamp};

/// The count of times that a change reads the row again after a different change (OAP-11).
pub(crate) const ATTEMPTS: usize = 3;

pub(crate) fn internal() -> AuthError {
    AuthError::new(ErrorCode::Internal)
}

pub(crate) fn not_found() -> AuthError {
    AuthError::new(ErrorCode::NotFound)
}

pub(crate) fn conflict(detail: &'static str) -> AuthError {
    AuthError::new(ErrorCode::Conflict).with_detail(detail)
}

pub(crate) fn invalid(field: &'static str, code: &'static str) -> AuthError {
    AuthError::new(ErrorCode::ValidationFailed).with_field(FieldError::new(field, code))
}

/// The error when a different change occurred at each attempt.
pub(crate) fn busy() -> AuthError {
    conflict("a different change occurred at the same time")
}

/// Reads an identifier in a path (API-2).
pub(crate) fn id<T: core::str::FromStr>(text: &str) -> Result<T, AuthError> {
    text.parse()
        .map_err(|_| AuthError::new(ErrorCode::MalformedRequest))
}

/// Gives the time of the clock port.
pub(crate) fn now(auth: &Auth) -> Result<Timestamp, AuthError> {
    let micros = i64::try_from(auth.clock().now().as_micros()).map_err(|_| internal())?;
    Timestamp::from_unix_micros(micros).map_err(|_| internal())
}

/// Gives the time of a change. It is always after the last change `last`, also if the clock
/// went back. Thus the store can find a different change from the time only.
pub(crate) fn now_after(auth: &Auth, last: Timestamp) -> Result<Timestamp, AuthError> {
    let next = last.unix_micros().checked_add(1).ok_or_else(internal)?;
    let next = Timestamp::from_unix_micros(next).map_err(|_| internal())?;
    Ok(now(auth)?.max(next))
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

/// Makes a new single-use `pqc_` token from the entropy port (CRY-5).
pub(crate) fn new_token(auth: &Auth) -> Result<SecretToken, AuthError> {
    token::generate(TokenKind::OneTime, auth.entropy()).map_err(|_| internal())
}

/// The text of a well-formed token that the feature uses when the browser sends no cookie.
/// Thus a missing cookie and a wrong cookie do the same work.
const PLACEHOLDER: &str = "pqc_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

/// Compares the digest of `presented` with `stored` through `ct_eq` (OAP-7, QA-7).
///
/// Gives `false` when `presented` is missing or malformed, after the same work.
pub(crate) fn digest_matches(presented: Option<&str>, stored: &TokenDigest) -> bool {
    let parsed = presented.and_then(|text| SecretToken::parse(TokenKind::OneTime, text).ok());
    let present = parsed.is_some();
    let token = parsed.or_else(|| SecretToken::parse(TokenKind::OneTime, PLACEHOLDER).ok());
    let presented = token.map_or([0; 32], |token| *token::digest(&token).as_bytes());
    ct_eq(&presented, stored.as_bytes()) && present
}
