//! Small helpers of the feature: the time, new identifiers and the errors. The kernel has the
//! same helpers, but they are not public.

use core::time::Duration;

use pqauth_core::describe::{Describe, Schema};
use pqauth_core::mail::OutboundEmail;
use pqauth_core::{Auth, AuthError, Cx, ErrorCode, FieldError};
use pqauth_crypto::token::{self, SecretToken, TokenKind};
use pqauth_types::{IdError, Secret, Timestamp};
use serde::{Deserialize, Deserializer};

pub(crate) fn internal() -> AuthError {
    AuthError::new(ErrorCode::Internal)
}

pub(crate) fn not_found() -> AuthError {
    AuthError::new(ErrorCode::NotFound)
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

/// Gives `at` minus `by`.
pub(crate) fn before(at: Timestamp, by: Duration) -> Result<Timestamp, AuthError> {
    let by = i64::try_from(by.as_micros()).map_err(|_| internal())?;
    let micros = at.unix_micros().checked_sub(by).ok_or_else(internal)?;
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

/// The error of an identifier in a path that is not a `UUIDv7` (API-2).
pub(crate) fn malformed() -> AuthError {
    AuthError::new(ErrorCode::MalformedRequest)
}

/// The error of a member who does not have the permission (ORG-1).
pub(crate) fn denied() -> AuthError {
    AuthError::new(ErrorCode::PermissionDenied)
}

/// The error of a change that leaves the organization with no owner (ORG-4).
pub(crate) fn last_owner() -> AuthError {
    AuthError::new(ErrorCode::Conflict).with_detail("an organization must have an owner")
}

/// The error of a slug that a different organization has, also a deleted one (ORG-4).
pub(crate) fn slug_taken() -> AuthError {
    AuthError::new(ErrorCode::AlreadyExists).with_detail("a different organization has this slug")
}

/// Makes a new single-use `pqc_` token from the entropy port (CRY-5).
pub(crate) fn new_token(auth: &Auth) -> Result<SecretToken, AuthError> {
    token::generate(TokenKind::OneTime, auth.entropy()).map_err(|_| internal())
}

/// Sends `message` after the response, through the spawner (ARC-11).
pub(crate) fn send_mail(cx: &Cx<'_>, message: OutboundEmail) -> Result<(), AuthError> {
    let auth = cx.auth().clone();
    if auth.mailer().is_none() {
        return Err(AuthError::new(ErrorCode::Unavailable));
    }
    cx.auth().spawner().spawn(Box::pin(async move {
        if let Some(mailer) = auth.mailer() {
            // ARC-11: a notification has no delivery guarantee in milestone 1.
            let _ = mailer.send(&message).await;
        }
    }));
    Ok(())
}

/// A secret text in a JSON input: the token of an invitation. The text goes into the secret type
/// at once, and its `Debug` form does not show it.
pub struct SecretText(pub Secret<String>);

impl core::fmt::Debug for SecretText {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl<'de> Deserialize<'de> for SecretText {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer).map(|text| Self(Secret::new(text)))
    }
}

impl Describe for SecretText {
    fn describe() -> Schema {
        Schema::String
    }
}
