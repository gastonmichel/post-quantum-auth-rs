//! Small helpers of the feature: the time, new identifiers, new tokens, the digest
//! comparison, and the mail send. The kernel has the same helpers, but they are not
//! public.

use core::time::Duration;
use std::sync::{Arc, Mutex};

use pqauth_core::mail::OutboundEmail;
use pqauth_core::store::TokenDigest;
use pqauth_core::{Auth, AuthError, Cx, ErrorCode};
use pqauth_crypto::ct_eq;
use pqauth_crypto::password::{self, Argon2Params, PasswordHash, Verdict};
use pqauth_crypto::token::{self, SecretToken, TokenKind};
use pqauth_types::{IdError, Secret, Timestamp};
use serde::{Deserialize, Deserializer};

use pqauth_core::describe::{Describe, Schema};
use pqauth_core::ports::{Entropy, EntropyError};

/// The number of bytes of an Argon2id salt (CRY-9).
const SALT_LEN: usize = 16;

pub(crate) fn internal() -> AuthError {
    AuthError::new(ErrorCode::Internal)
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

/// Makes a new single-use `pqc_` token from the entropy port (CRY-5).
pub(crate) fn new_token(auth: &Auth) -> Result<SecretToken, AuthError> {
    token::generate(TokenKind::OneTime, auth.entropy()).map_err(|_| internal())
}

/// The text of a well-formed token that the feature uses when the caller sends no
/// binding. Thus a missing binding and a wrong binding do the same work.
const PLACEHOLDER: &str = "pqc_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

/// Compares the digest of `presented` with `stored` through `ct_eq` (API-7, QA-7).
pub(crate) fn digest_matches(presented: Option<&str>, stored: &TokenDigest) -> bool {
    let parsed = presented.and_then(|text| SecretToken::parse(TokenKind::OneTime, text).ok());
    let present = parsed.is_some();
    let token = parsed.or_else(|| SecretToken::parse(TokenKind::OneTime, PLACEHOLDER).ok());
    let presented = token.map_or([0; 32], |token| *token::digest(&token).as_bytes());
    ct_eq(&presented, stored.as_bytes()) && present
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

/// An entropy source that gives the bytes of a salt that the caller read before.
///
/// The job of the blocking port must be `Send` and `'static`. Thus it cannot borrow
/// the entropy port of `Auth`.
struct Salt([u8; SALT_LEN]);

impl Entropy for Salt {
    fn fill(&self, dest: &mut [u8]) -> Result<(), EntropyError> {
        if dest.len() != SALT_LEN {
            return Err(EntropyError);
        }
        dest.copy_from_slice(&self.0);
        Ok(())
    }
}

/// Hashes `password` with Argon2id on the blocking port (CRY-9, ARC-3).
pub(crate) async fn hash_password(
    auth: &Auth,
    params: Argon2Params,
    password: &Secret<String>,
) -> Result<PasswordHash, AuthError> {
    let mut salt = [0; SALT_LEN];
    auth.entropy().fill(&mut salt).map_err(|_| internal())?;
    let input = Secret::new(password.expose_secret().clone());
    let result = Arc::new(Mutex::new(None));
    let output = result.clone();
    auth.blocking()
        .run(Box::new(move || {
            let hashed = password::hash(&params, &input, None, &Salt(salt));
            if let Ok(mut slot) = output.lock() {
                *slot = Some(hashed);
            }
        }))
        .await;
    let hashed = result.lock().ok().and_then(|mut slot| slot.take());
    match hashed {
        Some(Ok(hash)) => Ok(hash),
        _ => Err(internal()),
    }
}

/// Verifies `password` against `hash` on the blocking port (CRY-9, ARC-3).
pub(crate) async fn verify_password(
    auth: &Auth,
    params: Argon2Params,
    hash: &PasswordHash,
    password: &Secret<String>,
) -> Verdict {
    let input = Secret::new(password.expose_secret().clone());
    let hash = hash.clone();
    let result = Arc::new(Mutex::new(None));
    let output = result.clone();
    auth.blocking()
        .run(Box::new(move || {
            let verdict = password::verify(&hash, &input, None, &params);
            if let Ok(mut slot) = output.lock() {
                *slot = Some(verdict);
            }
        }))
        .await;
    let verdict = result.lock().ok().and_then(|mut slot| slot.take());
    verdict.unwrap_or(Verdict::Mismatch)
}

/// A secret text in a JSON input: a password or a token. The text goes into the secret
/// type at once, and its `Debug` form does not show it.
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
