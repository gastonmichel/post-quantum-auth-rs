//! Small helpers of the feature: the time, new identifiers, new tokens, the code, the
//! digest comparison and the mail send. The kernel has the same helpers, but
//! they are not public.

use core::time::Duration;

use pqauth_core::describe::{Describe, Schema};
use pqauth_core::mail::OutboundEmail;
use pqauth_core::store::TokenDigest;
use pqauth_core::{Auth, AuthError, Cx, ErrorCode};
use pqauth_crypto::ct_eq;
use pqauth_crypto::token::{self, SecretToken, TokenKind};
use pqauth_types::{ChallengeId, IdError, Secret, Timestamp};
use serde::{Deserialize, Deserializer};

/// The count of digits of a code (PWL-1).
pub(crate) const CODE_DIGITS: usize = 6;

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

/// Makes a new single-use `pqc_` token from the entropy port (CRY-5).
pub(crate) fn new_token(auth: &Auth) -> Result<SecretToken, AuthError> {
    token::generate(TokenKind::OneTime, auth.entropy()).map_err(|_| internal())
}

/// Makes a new six-digit code from the entropy port, with no bias (PWL-1).
///
/// The function reads 4 bytes and keeps a value under the largest multiple of one million
/// below 2^32. A value over it occurs with a chance under 1 in 4 million. Thus 16 tries are
/// enough.
pub(crate) fn new_code(auth: &Auth) -> Result<String, AuthError> {
    const MILLION: u32 = 1_000_000;
    const LIMIT: u32 = u32::MAX - u32::MAX % MILLION;
    for _ in 0..16 {
        let mut bytes = [0; 4];
        auth.entropy().fill(&mut bytes).map_err(|_| internal())?;
        let value = u32::from_be_bytes(bytes);
        if value < LIMIT {
            return Ok(format!("{:06}", value % MILLION));
        }
    }
    Err(internal())
}

/// Gives `true` for a text of exactly six ASCII digits.
pub(crate) fn is_code(text: &str) -> bool {
    text.len() == CODE_DIGITS && text.bytes().all(|b| b.is_ascii_digit())
}

/// Gives the message of the MAC of a code: the 16 bytes of the challenge identifier, and
/// then the digits of the code (CRY-7).
pub(crate) fn code_message(id: ChallengeId, code: &str) -> Result<Vec<u8>, AuthError> {
    let hex: Vec<u8> = id.to_string().bytes().filter(|b| *b != b'-').collect();
    let mut message = Vec::with_capacity(16 + code.len());
    for pair in hex.chunks(2) {
        let text = core::str::from_utf8(pair).map_err(|_| internal())?;
        message.push(u8::from_str_radix(text, 16).map_err(|_| internal())?);
    }
    if message.len() != 16 {
        return Err(internal());
    }
    message.extend_from_slice(code.as_bytes());
    Ok(message)
}

/// The use of an email code as a second factor (TFA-6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CodeUse {
    /// The answer to a pending sign-in.
    SignIn,
    /// The answer to a step-up.
    StepUp,
}

/// Gives the message of the MAC of a second-factor code: the label of its use, and then the
/// message of [`code_message`] (TFA-6, CRY-7).
///
/// Thus the MAC of a code for a sign-in with email, for a second factor and for a step-up are
/// always different, also for the same identifier and the same digits.
pub(crate) fn second_factor_message(
    usage: CodeUse,
    id: ChallengeId,
    code: &str,
) -> Result<Vec<u8>, AuthError> {
    let label: &[u8] = match usage {
        CodeUse::SignIn => b"second-factor:",
        CodeUse::StepUp => b"step-up:",
    };
    let mut message = label.to_vec();
    message.extend_from_slice(&code_message(id, code)?);
    Ok(message)
}

/// The text of a well-formed token that the feature uses when the caller sends no
/// binding. Thus a missing binding and a wrong binding do the same work.
const PLACEHOLDER: &str = "pqc_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

/// Compares the digest of `presented` with `stored` through `ct_eq` (API-7, QA-7).
///
/// Gives `false` when one of the two is missing, after the same work.
pub(crate) fn digest_matches(presented: Option<&str>, stored: Option<&TokenDigest>) -> bool {
    let parsed = presented.and_then(|text| SecretToken::parse(TokenKind::OneTime, text).ok());
    let present = parsed.is_some();
    let token = parsed.or_else(|| SecretToken::parse(TokenKind::OneTime, PLACEHOLDER).ok());
    let presented = token.map_or([0; 32], |token| *token::digest(&token).as_bytes());
    let expected = stored.map_or([0xff; 32], |digest| *digest.as_bytes());
    ct_eq(&presented, &expected) && present && stored.is_some()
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

/// A secret text in a JSON input: a token or a code. The text goes into the secret type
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cry_7_the_code_message_is_the_16_bytes_of_the_identifier_and_the_digits() {
        let id: ChallengeId = "0193a5e4-7d2f-7c11-8a3b-0123456789ab".parse().unwrap();
        let message = code_message(id, "042917").unwrap();
        assert_eq!(
            message[..16],
            [
                0x01, 0x93, 0xa5, 0xe4, 0x7d, 0x2f, 0x7c, 0x11, 0x8a, 0x3b, 0x01, 0x23, 0x45, 0x67,
                0x89, 0xab
            ]
        );
        assert_eq!(&message[16..], b"042917");
    }

    #[test]
    fn tfa_6_each_use_of_a_code_has_a_different_message() {
        let id: ChallengeId = "0193a5e4-7d2f-7c11-8a3b-0123456789ab".parse().unwrap();
        let plain = code_message(id, "042917").unwrap();
        let sign_in = second_factor_message(CodeUse::SignIn, id, "042917").unwrap();
        let step_up = second_factor_message(CodeUse::StepUp, id, "042917").unwrap();
        assert_eq!(sign_in, [b"second-factor:".as_slice(), &plain].concat());
        assert_eq!(step_up, [b"step-up:".as_slice(), &plain].concat());
    }

    #[test]
    fn pwl_1_a_code_is_exactly_six_ascii_digits() {
        assert!(is_code("000000"));
        assert!(is_code("482913"));
        for text in ["", "12345", "1234567", "12345a", "١٢٣٤٥٦", " 12345"] {
            assert!(!is_code(text), "{text:?}");
        }
    }
}
