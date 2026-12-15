//! Small helpers of the feature: the time, new identifiers, new tokens, the notice of a linked
//! provider, the digest comparison and the address. The kernel has the same helpers, but they are not public.

use core::time::Duration;

use pqauth_core::mail::{LinkedProviderChange, LinkedProviderChanged, OutboundEmail, RequestData};
use pqauth_core::store::TokenDigest;
use pqauth_core::user::User;
use pqauth_core::{Auth, AuthError, Cx, ErrorCode, FieldError};
use pqauth_crypto::ct_eq;
use pqauth_crypto::token::{self, SecretToken, TokenKind};
use pqauth_types::{Email, IdError, MessageId, Secret, Timestamp};
use serde::{Deserialize, Deserializer};

pub(crate) fn internal() -> AuthError {
    AuthError::new(ErrorCode::Internal)
}

pub(crate) fn invalid(field: &'static str) -> AuthError {
    AuthError::new(ErrorCode::ValidationFailed).with_field(FieldError::new(field, "invalid"))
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

/// Sends the notice of a change of the linked providers to the verified address of `user`
/// (OAC-5, ADP-20). A user with no verified address gets no notice.
///
/// The store already made the change. Thus a failed notice gives no error to the client. A
/// notice has no delivery guarantee (ARC-11).
pub(crate) fn notify_change(
    cx: &Cx<'_>,
    user: &User,
    change: LinkedProviderChange,
    provider_name: &str,
) {
    let auth = cx.auth().clone();
    let (Some(email), Some(_)) = (&user.email, user.email_verified_at) else {
        return;
    };
    let Ok(at) = now(&auth) else { return };
    let Ok(message_id) = new_id(&auth, at, MessageId::new) else {
        return;
    };
    let message = OutboundEmail::LinkedProviderChanged(LinkedProviderChanged {
        to: email.clone(),
        locale: cx.caller().locale.clone(),
        message_id,
        display_name: user.name.clone(),
        change,
        provider_name: provider_name.to_owned(),
        occurred_at: at,
        request: RequestData {
            client_address: cx.caller().client_address,
            user_agent: cx.caller().user_agent.clone(),
        },
    });
    cx.auth().spawner().spawn(Box::pin(async move {
        if let Some(mailer) = auth.mailer() {
            let _ = mailer.send(&message).await;
        }
    }));
}

/// The column of a sealed value of the feature (OAC-1, OAC-6).
#[derive(Clone, Copy)]
pub(crate) enum SealedColumn {
    /// The access token of an identity.
    AccessToken,
    /// The refresh token of an identity.
    RefreshToken,
    /// The PKCE verifier of a flow.
    Verifier,
}

impl SealedColumn {
    /// Gives the associated data of a sealed value in this column of the row `row`: the
    /// identifier, a slash and the name of the column (CRY-6). Thus a blob does not open in a
    /// different column of the same row.
    pub(crate) fn of(self, row: impl core::fmt::Display) -> Vec<u8> {
        let column = match self {
            Self::AccessToken => "access_token_sealed",
            Self::RefreshToken => "refresh_token_sealed",
            Self::Verifier => "verifier_sealed",
        };
        format!("{row}/{column}").into_bytes()
    }
}

/// The text of a well-formed token that the feature uses when the browser sends no cookie.
/// Thus a missing cookie and a wrong cookie do the same work.
const PLACEHOLDER: &str = "pqc_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

/// Compares the digest of `presented` with `stored` through `ct_eq` (OAC-1, QA-7).
///
/// Gives `false` when `presented` is missing or malformed, after the same work.
pub(crate) fn digest_matches(presented: Option<&str>, stored: &TokenDigest) -> bool {
    let parsed = presented.and_then(|text| SecretToken::parse(TokenKind::OneTime, text).ok());
    let present = parsed.is_some();
    let token = parsed.or_else(|| SecretToken::parse(TokenKind::OneTime, PLACEHOLDER).ok());
    let presented = token.map_or([0; 32], |token| *token::digest(&token).as_bytes());
    ct_eq(&presented, stored.as_bytes()) && present
}

/// Gives the address of `text`, or `None` for a text that is not an address (OAC-8).
///
/// These are the rules of the credentials feature and of the passwordless feature (CRD-1).
/// They refuse an address with more than 254 bytes, white space, a control character, a
/// second `@`, or an empty local part or domain.
pub(crate) fn parse_email(text: &str) -> Option<Email> {
    let text = text.trim();
    let valid = text.len() <= 254
        && !text.chars().any(|c| c.is_whitespace() || c.is_control())
        && text.split_once('@').is_some_and(|(local, domain)| {
            !local.is_empty() && !domain.is_empty() && !domain.contains('@')
        });
    valid.then(|| Email::new(text))
}

/// A secret text in an answer of a provider or in a callback: a token, a code or a state.
/// The text goes into the secret type at once, and its `Debug` form does not show it.
pub(crate) struct SecretText(pub(crate) Secret<String>);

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

impl pqauth_core::describe::Describe for SecretText {
    fn describe() -> pqauth_core::describe::Schema {
        pqauth_core::describe::Schema::String
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn oac_8_the_address_of_a_provider_obeys_the_rules_of_the_other_features() {
        assert_eq!(
            parse_email(" Ada@Example.com "),
            Some(Email::new("Ada@Example.com"))
        );
        let long = format!("{}@example.com", "a".repeat(243));
        for text in [
            "",
            "ada",
            "@example.com",
            "ada@",
            "a@b@c",
            "a b@c",
            "a\u{0}@b",
            &long,
        ] {
            assert_eq!(parse_email(text), None, "{text:?}");
        }
        let limit = format!("{}@example.com", "a".repeat(242));
        assert!(parse_email(&limit).is_some());
    }
}
