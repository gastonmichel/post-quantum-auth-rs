//! The claims of a token (TOK-1) and the callback of the application.

use core::fmt;
use core::time::Duration;

use pqauth_core::ports::{BoxFuture, MaybeSend, MaybeSync};
use pqauth_core::session::{AuthMethod, Session};
use pqauth_core::user::User;
use pqauth_types::Timestamp;
use serde_json::{Map, Value};

/// The claims that only pqauth writes (TOK-1): the claims of RFC 7519 and the claims of the
/// session.
///
/// A callback and the `claims` of [`Tokens::mint`](crate::Tokens::mint) cannot have them.
pub const REGISTERED_CLAIMS: [&str; 10] = [
    "iss", "sub", "aud", "exp", "nbf", "iat", "jti", "sid", "amr", "acr",
];

/// The callback that adds claims of the application to a token (TOK-1).
///
/// By default, a token has no profile data. Each claim makes the token longer (TOK-5), and
/// each person who has the token can read the claim.
pub trait ClaimsProvider: MaybeSend + MaybeSync {
    /// Gives the claims for the token of `request`.
    ///
    /// If the result has a claim of [`REGISTERED_CLAIMS`], the server issues no token and
    /// gives `internal`. If the callback fails, or does not answer in the time limit of the
    /// hooks, the server issues no token and gives `hook_unavailable`.
    fn claims<'a>(
        &'a self,
        request: &'a ClaimsRequest<'a>,
    ) -> BoxFuture<'a, Result<Map<String, Value>, ClaimsError>>;
}

/// The token that a [`ClaimsProvider`] gives claims for.
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub struct ClaimsRequest<'a> {
    /// The user of the session.
    pub user: &'a User,
    /// The session.
    pub session: &'a Session,
    /// The audience of the token.
    pub audience: &'a str,
}

/// A [`ClaimsProvider`] cannot give the claims. Then the server issues no token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClaimsError;

impl fmt::Display for ClaimsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the claims callback did not give the claims")
    }
}

impl std::error::Error for ClaimsError {}

/// Gives the first claim of `claims` that is in `reserved`.
pub(crate) fn reserved(claims: &Map<String, Value>, reserved: &[&'static str]) -> bool {
    reserved.iter().any(|name| claims.contains_key(*name))
}

/// Adds the claims of the server: the issuer, the two times and the identifier.
pub(crate) fn complete(
    mut claims: Map<String, Value>,
    issuer: &str,
    at: Timestamp,
    lifetime: Duration,
    jti: Option<&str>,
) -> Option<Map<String, Value>> {
    let iat = u64::try_from(at.unix_micros()).ok()? / 1_000_000;
    let exp = iat.checked_add(lifetime.as_secs())?;
    claims.insert("iss".into(), issuer.into());
    claims.insert("iat".into(), iat.into());
    claims.insert("exp".into(), exp.into());
    if let Some(jti) = jti {
        claims.insert("jti".into(), jti.into());
    }
    Some(claims)
}

/// Gives the `amr` claim: one value for each method, with no duplicate (TOK-1, SES-4).
///
/// The values `pwd` (a password) and `otp` (a TOTP code) are from RFC 8176. For each other
/// method, the value is the name of the method in pqauth. Thus an email code gives
/// `email_code`, and a resource server can refuse this weaker factor.
pub fn amr(methods: impl IntoIterator<Item = AuthMethod>) -> Vec<Value> {
    let mut values = Vec::new();
    for method in methods {
        let value = match method {
            AuthMethod::Password => "pwd".into(),
            AuthMethod::Totp => "otp".into(),
            other => serde_json::to_value(other).unwrap_or_default(),
        };
        if !values.contains(&value) {
            values.push(value);
        }
    }
    values
}

/// Gives the `acr` claim: the assurance of the session as a text (TOK-1, SES-4).
#[must_use]
pub fn acr(assurance: u8) -> Value {
    assurance.to_string().into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tok_1_amr_has_the_rfc_8176_values_and_no_duplicate() {
        use AuthMethod::{EmailCode, EmailLink, Handoff, Password, Provider, RecoveryCode, Totp};
        assert_eq!(amr([Password, Totp]), ["pwd", "otp"]);
        assert_eq!(amr([EmailCode, Totp, EmailCode]), ["email_code", "otp"]);
        assert_eq!(
            amr([EmailLink, RecoveryCode, Provider, Handoff]),
            ["email_link", "recovery_code", "provider", "handoff"]
        );
        assert_eq!(amr([]), [""; 0]);
    }
}
