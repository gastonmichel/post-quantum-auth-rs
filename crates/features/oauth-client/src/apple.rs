//! The client secret of Apple (OAC-15).
//!
//! The client secret of Apple is an ES256 JWT that the application makes. pqauth does not sign
//! it and does not verify its signature (OAC-7). The builder and the command
//! `auth oauth apple-secret` of `pqauth-cli` read it with [`AppleClientSecret::parse`].

use core::fmt;

use pqauth_codec::base64url;
use pqauth_jose::parse_object;
use serde_json::{Map, Value};

use crate::provider::APPLE_ISSUER;

/// The longest client secret in bytes. A client secret of Apple has less than 400 bytes.
const MAX_SECRET_LEN: usize = 4096;

/// The values of a client secret of Apple that pqauth reads (OAC-15).
///
/// The value keeps no part of the JWT that is secret. The subject is the Services ID.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppleClientSecret {
    subject: String,
    expires_at: u64,
}

/// The text is not a client secret of Apple (OAC-15). The error does not contain the text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalidClientSecret;

impl fmt::Display for InvalidClientSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the text is not a client secret of Apple")
    }
}

impl std::error::Error for InvalidClientSecret {}

impl AppleClientSecret {
    /// Reads the client secret `text` (OAC-15). The signature is not verified, and an expired
    /// JWT is accepted.
    ///
    /// # Errors
    ///
    /// [`InvalidClientSecret`] if `text` is not a JWT of three base64url parts, if the `alg` of
    /// the header is not `ES256`, if `aud` is not the issuer of Apple as a text, if `sub` is not
    /// a text that is not empty, or if `exp` is not an integer.
    pub fn parse(text: &str) -> Result<Self, InvalidClientSecret> {
        if text.len() > MAX_SECRET_LEN {
            return Err(InvalidClientSecret);
        }
        let mut parts = text.split('.');
        let (Some(header), Some(claims), Some(signature), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(InvalidClientSecret);
        };
        let object = |part: &str| {
            let bytes = base64url::decode(part).map_err(|_| InvalidClientSecret)?;
            parse_object(&bytes).map_err(|_| InvalidClientSecret)
        };
        let (header, claims) = (object(header)?, object(claims)?);
        let signature = base64url::decode(signature).map_err(|_| InvalidClientSecret)?;
        let subject = string(&claims, "sub").filter(|subject| !subject.is_empty());
        let expires_at = claims.get("exp").and_then(Value::as_u64);
        match (subject, expires_at) {
            (Some(subject), Some(expires_at))
                if string(&header, "alg") == Some("ES256")
                    && string(&claims, "aud") == Some(APPLE_ISSUER)
                    && !signature.is_empty() =>
            {
                Ok(Self {
                    subject: subject.to_owned(),
                    expires_at,
                })
            }
            _ => Err(InvalidClientSecret),
        }
    }

    /// Gives `sub`: the client identifier, that is, the Services ID.
    #[must_use]
    pub fn subject(&self) -> &str {
        &self.subject
    }

    /// Gives `exp`: the end time, in seconds after 1970-01-01T00:00:00Z.
    #[must_use]
    pub fn expires_at(&self) -> u64 {
        self.expires_at
    }
}

/// Gives the text member `name` of `object`.
fn string<'a>(object: &'a Map<String, Value>, name: &str) -> Option<&'a str> {
    object.get(name).and_then(Value::as_str)
}
