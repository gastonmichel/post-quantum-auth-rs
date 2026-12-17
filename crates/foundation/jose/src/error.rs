//! The error type of the crate.

use core::fmt;

/// The reason why the crate refused a token, a key or a configuration.
///
/// The variants do not contain the input. Thus an error never shows a token or
/// a key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum JoseError {
    /// The token is longer than 16 KiB (TOK-3).
    TooLarge,
    /// The token is not three base64url parts with a JSON object in the header.
    Malformed,
    /// A JSON text is not valid, is not an object, or has a duplicate member name.
    MalformedJson,
    /// The algorithm is not `ML-DSA-65`, or it is not there (CRY-8).
    UnsupportedAlg,
    /// The header has a member that the verifier does not accept: `crit`, `b64`,
    /// `jku`, `jwk`, `x5u`, `x5c` or `zip`.
    UnsupportedHeader,
    /// The header has no `kid` (TOK-3).
    MissingKid,
    /// The key set has no key with the `kid` of the header (TOK-3).
    UnknownKid,
    /// The algorithm of the header is not the algorithm of the key (TOK-3).
    AlgMismatch,
    /// The signature is not correct.
    InvalidSignature,
    /// The `typ` of the header is not the kind that the caller expects (TOK-3).
    WrongType,
    /// The payload is not a JSON object, or a claim is missing or has an incorrect type.
    InvalidClaims,
    /// The `iss` claim is not the expected issuer.
    WrongIssuer,
    /// The `aud` claim does not contain the expected audience.
    WrongAudience,
    /// The token is expired, also with the clock skew.
    Expired,
    /// The `nbf` claim is in the future, also with the clock skew.
    NotYetValid,
    /// The `iat` claim is in the future, also with the clock skew.
    IssuedInFuture,
    /// A key is not a valid public AKP key for `ML-DSA-65`, or a key set has
    /// two keys with the same `kid`.
    InvalidKey,
    /// The configuration of the verifier is not complete, or the clock skew is
    /// more than 60 seconds. Also, a value of the metadata of a resource is not
    /// correct (OAP-15).
    InvalidConfig,
}

impl fmt::Display for JoseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = match self {
            Self::TooLarge => "token is too large",
            Self::Malformed => "malformed compact JWS",
            Self::MalformedJson => "malformed JSON object",
            Self::UnsupportedAlg => "unsupported algorithm",
            Self::UnsupportedHeader => "unsupported header parameter",
            Self::MissingKid => "missing kid",
            Self::UnknownKid => "unknown kid",
            Self::AlgMismatch => "algorithm of the header is not the algorithm of the key",
            Self::InvalidSignature => "invalid signature",
            Self::WrongType => "unexpected token type",
            Self::InvalidClaims => "invalid claims",
            Self::WrongIssuer => "unexpected issuer",
            Self::WrongAudience => "unexpected audience",
            Self::Expired => "token is expired",
            Self::NotYetValid => "token is not yet valid",
            Self::IssuedInFuture => "token is issued in the future",
            Self::InvalidKey => "invalid key",
            Self::InvalidConfig => "invalid verifier configuration",
        };
        f.write_str(text)
    }
}

impl std::error::Error for JoseError {}
