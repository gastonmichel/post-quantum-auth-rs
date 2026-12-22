//! The error type of the passkey parsers and checks.

use core::fmt;

/// The reason why pqauth refused an item of a WebAuthn ceremony.
///
/// The variants do not contain the input. A later step maps all of them to one public error
/// code. Thus a client cannot learn which check failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum PasskeyError {
    /// The client data is not a JSON object, or a known member is absent or has the wrong type.
    MalformedClientData,
    /// The client data has a known member two times.
    DuplicateClientDataMember,
    /// The member `type` of the client data is not the type of the ceremony.
    WrongClientDataType,
    /// The member `challenge` is not base64url without padding.
    MalformedChallenge,
    /// The challenge is not the challenge of the ceremony.
    WrongChallenge,
    /// The origin is not one of the permitted origins (PKY-4).
    OriginNotPermitted,
    /// The member `crossOrigin` is `true` (PKY-4).
    CrossOrigin,
    /// The client data has the member `topOrigin` (PKY-4).
    TopOrigin,
}

impl fmt::Display for PasskeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = match self {
            Self::MalformedClientData => "malformed client data",
            Self::DuplicateClientDataMember => "duplicate member in the client data",
            Self::WrongClientDataType => "wrong client data type",
            Self::MalformedChallenge => "malformed challenge",
            Self::WrongChallenge => "wrong challenge",
            Self::OriginNotPermitted => "origin is not permitted",
            Self::CrossOrigin => "cross-origin ceremony",
            Self::TopOrigin => "client data has a top origin",
        };
        f.write_str(text)
    }
}

impl std::error::Error for PasskeyError {}
