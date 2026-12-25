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
    /// The authenticator data is shorter than its fixed part or than a length that it gives.
    TruncatedAuthenticatorData,
    /// The relying-party id hash is not the SHA-256 digest of the relying-party id.
    WrongRpIdHash,
    /// The user-presence flag is not set (PKY-4).
    UserNotPresent,
    /// The flag BS (backed up) is set, but the flag BE (backup eligible) is not set (PKY-4).
    BackedUpWithoutEligibility,
    /// The authenticator data of a registration has no attested credential data (flag AT).
    MissingAttestedCredential,
    /// The authenticator data of an assertion has attested credential data (PKY-4).
    UnexpectedAttestedCredential,
    /// The credential id has 0 bytes or more than 1,023 bytes (PKY-1).
    InvalidCredentialIdLength,
    /// The credential public key is not one CBOR item that the strict decoder accepts (PKY-5).
    MalformedCredentialPublicKey,
    /// The flag ED is set, but no extension data follows.
    MissingExtensionData,
    /// Bytes follow the authenticator data, and the flag ED is not set.
    TrailingAuthenticatorData,
    /// The COSE key is not a CBOR map that the strict decoder accepts, or a parameter is absent
    /// or has the wrong type.
    MalformedCoseKey,
    /// The algorithm of the COSE key is not an ML-DSA algorithm. A later crate adds ES256 and
    /// Ed25519 as a second factor (PKY-8).
    UnsupportedAlgorithm,
    /// The key type of an ML-DSA key is not 7 (AKP). The key type of an ES256 key is not 2
    /// (EC2), or the key type of an Ed25519 key is not 1 (OKP) (PKY-14).
    UnsupportedKeyType,
    /// The curve of an ES256 key is not 1 (P-256), or the curve of an Ed25519 key is not 6
    /// (PKY-14).
    UnsupportedCurve,
    /// The COSE key has a parameter other than the key type, the algorithm and the public key
    /// (PKY-1).
    UnexpectedCoseKeyParameter,
    /// The length of the public key does not agree with the algorithm (PKY-1).
    InvalidPublicKeyLength,
    /// The attestation object is not a CBOR map that the strict decoder accepts, with exactly
    /// `fmt`, `attStmt` and `authData` and their types.
    MalformedAttestationObject,
    /// The signature of the assertion is not correct for the key and the signed message.
    InvalidSignature,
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
            Self::TruncatedAuthenticatorData => "truncated authenticator data",
            Self::WrongRpIdHash => "wrong relying-party id hash",
            Self::UserNotPresent => "user-presence flag is not set",
            Self::BackedUpWithoutEligibility => "backed up but not backup eligible",
            Self::MissingAttestedCredential => "no attested credential data",
            Self::UnexpectedAttestedCredential => "unexpected attested credential data",
            Self::InvalidCredentialIdLength => "invalid credential id length",
            Self::MalformedCredentialPublicKey => "malformed credential public key",
            Self::MissingExtensionData => "flag ED is set but no extension data follows",
            Self::TrailingAuthenticatorData => "bytes after the authenticator data",
            Self::MalformedCoseKey => "malformed COSE key",
            Self::UnsupportedAlgorithm => "unsupported algorithm",
            Self::UnsupportedKeyType => "unsupported key type",
            Self::UnsupportedCurve => "unsupported curve",
            Self::UnexpectedCoseKeyParameter => "unexpected COSE key parameter",
            Self::InvalidPublicKeyLength => "public key length does not agree with the algorithm",
            Self::MalformedAttestationObject => "malformed attestation object",
            Self::InvalidSignature => "invalid assertion signature",
        };
        f.write_str(text)
    }
}

impl std::error::Error for PasskeyError {}
