//! Keyed digests for low-entropy values (CRY-3, CRY-7).
//!
//! A tag is HMAC-SHA-256 under the key of the purpose. The key comes from a
//! root key of the key ring (CRY-3). The server cannot calculate a tag again
//! without the original secret. Thus each tag keeps the version of its root
//! key, and the database stores the version with the tag.
//!
//! The caller makes the message. For a one-time code, the message is the
//! 16 bytes of the challenge identifier, and then the digits of the code
//! (CRY-7).

use crate::backend::{Active, Backend};
use crate::keyring::{Keyring, KeyringError};
use crate::{Invalid, ct_eq};

/// The purpose of a tag. Each purpose has its HKDF label (CRY-3).
///
/// This enum is closed. To add a use, add a variant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MacPurpose {
    /// One-time codes (CRY-7).
    Otp,
    /// Recovery codes (TFA-4).
    RecoveryCode,
    /// OIDC pairwise identifiers. This purpose stays on a fixed version.
    PairwiseSubject,
    /// The next refresh token (OAP-2).
    RefreshSuccessor,
}

impl MacPurpose {
    /// All purposes, in the sequence of CRY-3.
    pub const ALL: [Self; 4] = [
        Self::Otp,
        Self::RecoveryCode,
        Self::PairwiseSubject,
        Self::RefreshSuccessor,
    ];

    /// Gives the HKDF label of the purpose.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Otp => "pqauth/v1/mac/otp",
            Self::RecoveryCode => "pqauth/v1/mac/recovery-code",
            Self::PairwiseSubject => "pqauth/v1/mac/pairwise-subject",
            Self::RefreshSuccessor => "pqauth/v1/mac/refresh-successor",
        }
    }
}

/// A tag and the version of the root key that made it.
///
/// The `Debug` form shows only the version. A tag of `RefreshSuccessor` is
/// the secret of the next refresh token (OAP-2).
#[derive(Clone, Copy)]
pub struct Tag {
    version: u32,
    bytes: [u8; 32],
}

impl core::fmt::Debug for Tag {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Tag")
            .field("version", &self.version)
            .field("bytes", &"[REDACTED]")
            .finish()
    }
}

impl Tag {
    /// Keeps a tag and its version that the database gave.
    #[must_use]
    pub const fn new(version: u32, bytes: [u8; 32]) -> Self {
        Self { version, bytes }
    }

    /// Gives the version of the root key of the tag.
    #[must_use]
    pub const fn version(&self) -> u32 {
        self.version
    }

    /// Gives the 32 bytes of the tag.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.bytes
    }
}

/// Calculates the tag of `msg` under the current root key.
///
/// # Errors
///
/// This function does not fail with a key ring that `Keyring::new` made.
/// The error type is the same as the error type of `tag_at`.
pub fn tag(ring: &Keyring, purpose: MacPurpose, msg: &[u8]) -> Result<Tag, KeyringError> {
    tag_at(ring, purpose, ring.current_version(), msg)
}

/// Calculates the tag of `msg` under the root key of `version`.
///
/// Use this function for a value that stays on a fixed version, or that
/// the server must calculate again under its recorded version (CRY-3).
///
/// # Errors
///
/// Returns `MissingVersion` if the key ring has no root key of `version`.
pub fn tag_at(
    ring: &Keyring,
    purpose: MacPurpose,
    version: u32,
    msg: &[u8],
) -> Result<Tag, KeyringError> {
    let key = ring.derive(version, purpose.label())?;
    // HMAC accepts a key of each length. Thus this error does not occur.
    let bytes = Active::hmac_sha256(key.expose_secret(), msg)
        .map_err(|Invalid| KeyringError::MissingVersion { version })?;
    Ok(Tag { version, bytes })
}

/// Verifies a tag under the root key of its version.
///
/// # Errors
///
/// Returns `Invalid` if the key ring has no root key of the version of the
/// tag, or if the tag is not correct for the purpose and the message.
pub fn verify(ring: &Keyring, purpose: MacPurpose, msg: &[u8], tag: &Tag) -> Result<(), Invalid> {
    let expected = tag_at(ring, purpose, tag.version, msg).map_err(|_| Invalid)?;
    if ct_eq(&expected.bytes, &tag.bytes) {
        Ok(())
    } else {
        Err(Invalid)
    }
}

/// Calculates HMAC-SHA-256 of `msg` under `key`.
///
/// Use this function only for a protocol of a third party that names
/// HMAC-SHA-256, for example AWS Signature Version 4 (ADP-18, CRY-13). For a
/// low-entropy secret of pqauth, use [`tag`] (CRY-7).
///
/// # Errors
///
/// Returns `Invalid` if the backend refuses the key. HMAC accepts a key of
/// each length, thus this error does not occur with the backend of `RustCrypto`.
pub fn hmac_sha256(key: &[u8], msg: &[u8]) -> Result<[u8; 32], Invalid> {
    Active::hmac_sha256(key, msg)
}

#[cfg(test)]
mod tests {
    use pqauth_types::Secret;

    use super::{MacPurpose, Tag, hmac_sha256, tag, tag_at, verify};
    use crate::test_vectors::hex;
    use crate::{Invalid, Keyring, KeyringError};

    fn ring(versions: &[u32]) -> Keyring {
        Keyring::new(
            versions
                .iter()
                .map(|v| (*v, Secret::new(vec![v.to_be_bytes()[3]; 32]))),
        )
        .unwrap()
    }

    /// The 16 bytes of a challenge identifier and a six-digit code.
    fn otp_message() -> Vec<u8> {
        let mut msg: Vec<u8> = (0..16).collect();
        msg.extend_from_slice(b"123456");
        msg
    }

    #[test]
    fn cry_3_each_mac_purpose_has_its_label() {
        let labels: Vec<_> = MacPurpose::ALL.iter().map(|p| p.label()).collect();
        assert_eq!(
            labels,
            [
                "pqauth/v1/mac/otp",
                "pqauth/v1/mac/recovery-code",
                "pqauth/v1/mac/pairwise-subject",
                "pqauth/v1/mac/refresh-successor",
            ]
        );
    }

    /// The expected value comes from Python 3 with `hmac` and `hashlib`:
    /// HMAC-SHA-256 under HKDF-SHA-256 of the root key and the label.
    #[test]
    fn cry_7_an_otp_tag_is_hmac_sha_256_under_the_derived_key() {
        let ring = Keyring::new([(7, Secret::new((0x80..0xa0).collect()))]).unwrap();
        let tag = tag(&ring, MacPurpose::Otp, &otp_message()).unwrap();
        assert_eq!(tag.version(), 7);
        assert_eq!(
            tag.as_bytes().to_vec(),
            hex("d75766d84ddc12e5a61e43c02b57a01fda962e53ab0531a0f1be51450bf98119")
        );
    }

    #[test]
    fn cry_7_a_tag_verifies_under_the_same_purpose_and_message() {
        let ring = ring(&[1]);
        for purpose in MacPurpose::ALL {
            let tag = tag(&ring, purpose, &otp_message()).unwrap();
            assert_eq!(verify(&ring, purpose, &otp_message(), &tag), Ok(()));
        }
    }

    #[test]
    fn cry_7_a_tag_does_not_verify_for_a_different_code() {
        let ring = ring(&[1]);
        let tag = tag(&ring, MacPurpose::Otp, &otp_message()).unwrap();
        let mut other = otp_message();
        other[21] = b'7';
        assert_eq!(verify(&ring, MacPurpose::Otp, &other, &tag), Err(Invalid));
    }

    #[test]
    fn cry_7_a_tag_does_not_verify_under_a_different_purpose() {
        let ring = ring(&[1]);
        for a in MacPurpose::ALL {
            let tag = tag(&ring, a, &otp_message()).unwrap();
            for b in MacPurpose::ALL.into_iter().filter(|b| *b != a) {
                assert_eq!(verify(&ring, b, &otp_message(), &tag), Err(Invalid));
            }
        }
    }

    #[test]
    fn cry_7_a_changed_tag_byte_or_version_fails() {
        let ring = ring(&[1, 2]);
        let good = tag(&ring, MacPurpose::Otp, &otp_message()).unwrap();
        for index in 0..32 {
            let mut bytes = *good.as_bytes();
            bytes[index] ^= 1;
            let changed = Tag::new(good.version(), bytes);
            assert_eq!(
                verify(&ring, MacPurpose::Otp, &otp_message(), &changed),
                Err(Invalid),
                "byte {index}"
            );
        }
        let other_version = Tag::new(1, *good.as_bytes());
        assert_eq!(
            verify(&ring, MacPurpose::Otp, &otp_message(), &other_version),
            Err(Invalid)
        );
    }

    #[test]
    fn cry_3_a_tag_keeps_its_version_and_verifies_after_a_rotation() {
        let before = ring(&[1]);
        let old = tag(&before, MacPurpose::RecoveryCode, b"code").unwrap();
        let after = ring(&[1, 2]);
        assert_eq!(old.version(), 1);
        assert_eq!(
            tag(&after, MacPurpose::RecoveryCode, b"code")
                .unwrap()
                .version(),
            2
        );
        assert_eq!(
            verify(&after, MacPurpose::RecoveryCode, b"code", &old),
            Ok(())
        );
        assert_eq!(
            verify(&ring(&[2]), MacPurpose::RecoveryCode, b"code", &old),
            Err(Invalid)
        );
    }

    /// A tag of `RefreshSuccessor` is the secret of the next refresh token
    /// (OAP-2). Thus the `Debug` form shows only the version (POL-8).
    #[test]
    fn cry_7_the_debug_form_of_a_tag_shows_no_tag_bytes() {
        let text = format!("{:?}", Tag::new(3, [0xab; 32]));
        assert!(
            !text.contains("171") && !text.to_lowercase().contains("ab"),
            "{text}"
        );
        assert!(text.contains('3') && text.contains("REDACTED"), "{text}");
    }

    #[test]
    fn cry_3_tag_at_uses_the_version_that_the_caller_gives() {
        let ring = ring(&[4, 9]);
        let fixed = tag_at(&ring, MacPurpose::PairwiseSubject, 4, b"subject").unwrap();
        assert_eq!(fixed.version(), 4);
        assert_eq!(
            verify(&ring, MacPurpose::PairwiseSubject, b"subject", &fixed),
            Ok(())
        );
        assert_eq!(
            tag_at(&ring, MacPurpose::PairwiseSubject, 5, b"subject").unwrap_err(),
            KeyringError::MissingVersion { version: 5 }
        );
    }

    /// RFC 4231, test case 2. Signature Version 4 uses this primitive with keys and messages
    /// that AWS gives (ADP-18, CRY-13).
    #[test]
    fn adp_18_hmac_sha_256_of_a_third_party_protocol_is_rfc_4231() {
        assert_eq!(
            hmac_sha256(b"Jefe", b"what do ya want for nothing?")
                .unwrap()
                .to_vec(),
            hex("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843")
        );
    }
}
