//! The sealed envelope for data at rest (CRY-6).
//!
//! The envelope is binary:
//!
//! | Bytes | Field |
//! |---|---|
//! | 0 | The format version: 1 |
//! | 1 | The suite tag (CRY-2) |
//! | 2..6 | The root key version, big-endian |
//! | 6..30 | The 24-byte nonce |
//! | 30.. | The ciphertext and the 16-byte tag |
//!
//! The cipher is XChaCha20-Poly1305 under the key of the purpose. The key
//! comes from the root key of the version in bytes 2..6 (CRY-3). The nonce
//! comes from the entropy port.
//!
//! The associated data binds the purpose, the row and the key version. It
//! is these bytes, in this sequence:
//!
//! 1. Bytes 0..6 of the envelope: the format version, the suite tag and
//!    the key version.
//! 2. One byte: the length of the purpose label.
//! 3. The purpose label in ASCII, for example `pqauth/v1/seal/totp-seed`.
//! 4. The identifier of the row that owns the blob, as the caller gives it.
//!
//! Thus a blob does not open under a different purpose, a different row or a
//! different key version.

use pqauth_rt::{Entropy, EntropyError};
use pqauth_types::Secret;

use crate::keyring::Keyring;
use crate::{Invalid, Suite, aead};

/// The format version of the envelope (CRY-6).
pub const FORMAT_VERSION: u8 = 1;

/// The length of the header: format version, suite tag and key version.
const HEADER_LEN: usize = 6;

/// The length of the nonce.
const NONCE_LEN: usize = 24;

/// The length of the tag of XChaCha20-Poly1305.
const TAG_LEN: usize = 16;

/// The purpose of a sealed value. Each purpose has its HKDF label (CRY-3).
///
/// This enum is closed. To add a use, add a variant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SealPurpose {
    /// The at-rest sealing of provider tokens.
    OAuthTokens,
    /// TOTP seeds.
    TotpSeed,
    /// ML-DSA seeds (CRY-4).
    SigningKey,
    /// The optional sealed session cookie.
    SessionCache,
}

impl SealPurpose {
    /// All purposes, in the sequence of CRY-3.
    pub const ALL: [Self; 4] = [
        Self::OAuthTokens,
        Self::TotpSeed,
        Self::SigningKey,
        Self::SessionCache,
    ];

    /// Gives the HKDF label of the purpose.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::OAuthTokens => "pqauth/v1/seal/oauth-tokens",
            Self::TotpSeed => "pqauth/v1/seal/totp-seed",
            Self::SigningKey => "pqauth/v1/seal/signing-key",
            Self::SessionCache => "pqauth/v1/seal/session-cache",
        }
    }
}

/// A sealed blob: the bytes of the envelope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sealed(Vec<u8>);

impl Sealed {
    /// Keeps the bytes of an envelope that the database gave. `open`
    /// examines them.
    #[must_use]
    pub fn from_bytes(bytes: &[u8]) -> Self {
        Self(bytes.to_vec())
    }

    /// Gives the bytes of the envelope.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Gives the root key version in bytes 2..6. Returns `None` if the blob
    /// is shorter than the header.
    #[must_use]
    pub fn key_version(&self) -> Option<u32> {
        let bytes = self.0.get(2..HEADER_LEN)?;
        Some(u32::from_be_bytes(bytes.try_into().ok()?))
    }
}

/// Seals `plaintext` under the current root key.
///
/// `row` is the identifier of the row that owns the blob. Give the same
/// bytes to `open`.
///
/// # Errors
///
/// Returns `EntropyError` if the entropy source fails. Then no blob is made.
pub fn seal(
    ring: &Keyring,
    purpose: SealPurpose,
    row: &[u8],
    plaintext: &[u8],
    entropy: &dyn Entropy,
) -> Result<Sealed, EntropyError> {
    let version = ring.current_version();
    let header = header(version);
    // The key ring has the current version. Thus this error does not occur.
    let key = ring
        .derive(version, purpose.label())
        .map_err(|_| EntropyError)?;
    let mut nonce = [0; NONCE_LEN];
    entropy.fill(&mut nonce)?;
    // The cipher fails only for a plaintext of more than 256 GiB. pqauth
    // then seals nothing, as for a failed entropy source.
    let ciphertext = aead::seal(
        key.expose_secret(),
        &nonce,
        &associated_data(&header, purpose, row),
        plaintext,
    )
    .map_err(|Invalid| EntropyError)?;
    let mut bytes = Vec::with_capacity(HEADER_LEN + NONCE_LEN + ciphertext.len());
    bytes.extend_from_slice(&header);
    bytes.extend_from_slice(&nonce);
    bytes.extend_from_slice(&ciphertext);
    Ok(Sealed(bytes))
}

/// Opens a blob that `seal` made.
///
/// # Errors
///
/// Returns `Invalid` if the format version or the suite tag is unknown, if
/// the key ring has no root key of the version of the blob, or if the blob
/// does not open under the purpose, the row and the key version.
pub fn open(
    ring: &Keyring,
    purpose: SealPurpose,
    row: &[u8],
    sealed: &Sealed,
) -> Result<Secret<Vec<u8>>, Invalid> {
    let bytes = sealed.as_bytes();
    if bytes.len() < HEADER_LEN + NONCE_LEN + TAG_LEN {
        return Err(Invalid);
    }
    let (header, rest) = bytes.split_at(HEADER_LEN);
    let (nonce, ciphertext) = rest.split_at(NONCE_LEN);
    let version = sealed.key_version().ok_or(Invalid)?;
    // An unknown format version or suite tag fails here.
    if header != self::header(version) {
        return Err(Invalid);
    }
    let key = ring.derive(version, purpose.label()).map_err(|_| Invalid)?;
    let nonce: &[u8; NONCE_LEN] = nonce.try_into().map_err(|_| Invalid)?;
    aead::open(
        key.expose_secret(),
        nonce,
        &associated_data(header, purpose, row),
        ciphertext,
    )
}

/// Makes the header of a blob that this suite seals under `version`.
fn header(version: u32) -> [u8; HEADER_LEN] {
    let [a, b, c, d] = version.to_be_bytes();
    [FORMAT_VERSION, Suite::Level3.tag(), a, b, c, d]
}

/// Makes the associated data: the header, the length of the label, the
/// label and the row.
fn associated_data(header: &[u8], purpose: SealPurpose, row: &[u8]) -> Vec<u8> {
    let label = purpose.label().as_bytes();
    let mut aad = Vec::with_capacity(header.len() + 1 + label.len() + row.len());
    aad.extend_from_slice(header);
    // Each label has fewer than 256 bytes. The test of the labels shows it.
    aad.push(u8::try_from(label.len()).unwrap_or(u8::MAX));
    aad.extend_from_slice(label);
    aad.extend_from_slice(row);
    aad
}

#[cfg(test)]
mod tests {
    use pqauth_rt::{Entropy, EntropyError};
    use pqauth_types::Secret;

    use super::{SealPurpose, Sealed, open, seal};
    use crate::{Invalid, Keyring};

    /// An entropy port that gives the bytes 0x00, 0x01, 0x02 and so on.
    struct Counting;

    impl Entropy for Counting {
        fn fill(&self, dest: &mut [u8]) -> Result<(), EntropyError> {
            for (byte, value) in dest.iter_mut().zip(0_u8..) {
                *byte = value;
            }
            Ok(())
        }
    }

    struct Failed;

    impl Entropy for Failed {
        fn fill(&self, _dest: &mut [u8]) -> Result<(), EntropyError> {
            Err(EntropyError)
        }
    }

    fn ring(versions: &[u32]) -> Keyring {
        Keyring::new(
            versions
                .iter()
                .map(|v| (*v, Secret::new(vec![v.to_be_bytes()[3]; 32]))),
        )
        .unwrap()
    }

    const ROW: &[u8] = b"row-42";
    const TEXT: &[u8] = b"a refresh token of the provider";

    #[test]
    fn cry_3_each_seal_purpose_has_its_label() {
        let labels: Vec<_> = SealPurpose::ALL.iter().map(|p| p.label()).collect();
        assert_eq!(
            labels,
            [
                "pqauth/v1/seal/oauth-tokens",
                "pqauth/v1/seal/totp-seed",
                "pqauth/v1/seal/signing-key",
                "pqauth/v1/seal/session-cache",
            ]
        );
    }

    #[test]
    fn cry_6_the_envelope_has_the_fields_of_the_format() {
        let ring = ring(&[3, 0x0102]);
        let sealed = seal(&ring, SealPurpose::TotpSeed, ROW, TEXT, &Counting).unwrap();
        let bytes = sealed.as_bytes();
        assert_eq!(bytes[0], 1, "format version");
        assert_eq!(bytes[1], 1, "suite tag of Level3");
        assert_eq!(bytes[2..6], [0, 0, 1, 2], "key version, big-endian");
        assert_eq!(bytes[6..30], (0..24).collect::<Vec<u8>>(), "nonce");
        assert_eq!(bytes.len(), 30 + TEXT.len() + 16);
        assert_eq!(sealed.key_version(), Some(0x0102));
    }

    #[test]
    fn cry_6_a_sealed_blob_opens_under_the_same_purpose_and_row() {
        let ring = ring(&[1]);
        for purpose in SealPurpose::ALL {
            let sealed = seal(&ring, purpose, ROW, TEXT, &Counting).unwrap();
            let opened = open(&ring, purpose, ROW, &sealed).unwrap();
            assert_eq!(opened.expose_secret(), TEXT);
        }
    }

    #[test]
    fn cry_6_seal_returns_the_error_of_the_entropy_port() {
        assert_eq!(
            seal(&ring(&[1]), SealPurpose::TotpSeed, ROW, TEXT, &Failed),
            Err(EntropyError)
        );
    }

    #[test]
    fn cry_6_a_sealed_blob_does_not_open_under_a_different_purpose() {
        let ring = ring(&[1]);
        for a in SealPurpose::ALL {
            let sealed = seal(&ring, a, ROW, TEXT, &Counting).unwrap();
            for b in SealPurpose::ALL.into_iter().filter(|b| *b != a) {
                assert_eq!(open(&ring, b, ROW, &sealed).unwrap_err(), Invalid);
            }
        }
    }

    #[test]
    fn cry_6_a_sealed_blob_does_not_open_under_a_different_row() {
        let ring = ring(&[1]);
        let sealed = seal(&ring, SealPurpose::TotpSeed, ROW, TEXT, &Counting).unwrap();
        for row in [&b""[..], b"row-4", b"row-420", b"row-43", b"ROW-42"] {
            assert_eq!(
                open(&ring, SealPurpose::TotpSeed, row, &sealed).unwrap_err(),
                Invalid
            );
        }
    }

    /// A person who changes the key version of a blob cannot make the server
    /// use a different key: the associated data also binds the version.
    #[test]
    fn cry_6_a_sealed_blob_does_not_open_under_a_different_key_version() {
        let old = ring(&[1]);
        let sealed = seal(&old, SealPurpose::TotpSeed, ROW, TEXT, &Counting).unwrap();
        // The same root key under the versions 1 and 2.
        let same_key_twice =
            Keyring::new([(1, Secret::new(vec![1; 32])), (2, Secret::new(vec![1; 32]))]).unwrap();
        assert!(open(&same_key_twice, SealPurpose::TotpSeed, ROW, &sealed).is_ok());
        let mut changed = sealed.as_bytes().to_vec();
        changed[5] = 2;
        assert_eq!(
            open(
                &same_key_twice,
                SealPurpose::TotpSeed,
                ROW,
                &Sealed::from_bytes(&changed)
            )
            .unwrap_err(),
            Invalid
        );
    }

    #[test]
    fn cry_6_a_blob_of_a_version_that_is_not_in_the_key_ring_does_not_open() {
        let sealed = seal(&ring(&[1]), SealPurpose::TotpSeed, ROW, TEXT, &Counting).unwrap();
        assert_eq!(
            open(&ring(&[2]), SealPurpose::TotpSeed, ROW, &sealed).unwrap_err(),
            Invalid
        );
    }

    #[test]
    fn cry_3_seal_uses_the_current_version_and_an_older_version_still_opens() {
        let before = ring(&[1]);
        let old_blob = seal(&before, SealPurpose::TotpSeed, ROW, TEXT, &Counting).unwrap();
        let after = ring(&[1, 2]);
        let new_blob = seal(&after, SealPurpose::TotpSeed, ROW, TEXT, &Counting).unwrap();
        assert_eq!(old_blob.key_version(), Some(1));
        assert_eq!(new_blob.key_version(), Some(2));
        assert_eq!(
            open(&after, SealPurpose::TotpSeed, ROW, &old_blob)
                .unwrap()
                .expose_secret(),
            TEXT
        );
        assert_ne!(old_blob.as_bytes()[30..], new_blob.as_bytes()[30..]);
    }

    #[test]
    fn cry_6_a_changed_byte_in_each_field_of_the_envelope_fails() {
        let ring = ring(&[1]);
        let sealed = seal(&ring, SealPurpose::TotpSeed, ROW, TEXT, &Counting).unwrap();
        for index in 0..sealed.as_bytes().len() {
            for flip in [0x01, 0x80, 0xff] {
                let mut changed = sealed.as_bytes().to_vec();
                changed[index] ^= flip;
                assert_eq!(
                    open(
                        &ring,
                        SealPurpose::TotpSeed,
                        ROW,
                        &Sealed::from_bytes(&changed)
                    )
                    .unwrap_err(),
                    Invalid,
                    "byte {index}, flip {flip:#04x}"
                );
            }
        }
    }

    #[test]
    fn cry_6_an_unknown_format_byte_or_suite_byte_fails() {
        let ring = ring(&[1]);
        let sealed = seal(&ring, SealPurpose::TotpSeed, ROW, TEXT, &Counting).unwrap();
        for (index, known) in [(0, 1), (1, 1)] {
            for value in (0..=u8::MAX).filter(|value| *value != known) {
                let mut changed = sealed.as_bytes().to_vec();
                changed[index] = value;
                assert_eq!(
                    open(
                        &ring,
                        SealPurpose::TotpSeed,
                        ROW,
                        &Sealed::from_bytes(&changed)
                    )
                    .unwrap_err(),
                    Invalid,
                    "byte {index}, value {value}"
                );
            }
        }
    }

    #[test]
    fn cry_6_a_short_blob_fails() {
        let ring = ring(&[1]);
        let sealed = seal(&ring, SealPurpose::TotpSeed, ROW, TEXT, &Counting).unwrap();
        for len in 0..sealed.as_bytes().len() {
            let short = Sealed::from_bytes(&sealed.as_bytes()[..len]);
            assert_eq!(
                open(&ring, SealPurpose::TotpSeed, ROW, &short).unwrap_err(),
                Invalid,
                "length {len}"
            );
        }
        let mut longer = sealed.as_bytes().to_vec();
        longer.push(0);
        assert_eq!(
            open(
                &ring,
                SealPurpose::TotpSeed,
                ROW,
                &Sealed::from_bytes(&longer)
            )
            .unwrap_err(),
            Invalid
        );
    }

    #[test]
    fn cry_6_an_empty_plaintext_seals_and_opens() {
        let ring = ring(&[1]);
        let sealed = seal(&ring, SealPurpose::SessionCache, ROW, b"", &Counting).unwrap();
        assert_eq!(sealed.as_bytes().len(), 30 + 16);
        let opened = open(&ring, SealPurpose::SessionCache, ROW, &sealed).unwrap();
        assert_eq!(opened.expose_secret(), b"");
    }
}
