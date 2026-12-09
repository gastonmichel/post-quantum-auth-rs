//! The versioned root key ring and the HKDF labels (CRY-3).
//!
//! The application gives one or more root keys. Each root key has a
//! minimum of 32 bytes and a numeric version. The highest version is the
//! current key. Older versions only decrypt and verify.
//!
//! Each use of key material derives its own key from a root key with
//! HKDF-SHA-256 (RFC 5869):
//!
//! - The input key material is the root key.
//! - The salt is empty. RFC 5869 then uses 32 zero bytes.
//! - The info is the label of the use, for example
//!   `pqauth/v1/seal/oauth-tokens`, in ASCII.
//! - The output is 32 bytes.

use std::collections::BTreeMap;

use pqauth_types::Secret;
use zeroize::Zeroizing;

use crate::backend::{Active, Backend};

/// The minimum length of a root key, in bytes (CRY-3).
pub const MIN_ROOT_KEY_LEN: usize = 32;

/// The length of each derived key, in bytes.
const DERIVED_KEY_LEN: usize = 32;

/// The label of the optional password pepper (CRY-3, CRY-9).
pub(crate) const PEPPER_LABEL: &str = "pqauth/v1/pepper/password";

/// The reason why the key ring refused a root key or a version.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyringError {
    /// The application gave no root key. The builder does not start
    /// without a key (CRY-3).
    NoKey,
    /// The root key of this version has fewer than 32 bytes.
    KeyTooShort {
        /// The version of the root key.
        version: u32,
    },
    /// Two root keys have the same version.
    DuplicateVersion {
        /// The version that occurs two times.
        version: u32,
    },
    /// The key ring has no root key of this version (CRY-3).
    MissingVersion {
        /// The version that is not in the key ring.
        version: u32,
    },
}

impl core::fmt::Display for KeyringError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::NoKey => f.write_str("the key ring has no root key"),
            Self::KeyTooShort { version } => {
                write!(
                    f,
                    "the root key of version {version} has fewer than 32 bytes"
                )
            }
            Self::DuplicateVersion { version } => {
                write!(f, "two root keys have the version {version}")
            }
            Self::MissingVersion { version } => {
                write!(f, "the key ring has no root key of version {version}")
            }
        }
    }
}

impl std::error::Error for KeyringError {}

/// The versioned root key ring (CRY-3).
///
/// The `Debug` form shows no key bytes, because each root key is in a
/// `Secret`.
#[derive(Debug)]
pub struct Keyring {
    keys: BTreeMap<u32, Secret<Vec<u8>>>,
    current: u32,
}

impl Keyring {
    /// Makes a key ring from the root keys of the application.
    ///
    /// # Errors
    ///
    /// Returns `NoKey` if `keys` is empty, `KeyTooShort` if a root key has
    /// fewer than 32 bytes, and `DuplicateVersion` if two root keys have the
    /// same version.
    pub fn new(
        keys: impl IntoIterator<Item = (u32, Secret<Vec<u8>>)>,
    ) -> Result<Self, KeyringError> {
        let mut ring = BTreeMap::new();
        for (version, key) in keys {
            if key.expose_secret().len() < MIN_ROOT_KEY_LEN {
                return Err(KeyringError::KeyTooShort { version });
            }
            if ring.insert(version, key).is_some() {
                return Err(KeyringError::DuplicateVersion { version });
            }
        }
        let current = *ring.keys().next_back().ok_or(KeyringError::NoKey)?;
        Ok(Self {
            keys: ring,
            current,
        })
    }

    /// Gives the current version: the highest version in the key ring.
    #[must_use]
    pub fn current_version(&self) -> u32 {
        self.current
    }

    /// Gives all versions in the key ring, from the lowest to the highest.
    pub fn versions(&self) -> impl Iterator<Item = u32> + '_ {
        self.keys.keys().copied()
    }

    /// Makes sure that the key ring has a root key of `version`.
    ///
    /// # Errors
    ///
    /// Returns `MissingVersion` if the key ring has no root key of `version`.
    pub fn require(&self, version: u32) -> Result<(), KeyringError> {
        self.root(version).map(|_| ())
    }

    /// Derives the 32-byte key of `label` from the root key of `version`.
    ///
    /// # Errors
    ///
    /// Returns `MissingVersion` if the key ring has no root key of `version`.
    pub(crate) fn derive(
        &self,
        version: u32,
        label: &str,
    ) -> Result<Secret<[u8; DERIVED_KEY_LEN]>, KeyringError> {
        let root = self.root(version)?;
        let mut okm = Zeroizing::new([0; DERIVED_KEY_LEN]);
        // HKDF fails only for an output longer than 255 × 32 bytes. Thus
        // this error does not occur for a 32-byte key.
        Active::hkdf_sha256(&[], root.expose_secret(), label.as_bytes(), okm.as_mut())
            .map_err(|_| KeyringError::MissingVersion { version })?;
        Ok(Secret::new(*okm))
    }

    fn root(&self, version: u32) -> Result<&Secret<Vec<u8>>, KeyringError> {
        self.keys
            .get(&version)
            .ok_or(KeyringError::MissingVersion { version })
    }
}

#[cfg(test)]
mod tests {
    use pqauth_types::Secret;

    use super::{Keyring, KeyringError, PEPPER_LABEL};
    use crate::test_vectors::hex;

    fn key(byte: u8) -> Secret<Vec<u8>> {
        Secret::new(vec![byte; 32])
    }

    #[test]
    fn cry_3_the_builder_does_not_start_without_a_key() {
        assert_eq!(Keyring::new([]).unwrap_err(), KeyringError::NoKey);
    }

    #[test]
    fn cry_3_a_root_key_must_have_32_bytes() {
        let short = Secret::new(vec![7; 31]);
        assert_eq!(
            Keyring::new([(4, short)]).unwrap_err(),
            KeyringError::KeyTooShort { version: 4 }
        );
        assert!(Keyring::new([(4, Secret::new(vec![7; 32]))]).is_ok());
        assert!(Keyring::new([(4, Secret::new(vec![7; 64]))]).is_ok());
    }

    #[test]
    fn cry_3_two_root_keys_cannot_have_the_same_version() {
        assert_eq!(
            Keyring::new([(2, key(1)), (2, key(2))]).unwrap_err(),
            KeyringError::DuplicateVersion { version: 2 }
        );
    }

    #[test]
    fn cry_3_the_highest_version_is_the_current_key() {
        let ring = Keyring::new([(2, key(2)), (7, key(7)), (3, key(3))]).unwrap();
        assert_eq!(ring.current_version(), 7);
        assert_eq!(ring.versions().collect::<Vec<_>>(), [2, 3, 7]);
    }

    #[test]
    fn cry_3_a_missing_version_gives_an_error() {
        let ring = Keyring::new([(2, key(2)), (3, key(3))]).unwrap();
        assert_eq!(ring.require(2), Ok(()));
        assert_eq!(ring.require(3), Ok(()));
        assert_eq!(
            ring.require(4),
            Err(KeyringError::MissingVersion { version: 4 })
        );
        assert_eq!(
            ring.derive(1, PEPPER_LABEL).unwrap_err(),
            KeyringError::MissingVersion { version: 1 }
        );
    }

    #[test]
    fn cry_3_the_debug_form_shows_no_key_bytes() {
        let ring = Keyring::new([(1, Secret::new(vec![0xab; 32]))]).unwrap();
        let text = format!("{ring:?}").to_lowercase();
        assert!(!text.contains("ab, ab") && !text.contains("171"), "{text}");
    }

    /// The expected value comes from an HKDF-SHA-256 that is not in this
    /// crate: Python 3, `hmac` and `hashlib`, with an empty salt and the
    /// label as the info.
    #[test]
    fn cry_3_a_derived_key_is_hkdf_sha_256_of_the_root_key_and_the_label() {
        let root: Vec<u8> = (0..32).collect();
        let ring = Keyring::new([(1, Secret::new(root))]).unwrap();
        let derived = ring.derive(1, PEPPER_LABEL).unwrap();
        assert_eq!(
            derived.expose_secret().to_vec(),
            hex("26719305f167156aa4ca630fed33f43473b8fdcd70eadb9f3a8429c75e686ec8")
        );
    }

    #[test]
    fn cry_3_each_version_and_each_label_derives_a_different_key() {
        let ring = Keyring::new([(1, key(1)), (2, key(2))]).unwrap();
        let a = ring.derive(1, "pqauth/v1/mac/otp").unwrap();
        let b = ring.derive(2, "pqauth/v1/mac/otp").unwrap();
        let c = ring.derive(1, "pqauth/v1/mac/recovery-code").unwrap();
        assert_ne!(a.expose_secret(), b.expose_secret());
        assert_ne!(a.expose_secret(), c.expose_secret());
    }
}
