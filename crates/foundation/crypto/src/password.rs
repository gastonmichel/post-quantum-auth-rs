//! Argon2id password hashes with PHC strings (CRY-9, CRY-12).
//!
//! Argon2id is the only password hash (CRY-12). It is not a FIPS-approved
//! function. It comes from `RustCrypto` (CRY-1).
//!
//! `hash` gives a standard PHC string, for example
//! `$argon2id$v=19$m=65536,t=3,p=1$…$…`. Thus the parameters go with the
//! password hash. The salt is 16 bytes from the entropy port. The output is
//! 32 bytes.
//!
//! The optional pepper is a 32-byte key that the key ring derives with the
//! label `pqauth/v1/pepper/password` (CRY-3). Argon2 gets it as its secret
//! input. The password row records the version of the pepper in
//! `pepper_version` (CRY-9).

use argon2::password_hash::phc;
use argon2::{Algorithm, Argon2, Params, PasswordHasher, Version};
use pqauth_rt::{Entropy, EntropyError};
use pqauth_types::Secret;

use crate::ct_eq;
use crate::keyring::{Keyring, KeyringError, PEPPER_LABEL};

/// The length of the salt, in bytes.
const SALT_LEN: usize = 16;

/// The cost parameters of Argon2id (CRY-9).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Argon2Params {
    /// The memory, in KiB.
    pub memory_kib: u32,
    /// The number of passes.
    pub iterations: u32,
    /// The number of lanes.
    pub lanes: u32,
}

impl Argon2Params {
    /// The default on native targets: 64 MiB, 3 passes, 1 lane (CRY-9).
    pub const NATIVE: Self = Self {
        memory_kib: 64 * 1024,
        iterations: 3,
        lanes: 1,
    };

    /// The default on wasm32 (Workers): 19 MiB, 2 passes, 1 lane. This is
    /// the OWASP minimum (CRY-9).
    pub const WORKERS: Self = Self {
        memory_kib: 19 * 1024,
        iterations: 2,
        lanes: 1,
    };
}

impl Default for Argon2Params {
    /// Gives `NATIVE` on native targets and `WORKERS` on wasm32.
    fn default() -> Self {
        if cfg!(target_arch = "wasm32") {
            Self::WORKERS
        } else {
            Self::NATIVE
        }
    }
}

/// A password hash: a PHC string.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PasswordHash(String);

impl PasswordHash {
    /// Keeps a PHC string that the database gave. `verify` examines it.
    #[must_use]
    pub fn from_phc(text: &str) -> Self {
        Self(text.to_owned())
    }

    /// Gives the PHC string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// The optional password pepper of one root key version (CRY-9).
///
/// The `Debug` form shows no key bytes.
#[derive(Debug)]
pub struct Pepper {
    version: u32,
    current: bool,
    key: Secret<[u8; 32]>,
}

impl Pepper {
    /// Derives the pepper of the current root key.
    ///
    /// # Errors
    ///
    /// This function does not fail with a key ring that `Keyring::new` made.
    /// The error type is the same as the error type of `at`.
    pub fn current(ring: &Keyring) -> Result<Self, KeyringError> {
        Self::at(ring, ring.current_version())
    }

    /// Derives the pepper of the root key of `version`. Give the version
    /// that the password row records.
    ///
    /// # Errors
    ///
    /// Returns `MissingVersion` if the key ring has no root key of `version`.
    pub fn at(ring: &Keyring, version: u32) -> Result<Self, KeyringError> {
        Ok(Self {
            version,
            current: version == ring.current_version(),
            key: ring.derive(version, PEPPER_LABEL)?,
        })
    }

    /// Gives the root key version of the pepper. Store it in
    /// `pepper_version`.
    #[must_use]
    pub fn version(&self) -> u32 {
        self.version
    }
}

/// The reason why `hash` made no password hash.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HashError {
    /// The entropy source failed.
    Entropy(EntropyError),
    /// Argon2 refused the parameters, for example a memory of fewer than
    /// 8 KiB for each lane.
    Params,
}

impl core::fmt::Display for HashError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Entropy(error) => error.fmt(f),
            Self::Params => f.write_str("Argon2 refused the parameters"),
        }
    }
}

impl std::error::Error for HashError {}

/// The result of `verify`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// The password is correct.
    Match {
        /// The stored parameters are weaker than the configured parameters,
        /// or the pepper is not of the current root key. Hash the password
        /// again in the same request (CRY-9).
        needs_rehash: bool,
    },
    /// The password is not correct, or the stored value is not an Argon2id
    /// PHC string of version 19.
    Mismatch,
}

/// Hashes `password` with Argon2id, a new salt and the optional pepper.
///
/// # Errors
///
/// Returns `Entropy` if the entropy source fails, and `Params` if Argon2
/// refuses the parameters. Then no password hash is made.
pub fn hash(
    params: &Argon2Params,
    password: &Secret<String>,
    pepper: Option<&Pepper>,
    entropy: &dyn Entropy,
) -> Result<PasswordHash, HashError> {
    let params = Params::new(params.memory_kib, params.iterations, params.lanes, None)
        .map_err(|_| HashError::Params)?;
    let argon2 = context(params, pepper).ok_or(HashError::Params)?;
    let mut salt = [0; SALT_LEN];
    entropy.fill(&mut salt).map_err(HashError::Entropy)?;
    argon2
        .hash_password_with_salt(password.expose_secret().as_bytes(), &salt)
        .map(|phc| PasswordHash(phc.to_string()))
        .map_err(|_| HashError::Params)
}

/// Verifies `password` against a stored PHC string.
///
/// Give the pepper of the version that the password row records, or `None`
/// if the row has no pepper. `configured` are the parameters that `hash`
/// uses now.
#[must_use]
pub fn verify(
    hash: &PasswordHash,
    password: &Secret<String>,
    pepper: Option<&Pepper>,
    configured: &Argon2Params,
) -> Verdict {
    match verify_phc(hash, password, pepper) {
        Some(stored) => Verdict::Match {
            needs_rehash: stored.m_cost() < configured.memory_kib
                || stored.t_cost() < configured.iterations
                || pepper.is_some_and(|pepper| !pepper.current),
        },
        None => Verdict::Mismatch,
    }
}

/// Makes the Argon2id context of version 19 with the optional pepper.
/// Returns `None` if Argon2 refuses the pepper.
fn context(params: Params, pepper: Option<&Pepper>) -> Option<Argon2<'_>> {
    match pepper {
        Some(pepper) => Argon2::new_with_secret(
            pepper.key.expose_secret(),
            Algorithm::Argon2id,
            Version::V0x13,
            params,
        )
        .ok(),
        None => Some(Argon2::new(Algorithm::Argon2id, Version::V0x13, params)),
    }
}

/// Calculates the hash of `password` with the salt and the parameters of
/// the PHC string, and compares the output in constant time. Returns the
/// stored parameters if the password is correct.
fn verify_phc(
    hash: &PasswordHash,
    password: &Secret<String>,
    pepper: Option<&Pepper>,
) -> Option<Params> {
    let stored = phc::PasswordHash::new(hash.as_str()).ok()?;
    if stored.algorithm != argon2::ARGON2ID_IDENT || stored.version != Some(Version::V0x13.into()) {
        return None;
    }
    let (salt, expected) = (stored.salt.as_ref()?, stored.hash.as_ref()?);
    let params = Params::try_from(&stored).ok()?;
    let computed = context(params.clone(), pepper)?
        .hash_password_with_salt(password.expose_secret().as_bytes(), salt)
        .ok()?;
    let computed = computed.hash.as_ref()?;
    ct_eq(computed.as_bytes(), expected.as_bytes()).then_some(params)
}

#[cfg(test)]
mod tests {
    use argon2::{Algorithm, Argon2, AssociatedData, ParamsBuilder, Version};
    use pqauth_rt::{Entropy, EntropyError};
    use pqauth_types::Secret;

    use super::{Argon2Params, HashError, PasswordHash, Pepper, Verdict, hash, verify};
    use crate::test_vectors::hex;
    use crate::{Keyring, KeyringError};

    /// Small cost parameters for the tests that are not about the defaults.
    const SMALL: Argon2Params = Argon2Params {
        memory_kib: 64,
        iterations: 2,
        lanes: 1,
    };

    /// The PHC string of the reference implementation (libargon2 20190702,
    /// `argon2 somesaltsomesalt -id -t 2 -k 64 -p 1 -l 32 -e`) for the
    /// password `correct horse battery staple`.
    const REFERENCE_ARGON2ID: &str = "$argon2id$v=19$m=64,t=2,p=1$c29tZXNhbHRzb21lc2FsdA$Sr6N/nCmohWCvF7EZislLIdwA8ojCXux0K30ccqFS30";

    /// The same input with Argon2i (`-i`) instead of Argon2id.
    const REFERENCE_ARGON2I: &str = "$argon2i$v=19$m=64,t=2,p=1$c29tZXNhbHRzb21lc2FsdA$zEgUAfk8nkAqqwmxnskapVML0TG0qJm7u/61l2dzSuc";

    /// An entropy port that gives the bytes of `somesaltsomesalt`.
    struct Salt;

    impl Entropy for Salt {
        fn fill(&self, dest: &mut [u8]) -> Result<(), EntropyError> {
            for (byte, value) in dest.iter_mut().zip(b"somesaltsomesalt".iter().cycle()) {
                *byte = *value;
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

    fn password() -> Secret<String> {
        Secret::new(String::from("correct horse battery staple"))
    }

    fn ring(versions: &[u32]) -> Keyring {
        Keyring::new(
            versions
                .iter()
                .map(|v| (*v, Secret::new(vec![v.to_be_bytes()[3]; 32]))),
        )
        .unwrap()
    }

    #[test]
    fn cry_9_the_native_default_is_64_mib_3_passes_and_1_lane() {
        assert_eq!(
            Argon2Params::NATIVE,
            Argon2Params {
                memory_kib: 65_536,
                iterations: 3,
                lanes: 1
            }
        );
    }

    #[test]
    fn cry_9_the_workers_default_is_19_mib_2_passes_and_1_lane() {
        assert_eq!(
            Argon2Params::WORKERS,
            Argon2Params {
                memory_kib: 19 * 1024,
                iterations: 2,
                lanes: 1
            }
        );
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn cry_9_the_default_on_a_native_target_is_the_native_default() {
        assert_eq!(Argon2Params::default(), Argon2Params::NATIVE);
    }

    #[cfg(target_arch = "wasm32")]
    #[test]
    fn cry_9_the_default_on_wasm32_is_the_workers_default() {
        assert_eq!(Argon2Params::default(), Argon2Params::WORKERS);
    }

    /// RFC 9106, section 5.3: the Argon2id test vector. It also uses the
    /// secret input, which the pepper uses.
    #[test]
    fn cry_9_argon2id_rfc_9106_test_vector() {
        let params = ParamsBuilder::new()
            .m_cost(32)
            .t_cost(3)
            .p_cost(4)
            .data(AssociatedData::new(&[4; 12]).unwrap())
            .build()
            .unwrap();
        let argon2 =
            Argon2::new_with_secret(&[3; 8], Algorithm::Argon2id, Version::V0x13, params).unwrap();
        let mut tag = [0; 32];
        argon2
            .hash_password_into(&[1; 32], &[2; 16], &mut tag)
            .unwrap();
        assert_eq!(
            tag.to_vec(),
            hex("0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659")
        );
    }

    #[test]
    fn cry_9_hash_gives_the_phc_string_of_the_reference_implementation() {
        let made = hash(&SMALL, &password(), None, &Salt).unwrap();
        assert_eq!(made.as_str(), REFERENCE_ARGON2ID);
    }

    #[test]
    fn cry_9_verify_accepts_the_phc_string_of_the_reference_implementation() {
        let stored = PasswordHash::from_phc(REFERENCE_ARGON2ID);
        assert_eq!(
            verify(&stored, &password(), None, &SMALL),
            Verdict::Match {
                needs_rehash: false
            }
        );
    }

    #[test]
    fn cry_9_verify_refuses_a_different_password() {
        let stored = PasswordHash::from_phc(REFERENCE_ARGON2ID);
        for other in [
            "correct horse battery stapl",
            "Correct horse battery staple",
            "",
        ] {
            assert_eq!(
                verify(&stored, &Secret::new(other.to_owned()), None, &SMALL),
                Verdict::Mismatch,
                "{other}"
            );
        }
    }

    #[test]
    fn cry_9_a_changed_hash_byte_fails() {
        // The last character of the reference output changes from 0 to 1.
        let changed = REFERENCE_ARGON2ID.replace("S30", "S31");
        assert_eq!(
            verify(&PasswordHash::from_phc(&changed), &password(), None, &SMALL),
            Verdict::Mismatch
        );
    }

    #[test]
    fn cry_9_verify_reports_needs_rehash_when_the_stored_parameters_are_weaker() {
        let stored = PasswordHash::from_phc(REFERENCE_ARGON2ID);
        let more_memory = Argon2Params {
            memory_kib: 128,
            ..SMALL
        };
        let more_passes = Argon2Params {
            iterations: 3,
            ..SMALL
        };
        for configured in [more_memory, more_passes] {
            assert_eq!(
                verify(&stored, &password(), None, &configured),
                Verdict::Match { needs_rehash: true },
                "{configured:?}"
            );
        }
        let weaker = Argon2Params {
            memory_kib: 32,
            iterations: 1,
            lanes: 1,
        };
        assert_eq!(
            verify(&stored, &password(), None, &weaker),
            Verdict::Match {
                needs_rehash: false
            }
        );
    }

    #[test]
    fn cry_9_a_wrong_password_does_not_report_needs_rehash() {
        let stored = PasswordHash::from_phc(REFERENCE_ARGON2ID);
        let stronger = Argon2Params {
            memory_kib: 128,
            ..SMALL
        };
        assert_eq!(
            verify(&stored, &Secret::new(String::from("x")), None, &stronger),
            Verdict::Mismatch
        );
    }

    /// The expected key comes from the HKDF-SHA-256 of Python 3, as in the
    /// test of the key ring.
    #[test]
    fn cry_9_the_pepper_is_the_key_of_the_pepper_label() {
        let ring = Keyring::new([(1, Secret::new((0..32).collect()))]).unwrap();
        let pepper = Pepper::current(&ring).unwrap();
        assert_eq!(pepper.version(), 1);
        assert_eq!(
            pepper.key.expose_secret().to_vec(),
            hex("26719305f167156aa4ca630fed33f43473b8fdcd70eadb9f3a8429c75e686ec8")
        );
    }

    #[test]
    fn cry_9_a_peppered_hash_verifies_only_with_the_same_pepper() {
        let ring = ring(&[1, 2]);
        let pepper = Pepper::current(&ring).unwrap();
        let made = hash(&SMALL, &password(), Some(&pepper), &Salt).unwrap();
        assert_ne!(made.as_str(), REFERENCE_ARGON2ID);
        assert_eq!(
            verify(&made, &password(), Some(&pepper), &SMALL),
            Verdict::Match {
                needs_rehash: false
            }
        );
        assert_eq!(verify(&made, &password(), None, &SMALL), Verdict::Mismatch);
        let old = Pepper::at(&ring, 1).unwrap();
        assert_eq!(
            verify(&made, &password(), Some(&old), &SMALL),
            Verdict::Mismatch
        );
    }

    #[test]
    fn cry_9_a_pepper_of_an_old_version_reports_needs_rehash() {
        let before = ring(&[1]);
        let made = hash(
            &SMALL,
            &password(),
            Some(&Pepper::current(&before).unwrap()),
            &Salt,
        )
        .unwrap();
        let after = ring(&[1, 2]);
        let recorded = Pepper::at(&after, 1).unwrap();
        assert_eq!(
            verify(&made, &password(), Some(&recorded), &SMALL),
            Verdict::Match { needs_rehash: true }
        );
    }

    /// The password row stores this version in `pepper_version`.
    #[test]
    fn cry_9_the_pepper_version_is_the_version_of_its_root_key() {
        let ring = ring(&[1, 2]);
        assert_eq!(Pepper::current(&ring).unwrap().version(), 2);
        assert_eq!(Pepper::at(&ring, 1).unwrap().version(), 1);
    }

    #[test]
    fn cry_9_a_pepper_of_a_missing_version_gives_an_error() {
        assert_eq!(
            Pepper::at(&ring(&[2]), 1).unwrap_err(),
            KeyringError::MissingVersion { version: 1 }
        );
    }

    #[test]
    fn cry_9_the_debug_form_of_a_pepper_shows_no_key_bytes() {
        let ring = Keyring::new([(1, Secret::new(vec![0xab; 32]))]).unwrap();
        let text = format!("{:?}", Pepper::current(&ring).unwrap());
        assert!(text.contains("REDACTED"), "{text}");
    }

    #[test]
    fn cry_9_hash_returns_the_error_of_the_entropy_port() {
        assert_eq!(
            hash(&SMALL, &password(), None, &Failed).unwrap_err(),
            HashError::Entropy(EntropyError)
        );
    }

    #[test]
    fn cry_9_hash_returns_an_error_for_parameters_that_argon2_refuses() {
        let too_little = Argon2Params {
            memory_kib: 7,
            iterations: 1,
            lanes: 1,
        };
        assert_eq!(
            hash(&too_little, &password(), None, &Salt).unwrap_err(),
            HashError::Params
        );
    }

    /// POL-8 gives no wording. Thus the test examines only that each text is not empty and that
    /// the two texts are different.
    #[test]
    fn pol_8_each_hash_error_has_its_display_text() {
        let entropy = HashError::Entropy(EntropyError).to_string();
        let params = HashError::Params.to_string();
        assert!(!entropy.trim().is_empty());
        assert!(!params.trim().is_empty());
        assert_ne!(entropy, params);
    }

    #[test]
    fn cry_12_hash_makes_argon2id_of_version_19() {
        let made = hash(&SMALL, &password(), None, &Salt).unwrap();
        assert!(
            made.as_str().starts_with("$argon2id$v=19$m=64,t=2,p=1$"),
            "{}",
            made.as_str()
        );
    }

    #[test]
    fn cry_12_a_password_hash_of_another_algorithm_does_not_verify() {
        let others = [
            REFERENCE_ARGON2I,
            // Argon2id of version 16 (0x10).
            "$argon2id$v=16$m=64,t=2,p=1$c29tZXNhbHRzb21lc2FsdA$Sr6N/nCmohWCvF7EZislLIdwA8ojCXux0K30ccqFS30",
            // Argon2id with no version.
            "$argon2id$m=64,t=2,p=1$c29tZXNhbHRzb21lc2FsdA$Sr6N/nCmohWCvF7EZislLIdwA8ojCXux0K30ccqFS30",
            "$scrypt$ln=4,r=8,p=1$c29tZXNhbHQ$8Bs4XWMg3kEHxnvXA9zRXYF1pQUkSl0vk6oBJQS1hP0",
            "$pbkdf2-sha256$i=1000$c29tZXNhbHQ$8Bs4XWMg3kEHxnvXA9zRXYF1pQUkSl0vk6oBJQS1hP0",
            "",
            "correct horse battery staple",
        ];
        for other in others {
            assert_eq!(
                verify(&PasswordHash::from_phc(other), &password(), None, &SMALL),
                Verdict::Mismatch,
                "{other}"
            );
        }
    }
}
