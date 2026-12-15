//! The password policy (CRD-2) and the normalization of passwords (CRD-3).

use pqauth_crypto::ct_eq;
use pqauth_types::{Email, Secret};
use unicode_normalization::UnicodeNormalization as _;

/// Gives the NFC form of `password` (CRD-3).
#[must_use]
pub fn normalize(password: &Secret<String>) -> Secret<String> {
    Secret::new(password.expose_secret().nfc().collect())
}

/// The default minimum length, when a password is the only factor (CRD-2).
pub const DEFAULT_MIN_LENGTH: usize = 15;

/// The lowest minimum length that a configuration can set (CRD-2).
pub const LOWEST_MIN_LENGTH: usize = 8;

/// The maximum length, in Unicode scalar values. It puts a limit on the hashing work (CRD-2).
pub const MAX_LENGTH: usize = 256;

/// The maximum length, in bytes of UTF-8 (CRD-2).
pub const MAX_BYTES: usize = 1_024;

/// The password policy (CRD-2). It follows NIST SP 800-63B: a length, and no composition rules.
///
/// Only [`PasswordPolicy::default`] and [`PasswordPolicy::with_min_length`] make a
/// policy. Thus no policy has a minimum below the limits of CRD-2:
///
/// ```compile_fail
/// let policy = pqauth_credentials::policy::PasswordPolicy { min_length: 0 };
/// ```
///
/// ```compile_fail
/// let mut policy = pqauth_credentials::policy::PasswordPolicy::default();
/// policy.min_length = 0;
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PasswordPolicy {
    /// The minimum length, in Unicode scalar values. The field is private, thus only a
    /// constructor sets it (CRD-2).
    min_length: usize,
}

impl Default for PasswordPolicy {
    fn default() -> Self {
        Self {
            min_length: DEFAULT_MIN_LENGTH,
        }
    }
}

/// The reason why the policy refuses a password (CRD-2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Violation {
    /// The password has fewer Unicode scalar values than the minimum.
    TooShort,
    /// The password has more than 256 Unicode scalar values or more than 1,024 bytes.
    TooLong,
    /// The password is the email address of the user.
    SameAsEmail,
}

/// The minimum length of [`PasswordPolicy::with_min_length`] is not permitted (CRD-2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum MinLengthError {
    /// The minimum is below 8.
    BelowEight,
    /// The minimum is below 15, and a second factor is not necessary for each user with a password.
    NeedsSecondFactor,
    /// The minimum is above the maximum of 256.
    AboveMaximum,
}

impl PasswordPolicy {
    /// Makes a policy with the minimum length `min_length` (CRD-2).
    ///
    /// Give `second_factor_required: true` only when a second factor is
    /// necessary for each user with a password.
    ///
    /// # Errors
    ///
    /// Gives the [`MinLengthError`] of a minimum that is not permitted.
    pub fn with_min_length(
        min_length: usize,
        second_factor_required: bool,
    ) -> Result<Self, MinLengthError> {
        if min_length < LOWEST_MIN_LENGTH {
            return Err(MinLengthError::BelowEight);
        }
        if min_length < DEFAULT_MIN_LENGTH && !second_factor_required {
            return Err(MinLengthError::NeedsSecondFactor);
        }
        if min_length > MAX_LENGTH {
            return Err(MinLengthError::AboveMaximum);
        }
        Ok(Self { min_length })
    }

    /// Gives the minimum length, in Unicode scalar values (CRD-2).
    #[must_use]
    pub const fn min_length(&self) -> usize {
        self.min_length
    }

    /// Examines the normalized password `password` (CRD-2).
    ///
    /// # Errors
    ///
    /// Gives the [`Violation`] of the password.
    pub fn check(&self, password: &Secret<String>) -> Result<(), Violation> {
        let text = password.expose_secret();
        let length = text.chars().count();
        if length > MAX_LENGTH || text.len() > MAX_BYTES {
            return Err(Violation::TooLong);
        }
        if length < self.min_length {
            return Err(Violation::TooShort);
        }
        Ok(())
    }

    /// Examines the normalized password `password` of the user with the address `email` (CRD-2).
    ///
    /// # Errors
    ///
    /// Gives the [`Violation`] of the password.
    pub fn check_for(&self, password: &Secret<String>, email: &Email) -> Result<(), Violation> {
        let lowercase = Secret::new(password.expose_secret().to_lowercase());
        let address = email.as_str().to_lowercase();
        if ct_eq(lowercase.expose_secret().as_bytes(), address.as_bytes()) {
            return Err(Violation::SameAsEmail);
        }
        self.check(password)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn secret(text: &str) -> Secret<String> {
        Secret::new(text.to_owned())
    }

    #[test]
    fn crd_2_the_default_minimum_is_15_unicode_scalar_values() {
        let policy = PasswordPolicy::default();
        assert_eq!(policy.min_length, 15);
        assert_eq!(
            policy.check(&secret("fourteen chars")),
            Err(Violation::TooShort)
        );
        assert_eq!(policy.check(&secret("fifteen chars!!")), Ok(()));
        // Fifteen scalar values, but 30 bytes in UTF-8.
        assert_eq!(policy.check(&secret(&"\u{e9}".repeat(15))), Ok(()));
        assert_eq!(
            policy.check(&secret(&"\u{e9}".repeat(14))),
            Err(Violation::TooShort)
        );
    }

    #[test]
    fn crd_2_the_maximum_is_256_unicode_scalar_values_and_1024_bytes() {
        let policy = PasswordPolicy::default();
        assert_eq!(policy.check(&secret(&"a".repeat(256))), Ok(()));
        assert_eq!(
            policy.check(&secret(&"a".repeat(257))),
            Err(Violation::TooLong)
        );
        // 256 scalar values of 4 bytes each: 1,024 bytes.
        assert_eq!(policy.check(&secret(&"\u{1f511}".repeat(256))), Ok(()));
        let long = "\u{1f511}".repeat(257);
        assert_eq!(long.len(), 1_028);
        assert_eq!(policy.check(&secret(&long)), Err(Violation::TooLong));
    }

    #[test]
    fn crd_2_the_policy_rejects_the_email_address_of_the_user() {
        let policy = PasswordPolicy::default();
        let email = Email::new("ada.lovelace@example.com");
        assert_eq!(
            policy.check_for(&secret("ada.lovelace@example.com"), &email),
            Err(Violation::SameAsEmail)
        );
        assert_eq!(
            policy.check_for(&secret("Ada.Lovelace@Example.com"), &email),
            Err(Violation::SameAsEmail)
        );
        assert_eq!(
            policy.check_for(&secret("Ada.Lovelace@Example.com!"), &email),
            Ok(())
        );
    }

    #[test]
    fn crd_2_the_policy_has_no_composition_rules() {
        let policy = PasswordPolicy::default();
        let email = Email::new("ada@example.com");
        for password in ["aaaaaaaaaaaaaaa", "123456789012345", "               "] {
            assert_eq!(policy.check_for(&secret(password), &email), Ok(()));
        }
    }

    #[test]
    fn crd_2_a_lower_minimum_is_never_below_8_and_needs_a_second_factor_below_15() {
        assert_eq!(
            PasswordPolicy::with_min_length(20, false),
            Ok(PasswordPolicy { min_length: 20 })
        );
        assert_eq!(
            PasswordPolicy::with_min_length(15, false),
            Ok(PasswordPolicy { min_length: 15 })
        );
        assert_eq!(
            PasswordPolicy::with_min_length(14, false),
            Err(MinLengthError::NeedsSecondFactor)
        );
        assert_eq!(
            PasswordPolicy::with_min_length(8, true),
            Ok(PasswordPolicy { min_length: 8 })
        );
        assert_eq!(
            PasswordPolicy::with_min_length(7, true),
            Err(MinLengthError::BelowEight)
        );
        assert_eq!(
            PasswordPolicy::with_min_length(257, false),
            Err(MinLengthError::AboveMaximum)
        );
    }

    #[test]
    fn crd_2_the_policy_gives_its_minimum_through_a_getter() {
        assert_eq!(PasswordPolicy::default().min_length(), DEFAULT_MIN_LENGTH);
        assert_eq!(
            PasswordPolicy::with_min_length(8, true).map(|policy| policy.min_length()),
            Ok(8)
        );
    }

    #[test]
    fn crd_3_the_composed_and_the_decomposed_form_of_a_character_become_equal() {
        let composed = normalize(&secret("caf\u{e9}"));
        let decomposed = normalize(&secret("cafe\u{301}"));
        assert_eq!(composed.expose_secret(), "caf\u{e9}");
        assert_eq!(decomposed.expose_secret(), "caf\u{e9}");
    }

    #[test]
    fn crd_3_nfc_does_not_change_compatibility_characters() {
        let full_width = normalize(&secret("\u{ff21}"));
        assert_eq!(full_width.expose_secret(), "\u{ff21}");
    }

    #[test]
    fn crd_2_a_minimum_of_256_is_the_highest_minimum_that_the_policy_accepts() {
        assert_eq!(
            PasswordPolicy::with_min_length(MAX_LENGTH, false),
            Ok(PasswordPolicy {
                min_length: MAX_LENGTH
            })
        );
    }
}
