//! The rules that all SQL store crates share (STO-4, STO-13).
//!
//! A closed set of values is a text column with a CHECK constraint (STO-13). These
//! functions give the text of each value and read it back. A text that is not in
//! the set is a [`StoreError::InvalidRow`] (STO-2).

use pqauth_core::challenge::ChallengePurpose;
use pqauth_core::session::{AuthMethod, Strength};
use pqauth_core::store::StoreError;
use pqauth_types::Email;

/// Gives the lowercase form of the address. The unique column `email_normalized` holds it.
#[must_use]
pub fn normalized_email(email: &Email) -> String {
    email.as_str().to_lowercase()
}

/// Gives the text of a method in the `method` columns.
///
/// # Errors
///
/// [`StoreError::InvalidRow`] for a method that this crate does not know.
pub fn method_text(method: AuthMethod) -> Result<&'static str, StoreError> {
    Ok(match method {
        AuthMethod::Password => "password",
        AuthMethod::Totp => "totp",
        AuthMethod::RecoveryCode => "recovery_code",
        AuthMethod::EmailCode => "email_code",
        AuthMethod::EmailLink => "email_link",
        AuthMethod::Provider => "provider",
        _ => return Err(StoreError::InvalidRow),
    })
}

/// Reads the text of a `method` column.
///
/// # Errors
///
/// [`StoreError::InvalidRow`] for a text that is not a method.
pub fn method_from_text(text: &str) -> Result<AuthMethod, StoreError> {
    Ok(match text {
        "password" => AuthMethod::Password,
        "totp" => AuthMethod::Totp,
        "recovery_code" => AuthMethod::RecoveryCode,
        "email_code" => AuthMethod::EmailCode,
        "email_link" => AuthMethod::EmailLink,
        "provider" => AuthMethod::Provider,
        _ => return Err(StoreError::InvalidRow),
    })
}

/// Gives the text of a strength in the `strength` columns.
///
/// # Errors
///
/// [`StoreError::InvalidRow`] for a strength that this crate does not know.
pub fn strength_text(strength: Strength) -> Result<&'static str, StoreError> {
    Ok(match strength {
        Strength::Symmetric => "symmetric",
        Strength::PostQuantum => "post_quantum",
        Strength::Classical => "classical",
        _ => return Err(StoreError::InvalidRow),
    })
}

/// Reads the text of a `strength` column.
///
/// # Errors
///
/// [`StoreError::InvalidRow`] for a text that is not a strength.
pub fn strength_from_text(text: &str) -> Result<Strength, StoreError> {
    Ok(match text {
        "symmetric" => Strength::Symmetric,
        "post_quantum" => Strength::PostQuantum,
        "classical" => Strength::Classical,
        _ => return Err(StoreError::InvalidRow),
    })
}

/// Reads the text of the `purpose` column. [`ChallengePurpose::as_str`] gives the text.
///
/// # Errors
///
/// [`StoreError::InvalidRow`] for a text that is not a purpose.
pub fn purpose_from_text(text: &str) -> Result<ChallengePurpose, StoreError> {
    [
        ChallengePurpose::SignInPending,
        ChallengePurpose::DeviceConfirmation,
        ChallengePurpose::PasswordReset,
    ]
    .into_iter()
    .find(|purpose| purpose.as_str() == text)
    .ok_or(StoreError::InvalidRow)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sto_13_each_method_has_one_text_and_reads_back() {
        let methods = [
            AuthMethod::Password,
            AuthMethod::Totp,
            AuthMethod::RecoveryCode,
            AuthMethod::EmailCode,
            AuthMethod::EmailLink,
            AuthMethod::Provider,
        ];
        for method in methods {
            let text = method_text(method).unwrap();
            assert_eq!(method_from_text(text), Ok(method));
            // The text is the form of the API (serde, snake_case).
            assert_eq!(
                serde_json::to_string(&method).unwrap(),
                format!("\"{text}\"")
            );
        }
        assert_eq!(method_from_text("Password"), Err(StoreError::InvalidRow));
    }

    #[test]
    fn sto_13_each_strength_has_one_text_and_reads_back() {
        for strength in [
            Strength::Symmetric,
            Strength::PostQuantum,
            Strength::Classical,
        ] {
            assert_eq!(
                strength_from_text(strength_text(strength).unwrap()),
                Ok(strength)
            );
        }
        assert_eq!(strength_from_text("strong"), Err(StoreError::InvalidRow));
    }

    #[test]
    fn sto_13_each_purpose_reads_back_from_its_text() {
        for purpose in [
            ChallengePurpose::SignInPending,
            ChallengePurpose::DeviceConfirmation,
            ChallengePurpose::PasswordReset,
        ] {
            assert_eq!(purpose_from_text(purpose.as_str()), Ok(purpose));
        }
        assert_eq!(purpose_from_text("magic"), Err(StoreError::InvalidRow));
    }

    #[test]
    fn arc_13_the_normalized_address_is_the_lowercase_form() {
        assert_eq!(
            normalized_email(&Email::new("Ada@Example.COM")),
            "ada@example.com"
        );
    }
}
