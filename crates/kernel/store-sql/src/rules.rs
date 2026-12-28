//! The rules that all SQL store crates share (STO-4, STO-13).
//!
//! A closed set of values is a text column with a CHECK constraint (STO-13). These
//! functions give the text of each value and read it back. A text that is not in
//! the set is a [`StoreError::InvalidRow`] (STO-2).

use pqauth_core::challenge::ChallengePurpose;
use pqauth_core::contracts::FactorKind;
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
        AuthMethod::Handoff => "handoff",
        AuthMethod::Passkey => "passkey",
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
        "handoff" => AuthMethod::Handoff,
        "passkey" => AuthMethod::Passkey,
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
        ChallengePurpose::EmailVerification,
        ChallengePurpose::EmailSignIn,
        ChallengePurpose::EmailChangeVerify,
        ChallengePurpose::EmailChangeApprove,
        ChallengePurpose::OAuthState,
        ChallengePurpose::Handoff,
        ChallengePurpose::StepUp,
        ChallengePurpose::OAuthAuthorizationRequest,
        ChallengePurpose::OAuthAuthorizationCode,
        ChallengePurpose::OAuthLogoutRequest,
        ChallengePurpose::PasskeyRegistration,
        ChallengePurpose::PasskeySignIn,
        ChallengePurpose::PasskeySecondFactor,
        ChallengePurpose::PasskeyStepUp,
        ChallengePurpose::PasskeySignUp,
        ChallengePurpose::IdTokenSignIn,
    ]
    .into_iter()
    .find(|purpose| purpose.as_str() == text)
    .ok_or(StoreError::InvalidRow)
}

/// The text of each factor kind in the `factors` column (TFA-1).
const FACTOR_TEXTS: [(FactorKind, &str); 7] = [
    (FactorKind::Totp, "totp"),
    (FactorKind::RecoveryCode, "recovery_code"),
    (FactorKind::EmailCode, "email_code"),
    (FactorKind::Passkey, "passkey"),
    (FactorKind::DeviceConfirmation, "device_confirmation"),
    (FactorKind::ProviderSignIn, "provider_sign_in"),
    (FactorKind::TotpEnrollment, "totp_enrollment"),
];

/// Gives the text of the `factors` column: the kinds in their sequence,
/// separated by commas, for example `totp,recovery_code` (TFA-1).
///
/// # Errors
///
/// [`StoreError::InvalidRow`] for an empty list, a kind that this crate does
/// not know, or a kind that occurs two times.
pub fn factors_text(factors: &[FactorKind]) -> Result<String, StoreError> {
    let mut names = Vec::with_capacity(factors.len());
    for factor in factors {
        let Some((_, name)) = FACTOR_TEXTS.iter().find(|(kind, _)| kind == factor) else {
            return Err(StoreError::InvalidRow);
        };
        if names.contains(name) {
            return Err(StoreError::InvalidRow);
        }
        names.push(*name);
    }
    if names.is_empty() {
        return Err(StoreError::InvalidRow);
    }
    Ok(names.join(","))
}

/// Reads the text of the `factors` column. [`factors_text`] gives the text.
///
/// # Errors
///
/// [`StoreError::InvalidRow`] for a text that [`factors_text`] does not give.
pub fn factors_from_text(text: &str) -> Result<Vec<FactorKind>, StoreError> {
    let factors = text
        .split(',')
        .map(|name| {
            FACTOR_TEXTS
                .iter()
                .find(|(_, known)| *known == name)
                .map(|(kind, _)| *kind)
                .ok_or(StoreError::InvalidRow)
        })
        .collect::<Result<Vec<_>, _>>()?;
    if factors_text(&factors)? != text {
        return Err(StoreError::InvalidRow);
    }
    Ok(factors)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tfa_1_a_factor_list_has_one_text_and_reads_back() {
        let all: Vec<FactorKind> = FACTOR_TEXTS.iter().map(|(kind, _)| *kind).collect();
        for factors in [
            vec![FactorKind::Totp],
            vec![FactorKind::RecoveryCode, FactorKind::Totp],
            all,
        ] {
            let text = factors_text(&factors).unwrap();
            assert_eq!(factors_from_text(&text), Ok(factors.clone()));
            // Each name is the form of the API (serde, snake_case).
            let json: Vec<String> = factors
                .iter()
                .map(|kind| serde_json::to_string(kind).unwrap().replace('"', ""))
                .collect();
            assert_eq!(text, json.join(","));
        }
    }

    #[test]
    fn tfa_1_an_empty_list_a_repeated_kind_or_an_unknown_name_is_refused() {
        assert_eq!(factors_text(&[]), Err(StoreError::InvalidRow));
        assert_eq!(
            factors_text(&[FactorKind::Totp, FactorKind::Totp]),
            Err(StoreError::InvalidRow)
        );
        for text in [
            "",
            "totp,",
            ",totp",
            "totp,totp",
            "TOTP",
            "totp ,passkey",
            "sms",
        ] {
            assert_eq!(
                factors_from_text(text),
                Err(StoreError::InvalidRow),
                "{text}"
            );
        }
    }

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
    fn sto_13_the_email_verification_purpose_reads_back_from_its_text() {
        let purpose = ChallengePurpose::EmailVerification;
        assert_eq!(purpose.as_str(), "email_verification");
        assert_eq!(purpose_from_text("email_verification"), Ok(purpose));
    }

    #[test]
    fn pwl_1_the_email_sign_in_purpose_reads_back_from_its_text() {
        let purpose = ChallengePurpose::EmailSignIn;
        assert_eq!(purpose.as_str(), "email_sign_in");
        assert_eq!(purpose_from_text("email_sign_in"), Ok(purpose));
    }

    #[test]
    fn crd_6_the_email_change_purposes_read_back_from_their_text() {
        let verify = ChallengePurpose::EmailChangeVerify;
        let approve = ChallengePurpose::EmailChangeApprove;
        assert_eq!(verify.as_str(), "email_change_verify");
        assert_eq!(approve.as_str(), "email_change_approve");
        assert_eq!(purpose_from_text("email_change_verify"), Ok(verify));
        assert_eq!(purpose_from_text("email_change_approve"), Ok(approve));
    }

    #[test]
    fn oap_7_the_purposes_of_the_authorization_flow_read_back_from_their_text() {
        let request = ChallengePurpose::OAuthAuthorizationRequest;
        let code = ChallengePurpose::OAuthAuthorizationCode;
        assert_eq!(request.as_str(), "oauth_authorization_request");
        assert_eq!(code.as_str(), "oauth_authorization_code");
        assert_eq!(purpose_from_text(request.as_str()), Ok(request));
        assert_eq!(purpose_from_text(code.as_str()), Ok(code));
    }

    #[test]
    fn oap_14_the_purpose_of_a_logout_request_reads_back_from_its_text() {
        let purpose = ChallengePurpose::OAuthLogoutRequest;
        assert_eq!(purpose.as_str(), "oauth_logout_request");
        assert_eq!(purpose_from_text("oauth_logout_request"), Ok(purpose));
    }

    #[test]
    fn pky_9_the_purpose_of_a_passkey_registration_reads_back_from_its_text() {
        let purpose = ChallengePurpose::PasskeyRegistration;
        assert_eq!(purpose.as_str(), "passkey_registration");
        assert_eq!(purpose_from_text("passkey_registration"), Ok(purpose));
    }

    #[test]
    fn pky_12_the_purposes_of_a_passkey_second_factor_and_step_up_read_back_from_their_text() {
        let pairs = [
            (
                ChallengePurpose::PasskeySecondFactor,
                "passkey_second_factor",
            ),
            (ChallengePurpose::PasskeyStepUp, "passkey_step_up"),
        ];
        for (purpose, text) in pairs {
            assert_eq!(purpose.as_str(), text);
            assert_eq!(purpose_from_text(text), Ok(purpose));
        }
    }

    #[test]
    fn pky_13_the_purpose_of_a_passkey_sign_up_reads_back_from_its_text() {
        let purpose = ChallengePurpose::PasskeySignUp;
        assert_eq!(purpose.as_str(), "passkey_sign_up");
        assert_eq!(purpose_from_text("passkey_sign_up"), Ok(purpose));
    }

    #[test]
    fn oac_14_the_purpose_of_an_id_token_sign_in_reads_back_from_its_text() {
        let purpose = ChallengePurpose::IdTokenSignIn;
        assert_eq!(purpose.as_str(), "id_token_sign_in");
        assert_eq!(purpose_from_text("id_token_sign_in"), Ok(purpose));
    }

    #[test]
    fn pky_10_the_purpose_of_a_passkey_sign_in_reads_back_from_its_text() {
        let purpose = ChallengePurpose::PasskeySignIn;
        assert_eq!(purpose.as_str(), "passkey_sign_in");
        assert_eq!(purpose_from_text("passkey_sign_in"), Ok(purpose));
    }

    #[test]
    fn pky_10_the_method_passkey_has_one_text_and_reads_back() {
        let method = AuthMethod::Passkey;
        assert_eq!(method_text(method), Ok("passkey"));
        assert_eq!(method_from_text("passkey"), Ok(method));
        assert_eq!(serde_json::to_string(&method).unwrap(), "\"passkey\"");
    }

    #[test]
    fn oac_1_the_oauth_state_purpose_reads_back_from_its_text() {
        let purpose = ChallengePurpose::OAuthState;
        assert_eq!(purpose.as_str(), "oauth_state");
        assert_eq!(purpose_from_text("oauth_state"), Ok(purpose));
    }

    #[test]
    fn ses_5_the_step_up_purpose_reads_back_from_its_text() {
        let purpose = ChallengePurpose::StepUp;
        assert_eq!(purpose.as_str(), "step_up");
        assert_eq!(purpose_from_text("step_up"), Ok(purpose));
    }

    #[test]
    fn pwl_7_the_handoff_purpose_and_method_read_back_from_their_text() {
        let purpose = ChallengePurpose::Handoff;
        assert_eq!(purpose.as_str(), "handoff");
        assert_eq!(purpose_from_text("handoff"), Ok(purpose));
        assert_eq!(method_text(AuthMethod::Handoff), Ok("handoff"));
        assert_eq!(method_from_text("handoff"), Ok(AuthMethod::Handoff));
        assert_eq!(
            serde_json::to_string(&AuthMethod::Handoff).unwrap(),
            "\"handoff\""
        );
    }

    #[test]
    fn arc_13_the_normalized_address_is_the_lowercase_form() {
        assert_eq!(
            normalized_email(&Email::new("Ada@Example.COM")),
            "ada@example.com"
        );
    }
}
