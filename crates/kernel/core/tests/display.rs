//! The hand-written `Display` texts of the errors and the redacted `Debug` forms of the
//! kernel types (POL-8).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use core::time::Duration;

use pqauth_core::ConfigWarning;
use pqauth_core::breach::BreachCheckError;
use pqauth_core::contracts::FactorKind;
use pqauth_core::devices::DenySignInInput;
use pqauth_core::events::SinkError;
use pqauth_core::hooks::HookError;
use pqauth_core::mail::DeliveryError;
use pqauth_core::operation::ClientState;
use pqauth_core::ports::KvError;
use pqauth_core::sign_in::{ChallengeView, VerifyChallengeInput};
use pqauth_core::store::StoreError;
use pqauth_testkit::fixtures;
use pqauth_types::{ChallengeId, Timestamp};

const SECRET: &str = "pqc_a-secret-that-must-not-show";

/// Makes sure that each text in `texts` is not empty and is different from the other texts.
///
/// POL-8 gives no wording. The variants of these errors hold no data and no secret. Thus the
/// text must only name the variant.
fn assert_texts(texts: &[String]) {
    for (n, text) in texts.iter().enumerate() {
        assert!(!text.trim().is_empty(), "{texts:?}");
        assert!(!texts[..n].contains(text), "{texts:?}");
    }
}

#[test]
fn pol_8_each_config_warning_has_its_display_text() {
    assert_texts(&[
        ConfigWarning::NoEventSink.to_string(),
        ConfigWarning::NoBreachChecker.to_string(),
    ]);
}

#[test]
fn pol_8_the_breach_check_error_has_its_display_text() {
    assert_texts(&[BreachCheckError.to_string()]);
}

#[test]
fn pol_8_the_sink_error_has_its_display_text() {
    assert_texts(&[SinkError.to_string()]);
}

#[test]
fn pol_8_the_hook_error_has_its_display_text() {
    assert_texts(&[HookError.to_string()]);
}

#[test]
fn pol_8_each_delivery_error_has_its_display_text() {
    assert_texts(&[
        DeliveryError::Temporary.to_string(),
        DeliveryError::Permanent.to_string(),
    ]);
}

#[test]
fn pol_8_the_key_value_error_has_its_display_text() {
    assert_texts(&[KvError::Unavailable.to_string()]);
}

#[test]
fn pol_8_each_store_error_has_its_display_text() {
    assert_texts(&[
        StoreError::Unavailable.to_string(),
        StoreError::Constraint.to_string(),
        StoreError::InvalidRow.to_string(),
        StoreError::Deleted.to_string(),
    ]);
}

/// Makes sure that `text` is the redacted `Debug` form of a `name` value.
fn assert_redacted(text: &str, name: &str) {
    assert!(text.starts_with(name), "{text}");
    assert!(text.contains("[REDACTED]"), "{text}");
    assert!(!text.contains(SECRET), "{text}");
}

#[test]
fn pol_8_the_debug_form_of_the_deny_input_hides_the_token() {
    let input: DenySignInInput =
        serde_json::from_value(serde_json::json!({ "token": SECRET })).unwrap();
    assert_redacted(&format!("{input:?}"), "DenySignInInput");
}

#[test]
fn pol_8_the_debug_form_of_a_client_state_hides_the_value() {
    let state = ClientState {
        name: "__Host-pqauth.challenge",
        value: Some(String::from(SECRET)),
        max_age: Duration::from_mins(15),
    };
    let text = format!("{state:?}");
    assert_redacted(&text, "ClientState");
    assert!(text.contains("__Host-pqauth.challenge"), "{text}");
}

#[test]
fn pol_8_the_debug_form_of_a_challenge_view_hides_the_binding() {
    let micros = i64::try_from(fixtures::START.as_micros()).unwrap();
    let at = Timestamp::from_unix_micros(micros).unwrap();
    let view = ChallengeView {
        id: ChallengeId::new(at, [7; 10]).unwrap(),
        methods: vec![FactorKind::Totp],
        expires_at: at,
        trust_device_available: false,
        binding: Some(String::from(SECRET)),
    };
    assert_redacted(&format!("{view:?}"), "ChallengeView");
}

#[test]
fn pol_8_the_debug_form_of_the_challenge_answer_hides_the_token() {
    let input = VerifyChallengeInput {
        method: FactorKind::DeviceConfirmation,
        token: Some(String::from(SECRET)),
        trust_device: false,
    };
    assert_redacted(&format!("{input:?}"), "VerifyChallengeInput");
}
