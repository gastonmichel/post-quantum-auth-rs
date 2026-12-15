//! The builder rule for a sign-in method (WS-3).
//!
//! `Auth::builder` always refuses a configuration with no sign-in method, and the error
//! names the sign-in features. A kernel test that makes an `Auth` value with no feature
//! uses the hidden constructor `Auth::builder_unchecked`. The facade tests show that the
//! real credentials feature gives a sign-in method.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::sync::Arc;

use pqauth_core::{Auth, AuthBuilder, ConfigProblem, NoBaseUrl, NoStore, SIGN_IN_FEATURES};
use pqauth_testkit::{MemoryKeyValue, TestPorts, fixtures};

/// Adds the fake ports of `ports` to `start`. The builder has no feature.
fn build(
    start: AuthBuilder<NoBaseUrl, NoStore>,
    ports: &TestPorts,
) -> Result<Auth, pqauth_core::ConfigError> {
    start
        .base_url(fixtures::BASE_URL)
        .unwrap()
        .store(ports.store.clone())
        .keyring(fixtures::keyring())
        .runtime(ports.runtime())
        .entropy(ports.entropy())
        .mailer(ports.outbox.clone())
        .key_value(MemoryKeyValue::new(Arc::new(ports.clock.clone())))
        .build()
}

#[test]
fn ws_3_the_sign_in_features_are_the_sign_in_features_of_the_facade() {
    assert_eq!(
        SIGN_IN_FEATURES,
        ["credentials", "passwordless", "oauth-client"]
    );
}

#[test]
fn ws_3_auth_builder_names_the_sign_in_features_when_no_feature_gives_a_sign_in_method() {
    let ports = TestPorts::new();
    let error = build(Auth::builder(), &ports).err().unwrap();
    assert_eq!(
        error.problems(),
        [ConfigProblem::NoSignInMethod {
            features: SIGN_IN_FEATURES
        }]
    );
    let text = error.to_string();
    assert!(
        text.contains("credentials, passwordless, oauth-client"),
        "{text}"
    );
}

#[test]
fn ws_3_the_hidden_constructor_builds_an_auth_value_with_no_feature() {
    let ports = TestPorts::new();
    let auth = build(Auth::builder_unchecked(), &ports).unwrap();
    assert_eq!(auth.features().count(), 0);
}
