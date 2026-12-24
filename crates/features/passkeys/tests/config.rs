//! The check of the configuration at the start (PKY-9, ARC-10).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::Arc;

use pqauth_core::feature::FeatureId;
use pqauth_core::{Auth, ConfigProblem, ConfigWarning};
use pqauth_passkeys::{PasskeysConfig, PasskeysFeature};
use pqauth_testkit::{FakeForeignVerifier, MemoryKeyValue, TestPorts, fixtures};

fn problems(config: PasskeysConfig, mailer: bool) -> Vec<ConfigProblem> {
    let ports = TestPorts::new();
    let mut builder = Auth::builder_unchecked()
        .base_url(fixtures::BASE_URL)
        .unwrap()
        .store(ports.store.clone())
        .keyring(fixtures::keyring())
        .runtime(ports.runtime())
        .entropy(ports.entropy())
        .key_value(MemoryKeyValue::new(Arc::new(ports.clock.clone())));
    let feature = PasskeysFeature::new(config, builder.base_url_value(), ports.store.clone());
    builder = builder.feature(feature);
    if mailer {
        builder = builder.mailer(ports.outbox.clone());
    }
    match builder.build() {
        Ok(_) => Vec::new(),
        Err(error) => error.problems().to_vec(),
    }
}

#[test]
fn pky_9_the_server_starts_with_the_defaults() {
    assert_eq!(problems(PasskeysConfig::new("Example"), true), []);
}

#[test]
fn pky_9_the_server_does_not_start_with_a_wrong_setting() {
    let mut config = PasskeysConfig::new("Example");
    config.origins = Some(Vec::new());
    assert_eq!(
        problems(config, true),
        [ConfigProblem::SettingOutOfRange {
            feature: FeatureId::Passkeys,
            setting: "origins",
        }]
    );
}

#[test]
fn pky_9_the_feature_must_have_a_mailer() {
    assert_eq!(
        problems(PasskeysConfig::new("Example"), false),
        [ConfigProblem::MissingMailer {
            feature: FeatureId::Passkeys,
        }]
    );
}

/// Gives the problems of a configuration with the sign-up with a passkey on, with and with no
/// credentials feature (PKY-13).
fn sign_up_problems(credentials: bool) -> Vec<ConfigProblem> {
    let ports = TestPorts::new();
    let mut config = PasskeysConfig::new("Example");
    config.sign_up_with_passkey = true;
    let mut builder = pqauth_testkit::builder(&ports).unwrap();
    let feature = PasskeysFeature::new(config, builder.base_url_value(), ports.store.clone());
    builder = builder.feature(feature);
    if credentials {
        let config = pqauth_credentials::CredentialsConfig::default();
        builder = builder.feature(pqauth_credentials::Credentials::new(
            config,
            ports.store.clone(),
        ));
    }
    match builder.build() {
        Ok(_) => Vec::new(),
        Err(error) => error.problems().to_vec(),
    }
}

#[test]
fn pky_13_the_sign_up_with_a_passkey_is_off_by_default() {
    assert!(!PasskeysConfig::new("Example").sign_up_with_passkey);
}

#[test]
fn pky_13_the_setting_must_have_the_credentials_feature() {
    assert_eq!(
        sign_up_problems(false),
        [ConfigProblem::MissingFeature {
            feature: FeatureId::Passkeys,
            necessary: FeatureId::Credentials,
        }]
    );
    assert_eq!(sign_up_problems(true), []);
}

#[test]
fn pky_13_the_capabilities_document_says_if_the_setting_is_on() {
    for on in [false, true] {
        let ports = TestPorts::new();
        let mut config = PasskeysConfig::new("Example");
        config.sign_up_with_passkey = on;
        let builder = pqauth_testkit::builder(&ports).unwrap();
        let feature = PasskeysFeature::new(config, builder.base_url_value(), ports.store.clone());
        let credentials = pqauth_credentials::Credentials::new(
            pqauth_credentials::CredentialsConfig::default(),
            ports.store.clone(),
        );
        let auth = builder
            .feature(feature)
            .feature(credentials)
            .build()
            .unwrap();
        let document = pqauth_core::deployment::capabilities(&auth);
        assert_eq!(document.sign_up_with_passkey, Some(on));
    }
}

#[test]
fn pky_13_with_no_passkeys_feature_the_document_has_no_value() {
    let ports = TestPorts::new();
    let auth = pqauth_testkit::builder(&ports)
        .unwrap()
        .feature(pqauth_credentials::Credentials::new(
            pqauth_credentials::CredentialsConfig::default(),
            ports.store.clone(),
        ))
        .build()
        .unwrap();
    let document = pqauth_core::deployment::capabilities(&auth);
    assert_eq!(document.sign_up_with_passkey, None);
}

/// Gives the `Auth` value with the passkeys feature of `config`.
fn auth_with(config: PasskeysConfig) -> Auth {
    let ports = TestPorts::new();
    let builder = pqauth_testkit::builder(&ports).unwrap();
    let feature = PasskeysFeature::new(config, builder.base_url_value(), ports.store.clone());
    builder.feature(feature).build().unwrap()
}

#[test]
fn pky_14_without_the_verifier_the_server_accepts_only_ml_dsa_passkeys() {
    let config = PasskeysConfig::new("Example");
    assert!(config.classical_verifier.is_none());
    let auth = auth_with(config);
    let document = pqauth_core::deployment::capabilities(&auth);
    assert_eq!(document.classical_passkeys, Some(false));
    assert!(!auth.warnings().contains(&ConfigWarning::ClassicalPasskeys));
}

#[test]
fn pky_14_with_the_verifier_the_server_gives_a_warning_at_the_start() {
    let mut config = PasskeysConfig::new("Example");
    config.classical_verifier = Some(Arc::new(FakeForeignVerifier::new()));
    let auth = auth_with(config);
    assert!(auth.warnings().contains(&ConfigWarning::ClassicalPasskeys));
    // PKY-3: the capabilities document says if the server accepts classical passkeys.
    let document = pqauth_core::deployment::capabilities(&auth);
    assert_eq!(document.classical_passkeys, Some(true));
}

#[test]
fn pky_14_with_no_passkeys_feature_the_document_has_no_value_for_classical_passkeys() {
    let ports = TestPorts::new();
    let auth = pqauth_testkit::builder(&ports)
        .unwrap()
        .feature(pqauth_credentials::Credentials::new(
            pqauth_credentials::CredentialsConfig::default(),
            ports.store.clone(),
        ))
        .build()
        .unwrap();
    let document = pqauth_core::deployment::capabilities(&auth);
    assert_eq!(document.classical_passkeys, None);
}
