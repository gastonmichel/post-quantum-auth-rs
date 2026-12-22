//! The check of the configuration at the start (PKY-9, ARC-10).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::Arc;

use pqauth_core::feature::FeatureId;
use pqauth_core::{Auth, ConfigProblem};
use pqauth_passkeys::{PasskeysConfig, PasskeysFeature};
use pqauth_testkit::{MemoryKeyValue, TestPorts, fixtures};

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
