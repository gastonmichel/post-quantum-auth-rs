//! The checks of the builder for the configuration of the feature (PWL-1, PWL-2, SES-10).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use core::time::Duration;

use pqauth_core::feature::FeatureId;
use pqauth_core::{ConfigProblem, ConfigWarning};
use pqauth_passwordless::{Passwordless, PasswordlessConfig};
use pqauth_testkit::TestPorts;

fn build(config: PasswordlessConfig) -> Result<pqauth_core::Auth, pqauth_core::ConfigError> {
    let ports = TestPorts::new();
    let feature = Passwordless::new(config, ports.store.clone());
    pqauth_testkit::builder(&ports)
        .unwrap()
        .feature(feature)
        .build()
}

fn lifetime(minutes: u64) -> PasswordlessConfig {
    let mut config = PasswordlessConfig::default();
    config.lifetime = Duration::from_secs(minutes * 60);
    config
}

#[test]
fn pwl_1_build_refuses_a_lifetime_out_of_the_range_of_5_to_30_minutes() {
    for minutes in [0, 4, 31, 24 * 60] {
        let error = build(lifetime(minutes)).err().unwrap();
        assert_eq!(
            error.problems(),
            [ConfigProblem::SettingOutOfRange {
                feature: FeatureId::Passwordless,
                setting: "lifetime",
            }],
            "{minutes} minutes"
        );
    }
}

#[test]
fn pwl_1_build_accepts_a_lifetime_of_5_to_30_minutes() {
    for minutes in [5, 10, 30] {
        assert!(build(lifetime(minutes)).is_ok(), "{minutes} minutes");
    }
}

#[test]
fn ses_10_a_relaxed_same_device_setting_gives_a_warning() {
    let mut config = PasswordlessConfig::default();
    config.same_device = false;
    let auth = build(config).unwrap();
    assert!(auth.warnings().contains(&ConfigWarning::RelayableCode {
        feature: FeatureId::Passwordless
    }));
}

#[test]
fn pwl_2_the_default_configuration_gives_no_warning_about_a_code() {
    let auth = build(PasswordlessConfig::default()).unwrap();
    assert!(
        !auth
            .warnings()
            .iter()
            .any(|warning| matches!(warning, ConfigWarning::RelayableCode { .. }))
    );
}
