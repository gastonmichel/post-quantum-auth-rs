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

#[test]
fn oac_5_a_verified_address_is_a_first_factor_of_the_feature() {
    use pqauth_core::contracts::has_first_factor_outside;
    use pqauth_core::user::User;
    use pqauth_core::{Caller, Cx};
    use pqauth_testkit::{fixtures, now_or_never};
    use pqauth_types::{Email, Timestamp};

    let ports = TestPorts::new();
    let feature = Passwordless::new(PasswordlessConfig::default(), ports.store.clone());
    let auth = pqauth_testkit::builder(&ports)
        .unwrap()
        .feature(feature)
        .build()
        .unwrap();
    let ask = |n: u8, email: Option<&str>, verified: bool| {
        let id = fixtures::user_id(n);
        ports.store.insert_user(User {
            id,
            email: email.map(Email::new),
            email_verified_at: verified.then(|| Timestamp::from_unix_micros(1).unwrap()),
            name: None,
        });
        let cx = Cx::new(&auth, Caller::default());
        now_or_never(has_first_factor_outside(&cx, id, FeatureId::OAuthClient))
            .unwrap()
            .unwrap()
    };
    assert!(ask(1, Some("user1@example.com"), true));
    assert!(!ask(2, Some("user2@example.com"), false));
    assert!(!ask(3, None, false));
    // An unknown user, or a deleted user, has no first factor.
    let cx = Cx::new(&auth, Caller::default());
    let unknown = has_first_factor_outside(&cx, fixtures::user_id(9), FeatureId::OAuthClient);
    assert!(!now_or_never(unknown).unwrap().unwrap());
}

#[test]
fn ses_10_the_capabilities_document_shows_a_typed_code() {
    for (same_device, methods) in [
        (true, vec!["email_link"]),
        (false, vec!["email_link", "email_code"]),
    ] {
        let mut config = PasswordlessConfig::default();
        config.same_device = same_device;
        let document = pqauth_core::deployment::capabilities(&build(config).unwrap());
        assert_eq!(document.sign_in_methods, methods);
        assert_eq!(document.relaxed_device_confirmation, !same_device);
    }
}
