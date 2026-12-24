//! The passkeys through the facade: the builder method, the defaults from the base URL and the
//! routes (PKY-9, WS-3).
#![cfg(feature = "passkeys")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use pqauth::ConfigProblem;
use pqauth::passkeys::PasskeysConfig;
use pqauth::prelude::*;
use pqauth_testkit::{TestPorts, builder};

#[test]
fn pky_9_the_builder_method_adds_the_routes_with_the_defaults_of_the_base_url() {
    let ports = TestPorts::new();
    let auth = builder(&ports)
        .unwrap()
        .passkeys(PasskeysConfig::new("Example"))
        .build()
        .unwrap();
    let paths: Vec<&str> = auth.routes().map(|route| route.path).collect();
    for path in [
        "/v1/passkeys/registration/options",
        "/v1/passkeys/registration/verify",
        "/v1/passkeys",
        "/v1/passkeys/{id}",
        // PKY-10: the sign-in with a passkey.
        "/v1/sign-in/passkey/options",
        "/v1/sign-in/passkey/verify",
    ] {
        assert!(paths.contains(&path), "{path}");
    }
}

#[test]
fn pky_9_the_builder_method_checks_the_configuration() {
    let ports = TestPorts::new();
    let mut config = PasskeysConfig::new("Example");
    config.rp_id = Some("other.example".to_owned());
    let error = builder(&ports)
        .unwrap()
        .passkeys(config)
        .build()
        .err()
        .unwrap();
    let origins = error.problems().iter().any(|problem| {
        matches!(
            problem,
            ConfigProblem::SettingOutOfRange {
                setting: "origins",
                ..
            }
        )
    });
    assert!(origins, "{error:?}");
}

/// Adds the passkeys to `builder`. The function compiles only if the store `T` implements the
/// repository trait of the feature (STO-2).
fn with_passkeys<T>(
    builder: pqauth::AuthBuilder<pqauth::BaseUrl, pqauth::WithStore<T>>,
) -> Result<pqauth::Auth, pqauth::ConfigError>
where
    T: pqauth::Store + pqauth::passkeys::store::PasskeyStore + Clone,
{
    builder.passkeys(PasskeysConfig::new("Example")).build()
}

#[test]
fn ws_3_the_passkeys_feature_adds_its_sql_to_each_enabled_store() {
    let ports = TestPorts::new();
    assert!(with_passkeys(builder(&ports).unwrap()).is_ok());
    #[cfg(feature = "postgres")]
    {
        let _ = with_passkeys::<pqauth::store::postgres::PgStore>;
        let migrations = pqauth::store::postgres::MIGRATIONS;
        assert!(migrations.iter().any(|m| m.namespace == "passkeys"));
    }
    #[cfg(feature = "sqlite")]
    {
        let _ = with_passkeys::<pqauth::store::sqlite::SqliteStore>;
        let migrations = pqauth::store::sqlite::MIGRATIONS;
        assert!(migrations.iter().any(|m| m.namespace == "passkeys"));
    }
}

/// PKY-12: with the two-factor feature, the facade adds the routes of a passkey as a second
/// factor and for a step-up, and it accepts the setting `refuse_codes_with_passkey`.
#[cfg(feature = "two-factor")]
#[test]
fn pky_12_the_facade_adds_the_routes_of_a_passkey_as_a_second_factor() {
    let ports = TestPorts::new();
    let mut two_factor = pqauth::two_factor::TwoFactorConfig::default();
    two_factor.refuse_codes_with_passkey = true;
    let auth = builder(&ports)
        .unwrap()
        .passkeys(PasskeysConfig::new("Example"))
        .two_factor(two_factor)
        .build()
        .unwrap();
    let paths: Vec<&str> = auth.routes().map(|route| route.path).collect();
    for path in [
        "/v1/challenges/{id}/passkey-options",
        "/v1/reauthenticate/passkey/options",
        "/v1/two-factor/passkey",
    ] {
        assert!(paths.contains(&path), "{path}");
    }
}
