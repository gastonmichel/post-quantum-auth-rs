//! The tests of the facade: the builder, the cargo features and the re-exports (WS-3).
//!
//! CI runs these tests with each set of cargo features. Some tests apply only to one set.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::sync::Arc;

use pqauth::{AuthBuilder, BaseUrl, ConfigProblem, WithStore};
use pqauth_testkit::{MemoryKeyValue, TestPorts, fixtures};

/// A facade builder with the fake ports and no feature.
fn builder(ports: &TestPorts) -> AuthBuilder<BaseUrl, WithStore> {
    pqauth::builder()
        .base_url(fixtures::BASE_URL)
        .unwrap()
        .store(ports.store.clone())
        .keyring(fixtures::keyring())
        .runtime(ports.runtime())
        .entropy(ports.entropy())
        .mailer(ports.outbox.clone())
        .key_value(MemoryKeyValue::new(Arc::new(ports.clock.clone())))
}

#[test]
fn ws_3_build_without_a_sign_in_method_names_the_sign_in_features() {
    let ports = TestPorts::new();
    let error = builder(&ports).build().err().unwrap();
    assert_eq!(
        error.problems(),
        [ConfigProblem::NoSignInMethod {
            features: &["credentials"]
        }]
    );
}

#[cfg(feature = "credentials")]
#[test]
fn ws_3_the_credentials_feature_gives_a_sign_in_method() {
    use pqauth::credentials::{Credentials, CredentialsConfig};
    let ports = TestPorts::new();
    let result = builder(&ports)
        .no_breach_check()
        .feature(Credentials::new(
            CredentialsConfig::default(),
            ports.store.clone(),
        ))
        .build();
    assert!(result.is_ok(), "{:?}", result.err());
}

#[cfg(all(feature = "postgres", not(feature = "credentials")))]
#[test]
fn ws_3_the_postgres_store_has_no_credentials_sql_without_the_credentials_feature() {
    let migrations = pqauth::store::postgres::MIGRATIONS;
    assert!(!migrations.iter().any(|m| m.namespace == "credentials"));
}

#[cfg(all(feature = "postgres", feature = "credentials"))]
#[test]
fn ws_3_the_credentials_feature_adds_the_credentials_sql_to_the_postgres_store() {
    let migrations = pqauth::store::postgres::MIGRATIONS;
    assert!(migrations.iter().any(|m| m.namespace == "credentials"));
}

#[cfg(all(feature = "sqlite", not(feature = "credentials")))]
#[test]
fn ws_3_the_sqlite_store_has_no_credentials_sql_without_the_credentials_feature() {
    let migrations = pqauth::store::sqlite::MIGRATIONS;
    assert!(!migrations.iter().any(|m| m.namespace == "credentials"));
}

#[cfg(all(feature = "sqlite", feature = "credentials"))]
#[test]
fn ws_3_the_credentials_feature_adds_the_credentials_sql_to_the_sqlite_store() {
    let migrations = pqauth::store::sqlite::MIGRATIONS;
    assert!(migrations.iter().any(|m| m.namespace == "credentials"));
}
