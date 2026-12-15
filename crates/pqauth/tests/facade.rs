//! The tests of the facade: the builder, the cargo features and the re-exports (WS-3).
//!
//! CI runs these tests with each set of cargo features. Some tests apply only to one set.
//!
//! A test here does not assert that a store crate has no SQL of a feature. Cargo unifies
//! the features of a shared dependency over the crates of one build. Thus a different
//! crate can enable a feature of the store crate. `cargo xtask check-graph` examines the
//! facade manifest for that rule (WS-3, STO-2).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::sync::Arc;

#[cfg(feature = "credentials")]
use pqauth::prelude::*;
use pqauth::{AuthBuilder, BaseUrl, ConfigProblem, WithStore};
use pqauth_testkit::{MemoryKeyValue, MemoryStore, TestPorts, fixtures};

/// Adds the fake ports of `$ports` to the builder `$start`. The builder has no feature.
macro_rules! configured {
    ($start:expr, $ports:expr) => {
        $start
            .base_url(fixtures::BASE_URL)
            .unwrap()
            .store($ports.store.clone())
            .keyring(fixtures::keyring())
            .runtime($ports.runtime())
            .entropy($ports.entropy())
            .mailer($ports.outbox.clone())
            .key_value(MemoryKeyValue::new(Arc::new($ports.clock.clone())))
    };
}

/// A facade builder with the fake ports and no feature.
fn builder(ports: &TestPorts) -> AuthBuilder<BaseUrl, WithStore<MemoryStore>> {
    configured!(pqauth::builder(), ports)
}

#[test]
fn ws_3_the_facade_and_the_kernel_have_one_auth_type() {
    // A compile test: a `pqauth::Auth` value is a `pqauth_core::Auth` value. Thus an
    // application gives it to a crate such as `pqauth-http` with no conversion.
    fn adapter(auth: pqauth_core::Auth) -> pqauth_core::Auth {
        auth
    }
    let _: fn(pqauth::Auth) -> pqauth_core::Auth = adapter;
    let _: fn() -> pqauth_core::AuthBuilder<pqauth::NoBaseUrl, pqauth::NoStore> = pqauth::builder;
    let _: fn() -> pqauth::AuthBuilder<pqauth::NoBaseUrl, pqauth::NoStore> =
        pqauth_core::Auth::builder;
}

#[test]
fn ws_3_auth_builder_of_the_facade_names_the_sign_in_features_without_a_sign_in_method() {
    // ARC-10 shows `pqauth::Auth::builder()` as the entry of an application.
    let ports = TestPorts::new();
    let error = configured!(pqauth::Auth::builder(), ports)
        .build()
        .err()
        .unwrap();
    assert_eq!(
        error.problems(),
        [ConfigProblem::NoSignInMethod {
            features: &["credentials", "passwordless"]
        }]
    );
}

#[test]
fn ws_3_build_without_a_sign_in_method_names_the_sign_in_features() {
    let ports = TestPorts::new();
    let error = builder(&ports).build().err().unwrap();
    assert_eq!(
        error.problems(),
        [ConfigProblem::NoSignInMethod {
            features: &["credentials", "passwordless"]
        }]
    );
}

#[cfg(feature = "credentials")]
#[test]
fn ws_3_the_credentials_feature_gives_a_sign_in_method() {
    // ARC-4: one method for each feature. The store of the builder is also the store
    // of the feature (STO-2).
    use pqauth::credentials::CredentialsConfig;
    let ports = TestPorts::new();
    let result = builder(&ports)
        .no_breach_check()
        .credentials(CredentialsConfig::default())
        .build();
    let auth = result.unwrap();
    assert!(auth.routes().count() > 0);
}

#[cfg(feature = "credentials")]
#[test]
fn ws_3_arc_10_auth_builder_takes_the_credentials_feature_and_its_auth_goes_to_the_http_service() {
    // ARC-10 starts with `pqauth::Auth::builder()`. The `Auth` value goes to
    // `pqauth-http` with no `.into()` (WS-3).
    use pqauth::credentials::CredentialsConfig;
    let ports = TestPorts::new();
    let auth: pqauth::Auth = configured!(pqauth::Auth::builder(), ports)
        .no_breach_check()
        .credentials(CredentialsConfig::default())
        .build()
        .unwrap();
    let _service: pqauth_http::AuthServiceBuilder = pqauth_http::AuthService::builder(auth.clone());
    assert!(auth.routes().count() > 0);
}

#[cfg(all(feature = "postgres", feature = "credentials"))]
#[test]
fn ws_3_the_credentials_feature_adds_the_credentials_sql_to_the_postgres_store() {
    let migrations = pqauth::store::postgres::MIGRATIONS;
    assert!(migrations.iter().any(|m| m.namespace == "credentials"));
}

#[cfg(all(feature = "sqlite", feature = "credentials"))]
#[test]
fn ws_3_the_credentials_feature_adds_the_credentials_sql_to_the_sqlite_store() {
    let migrations = pqauth::store::sqlite::MIGRATIONS;
    assert!(migrations.iter().any(|m| m.namespace == "credentials"));
}
