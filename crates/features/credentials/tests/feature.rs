//! The configuration of the credentials feature in the builder (ARC-10, CRD-7, API-10).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use pqauth_core::feature::FeatureId;
use pqauth_core::route::check_routes;
use pqauth_core::{ConfigProblem, ConfigWarning};
use pqauth_credentials::{Credentials, CredentialsConfig};
use pqauth_testkit::TestPorts;

fn feature(ports: &TestPorts) -> Credentials {
    Credentials::new(CredentialsConfig::default(), ports.store.clone())
}

#[test]
fn crd_7_the_builder_warns_when_the_credentials_feature_has_no_breach_checker() {
    let ports = TestPorts::new();
    let auth = pqauth_testkit::builder(&ports)
        .unwrap()
        .feature(feature(&ports))
        .build()
        .unwrap();
    assert!(auth.warnings().contains(&ConfigWarning::NoBreachChecker));
}

#[test]
fn arc_10_the_credentials_feature_needs_the_mailer() {
    let ports = TestPorts::new();
    let result = pqauth_core::Auth::builder()
        .base_url(pqauth_testkit::fixtures::BASE_URL)
        .unwrap()
        .store(ports.store.clone())
        .keyring(pqauth_testkit::fixtures::keyring())
        .runtime(ports.runtime())
        .entropy(ports.entropy())
        .feature(feature(&ports))
        .build();
    let error = result.err().unwrap();
    assert!(error.problems().contains(&ConfigProblem::MissingMailer {
        feature: FeatureId::Credentials
    }));
}

#[test]
fn api_10_each_route_of_the_credentials_feature_has_a_description() {
    let ports = TestPorts::new();
    let auth = pqauth_testkit::builder(&ports)
        .unwrap()
        .no_breach_check()
        .feature(feature(&ports))
        .build()
        .unwrap();
    let paths: Vec<&str> = auth.routes().map(|route| route.path).collect();
    assert!(paths.contains(&"/v1/sign-up/password"));
    assert!(paths.contains(&"/v1/email/verify"));
    assert_eq!(check_routes(auth.routes()), []);
}
