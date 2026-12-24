//! The configuration of the two-factor feature in the builder (ARC-10, API-10).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use pqauth_core::ConfigProblem;
use pqauth_core::ErrorCode;
use pqauth_core::feature::FeatureId;
use pqauth_core::route::check_routes;
use pqauth_testkit::TestPorts;
use pqauth_two_factor::{TwoFactor, TwoFactorConfig};

fn feature(ports: &TestPorts) -> TwoFactor {
    TwoFactor::new(TwoFactorConfig::default(), ports.store.clone())
}

#[test]
fn tfa_8_the_two_factor_feature_needs_the_mailer() {
    let ports = TestPorts::new();
    let result = pqauth_core::Auth::builder_unchecked()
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
        feature: FeatureId::TwoFactor
    }));
}

#[test]
fn api_10_each_route_of_the_two_factor_feature_has_its_operation_and_its_errors() {
    let ports = TestPorts::new();
    let auth = pqauth_testkit::builder(&ports)
        .unwrap()
        .feature(feature(&ports))
        .build()
        .unwrap();
    assert_eq!(check_routes(auth.routes()), []);
    let routes: Vec<_> = auth
        .routes()
        .filter(|route| route.path.starts_with("/v1/two-factor"))
        .collect();
    // PKY-12 added `POST` and `DELETE /v1/two-factor/passkey`.
    assert_eq!(routes.len(), 8);
    let mut operations: Vec<&str> = routes
        .iter()
        .map(|route| route.operation.as_str())
        .collect();
    operations.sort_unstable();
    operations.dedup();
    assert_eq!(operations.len(), 8);
    for route in routes {
        let errors = (route.describe)().errors;
        assert!(
            errors.contains(&ErrorCode::Unauthenticated),
            "{}",
            route.path
        );
        assert!(errors.contains(&ErrorCode::RateLimited), "{}", route.path);
    }
}
