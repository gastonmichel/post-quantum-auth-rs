//! The tests of the feature contract and of the kernel contracts (ARC-4, ARC-5, API-10).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod support;

use std::sync::Arc;

use pqauth_core::contracts::{Authenticated, GateDecision, KernelEvent};
use pqauth_core::feature::{FeatureId, RawInput};
use pqauth_core::{Caller, Cx};
use pqauth_testkit::{TestPorts, fixtures, now_or_never};
use support::{EventLog, GateFeature, MailFeature, Ping};

#[test]
fn arc_4_the_route_table_of_auth_has_the_routes_of_each_feature() {
    let ports = TestPorts::new();
    let auth = pqauth_testkit::builder(&ports)
        .unwrap()
        .feature(MailFeature)
        .build()
        .unwrap();
    let paths: Vec<&str> = auth.routes().map(|route| route.path).collect();
    assert_eq!(paths, ["/v1/ping"]);
}

#[test]
fn arc_4_the_kernel_calls_the_operation_of_a_feature_with_a_context() {
    use pqauth_core::operation::Operation;

    let ports = TestPorts::new();
    let auth = pqauth_testkit::builder(&ports)
        .unwrap()
        .feature(MailFeature)
        .build()
        .unwrap();
    let cx = Cx::new(&auth, Caller::default());
    let feature = auth.features().next().unwrap();
    let reply = now_or_never(feature.call(&cx, Ping::ID, RawInput { body: b"" }))
        .unwrap()
        .unwrap();
    assert_eq!(reply.body, b"7");
    assert_eq!(cx.auth().base_url().as_str(), fixtures::BASE_URL);
}

#[test]
fn arc_4_each_feature_id_has_its_own_namespace() {
    let mut names: Vec<&str> = FeatureId::ALL.iter().map(|id| id.as_str()).collect();
    assert_eq!(FeatureId::Credentials.as_str(), "credentials");
    assert_eq!(FeatureId::TwoFactor.as_str(), "two_factor");
    names.sort_unstable();
    names.dedup();
    assert_eq!(names.len(), FeatureId::ALL.len());
}

#[test]
fn arc_5_the_builder_collects_the_contracts_that_each_feature_registers() {
    let ports = TestPorts::new();
    let log = Arc::new(EventLog::default());
    let auth = pqauth_testkit::builder(&ports)
        .unwrap()
        .feature(GateFeature { log: log.clone() })
        .build()
        .unwrap();
    let contracts = auth.contracts();
    assert_eq!(contracts.sign_in_gates().len(), 1);
    assert_eq!(contracts.listeners().len(), 1);
    assert_eq!(contracts.factor_verifiers().len(), 0);
    assert_eq!(contracts.credential_resolvers().len(), 0);
    assert_eq!(contracts.session_enrichers().len(), 0);

    let cx = Cx::new(&auth, Caller::default());
    let user_id = fixtures::user_id(1);
    let attempt = Authenticated::new(user_id);
    let decision = now_or_never(contracts.sign_in_gates()[0].check(&cx, &attempt))
        .unwrap()
        .unwrap();
    assert!(matches!(decision, GateDecision::Challenge(methods) if methods.len() == 1));

    let event = KernelEvent::UserCreated(user_id);
    now_or_never(contracts.listeners()[0].on(&cx, &event))
        .unwrap()
        .unwrap();
    assert_eq!(log.0.lock().unwrap().as_slice(), [event]);
}

#[test]
fn aky_3_the_keys_of_each_kind_of_owner_have_one_feature_identity() {
    let names = FeatureId::ALL.iter().map(|id| id.as_str());
    let keys: Vec<&str> = names.filter(|name| name.contains("api_keys")).collect();
    assert_eq!(keys, ["api_keys"]);
}
