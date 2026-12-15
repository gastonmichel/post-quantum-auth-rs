//! The tests of the breach-check port and of its builder warning (CRD-7).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use pqauth_core::feature::{Feature, FeatureId, RawInput, RawReply};
use pqauth_core::operation::OperationId;
use pqauth_core::ports::BoxFuture;
use pqauth_core::route::Route;
use pqauth_core::{AuthError, ConfigWarning, Cx, ErrorCode};
use pqauth_testkit::{FakeBreachChecker, TestPorts, now_or_never};
use pqauth_types::Secret;

/// A feature that sets passwords.
struct PasswordFeature;

impl Feature for PasswordFeature {
    fn id(&self) -> FeatureId {
        FeatureId::Credentials
    }

    fn routes(&self) -> &'static [Route] {
        &[]
    }

    fn contracts(&self, _reg: &mut pqauth_core::contracts::Contracts) {}

    fn call<'a>(
        &'a self,
        _cx: &'a Cx<'a>,
        _op: OperationId,
        _input: RawInput<'a>,
    ) -> BoxFuture<'a, Result<RawReply, AuthError>> {
        Box::pin(async { Err(AuthError::new(ErrorCode::NotFound)) })
    }

    fn sets_passwords(&self) -> bool {
        true
    }
}

#[test]
fn crd_7_the_builder_warns_when_a_feature_sets_passwords_and_no_breach_checker_is_configured() {
    let ports = TestPorts::new();
    let auth = pqauth_testkit::builder(&ports)
        .unwrap()
        .feature(PasswordFeature)
        .build()
        .unwrap();
    assert!(auth.warnings().contains(&ConfigWarning::NoBreachChecker));
    assert!(auth.breach_checker().is_none());
}

#[test]
fn crd_7_with_no_feature_that_sets_passwords_the_builder_gives_no_breach_warning() {
    let ports = TestPorts::new();
    let auth = pqauth_testkit::builder(&ports).unwrap().build().unwrap();
    assert!(!auth.warnings().contains(&ConfigWarning::NoBreachChecker));
}

#[test]
fn crd_7_a_configured_breach_checker_stops_the_warning_and_the_auth_handle_gives_it() {
    let ports = TestPorts::new();
    let auth = pqauth_testkit::builder(&ports)
        .unwrap()
        .feature(PasswordFeature)
        .breach_checker(FakeBreachChecker::new(["correct horse battery staple"]))
        .build()
        .unwrap();
    assert!(!auth.warnings().contains(&ConfigWarning::NoBreachChecker));
    let checker = auth.breach_checker().unwrap();
    let leaked = Secret::new(String::from("correct horse battery staple"));
    let other = Secret::new(String::from("a password that nobody leaked"));
    assert_eq!(
        now_or_never(checker.is_breached(&leaked)).unwrap(),
        Ok(true)
    );
    assert_eq!(
        now_or_never(checker.is_breached(&other)).unwrap(),
        Ok(false)
    );
}

#[test]
fn crd_7_a_setting_of_the_configuration_stops_the_warning() {
    let ports = TestPorts::new();
    let auth = pqauth_testkit::builder(&ports)
        .unwrap()
        .feature(PasswordFeature)
        .no_breach_check()
        .build()
        .unwrap();
    assert!(!auth.warnings().contains(&ConfigWarning::NoBreachChecker));
    assert!(auth.breach_checker().is_none());
}

/// A feature that does not say if it sets passwords.
struct OtherFeature;

impl Feature for OtherFeature {
    fn id(&self) -> FeatureId {
        FeatureId::Admin
    }

    fn routes(&self) -> &'static [Route] {
        &[]
    }

    fn contracts(&self, _reg: &mut pqauth_core::contracts::Contracts) {}

    fn call<'a>(
        &'a self,
        _cx: &'a Cx<'a>,
        _op: OperationId,
        _input: RawInput<'a>,
    ) -> BoxFuture<'a, Result<RawReply, AuthError>> {
        Box::pin(async { Err(AuthError::new(ErrorCode::NotFound)) })
    }
}

#[test]
fn crd_7_a_feature_sets_no_passwords_when_it_does_not_say_so() {
    assert!(!OtherFeature.sets_passwords());
    let ports = TestPorts::new();
    let auth = pqauth_testkit::builder(&ports)
        .unwrap()
        .feature(OtherFeature)
        .build()
        .unwrap();
    assert!(!auth.warnings().contains(&ConfigWarning::NoBreachChecker));
}
