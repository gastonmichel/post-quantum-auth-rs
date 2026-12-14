//! The builder rule for a sign-in method (WS-3).
//!
//! The facade tells the builder the names of its features that give a sign-in method.
//! Then `build` fails if no registered feature holds a first factor.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::sync::Arc;

use pqauth_core::contracts::{Contracts, CredentialLock};
use pqauth_core::feature::{Feature, FeatureId, RawInput, RawReply};
use pqauth_core::operation::OperationId;
use pqauth_core::ports::BoxFuture;
use pqauth_core::route::Route;
use pqauth_core::{AuthError, ConfigProblem, Cx, ErrorCode};
use pqauth_testkit::TestPorts;
use pqauth_types::UserId;

/// The facade features that give a sign-in method, in this test.
const SIGN_IN_FEATURES: &[&str] = &["credentials", "passwordless"];

/// A feature that holds a first factor and registers a `CredentialLock`.
struct FirstFactor;

struct Lock;

impl CredentialLock for Lock {
    fn lock<'a>(&'a self, _cx: &'a Cx<'a>, _user: UserId) -> BoxFuture<'a, Result<(), AuthError>> {
        Box::pin(async { Ok(()) })
    }
}

impl Feature for FirstFactor {
    fn id(&self) -> FeatureId {
        FeatureId::Credentials
    }

    fn routes(&self) -> &'static [Route] {
        &[]
    }

    fn contracts(&self, reg: &mut Contracts) {
        reg.credential_lock(Arc::new(Lock));
    }

    fn call<'a>(
        &'a self,
        _cx: &'a Cx<'a>,
        _op: OperationId,
        _input: RawInput<'a>,
    ) -> BoxFuture<'a, Result<RawReply, AuthError>> {
        Box::pin(async { Err(AuthError::new(ErrorCode::NotFound)) })
    }

    fn holds_first_factor(&self) -> bool {
        true
    }
}

#[test]
fn ws_3_build_names_the_sign_in_features_when_no_feature_gives_a_sign_in_method() {
    let ports = TestPorts::new();
    let result = pqauth_testkit::builder(&ports)
        .unwrap()
        .require_sign_in_method(SIGN_IN_FEATURES)
        .build();
    let error = result.err().unwrap();
    assert_eq!(
        error.problems(),
        [ConfigProblem::NoSignInMethod {
            features: SIGN_IN_FEATURES
        }]
    );
    let text = error.to_string();
    assert!(text.contains("credentials"), "{text}");
    assert!(text.contains("passwordless"), "{text}");
}

#[test]
fn ws_3_build_accepts_a_feature_that_holds_a_first_factor_as_the_sign_in_method() {
    let ports = TestPorts::new();
    let result = pqauth_testkit::builder(&ports)
        .unwrap()
        .require_sign_in_method(SIGN_IN_FEATURES)
        .feature(FirstFactor)
        .build();
    assert!(result.is_ok(), "{:?}", result.err());
}
