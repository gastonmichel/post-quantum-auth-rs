//! The builder rule of the `CredentialLock` contract (ARC-5, SES-11).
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

/// A feature that holds a first factor, with or without a `CredentialLock`.
struct FirstFactor {
    lock: bool,
}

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
        if self.lock {
            reg.credential_lock(Arc::new(Lock));
        }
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
fn arc_5_the_builder_refuses_a_first_factor_with_no_credential_lock() {
    let ports = TestPorts::new();
    let result = pqauth_testkit::builder(&ports)
        .unwrap()
        .feature(FirstFactor { lock: false })
        .build();
    let error = result.err().unwrap();
    assert_eq!(error.problems(), [ConfigProblem::NoCredentialLock]);
}

#[test]
fn arc_5_the_builder_accepts_a_first_factor_with_a_credential_lock() {
    let ports = TestPorts::new();
    let auth = pqauth_testkit::builder(&ports)
        .unwrap()
        .feature(FirstFactor { lock: true })
        .build()
        .unwrap();
    assert_eq!(auth.contracts().credential_locks().len(), 1);
}
