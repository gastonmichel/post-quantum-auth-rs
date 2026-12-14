//! The status of the root key versions (CRY-3).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::sync::Arc;

use pqauth_core::contracts::{Contracts, KeyUse};
use pqauth_core::feature::{Feature, FeatureId, RawInput, RawReply};
use pqauth_core::keys::KeyVersionStatus;
use pqauth_core::operation::OperationId;
use pqauth_core::ports::BoxFuture;
use pqauth_core::route::Route;
use pqauth_core::{AuthError, Cx, ErrorCode, Keyring};
use pqauth_testkit::{TestPorts, builder, now_or_never};
use pqauth_types::Secret;

/// A key ring with the versions 1, 2 and 3. The version 3 is the current key.
fn keyring() -> Keyring {
    Keyring::new([1_u8, 2, 3].map(|v| (u32::from(v), Secret::new(vec![v; 32])))).unwrap()
}

/// A key use that gives `rows[version]` rows for each version.
struct Rows(Vec<u64>);

impl KeyUse for Rows {
    fn count<'a>(&'a self, _cx: &'a Cx<'a>, version: u32) -> BoxFuture<'a, Result<u64, AuthError>> {
        let rows = usize::try_from(version)
            .ok()
            .and_then(|v| self.0.get(v).copied())
            .unwrap_or(0);
        Box::pin(async move { Ok(rows) })
    }
}

/// A feature that registers the key use `rows`.
struct Sealing(Vec<u64>);

impl Feature for Sealing {
    fn id(&self) -> FeatureId {
        FeatureId::Credentials
    }

    fn routes(&self) -> &'static [Route] {
        &[]
    }

    fn contracts(&self, reg: &mut Contracts) {
        reg.key_use(Arc::new(Rows(self.0.clone())));
    }

    fn call<'a>(
        &'a self,
        _cx: &'a Cx<'a>,
        _op: OperationId,
        _input: RawInput<'a>,
    ) -> BoxFuture<'a, Result<RawReply, AuthError>> {
        Box::pin(async { Err(AuthError::new(ErrorCode::NotFound)) })
    }
}

fn status(version: u32, current: bool, rows: u64) -> KeyVersionStatus {
    KeyVersionStatus {
        version,
        current,
        rows,
    }
}

#[test]
fn cry_3_key_status_gives_each_version_of_the_key_ring_and_the_current_version() {
    let ports = TestPorts::new();
    let auth = builder(&ports).unwrap().keyring(keyring()).build().unwrap();
    let statuses = now_or_never(auth.key_status()).unwrap().unwrap();
    assert_eq!(
        statuses,
        [status(1, false, 0), status(2, false, 0), status(3, true, 0)]
    );
}

#[test]
fn cry_3_key_status_adds_the_rows_of_each_feature_that_uses_a_version() {
    let ports = TestPorts::new();
    let auth = builder(&ports)
        .unwrap()
        .keyring(keyring())
        .feature(Sealing(vec![0, 4, 0, 1]))
        .feature(Sealing(vec![0, 3, 0, 0]))
        .build()
        .unwrap();
    let statuses = now_or_never(auth.key_status()).unwrap().unwrap();
    assert_eq!(
        statuses,
        [status(1, false, 7), status(2, false, 0), status(3, true, 1)]
    );
}

/// A key use that always fails.
struct Failing;

impl KeyUse for Failing {
    fn count<'a>(
        &'a self,
        _cx: &'a Cx<'a>,
        _version: u32,
    ) -> BoxFuture<'a, Result<u64, AuthError>> {
        Box::pin(async { Err(AuthError::new(ErrorCode::Internal)) })
    }
}

/// A feature that registers the key use `Failing`.
struct FailingFeature;

impl Feature for FailingFeature {
    fn id(&self) -> FeatureId {
        FeatureId::Credentials
    }

    fn routes(&self) -> &'static [Route] {
        &[]
    }

    fn contracts(&self, reg: &mut Contracts) {
        reg.key_use(Arc::new(Failing));
    }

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
fn cry_3_key_status_gives_the_error_of_a_key_use() {
    let ports = TestPorts::new();
    let auth = builder(&ports)
        .unwrap()
        .keyring(keyring())
        .feature(FailingFeature)
        .build()
        .unwrap();
    let error = now_or_never(auth.key_status()).unwrap().unwrap_err();
    assert_eq!(error.code(), ErrorCode::Internal);
}
