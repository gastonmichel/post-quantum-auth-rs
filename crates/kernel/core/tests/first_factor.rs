//! The small contracts that a provider sign-in must have in the kernel (OAC-1, OAC-5, ARC-5,
//! ARC-10).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::Arc;

use pqauth_core::contracts::{Contracts, FirstFactorStatus, has_first_factor_outside};
use pqauth_core::feature::{Feature, FeatureId, RawInput, RawReply, RequiredPort};
use pqauth_core::operation::OperationId;
use pqauth_core::ports::BoxFuture;
use pqauth_core::route::Route;
use pqauth_core::{Auth, AuthError, Caller, ConfigProblem, Cx, ErrorCode};
use pqauth_testkit::{MemoryKeyValue, TestPorts, fixtures, now_or_never};
use pqauth_types::UserId;

/// A feature that says that only the user 1 has a first factor of this feature.
struct OneFirstFactor(FeatureId);

struct FirstUser(FeatureId);

impl FirstFactorStatus for FirstUser {
    fn feature(&self) -> FeatureId {
        self.0
    }

    fn has_first_factor<'a>(
        &'a self,
        _cx: &'a Cx<'a>,
        user: UserId,
    ) -> BoxFuture<'a, Result<bool, AuthError>> {
        Box::pin(async move { Ok(user == fixtures::user_id(1)) })
    }
}

impl Feature for OneFirstFactor {
    fn id(&self) -> FeatureId {
        self.0
    }

    fn routes(&self) -> &'static [Route] {
        &[]
    }

    fn contracts(&self, reg: &mut Contracts) {
        reg.first_factor_status(Arc::new(FirstUser(self.0)));
    }

    fn call<'a>(
        &'a self,
        _cx: &'a Cx<'a>,
        _op: OperationId,
        _input: RawInput<'a>,
    ) -> BoxFuture<'a, Result<RawReply, AuthError>> {
        Box::pin(async { Err(AuthError::new(ErrorCode::NotFound)) })
    }

    fn required_ports(&self) -> &'static [RequiredPort] {
        &[RequiredPort::HttpClient]
    }
}

#[test]
fn oac_5_the_kernel_tells_if_a_user_has_a_first_factor_of_a_different_feature() {
    let ports = TestPorts::new();
    let auth = pqauth_testkit::builder(&ports)
        .unwrap()
        .feature(OneFirstFactor(FeatureId::Credentials))
        .build()
        .unwrap();
    let cx = Cx::new(&auth, Caller::default());
    let ask = |user, except| {
        now_or_never(has_first_factor_outside(&cx, user, except))
            .unwrap()
            .unwrap()
    };
    let (first, second) = (fixtures::user_id(1), fixtures::user_id(2));
    assert!(ask(first, FeatureId::OAuthClient));
    assert!(!ask(second, FeatureId::OAuthClient));
    // The feature that asks does not count its own first factors.
    assert!(!ask(first, FeatureId::Credentials));
}

#[test]
fn arc_10_build_fails_for_a_feature_that_must_have_an_http_client_when_none_is_configured() {
    let ports = TestPorts::new();
    let error = Auth::builder_unchecked()
        .base_url(fixtures::BASE_URL)
        .unwrap()
        .store(ports.store.clone())
        .keyring(fixtures::keyring())
        .runtime(ports.runtime())
        .key_value(MemoryKeyValue::new(Arc::new(ports.clock.clone())))
        .feature(OneFirstFactor(FeatureId::OAuthClient))
        .build()
        .err()
        .unwrap();
    assert_eq!(
        error.problems(),
        [ConfigProblem::MissingHttpClient {
            feature: FeatureId::OAuthClient
        }]
    );
    assert!(error.to_string().contains("oauth_client"), "{error}");
}

#[test]
fn oap_7_the_debug_form_of_a_caller_shows_no_authorization_cookie() {
    let caller = Caller {
        oauth_authorize: Some(pqauth_types::Secret::new(String::from("pqc_authorize"))),
        ..Caller::default()
    };
    let text = format!("{caller:?}");
    assert!(
        text.contains("oauth_authorize") && !text.contains("pqc_"),
        "{text}"
    );
}

#[test]
fn oac_1_the_debug_form_of_a_caller_shows_no_flow_secret() {
    let caller = Caller {
        oauth_flow: Some(pqauth_types::Secret::new(String::from("pqc_lax-flow"))),
        oauth_flow_post: Some(pqauth_types::Secret::new(String::from("pqc_post-flow"))),
        ..Caller::default()
    };
    let text = format!("{caller:?}");
    assert!(!text.contains("pqc_"), "{text}");
}
