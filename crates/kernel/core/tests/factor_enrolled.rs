//! The value "the user has the factor" of a verifier (PKY-14).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use pqauth_core::contracts::{FactorKind, FactorVerifier};
use pqauth_core::feature::RawInput;
use pqauth_core::ports::BoxFuture;
use pqauth_core::{AuthError, Caller, Cx, ErrorCode};
use pqauth_testkit::{TestPorts, fixtures, now_or_never};
use pqauth_types::{ChallengeId, UserId};

/// A verifier that gives `available` for each user and does not override `enrolled`.
struct Fixed(bool);

impl FactorVerifier for Fixed {
    fn kind(&self) -> FactorKind {
        FactorKind::Passkey
    }

    fn verify<'a>(
        &'a self,
        _cx: &'a Cx<'a>,
        _user: UserId,
        _challenge: Option<ChallengeId>,
        _answer: RawInput<'a>,
    ) -> BoxFuture<'a, Result<(), AuthError>> {
        Box::pin(async { Err(AuthError::new(ErrorCode::InvalidCredentials)) })
    }

    fn available<'a>(
        &'a self,
        _cx: &'a Cx<'a>,
        _user: UserId,
    ) -> BoxFuture<'a, Result<bool, AuthError>> {
        let available = self.0;
        Box::pin(async move { Ok(available) })
    }
}

#[test]
fn pky_14_by_default_a_user_has_the_factor_when_the_verifier_can_answer() {
    let ports = TestPorts::new();
    let auth = pqauth_testkit::builder(&ports).unwrap().build().unwrap();
    let cx = Cx::new(&auth, Caller::default());
    let user = fixtures::user_id(1);
    for available in [true, false] {
        let enrolled = now_or_never(Fixed(available).enrolled(&cx, user)).unwrap();
        assert_eq!(enrolled.unwrap(), available);
    }
}
