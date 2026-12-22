//! The count of the passkeys in the notice `PasswordChanged` (PKY-11, ADP-20).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod world;

use std::sync::Arc;

use pqauth_core::contracts::{Contracts, FirstFactorStatus};
use pqauth_core::feature::{Feature, FeatureId, RawInput, RawReply};
use pqauth_core::mail::OutboundEmail;
use pqauth_core::operation::OperationId;
use pqauth_core::ports::BoxFuture;
use pqauth_core::route::Route;
use pqauth_core::{AuthError, Cx, ErrorCode};
use pqauth_types::UserId;
use world::{Browser, World};

const GOOD: &str = "correct horse battery staple";
const NEW: &str = "a different long password 42";

/// A feature that gives the count of passkeys, or an error.
#[derive(Clone)]
struct Passkeys(Result<u64, ErrorCode>);

impl FirstFactorStatus for Passkeys {
    fn feature(&self) -> FeatureId {
        FeatureId::Passkeys
    }

    fn has_first_factor<'a>(
        &'a self,
        _cx: &'a Cx<'a>,
        _user: UserId,
    ) -> BoxFuture<'a, Result<bool, AuthError>> {
        Box::pin(async { Ok(false) })
    }

    fn passkey_count<'a>(
        &'a self,
        _cx: &'a Cx<'a>,
        _user: UserId,
    ) -> BoxFuture<'a, Result<Option<u64>, AuthError>> {
        let count = self.0.map(Some).map_err(AuthError::new);
        Box::pin(async { count })
    }
}

impl Feature for Passkeys {
    fn id(&self) -> FeatureId {
        FeatureId::Passkeys
    }

    fn routes(&self) -> &'static [Route] {
        &[]
    }

    fn contracts(&self, reg: &mut Contracts) {
        reg.first_factor_status(Arc::new(self.clone()));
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

/// Resets the password of the user 1, changes it in a session, and gives the count of the two
/// notices. Each operation must add exactly one new `PasswordChanged` notice.
fn counts(world: &World) -> (Option<u64>, Option<u64>) {
    let user = world.password_user(1, GOOD);
    let body = r#"{"email":"user1@example.com"}"#;
    let response = Browser::default().post(world, "/v1/password/reset-request", body);
    assert_eq!(response.status(), 202);
    let Some(OutboundEmail::PasswordReset(reset)) = world.messages().pop() else {
        panic!("the outbox has no PasswordReset message");
    };
    let token = reset.link.split_once("token=").unwrap().1.to_owned();
    let before = changed_notices(world).len();
    let body = serde_json::json!({"token": token, "password": NEW}).to_string();
    let response = Browser::default().post(world, "/v1/password/reset", &body);
    assert_eq!(response.status(), 204, "{}", world::text(&response));
    let after_reset = new_notice(world, before);
    let body = serde_json::json!({"current_password": NEW, "new_password": GOOD}).to_string();
    let response = world
        .session_browser(user, 1)
        .post(world, "/v1/password/change", &body);
    assert_eq!(response.status(), 204, "{}", world::text(&response));
    (after_reset, new_notice(world, before + 1))
}

/// Gives the count of the passkeys of each `PasswordChanged` notice of the outbox.
fn changed_notices(world: &World) -> Vec<Option<u64>> {
    let messages = world.messages().into_iter();
    messages
        .filter_map(|message| match message {
            OutboundEmail::PasswordChanged(notice) => Some(notice.passkeys),
            _ => None,
        })
        .collect()
}

/// Examines that the outbox has exactly one `PasswordChanged` notice after the first `before`
/// notices, and gives its count of the passkeys. The outbox gives a copy of all messages, thus
/// the last message can be the notice of an earlier operation.
fn new_notice(world: &World, before: usize) -> Option<u64> {
    let notices = changed_notices(world);
    assert_eq!(notices.len(), before + 1, "{notices:?}");
    notices[before]
}

#[test]
fn pky_11_the_notice_of_a_new_password_has_the_count_of_the_passkeys() {
    let world = World::with(|config| config, |builder| builder.feature(Passkeys(Ok(3))));
    assert_eq!(counts(&world), (Some(3), Some(3)));
}

#[test]
fn pky_11_the_notice_of_a_new_password_goes_out_with_no_count_after_a_failure() {
    let failing = Passkeys(Err(ErrorCode::Internal));
    let world = World::with(|config| config, |builder| builder.feature(failing));
    assert_eq!(counts(&world), (None, None));
    assert_eq!(counts(&World::new()), (None, None));
}
