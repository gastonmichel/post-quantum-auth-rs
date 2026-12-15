//! The count of the active API keys in the notice `PasswordChanged` (AKY-1, ADP-20).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod world;

use std::sync::Arc;

use pqauth_core::contracts::{ActiveKeys, Contracts};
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

/// A feature that gives the count of keys, or an error.
#[derive(Clone)]
struct Count(Result<u64, ErrorCode>);

impl ActiveKeys for Count {
    fn count_active_keys<'a>(
        &'a self,
        _cx: &'a Cx<'a>,
        _user: UserId,
    ) -> BoxFuture<'a, Result<u64, AuthError>> {
        let count = self.0.map_err(AuthError::new);
        Box::pin(async { count })
    }
}

impl Feature for Count {
    fn id(&self) -> FeatureId {
        FeatureId::ApiKeys
    }

    fn routes(&self) -> &'static [Route] {
        &[]
    }

    fn contracts(&self, reg: &mut Contracts) {
        reg.count_keys_with(Arc::new(self.clone()));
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

/// Resets the password of the user 1, and gives the count of the last notice.
fn count_after_reset(world: &World) -> Option<u64> {
    let user = world.password_user(1, GOOD);
    let body = r#"{"email":"user1@example.com"}"#;
    let response = Browser::default().post(world, "/v1/password/reset-request", body);
    assert_eq!(response.status(), 202);
    let Some(OutboundEmail::PasswordReset(reset)) = world.messages().pop() else {
        panic!("the outbox has no PasswordReset message");
    };
    let token = reset.link.split_once("token=").unwrap().1.to_owned();
    let body = serde_json::json!({"token": token, "password": NEW}).to_string();
    let response = Browser::default().post(world, "/v1/password/reset", &body);
    assert_eq!(response.status(), 204, "{}", world::text(&response));
    assert_eq!(count_of_notice(world), changed_again(world, user));
    count_of_notice(world)
}

/// Changes the password in a session, and gives the count of that notice.
fn changed_again(world: &World, user: UserId) -> Option<u64> {
    let body = serde_json::json!({"current_password": NEW, "new_password": GOOD}).to_string();
    let response = world
        .session_browser(user, 1)
        .post(world, "/v1/password/change", &body);
    assert_eq!(response.status(), 204, "{}", world::text(&response));
    count_of_notice(world)
}

fn count_of_notice(world: &World) -> Option<u64> {
    let Some(OutboundEmail::PasswordChanged(message)) = world.messages().pop() else {
        panic!("the outbox has no PasswordChanged message");
    };
    message.active_api_keys
}

#[test]
fn aky_1_the_notice_of_a_new_password_has_the_count_of_the_active_keys() {
    let world = World::with(|config| config, |builder| builder.feature(Count(Ok(2))));
    assert_eq!(count_after_reset(&world), Some(2));
}

#[test]
fn aky_1_the_notice_of_a_new_password_goes_out_with_no_count_after_a_failure() {
    let failing = Count(Err(ErrorCode::Internal));
    let world = World::with(|config| config, |builder| builder.feature(failing));
    assert_eq!(count_after_reset(&world), None);
    assert_eq!(count_after_reset(&World::new()), None);
}
