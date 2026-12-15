//! The step-up with an email link over HTTP: `POST /v1/reauthenticate/email` and
//! `POST /v1/reauthenticate/email/complete` (SES-5).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod world;

use pqauth_core::contracts::StepUpMethod;
use pqauth_core::route::Requirement;
use pqauth_core::step_up::step_up_methods;
use pqauth_core::{Caller, Cx};
use pqauth_testkit::now_or_never;
use world::World;

#[test]
fn ses_5_an_email_link_is_a_step_up_method_only_with_a_verified_address() {
    let world = World::new();
    let cx = Cx::new(&world.auth, Caller::default());
    let list = |user| {
        now_or_never(step_up_methods(&cx, user, Requirement::FreshSession))
            .unwrap()
            .unwrap()
    };
    assert_eq!(list(world.user(1)), [StepUpMethod::EmailLink]);
    assert!(list(world.unverified_user(2)).is_empty());
}
