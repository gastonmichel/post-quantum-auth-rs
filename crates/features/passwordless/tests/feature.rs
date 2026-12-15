//! The first factor of the feature and its credential lock (PWL-1, ARC-5, SES-11).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod world;

use pqauth_core::feature::Feature as _;
use pqauth_core::{Caller, Cx};
use pqauth_passwordless::{Passwordless, PasswordlessConfig};
use pqauth_testkit::{TestPorts, now_or_never};
use world::{Browser, World, json};

#[test]
fn pwl_1_the_passwordless_feature_holds_a_first_factor() {
    let ports = TestPorts::new();
    let feature = Passwordless::new(PasswordlessConfig::default(), ports.store.clone());
    assert!(feature.holds_first_factor());
}

#[test]
fn pwl_1_arc_5_the_feature_registers_one_credential_lock_that_changes_no_row() {
    let world = World::new();
    let user = world.user(1);
    let mut browser = Browser::default();
    browser.ask(&world, "user1@example.com");
    let token = world.link_token();
    let locks = world.auth.contracts().credential_locks();
    assert_eq!(locks.len(), 1);
    let cx = Cx::new(&world.auth, Caller::default());
    now_or_never(locks[0].lock(&cx, user)).unwrap().unwrap();
    // The kernel ends the challenge in the deny (SES-11), and the lock does not. Thus the
    // link still completes after a call of only the lock.
    let response = browser.open_link(&world, &token);
    assert_eq!(response.status(), 200, "{}", json(&response));
    assert_eq!(world.ports.store.session_count(user), 1);
}
