//! The scenarios of the credentials feature on the store in memory (QA-4).
#![allow(clippy::expect_used)]

use core::future::Future;

use pqauth_testkit::{MemoryStore, now_or_never};

/// Runs a scenario on a new store. Each future of the store in memory is ready at once.
fn harness<F: Future<Output = ()>>(case: impl FnOnce(MemoryStore) -> F) {
    now_or_never(case(MemoryStore::new())).expect("the store in memory does not wait");
}

pqauth_testkit::credential_scenarios! { harness;
    #[test] fn crd_4_scenario_sign_up_verify_and_sign_in;
    #[test] fn ses_11_scenario_a_deny_locks_the_password;
    #[test] fn ses_11_scenario_an_unverified_address_gets_a_new_link;
}
