//! The scenarios of the credentials feature on SQLite, in memory (QA-4).

use core::future::Future;

use pqauth_store_sqlite::SqliteStore;
use pqauth_types::Timestamp;

use crate::support::{memory_pool, run};

/// Runs a scenario on a new migrated database in memory.
fn harness<F: Future<Output = ()>>(case: impl FnOnce(SqliteStore) -> F) {
    run(async {
        let store = SqliteStore::new(memory_pool().await);
        let now = Timestamp::from_unix_micros(1_796_460_191_000_000).unwrap();
        store.migrate(now).await.unwrap();
        case(store).await;
    });
}

pqauth_testkit::credential_scenarios! { harness;
    #[test] fn crd_4_scenario_sign_up_verify_and_sign_in;
    #[test] fn ses_11_scenario_a_deny_locks_the_password;
    #[test] fn ses_11_scenario_an_unverified_address_gets_a_new_link;
    #[test] fn crd_5_scenario_a_reset_revokes_the_sessions_and_the_devices;
    #[test] fn crd_6_scenario_a_change_revokes_the_other_sessions;
    #[test] fn crd_6_scenario_an_email_change_needs_both_links;
    #[test] fn crd_6_scenario_set_email_revokes_the_sessions_and_the_devices;
}

// The scenarios of the two-factor feature also need the credentials feature (STO-2).
#[cfg(feature = "two-factor")]
pqauth_testkit::two_factor_scenarios! { harness;
    #[test] fn tfa_3_scenario_sign_in_with_a_password_and_a_totp_code;
    #[test] fn tfa_4_scenario_sign_in_with_a_password_and_a_recovery_code;
    #[test] fn tfa_1_scenario_a_password_reset_ends_the_pending_challenge;
    #[test] fn tfa_1_scenario_a_deny_ends_the_pending_challenge;
    #[test] fn tfa_7_scenario_a_deny_of_a_pending_password_sign_in_ends_a_different_challenge;
    #[test] fn tfa_1_scenario_a_deletion_ends_the_pending_challenge;
    #[test] fn tfa_1_scenario_an_email_change_ends_the_pending_challenge;
}

// The scenarios of a passkey as a second factor also need the two-factor feature and the
// passkeys feature (PKY-12).
#[cfg(all(feature = "two-factor", feature = "passkeys"))]
pqauth_testkit::passkey_factor_scenarios! { harness;
    #[test] fn pky_12_scenario_a_passkey_is_the_second_factor_and_does_a_step_up;
    #[test] fn pky_13_scenario_a_passkey_signs_up_and_only_the_same_browser_gets_a_session;
    #[test] fn pky_11_scenario_a_deny_after_a_completed_sign_in_deletes_the_new_passkey;
    #[test] fn pky_14_scenario_a_classical_passkey_is_only_a_second_factor;
}
