//! The scenarios of the credentials feature, of the passwordless feature and of the
//! two-factor feature on the store in memory (QA-4).

use core::future::Future;
use core::pin::pin;
use core::task::{Context, Poll, Waker};

use pqauth_testkit::MemoryStore;

/// Runs a scenario on a new store. The store in memory never waits, but a scenario
/// yields while it waits for the spawned tasks. Thus the harness polls again.
/// Then the harness makes a snapshot of the rows (API-6).
fn harness<F: Future<Output = ()>>(case: impl FnOnce(MemoryStore) -> F) {
    let store = MemoryStore::new();
    let mut future = pin!(case(store.clone()));
    let mut cx = Context::from_waker(Waker::noop());
    while future.as_mut().poll(&mut cx) == Poll::Pending {}
    let _ = store.snapshot();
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

pqauth_testkit::passwordless_scenarios! { harness;
    #[test] fn pwl_1_scenario_the_link_signs_in_a_known_user;
    #[test] fn pwl_1_scenario_a_new_request_closes_the_earlier_link;
    #[test] fn pwl_3_scenario_the_code_signs_up_a_new_user;
    #[test] fn pwl_7_scenario_a_handoff_gives_a_session_to_a_second_client;
    #[test] fn ses_5_scenario_an_email_link_makes_a_session_fresh;
}

pqauth_testkit::two_factor_scenarios! { harness;
    #[test] fn tfa_3_scenario_sign_in_with_a_password_and_a_totp_code;
    #[test] fn tfa_4_scenario_sign_in_with_a_password_and_a_recovery_code;
    #[test] fn tfa_1_scenario_a_password_reset_ends_the_pending_challenge;
    #[test] fn tfa_1_scenario_a_deny_ends_the_pending_challenge;
    #[test] fn tfa_7_scenario_a_deny_of_a_pending_password_sign_in_ends_a_different_challenge;
    #[test] fn tfa_1_scenario_a_deletion_ends_the_pending_challenge;
    #[test] fn tfa_1_scenario_an_email_change_ends_the_pending_challenge;
}

pqauth_testkit::oauth_client_scenarios! { harness;
    #[test] fn oac_1_scenario_a_provider_signs_up_and_signs_in;
    #[test] fn oac_5_scenario_link_and_two_unlinks_at_the_same_time;
    #[test] fn oac_5_scenario_two_first_sign_ins_at_the_same_time;
    #[test] fn oac_6_scenario_two_refreshes_at_the_same_time;
    #[test] fn ses_5_scenario_a_provider_makes_a_session_fresh;
}

pqauth_testkit::passkeys_scenarios! { harness;
    #[test] fn pky_9_scenario_a_passkey_is_registered_listed_renamed_and_deleted;
    #[test] fn pky_10_scenario_a_passkey_signs_in_and_the_last_passkey_stays;
    #[test] fn pky_10_scenario_a_different_browser_gets_wrong_browser_and_the_challenge_stays;
}

pqauth_testkit::passkey_factor_scenarios! { harness;
    #[test] fn pky_12_scenario_a_passkey_is_the_second_factor_and_does_a_step_up;
    #[test] fn pky_13_scenario_a_passkey_signs_up_and_only_the_same_browser_gets_a_session;
    #[test] fn pky_11_scenario_a_deny_after_a_completed_sign_in_deletes_the_new_passkey;
    #[test] fn pky_14_scenario_a_classical_passkey_is_only_a_second_factor;
}
