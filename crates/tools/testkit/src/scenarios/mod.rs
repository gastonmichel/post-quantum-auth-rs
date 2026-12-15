//! The scenarios of the credentials feature and the two-factor feature on a real store
//! (QA-4, QA-11 layer 5).
//!
//! The scenario tests of the feature crate use the store in memory. The cases of this
//! module run the same flows on the store of a database. Each store crate runs all the
//! cases with the macro [`credential_scenarios!`](crate::credential_scenarios). The cases
//! call the operations of the feature with no HTTP binding. They read the links from the
//! mail outbox.
//!
//! The cases are test code. Thus a failed case panics.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::missing_panics_doc,
    clippy::indexing_slicing
)]

mod credentials;
mod passwordless;
mod two_factor;

pub use credentials::*;
pub use passwordless::*;
pub use two_factor::*;

/// The name of each case. A store crate must run each one.
pub const SCENARIOS: &[&str] = &[
    "crd_4_scenario_sign_up_verify_and_sign_in",
    "ses_11_scenario_a_deny_locks_the_password",
    "ses_11_scenario_an_unverified_address_gets_a_new_link",
    "crd_5_scenario_a_reset_revokes_the_sessions_and_the_devices",
    "crd_6_scenario_a_change_revokes_the_other_sessions",
    "crd_6_scenario_an_email_change_needs_both_links",
    "crd_6_scenario_set_email_revokes_the_sessions_and_the_devices",
];

/// The name of each case of the passwordless feature. A store crate with the cargo
/// feature `passwordless` must run each one.
pub const PASSWORDLESS_SCENARIOS: &[&str] = &[
    "pwl_1_scenario_the_link_signs_in_a_known_user",
    "pwl_1_scenario_a_new_request_closes_the_earlier_link",
    "pwl_3_scenario_the_code_signs_up_a_new_user",
];

/// The name of each case of the two-factor feature. A store crate with the two-factor
/// feature must run each one.
pub const TWO_FACTOR_SCENARIOS: &[&str] = &[
    "tfa_3_scenario_sign_in_with_a_password_and_a_totp_code",
    "tfa_4_scenario_sign_in_with_a_password_and_a_recovery_code",
    "tfa_1_scenario_a_password_reset_ends_the_pending_challenge",
    "tfa_1_scenario_a_deny_ends_the_pending_challenge",
    "tfa_7_scenario_a_deny_of_a_pending_confirmation_keeps_a_different_challenge",
    "tfa_1_scenario_a_deletion_ends_the_pending_challenge",
    "tfa_1_scenario_an_email_change_ends_the_pending_challenge",
];
