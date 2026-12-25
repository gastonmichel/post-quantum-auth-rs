//! Deterministic fakes for the ports of pqauth, the test builder and the
//! fixtures (QA-11).
//!
//! No fake reads the real clock or real entropy, and no fake uses the
//! network. A test moves the fake clock. It does not wait with a sleep.
#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )
)]

pub mod adapters;
mod blocking;
mod breach;
mod builder;
pub mod conformance;
mod entropy;
mod events;
mod foreign;
mod future;
mod http;
mod invited;
mod key_value;
pub mod mail;
pub mod scenarios;
mod spawner;
mod store;
mod time;

pub use blocking::InlineBlocking;
pub use breach::FakeBreachChecker;
pub use builder::{FakeRuntime, TestPorts, builder, fixtures};
pub use entropy::{FakeEntropy, RacingEntropy};
pub use events::MemoryEventSink;
pub use foreign::{FAKE_BAD_KEY_BYTE, FakeForeignVerifier};
pub use future::now_or_never;
pub use http::FakeHttpClient;
pub use invited::Invited;
pub use key_value::MemoryKeyValue;
pub use mail::MailOutbox;
pub use spawner::FakeSpawner;
pub use store::MemoryStore;
pub use store::{StoreSnapshot, TableState, changed_tables};
pub use time::{FakeClock, FakeTimer};

/// Runs each case of the store conformance suite (QA-3).
///
/// The first item is a harness: a function that takes a closure from a new empty
/// store to a future, and runs that future to completion. Then each case of
/// [`conformance::CASES`] follows as `#[test] fn name;`. A generated test fails if
/// the list does not have each case of the suite.
///
/// ```ignore
/// fn harness<F: Future<Output = ()>>(case: impl FnOnce(MemoryStore) -> F) { ... }
///
/// pqauth_testkit::store_conformance! { harness;
///     #[test] fn arc_6_exactly_one_of_n_concurrent_claims_wins;
/// }
/// ```
#[macro_export]
macro_rules! store_conformance {
    ($harness:path; $(#[test] fn $name:ident;)+) => {
        $(
            #[test]
            fn $name() {
                $harness(|store| $crate::conformance::$name(store));
            }
        )+

        #[test]
        fn qa_3_the_store_runs_each_case_of_the_conformance_suite() {
            let mut listed = vec![$(stringify!($name)),+];
            listed.sort_unstable();
            let mut cases = $crate::conformance::CASES.to_vec();
            cases.sort_unstable();
            assert_eq!(listed, cases);
        }
    };
}

/// Runs each case of [`conformance::CREDENTIAL_CASES`] with `$harness` (QA-3, STO-2).
///
/// The harness and the list are as for [`store_conformance!`]. A generated test fails
/// if the list does not have each case that uses the credentials feature.
#[macro_export]
macro_rules! credential_conformance {
    ($harness:path; $(#[test] fn $name:ident;)+) => {
        $(
            #[test]
            fn $name() {
                $harness(|store| $crate::conformance::$name(store));
            }
        )+

        #[test]
        fn qa_3_the_store_runs_each_case_of_the_credentials_suite() {
            let mut listed = vec![$(stringify!($name)),+];
            listed.sort_unstable();
            let mut cases = $crate::conformance::CREDENTIAL_CASES.to_vec();
            cases.sort_unstable();
            assert_eq!(listed, cases);
        }
    };
}

/// Runs each case of [`conformance::PASSWORDLESS_CASES`] with `$harness` (QA-3, STO-2).
///
/// The harness and the list are as for [`store_conformance!`]. A generated test fails if
/// the list does not have each case that uses the passwordless feature.
#[macro_export]
macro_rules! passwordless_conformance {
    ($harness:path; $(#[test] fn $name:ident;)+) => {
        $(
            #[test]
            fn $name() {
                $harness(|store| $crate::conformance::$name(store));
            }
        )+

        #[test]
        fn qa_3_the_store_runs_each_case_of_the_passwordless_suite() {
            let mut listed = vec![$(stringify!($name)),+];
            listed.sort_unstable();
            let mut cases = $crate::conformance::PASSWORDLESS_CASES.to_vec();
            cases.sort_unstable();
            assert_eq!(listed, cases);
        }
    };
}

/// Runs each case of [`conformance::HANDOFF_PASSWORD_CASES`] with `$harness` (QA-3, STO-2).
///
/// The harness and the list are as for [`store_conformance!`]. A generated test fails if
/// the list does not have each case that uses the passwordless feature and the credentials
/// feature together.
#[macro_export]
macro_rules! handoff_password_conformance {
    ($harness:path; $(#[test] fn $name:ident;)+) => {
        $(
            #[test]
            fn $name() {
                $harness(|store| $crate::conformance::$name(store));
            }
        )+

        #[test]
        fn qa_3_the_store_runs_each_case_of_the_handoff_password_suite() {
            let mut listed = vec![$(stringify!($name)),+];
            listed.sort_unstable();
            let mut cases = $crate::conformance::HANDOFF_PASSWORD_CASES.to_vec();
            cases.sort_unstable();
            assert_eq!(listed, cases);
        }
    };
}

/// Runs each case of [`conformance::TWO_FACTOR_CASES`] with `$harness` (QA-3, STO-2).
///
/// The harness and the list are as for [`store_conformance!`]. A generated test fails if
/// the list does not have each case that uses the two-factor feature.
#[macro_export]
macro_rules! two_factor_conformance {
    ($harness:path; $(#[test] fn $name:ident;)+) => {
        $(
            #[test]
            fn $name() {
                $harness(|store| $crate::conformance::$name(store));
            }
        )+

        #[test]
        fn qa_3_the_store_runs_each_case_of_the_two_factor_suite() {
            let mut listed = vec![$(stringify!($name)),+];
            listed.sort_unstable();
            let mut cases = $crate::conformance::TWO_FACTOR_CASES.to_vec();
            cases.sort_unstable();
            assert_eq!(listed, cases);
        }
    };
}

/// Runs each case of [`conformance::OAUTH_CLIENT_CASES`] with `$harness` (QA-3, STO-2).
///
/// The harness and the list are as for [`store_conformance!`]. A generated test fails if
/// the list does not have each case that uses the OAuth client feature.
#[macro_export]
macro_rules! oauth_client_conformance {
    ($harness:path; $(#[test] fn $name:ident;)+) => {
        $(
            #[test]
            fn $name() {
                $harness(|store| $crate::conformance::$name(store));
            }
        )+

        #[test]
        fn qa_3_the_store_runs_each_case_of_the_oauth_client_suite() {
            let mut listed = vec![$(stringify!($name)),+];
            listed.sort_unstable();
            let mut cases = $crate::conformance::OAUTH_CLIENT_CASES.to_vec();
            cases.sort_unstable();
            assert_eq!(listed, cases);
        }
    };
}

/// Runs each case of [`conformance::TOKENS_CASES`] with `$harness` (QA-3, STO-2).
///
/// The harness and the list are as for [`store_conformance!`]. A generated test fails if
/// the list does not have each case that uses the tokens feature.
#[macro_export]
macro_rules! tokens_conformance {
    ($harness:path; $(#[test] fn $name:ident;)+) => {
        $(
            #[test]
            fn $name() {
                $harness(|store| $crate::conformance::$name(store));
            }
        )+

        #[test]
        fn qa_3_the_store_runs_each_case_of_the_tokens_suite() {
            let mut listed = vec![$(stringify!($name)),+];
            listed.sort_unstable();
            let mut cases = $crate::conformance::TOKENS_CASES.to_vec();
            cases.sort_unstable();
            assert_eq!(listed, cases);
        }
    };
}

/// Runs each case of [`conformance::API_KEYS_CASES`] with `$harness` (QA-3, STO-2).
///
/// The harness and the list are as for [`store_conformance!`]. A generated test fails if
/// the list does not have each case that uses the feature of the API keys.
#[macro_export]
macro_rules! api_keys_conformance {
    ($harness:path; $(#[test] fn $name:ident;)+) => {
        $(
            #[test]
            fn $name() {
                $harness(|store| $crate::conformance::$name(store));
            }
        )+

        #[test]
        fn qa_3_the_store_runs_each_case_of_the_api_keys_suite() {
            let mut listed = vec![$(stringify!($name)),+];
            listed.sort_unstable();
            let mut cases = $crate::conformance::API_KEYS_CASES.to_vec();
            cases.sort_unstable();
            assert_eq!(listed, cases);
        }
    };
}

/// Runs each case of [`conformance::PASSKEYS_CASES`] with `$harness` (QA-3, STO-2).
///
/// The harness and the list are as for [`store_conformance!`]. A generated test fails if
/// the list does not have each case that uses the passkeys feature.
#[macro_export]
macro_rules! passkeys_conformance {
    ($harness:path; $(#[test] fn $name:ident;)+) => {
        $(
            #[test]
            fn $name() {
                $harness(|store| $crate::conformance::$name(store));
            }
        )+

        #[test]
        fn qa_3_the_store_runs_each_case_of_the_passkeys_suite() {
            let mut listed = vec![$(stringify!($name)),+];
            listed.sort_unstable();
            let mut cases = $crate::conformance::PASSKEYS_CASES.to_vec();
            cases.sort_unstable();
            assert_eq!(listed, cases);
        }
    };
}

/// Runs each case of [`conformance::OAUTH_PROVIDER_CASES`] with `$harness` (QA-3, STO-2).
///
/// The harness and the list are as for [`store_conformance!`]. A generated test fails if
/// the list does not have each case that uses the feature of the OAuth provider.
#[macro_export]
macro_rules! oauth_provider_conformance {
    ($harness:path; $(#[test] fn $name:ident;)+) => {
        $(
            #[test]
            fn $name() {
                $harness(|store| $crate::conformance::$name(store));
            }
        )+

        #[test]
        fn qa_3_the_store_runs_each_case_of_the_oauth_provider_suite() {
            let mut listed = vec![$(stringify!($name)),+];
            listed.sort_unstable();
            let mut cases = $crate::conformance::OAUTH_PROVIDER_CASES.to_vec();
            cases.sort_unstable();
            assert_eq!(listed, cases);
        }
    };
}

/// Runs each case of [`conformance::ORGANIZATIONS_CASES`] with `$harness` (QA-3, STO-2).
///
/// The harness gives a type that implements
/// [`OrganizationFixture`](conformance::OrganizationFixture). A generated test fails if the list
/// does not have each case that uses the organizations feature.
#[macro_export]
macro_rules! organizations_conformance {
    ($harness:path; $(#[test] fn $name:ident;)+) => {
        $(
            #[test]
            fn $name() {
                $harness(|store| $crate::conformance::$name(store));
            }
        )+

        #[test]
        fn qa_3_the_store_runs_each_case_of_the_organizations_suite() {
            let mut listed = vec![$(stringify!($name)),+];
            listed.sort_unstable();
            let mut cases = $crate::conformance::ORGANIZATIONS_CASES.to_vec();
            cases.sort_unstable();
            assert_eq!(listed, cases);
        }
    };
}

/// Runs each case of [`conformance::ADMIN_CASES`] with `$harness` (QA-3, STO-2).
///
/// The harness and the list are as for [`store_conformance!`]. A generated test fails if
/// the list does not have each case that uses the admin feature.
#[macro_export]
macro_rules! admin_conformance {
    ($harness:path; $(#[test] fn $name:ident;)+) => {
        $(
            #[test]
            fn $name() {
                $harness(|store| $crate::conformance::$name(store));
            }
        )+

        #[test]
        fn qa_3_the_store_runs_each_case_of_the_admin_suite() {
            let mut listed = vec![$(stringify!($name)),+];
            listed.sort_unstable();
            let mut cases = $crate::conformance::ADMIN_CASES.to_vec();
            cases.sort_unstable();
            assert_eq!(listed, cases);
        }
    };
}

/// Runs each case of [`conformance::INVITATIONS_CASES`] with `$harness` (QA-3, ORG-3).
///
/// The harness gives a type that implements
/// [`InvitationFixture`](conformance::InvitationFixture). A generated test fails if the list
/// does not have each case that uses the invitations.
#[macro_export]
macro_rules! invitations_conformance {
    ($harness:path; $(#[test] fn $name:ident;)+) => {
        $(
            #[test]
            fn $name() {
                $harness(|store| $crate::conformance::$name(store));
            }
        )+

        #[test]
        fn qa_3_the_store_runs_each_case_of_the_invitations_suite() {
            let mut listed = vec![$(stringify!($name)),+];
            listed.sort_unstable();
            let mut cases = $crate::conformance::INVITATIONS_CASES.to_vec();
            cases.sort_unstable();
            assert_eq!(listed, cases);
        }
    };
}

/// Runs each case of [`scenarios`] with `$harness`, and checks that the list names each
/// case (QA-4).
///
/// `$harness` takes a function that gets the store and gives a future.
#[macro_export]
macro_rules! credential_scenarios {
    ($harness:path; $(#[test] fn $name:ident;)+) => {
        $(
            #[test]
            fn $name() {
                $harness(|store| $crate::scenarios::$name(store));
            }
        )+

        #[test]
        fn qa_4_the_store_runs_each_scenario_of_the_credentials_feature() {
            let mut listed = vec![$(stringify!($name)),+];
            listed.sort_unstable();
            let mut cases = $crate::scenarios::SCENARIOS.to_vec();
            cases.sort_unstable();
            assert_eq!(listed, cases);
        }
    };
}

/// Runs each passwordless case of [`scenarios`] with `$harness`, and checks that the list
/// names each case (QA-4).
///
/// `$harness` takes a function that gets the store and gives a future.
#[macro_export]
macro_rules! passwordless_scenarios {
    ($harness:path; $(#[test] fn $name:ident;)+) => {
        $(
            #[test]
            fn $name() {
                $harness(|store| $crate::scenarios::$name(store));
            }
        )+

        #[test]
        fn qa_4_the_store_runs_each_scenario_of_the_passwordless_feature() {
            let mut listed = vec![$(stringify!($name)),+];
            listed.sort_unstable();
            let mut cases = $crate::scenarios::PASSWORDLESS_SCENARIOS.to_vec();
            cases.sort_unstable();
            assert_eq!(listed, cases);
        }
    };
}

/// Runs each case of the passkeys feature of [`scenarios`] with `$harness`, and checks that
/// the list names each case (QA-4).
///
/// `$harness` takes a function that gets the store and gives a future.
#[macro_export]
macro_rules! passkeys_scenarios {
    ($harness:path; $(#[test] fn $name:ident;)+) => {
        $(
            #[test]
            fn $name() {
                $harness(|store| $crate::scenarios::$name(store));
            }
        )+

        #[test]
        fn qa_4_the_store_runs_each_scenario_of_the_passkeys_feature() {
            let mut listed = vec![$(stringify!($name)),+];
            listed.sort_unstable();
            let mut cases = $crate::scenarios::PASSKEYS_SCENARIOS.to_vec();
            cases.sort_unstable();
            assert_eq!(listed, cases);
        }
    };
}

/// Runs each provider sign-in case of [`scenarios`] with `$harness`, and checks that the list
/// names each case (QA-4).
///
/// `$harness` takes a function that gets the store and gives a future.
#[macro_export]
macro_rules! oauth_client_scenarios {
    ($harness:path; $(#[test] fn $name:ident;)+) => {
        $(
            #[test]
            fn $name() {
                $harness(|store| $crate::scenarios::$name(store));
            }
        )+

        #[test]
        fn qa_4_the_store_runs_each_scenario_of_the_oauth_client_feature() {
            let mut listed = vec![$(stringify!($name)),+];
            listed.sort_unstable();
            let mut cases = $crate::scenarios::OAUTH_CLIENT_SCENARIOS.to_vec();
            cases.sort_unstable();
            assert_eq!(listed, cases);
        }
    };
}

/// Runs each case of [`scenarios::PASSKEY_FACTOR_SCENARIOS`] with `$harness`, and checks
/// that the list names each case (QA-4). The store must have the credentials feature, the
/// two-factor feature and the passkeys feature.
#[macro_export]
macro_rules! passkey_factor_scenarios {
    ($harness:path; $(#[test] fn $name:ident;)+) => {
        $(
            #[test]
            fn $name() {
                $harness(|store| $crate::scenarios::$name(store));
            }
        )+

        #[test]
        fn qa_4_the_store_runs_each_scenario_of_a_passkey_as_a_second_factor() {
            let mut listed = vec![$(stringify!($name)),+];
            listed.sort_unstable();
            let mut cases = $crate::scenarios::PASSKEY_FACTOR_SCENARIOS.to_vec();
            cases.sort_unstable();
            assert_eq!(listed, cases);
        }
    };
}

/// Runs each case of [`scenarios::TWO_FACTOR_SCENARIOS`] with `$harness`, and checks
/// that the list names each case (QA-4). The store must have the credentials feature and
/// the two-factor feature.
#[macro_export]
macro_rules! two_factor_scenarios {
    ($harness:path; $(#[test] fn $name:ident;)+) => {
        $(
            #[test]
            fn $name() {
                $harness(|store| $crate::scenarios::$name(store));
            }
        )+

        #[test]
        fn qa_4_the_store_runs_each_scenario_of_the_two_factor_feature() {
            let mut listed = vec![$(stringify!($name)),+];
            listed.sort_unstable();
            let mut cases = $crate::scenarios::TWO_FACTOR_SCENARIOS.to_vec();
            cases.sort_unstable();
            assert_eq!(listed, cases);
        }
    };
}

/// Runs each case of the counter suite of a SQL store (STO-8).
///
/// The first item is a harness: a function that takes a closure from a
/// [`conformance::ConformanceCounters`] on an empty counter table to a future, and
/// runs that future to completion. Then each case of [`conformance::COUNTER_CASES`]
/// follows as `#[test] fn name;`. A generated test fails if the list does not have
/// each case of the suite.
#[macro_export]
macro_rules! counter_conformance {
    ($harness:path; $(#[test] fn $name:ident;)+) => {
        $(
            #[test]
            fn $name() {
                $harness(|store| $crate::conformance::$name(store));
            }
        )+

        #[test]
        fn qa_3_the_store_runs_each_case_of_the_counter_suite() {
            let mut listed = vec![$(stringify!($name)),+];
            listed.sort_unstable();
            let mut cases = $crate::conformance::COUNTER_CASES.to_vec();
            cases.sort_unstable();
            assert_eq!(listed, cases);
        }
    };
}

/// Runs each scenario of [`adapters::SCENARIOS`] through the adapter of the driver `$adapter`
/// (QA-4, QA-11 layer 6).
///
/// Each scenario follows as `#[test] fn name;`. The driver of a native adapter does not wait.
/// Thus the macro polls each scenario one time. A generated test fails if the list does not have
/// each scenario.
#[macro_export]
macro_rules! adapter_scenarios {
    ($adapter:ty; $(#[test] fn $name:ident;)+) => {
        $(
            #[test]
            fn $name() {
                let done = $crate::now_or_never($crate::adapters::$name::<$adapter>());
                assert_eq!(done, Some(()), "the scenario did not complete");
            }
        )+

        #[test]
        fn qa_4_the_adapter_runs_each_scenario_of_all_the_adapters() {
            let mut listed = vec![$(stringify!($name)),+];
            listed.sort_unstable();
            let mut scenarios = $crate::adapters::SCENARIOS.to_vec();
            scenarios.sort_unstable();
            assert_eq!(listed, scenarios);
        }
    };
}
