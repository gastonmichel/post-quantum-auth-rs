//! The scenarios of the passwordless feature on SQLite, in memory (QA-4).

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

pqauth_testkit::passwordless_scenarios! { harness;
    #[test] fn pwl_1_scenario_the_link_signs_in_a_known_user;
    #[test] fn pwl_1_scenario_a_new_request_closes_the_earlier_link;
    #[test] fn pwl_3_scenario_the_code_signs_up_a_new_user;
    #[test] fn pwl_7_scenario_a_handoff_gives_a_session_to_a_second_client;
    #[test] fn ses_5_scenario_an_email_link_makes_a_session_fresh;
}
