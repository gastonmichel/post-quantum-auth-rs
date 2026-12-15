//! The scenarios of the sign-in with a provider on SQLite, in memory (QA-4).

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

pqauth_testkit::oauth_client_scenarios! { harness;
    #[test] fn oac_1_scenario_a_provider_signs_up_and_signs_in;
    #[test] fn oac_5_scenario_link_and_two_unlinks_at_the_same_time;
    #[test] fn oac_5_scenario_two_first_sign_ins_at_the_same_time;
    #[test] fn oac_6_scenario_two_refreshes_at_the_same_time;
    #[test] fn ses_5_scenario_a_provider_makes_a_session_fresh;
}
