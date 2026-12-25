//! The scenarios of the passkeys feature on SQLite, in memory (QA-4, PKY-9).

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

pqauth_testkit::passkeys_scenarios! { harness;
    #[test] fn pky_9_scenario_a_passkey_is_registered_listed_renamed_and_deleted;
    #[test] fn pky_10_scenario_a_passkey_signs_in_and_the_last_passkey_stays;
    #[test] fn pky_10_scenario_a_different_browser_gets_wrong_browser_and_the_challenge_stays;
}
