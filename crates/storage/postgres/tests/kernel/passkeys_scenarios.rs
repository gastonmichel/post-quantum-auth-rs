//! The scenarios of the passkeys feature on Postgres (QA-4, PKY-9).

use core::future::Future;

use pqauth_store_postgres::PgStore;

use crate::support::{TestDatabase, run};

/// Runs a scenario on a new copy of the migrated template.
fn harness<F: Future<Output = ()>>(case: impl FnOnce(PgStore) -> F) {
    let database = TestDatabase::migrated("pky");
    run(async {
        let pool = database.pool().await;
        case(PgStore::new(pool)).await;
    });
}

pqauth_testkit::passkeys_scenarios! { harness;
    #[test] fn pky_9_scenario_a_passkey_is_registered_listed_renamed_and_deleted;
    #[test] fn pky_10_scenario_a_passkey_signs_in_and_the_last_passkey_stays;
    #[test] fn pky_10_scenario_a_different_browser_gets_wrong_browser_and_the_challenge_stays;
}
