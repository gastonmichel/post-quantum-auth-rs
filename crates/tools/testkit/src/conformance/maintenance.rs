//! The cases of the maintenance call: the deletes of expired rows (STO-9).

#[allow(unused_imports)]
use pqauth_core::{
    challenge::ChallengeStore as _, device::DeviceStore as _, maintenance::MaintenanceStore as _,
    session::SessionStore as _, user::UserStore as _,
};

use super::ConformanceStore;
use super::fixtures::{at, challenge, digest, given_user, password, rows, session};

/// STO-9: a session is expired at its idle limit or at its absolute limit. One call
/// deletes at most `limit` expired sessions, and never a live session.
pub async fn sto_9_delete_expired_sessions_deletes_at_most_the_limit_and_no_live_session<
    S: ConformanceStore,
>(
    case: S,
) {
    let store = case.store();
    let ada = given_user(store, 1).await;
    let idle = session(1, ada.id);
    let absolute = super::fixtures::Session {
        idle_expires_at: at(900),
        absolute_expires_at: at(600),
        ..session(2, ada.id)
    };
    let live = super::fixtures::Session {
        idle_expires_at: at(601),
        ..session(3, ada.id)
    };
    for (n, row) in [(1, idle), (2, absolute), (3, live)] {
        store
            .create_session(&rows(row, n, vec![password(0)]))
            .await
            .unwrap();
    }

    assert_eq!(store.delete_expired_sessions(at(600), 1).await, Ok(1));
    assert_eq!(store.delete_expired_sessions(at(600), 5).await, Ok(1));
    assert_eq!(store.delete_expired_sessions(at(600), 5).await, Ok(0));

    assert!(
        store
            .find_session(&digest(3), at(600))
            .await
            .unwrap()
            .is_some()
    );
    assert_eq!(store.list_sessions(ada.id, at(0)).await.unwrap().len(), 1);
}

/// STO-9: a challenge is expired at its expiry. One call deletes at most `limit`
/// expired challenges, with their flow rows, and never a challenge that is not expired.
pub async fn sto_9_delete_expired_challenges_deletes_at_most_the_limit_and_no_open_challenge<
    S: ConformanceStore,
>(
    case: S,
) {
    let store = case.store();
    let ada = given_user(store, 1).await;
    let open = super::fixtures::Challenge {
        expires_at: at(601),
        ..challenge(3, Some(ada.id))
    };
    for row in [challenge(1, Some(ada.id)), challenge(2, None), open] {
        store.create_challenge(&row).await.unwrap();
    }

    assert_eq!(store.delete_expired_challenges(at(600), 1).await, Ok(1));
    assert_eq!(store.delete_expired_challenges(at(600), 5).await, Ok(1));
    assert_eq!(store.delete_expired_challenges(at(600), 5).await, Ok(0));

    assert_eq!(case.challenge_attempts(challenge(1, None).id).await, None);
    assert_eq!(case.challenge_attempts(challenge(2, None).id).await, None);
    assert_eq!(
        case.challenge_attempts(challenge(3, None).id).await,
        Some(0)
    );
}

/// STO-9, STO-8: a counter is expired at the end of its window. One call deletes at
/// most `limit` expired counters, and never a counter in its window.
pub async fn sto_9_delete_expired_counters_deletes_at_most_the_limit_and_no_counter_in_its_window<
    S: ConformanceStore,
>(
    case: S,
) {
    let store = case.store();
    case.insert_counter("a", at(599)).await;
    case.insert_counter("b", at(600)).await;
    case.insert_counter("c", at(601)).await;

    assert_eq!(store.delete_expired_counters(at(600), 1).await, Ok(1));
    assert_eq!(store.delete_expired_counters(at(600), 5).await, Ok(1));
    assert_eq!(store.delete_expired_counters(at(600), 5).await, Ok(0));

    assert!(!case.counter_exists("a").await);
    assert!(!case.counter_exists("b").await);
    assert!(case.counter_exists("c").await);
}
