//! The cases of the maintenance call: the deletes of expired rows (STO-9).

#[allow(unused_imports)]
use pqauth_core::{
    challenge::ChallengeStore as _, device::DeviceStore as _, maintenance::MaintenanceStore as _,
    session::SessionStore as _, user::UserStore as _,
};

use pqauth_types::PrincipalId;

use super::ConformanceStore;
use super::fixtures::{
    at, challenge, digest, given_session, given_user, password, rows, session, user_id,
};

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

/// STO-9, STO-19: the list gives the users that were deleted before a time, in the
/// sequence of their identifiers, after the cursor, and at most `limit`. An active user
/// and a user that was deleted at that time or later are not in the list.
pub async fn sto_9_list_deleted_users_gives_at_most_the_limit_after_the_cursor<
    S: ConformanceStore,
>(
    case: S,
) {
    let store = case.store();
    for n in 1..=5 {
        given_user(store, n).await;
    }
    case.mark_user_deleted(user_id(1), at(100)).await;
    case.mark_user_deleted(user_id(2), at(599)).await;
    case.mark_user_deleted(user_id(3), at(600)).await;
    case.mark_user_deleted(user_id(5), at(0)).await;

    let list = |after, limit| store.list_deleted_users(at(600), after, limit);
    assert_eq!(list(None, 2).await, Ok(vec![user_id(1), user_id(2)]));
    assert_eq!(list(Some(user_id(2)), 2).await, Ok(vec![user_id(5)]));
    assert_eq!(list(Some(user_id(5)), 2).await, Ok(vec![]));
}

/// STO-9, STO-19: the purge of the maintenance call deletes the principal only if the
/// user was deleted before the time. An active user, a user that was deleted at that time
/// or later, and an unknown user stay, and the store writes nothing. The foreign keys
/// delete each row that the purged user owns (STO-14).
pub async fn sto_9_purge_deleted_user_deletes_only_a_user_deleted_before_the_time<
    S: ConformanceStore,
>(
    case: S,
) {
    let store = case.store();
    let ada = given_user(store, 1).await;
    let bob = given_user(store, 2).await;
    given_session(store, 1, ada.id).await;

    assert_eq!(store.purge_deleted_user(ada.id, at(600)).await, Ok(false));
    case.mark_user_deleted(ada.id, at(599)).await;
    case.mark_user_deleted(bob.id, at(600)).await;

    assert_eq!(store.purge_deleted_user(bob.id, at(600)).await, Ok(false));
    assert!(store.count_purge(bob.id).await.unwrap().is_some());
    assert_eq!(
        store.purge_deleted_user(user_id(9), at(600)).await,
        Ok(false)
    );
    assert_eq!(store.purge_deleted_user(ada.id, at(599)).await, Ok(false));
    assert_eq!(store.purge_deleted_user(ada.id, at(600)).await, Ok(true));
    assert_eq!(case.principal_kind(PrincipalId::from(ada.id)).await, None);
    assert_eq!(store.count_purge(ada.id).await, Ok(None));
    assert_eq!(store.purge_deleted_user(ada.id, at(600)).await, Ok(false));
}
