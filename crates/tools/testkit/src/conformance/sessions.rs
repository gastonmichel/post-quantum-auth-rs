//! The cases of `SessionStore` (SES-1, SES-2, SES-3, STO-3, STO-11, STO-14, STO-15, STO-19).

#[allow(unused_imports)]
use pqauth_core::{
    challenge::ChallengeStore as _, device::DeviceStore as _, session::SessionStore as _,
    user::UserStore as _,
};

use pqauth_core::session::{AuthMethod, Rotation, Session, Strength};
use pqauth_core::store::StoreError;

use super::ConformanceStore;
use super::fixtures::{
    at, before_1970, digest, given_session, given_user, method, password, rows, session,
    session_id, sorted, totp, user_id,
};

/// STO-15: one statement gives the session and its user.
pub async fn sto_15_find_session_gives_the_session_and_its_user<S: ConformanceStore>(case: S) {
    let store = case.store();
    let ada = given_user(store, 1).await;
    let session = Session {
        created_at: before_1970(),
        ..session(1, ada.id)
    };
    store
        .create_session(&rows(session.clone(), 1, vec![password(0)]))
        .await
        .unwrap();
    assert_eq!(
        store.find_session(&digest(1), at(1)).await,
        Ok(Some((session, ada)))
    );
}

/// STO-18: each nullable column of the session row reads back as `None`.
pub async fn sto_18_a_session_with_null_columns_reads_back_with_none<S: ConformanceStore>(case: S) {
    let store = case.store();
    let ada = given_user(store, 1).await;
    let session = Session {
        ip: None,
        user_agent: None,
        persistent: false,
        classical: true,
        assurance: 2,
        fresh_assurance: 2,
        ..session(1, ada.id)
    };
    store
        .create_session(&rows(session.clone(), 1, Vec::new()))
        .await
        .unwrap();
    assert_eq!(
        store.find_session(&digest(1), at(1)).await,
        Ok(Some((session, ada)))
    );
}

/// SES-2: the session ends at its idle limit.
pub async fn ses_2_find_session_gives_none_at_the_idle_limit<S: ConformanceStore>(case: S) {
    let store = case.store();
    let ada = given_user(store, 1).await;
    let session = given_session(store, 1, ada.id).await;
    let before =
        pqauth_types::Timestamp::from_unix_micros(session.idle_expires_at.unix_micros() - 1)
            .unwrap();
    assert!(
        store
            .find_session(&digest(1), before)
            .await
            .unwrap()
            .is_some()
    );
    assert_eq!(
        store
            .find_session(&digest(1), session.idle_expires_at)
            .await,
        Ok(None)
    );
}

/// SES-2: the session ends at its absolute limit, also when the idle limit is later.
pub async fn ses_2_find_session_gives_none_at_the_absolute_limit<S: ConformanceStore>(case: S) {
    let store = case.store();
    let ada = given_user(store, 1).await;
    let session = Session {
        idle_expires_at: at(7200),
        absolute_expires_at: at(100),
        ..session(1, ada.id)
    };
    store
        .create_session(&rows(session, 1, Vec::new()))
        .await
        .unwrap();
    assert!(
        store
            .find_session(&digest(1), at(99))
            .await
            .unwrap()
            .is_some()
    );
    assert_eq!(store.find_session(&digest(1), at(100)).await, Ok(None));
}

/// STO-19: the session statement examines `deleted_at` of its user.
pub async fn sto_19_find_session_gives_none_for_a_deleted_user<S: ConformanceStore>(case: S) {
    let store = case.store();
    let ada = given_user(store, 1).await;
    given_session(store, 1, ada.id).await;
    case.mark_user_deleted(ada.id, at(1)).await;
    assert_eq!(store.find_session(&digest(1), at(2)).await, Ok(None));
}

/// SES-1: only the digest of a token finds a session.
pub async fn ses_1_find_session_gives_none_for_an_unknown_digest<S: ConformanceStore>(case: S) {
    let store = case.store();
    let ada = given_user(store, 1).await;
    given_session(store, 1, ada.id).await;
    assert_eq!(store.find_session(&digest(2), at(1)).await, Ok(None));
}

/// STO-14: the user of a session is a foreign key.
pub async fn sto_14_create_session_refuses_an_unknown_user<S: ConformanceStore>(case: S) {
    let store = case.store();
    let result = store
        .create_session(&rows(session(1, user_id(9)), 1, vec![password(0)]))
        .await;
    assert_eq!(result, Err(StoreError::Constraint));
}

/// STO-3: a batch with a constraint violation leaves no partial writes.
pub async fn sto_3_a_session_with_a_duplicate_digest_or_identifier_writes_nothing<
    S: ConformanceStore,
>(
    case: S,
) {
    let store = case.store();
    let ada = given_user(store, 1).await;
    let first = given_session(store, 1, ada.id).await;
    let same_digest = rows(session(2, ada.id), 1, vec![totp(0)]);
    assert_eq!(
        store.create_session(&same_digest).await,
        Err(StoreError::Constraint)
    );
    let same_id = rows(session(1, ada.id), 3, vec![totp(0)]);
    assert_eq!(
        store.create_session(&same_id).await,
        Err(StoreError::Constraint)
    );
    assert_eq!(store.find_session(&digest(3), at(1)).await, Ok(None));
    let listed = store.list_sessions(ada.id, at(1)).await.unwrap();
    assert_eq!(listed, vec![(first, vec![password(0)])]);
}

/// SES-2: `touch_session` is one conditional update on `last_seen_at`.
pub async fn ses_2_touch_session_writes_only_when_last_seen_at_is_before_the_limit<
    S: ConformanceStore,
>(
    case: S,
) {
    let store = case.store();
    let ada = given_user(store, 1).await;
    let session = given_session(store, 1, ada.id).await;
    let touch = |older_than| store.touch_session(session.id, at(10), at(700), older_than);
    assert_eq!(touch(at(0)).await, Ok(false));
    assert_eq!(touch(at(1)).await, Ok(true));
    assert_eq!(touch(at(5)).await, Ok(false));
    let (found, _) = store
        .find_session(&digest(1), at(650))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(found.last_seen_at, at(10));
    assert_eq!(found.idle_expires_at, at(700));
    assert_eq!(
        store
            .touch_session(session_id(9), at(10), at(700), at(20))
            .await,
        Ok(false)
    );
}

fn rotation(token: u8, method: Option<pqauth_core::session::MethodRecord>) -> Rotation {
    Rotation {
        new_digest: digest(token),
        authenticated_at: at(20),
        assurance: 2,
        fresh_assurance: 2,
        classical: true,
        method,
    }
}

/// SES-3: the rotation replaces the digest, writes the new state and the method.
pub async fn ses_3_rotate_session_replaces_the_digest_and_applies_the_rotation<
    S: ConformanceStore,
>(
    case: S,
) {
    let store = case.store();
    let ada = given_user(store, 1).await;
    let session = given_session(store, 1, ada.id).await;
    let provider = method(AuthMethod::Provider, Strength::Classical, 20);
    let first = rotation(2, Some(provider));
    assert_eq!(
        store.rotate_session(session.id, &digest(1), &first).await,
        Ok(true)
    );
    assert_eq!(store.find_session(&digest(1), at(21)).await, Ok(None));
    let (found, _) = store
        .find_session(&digest(2), at(21))
        .await
        .unwrap()
        .unwrap();
    let expected = Session {
        authenticated_at: at(20),
        assurance: 2,
        fresh_assurance: 2,
        classical: true,
        ..session.clone()
    };
    assert_eq!(found, expected);
    // A method that the session has gets a new time, and no second row.
    let again = rotation(3, Some(password(30)));
    assert_eq!(
        store.rotate_session(session.id, &digest(2), &again).await,
        Ok(true)
    );
    let listed = store.list_sessions(ada.id, at(31)).await.unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(
        sorted(listed[0].1.clone()),
        sorted(vec![password(30), provider])
    );
}

/// SES-3: the update of the digest is conditional on the old digest.
pub async fn ses_3_rotate_session_with_a_wrong_digest_writes_nothing<S: ConformanceStore>(case: S) {
    let store = case.store();
    let ada = given_user(store, 1).await;
    let session = given_session(store, 1, ada.id).await;
    assert_eq!(
        store
            .rotate_session(session.id, &digest(7), &rotation(2, Some(totp(20))))
            .await,
        Ok(false)
    );
    assert_eq!(
        store
            .rotate_session(session_id(9), &digest(1), &rotation(2, Some(totp(20))))
            .await,
        Ok(false)
    );
    assert_eq!(store.find_session(&digest(2), at(21)).await, Ok(None));
    let listed = store.list_sessions(ada.id, at(21)).await.unwrap();
    assert_eq!(listed, vec![(session, vec![password(0)])]);
}

/// SES-3: a rotation with no method keeps the methods of the session.
pub async fn ses_3_rotate_session_without_a_method_keeps_the_methods<S: ConformanceStore>(case: S) {
    let store = case.store();
    let ada = given_user(store, 1).await;
    let session = given_session(store, 1, ada.id).await;
    assert_eq!(
        store
            .rotate_session(session.id, &digest(1), &rotation(2, None))
            .await,
        Ok(true)
    );
    let listed = store.list_sessions(ada.id, at(21)).await.unwrap();
    assert_eq!(listed[0].1, vec![password(0)]);
}

/// STO-3: the token digest is unique, also after a rotation.
pub async fn sto_3_rotate_session_to_a_digest_that_exists_is_refused<S: ConformanceStore>(case: S) {
    let store = case.store();
    let ada = given_user(store, 1).await;
    let first = given_session(store, 1, ada.id).await;
    given_session(store, 2, ada.id).await;
    assert_eq!(
        store
            .rotate_session(first.id, &digest(1), &rotation(2, Some(totp(20))))
            .await,
        Err(StoreError::Constraint)
    );
    let (found, _) = store
        .find_session(&digest(1), at(21))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(found, first);
    let listed = store.list_sessions(ada.id, at(21)).await.unwrap();
    assert!(
        listed
            .iter()
            .all(|(_, methods)| methods == &vec![password(0)])
    );
}

/// ARC-6: a wrong old digest gives `false` and writes nothing, also when the new digest exists.
pub async fn arc_6_rotate_session_with_a_wrong_digest_to_a_digest_that_exists_gives_false<
    S: ConformanceStore,
>(
    case: S,
) {
    let store = case.store();
    let ada = given_user(store, 1).await;
    let first = given_session(store, 1, ada.id).await;
    let second = given_session(store, 2, ada.id).await;
    // The old digest 7 is wrong, and the new digest 2 is the digest of the session 2.
    assert_eq!(
        store
            .rotate_session(first.id, &digest(7), &rotation(2, Some(totp(20))))
            .await,
        Ok(false)
    );
    let (found, _) = store
        .find_session(&digest(1), at(21))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(found, first);
    let (found, _) = store
        .find_session(&digest(2), at(21))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(found, second);
    let listed = store.list_sessions(ada.id, at(21)).await.unwrap();
    assert!(
        listed
            .iter()
            .all(|(_, methods)| methods == &vec![password(0)])
    );
}

/// STO-15: one statement gives the live sessions of the user and their methods.
pub async fn sto_15_list_sessions_gives_the_live_sessions_of_the_user_with_their_methods<
    S: ConformanceStore,
>(
    case: S,
) {
    let store = case.store();
    let ada = given_user(store, 1).await;
    let bob = given_user(store, 2).await;
    let two_methods = session(1, ada.id);
    store
        .create_session(&rows(two_methods.clone(), 1, vec![password(0), totp(5)]))
        .await
        .unwrap();
    let no_method = session(2, ada.id);
    store
        .create_session(&rows(no_method.clone(), 2, Vec::new()))
        .await
        .unwrap();
    let ended = Session {
        idle_expires_at: at(50),
        ..session(3, ada.id)
    };
    store
        .create_session(&rows(ended, 3, vec![password(0)]))
        .await
        .unwrap();
    given_session(store, 4, bob.id).await;
    let mut listed = store.list_sessions(ada.id, at(50)).await.unwrap();
    listed.sort_by_key(|(session, _)| session.id);
    let listed: Vec<_> = listed
        .into_iter()
        .map(|(session, methods)| (session, sorted(methods)))
        .collect();
    assert_eq!(
        listed,
        vec![
            (two_methods, sorted(vec![password(0), totp(5)])),
            (no_method, Vec::new()),
        ]
    );
}

/// STO-19: the list statement examines `deleted_at` of the user.
pub async fn sto_19_list_sessions_gives_nothing_for_a_deleted_user<S: ConformanceStore>(case: S) {
    let store = case.store();
    let ada = given_user(store, 1).await;
    given_session(store, 1, ada.id).await;
    case.mark_user_deleted(ada.id, at(1)).await;
    assert_eq!(store.list_sessions(ada.id, at(2)).await, Ok(Vec::new()));
}

/// STO-2: a user can delete only a session of that user.
pub async fn sto_2_delete_session_deletes_only_a_session_of_the_user<S: ConformanceStore>(case: S) {
    let store = case.store();
    let ada = given_user(store, 1).await;
    let bob = given_user(store, 2).await;
    let session = given_session(store, 1, ada.id).await;
    assert_eq!(store.delete_session(bob.id, session.id).await, Ok(false));
    assert!(
        store
            .find_session(&digest(1), at(1))
            .await
            .unwrap()
            .is_some()
    );
    assert_eq!(store.delete_session(ada.id, session.id).await, Ok(true));
    assert_eq!(store.find_session(&digest(1), at(1)).await, Ok(None));
    assert_eq!(store.delete_session(ada.id, session.id).await, Ok(false));
}

/// STO-2: the sign-out of the other sessions keeps the session of the request.
pub async fn sto_2_delete_sessions_deletes_each_session_of_the_user_but_not_the_exception<
    S: ConformanceStore,
>(
    case: S,
) {
    let store = case.store();
    let ada = given_user(store, 1).await;
    let bob = given_user(store, 2).await;
    let kept = given_session(store, 1, ada.id).await;
    let second = given_session(store, 2, ada.id).await;
    let third = given_session(store, 3, ada.id).await;
    given_session(store, 4, bob.id).await;
    let mut deleted = store.delete_sessions(ada.id, Some(kept.id)).await.unwrap();
    deleted.sort();
    assert_eq!(deleted, vec![second.id, third.id]);
    assert!(
        store
            .find_session(&digest(1), at(1))
            .await
            .unwrap()
            .is_some()
    );
    assert!(
        store
            .find_session(&digest(4), at(1))
            .await
            .unwrap()
            .is_some()
    );
    assert_eq!(store.delete_sessions(ada.id, None).await, Ok(vec![kept.id]));
    assert_eq!(store.list_sessions(ada.id, at(1)).await, Ok(Vec::new()));
}

/// STO-14: the method rows of a session go with the session (cascade).
pub async fn sto_14_deleting_a_session_deletes_its_methods<S: ConformanceStore>(case: S) {
    let store = case.store();
    let ada = given_user(store, 1).await;
    let session = given_session(store, 1, ada.id).await;
    assert_eq!(store.delete_session(ada.id, session.id).await, Ok(true));
    store
        .create_session(&rows(session.clone(), 2, Vec::new()))
        .await
        .unwrap();
    let listed = store.list_sessions(ada.id, at(1)).await.unwrap();
    assert_eq!(listed, vec![(session, Vec::new())]);
}

/// STO-11: the methods of a session are rows. A repeated method updates its row and adds no row.
pub async fn sto_11_a_repeated_method_updates_its_row_and_adds_no_row<S: ConformanceStore>(
    case: S,
) {
    let store = case.store();
    let ada = given_user(store, 1).await;
    let session = given_session(store, 1, ada.id).await;
    let repeat = method(AuthMethod::Password, Strength::PostQuantum, 30);
    assert_eq!(
        store
            .rotate_session(session.id, &digest(1), &rotation(2, Some(repeat)))
            .await,
        Ok(true)
    );
    let listed = store.list_sessions(ada.id, at(31)).await.unwrap();
    assert_eq!(listed[0].1, vec![repeat]);
}

/// SES-5: the identifier finds the live session of a live user with its user and the digest of
/// its token at this time.
pub async fn ses_5_find_session_by_id_gives_the_live_session_and_its_digest<S: ConformanceStore>(
    case: S,
) {
    let store = case.store();
    let ada = given_user(store, 1).await;
    let source = given_session(store, 1, ada.id).await;
    let (found, user, token) = store
        .find_session_by_id(source.id, at(1))
        .await
        .unwrap()
        .unwrap();
    assert_eq!((found, user), (source.clone(), ada.clone()));
    assert_eq!(token.as_bytes(), digest(1).as_bytes());

    let rotation = Rotation {
        new_digest: digest(2),
        authenticated_at: at(1),
        assurance: 1,
        fresh_assurance: 1,
        classical: false,
        method: None,
    };
    let rotated = store.rotate_session(source.id, &digest(1), &rotation).await;
    assert_eq!(rotated, Ok(true));
    let found = store.find_session_by_id(source.id, at(1)).await.unwrap();
    let (_, _, token) = found.unwrap();
    assert_eq!(token.as_bytes(), digest(2).as_bytes());
}

/// SES-2, SES-5, STO-19: the identifier finds no session past one of its limits, no unknown
/// session and no session of a deleted user.
pub async fn ses_5_find_session_by_id_gives_none_for_a_session_that_ended<S: ConformanceStore>(
    case: S,
) {
    let store = case.store();
    let ada = given_user(store, 1).await;
    let idle = given_session(store, 1, ada.id).await;
    let absolute = Session {
        idle_expires_at: at(7200),
        absolute_expires_at: at(100),
        ..session(2, ada.id)
    };
    let written = rows(absolute.clone(), 2, Vec::new());
    store.create_session(&written).await.unwrap();
    let exists = async |id, seconds| {
        let found = store.find_session_by_id(id, at(seconds)).await.unwrap();
        found.is_some()
    };
    assert!(exists(idle.id, 599).await);
    assert!(!exists(idle.id, 600).await);
    assert!(exists(absolute.id, 99).await);
    assert!(!exists(absolute.id, 100).await);
    assert!(!exists(session_id(9), 1).await);
    case.mark_user_deleted(ada.id, at(1)).await;
    assert!(!exists(idle.id, 1).await);
}
