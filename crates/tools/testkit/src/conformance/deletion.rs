//! The cases of the soft delete, the restore and the purge of a user (STO-19, STO-20, CRD-10).

#[allow(unused_imports)]
use pqauth_core::{
    challenge::ChallengeStore as _, device::DeviceStore as _, session::SessionStore as _,
    user::UserStore as _,
};

use super::ConformanceStore;
use super::fixtures::{at, device, digest, given_pending, given_session, given_user, user_id};

/// STO-19: one batch marks the principal as deleted and deletes the sessions and the
/// known devices of the user. The rows of a different user stay.
pub async fn sto_19_delete_user_marks_the_user_deleted_and_deletes_its_sessions_and_devices<
    S: ConformanceStore,
>(
    case: S,
) {
    let store = case.store();
    let ada = given_user(store, 1).await;
    let bob = given_user(store, 2).await;
    given_session(store, 1, ada.id).await;
    given_session(store, 2, bob.id).await;
    store.create_device(&device(1, ada.id)).await.unwrap();
    store.create_device(&device(2, bob.id)).await.unwrap();

    assert_eq!(store.delete_user(ada.id, at(1)).await, Ok(true));

    assert_eq!(store.find_user(ada.id).await, Ok(None));
    assert_eq!(store.find_session(&digest(1), at(1)).await, Ok(None));
    assert!(store.list_devices(ada.id, at(1)).await.unwrap().is_empty());
    assert_eq!(store.find_user(bob.id).await, Ok(Some(bob.clone())));
    assert!(
        store
            .find_session(&digest(2), at(1))
            .await
            .unwrap()
            .is_some()
    );
    assert_eq!(store.list_devices(bob.id, at(1)).await.unwrap().len(), 1);
}

/// STO-19: a restore clears `deleted_at`. The owned data that stayed operates again.
/// A restore of a user that is not deleted, or of an unknown user, writes nothing.
pub async fn sto_19_restore_user_brings_back_a_deleted_user_and_its_owned_rows<
    S: ConformanceStore,
>(
    case: S,
) {
    let store = case.store();
    let ada = given_user(store, 1).await;
    let challenge = given_pending(store, 1, ada.id).await;
    store.delete_user(ada.id, at(1)).await.unwrap();
    assert!(
        store
            .find_pending_sign_in(challenge.id)
            .await
            .unwrap()
            .is_none()
    );

    assert_eq!(store.restore_user(ada.id).await, Ok(true));

    assert_eq!(store.find_user(ada.id).await, Ok(Some(ada.clone())));
    assert!(
        store
            .find_pending_sign_in(challenge.id)
            .await
            .unwrap()
            .is_some()
    );
    assert_eq!(store.restore_user(ada.id).await, Ok(false));
    assert_eq!(store.restore_user(user_id(9)).await, Ok(false));
}
