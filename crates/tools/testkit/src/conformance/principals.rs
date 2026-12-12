//! The cases of the principals (STO-20, STO-3, STO-14).

#[allow(unused_imports)]
use pqauth_core::{
    challenge::ChallengeStore as _, device::DeviceStore as _, session::SessionStore as _,
    user::UserStore as _,
};

use pqauth_core::store::StoreError;
use pqauth_types::{PrincipalId, PrincipalKind};

use super::ConformanceStore;
use super::fixtures::{
    at, device, digest, given_pending, given_session, given_user, user, user_id,
};

/// STO-20: a user has a principal of the kind `user` with the same identifier.
pub async fn sto_20_create_user_writes_a_principal_of_the_kind_user_with_the_same_identifier<
    S: ConformanceStore,
>(
    case: S,
) {
    let store = case.store();
    let ada = given_user(store, 1).await;
    assert_eq!(
        case.principal_kind(PrincipalId::from(ada.id)).await,
        Some(PrincipalKind::USER)
    );
    assert_eq!(
        case.principal_kind(PrincipalId::from(user_id(2))).await,
        None
    );
}

/// STO-3: a user that the store refuses leaves no principal row.
pub async fn sto_3_a_user_with_a_duplicate_address_writes_no_principal<S: ConformanceStore>(
    case: S,
) {
    let store = case.store();
    store
        .create_user(&user(1, Some("ada@example.com")), at(0))
        .await
        .unwrap();
    assert_eq!(
        store
            .create_user(&user(2, Some("ada@example.com")), at(0))
            .await,
        Err(StoreError::Constraint)
    );
    assert_eq!(
        case.principal_kind(PrincipalId::from(user_id(2))).await,
        None
    );
}

/// STO-20: the database binds a user row to a principal of the kind `user`.
pub async fn sto_20_the_store_refuses_a_user_row_whose_principal_has_a_different_kind<
    S: ConformanceStore,
>(
    case: S,
) {
    let store = case.store();
    let organization: PrincipalKind = "organization".parse().unwrap();
    assert!(
        !case
            .insert_user_row_of_kind(user_id(1), &organization)
            .await
    );
    assert_eq!(store.find_user(user_id(1)).await, Ok(None));
    assert!(
        case.insert_user_row_of_kind(user_id(2), &PrincipalKind::USER)
            .await
    );
    assert!(store.find_user(user_id(2)).await.unwrap().is_some());
}

/// STO-20, STO-14: a delete of the principal deletes the user and each row that it owns.
pub async fn sto_20_deleting_the_principal_deletes_the_user_and_each_row_that_it_owns<
    S: ConformanceStore,
>(
    case: S,
) {
    let store = case.store();
    let ada = given_user(store, 1).await;
    let bob = given_user(store, 2).await;
    given_session(store, 1, ada.id).await;
    given_session(store, 2, bob.id).await;
    let challenge = given_pending(store, 1, ada.id).await;
    store.create_device(&device(1, ada.id)).await.unwrap();

    case.delete_principal(PrincipalId::from(ada.id)).await;

    assert_eq!(store.find_user(ada.id).await, Ok(None));
    assert_eq!(case.principal_kind(PrincipalId::from(ada.id)).await, None);
    assert_eq!(case.challenge_attempts(challenge.id).await, None);
    assert_eq!(store.find_session(&digest(1), at(1)).await, Ok(None));
    // The identifier and the address are free again, and the new user owns nothing.
    store.create_user(&ada, at(2)).await.unwrap();
    assert_eq!(store.list_sessions(ada.id, at(2)).await.unwrap().len(), 0);
    assert!(store.list_devices(ada.id, at(2)).await.unwrap().is_empty());
    assert!(
        store
            .find_pending_sign_in(challenge.id)
            .await
            .unwrap()
            .is_none()
    );
    // The rows of a different user stay.
    assert!(
        store
            .find_session(&digest(2), at(1))
            .await
            .unwrap()
            .is_some()
    );
}
