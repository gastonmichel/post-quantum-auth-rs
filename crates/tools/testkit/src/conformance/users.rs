//! The cases of `UserStore` (ARC-13, STO-19).

#[allow(unused_imports)]
use pqauth_core::{
    challenge::ChallengeStore as _, device::DeviceStore as _, session::SessionStore as _,
    user::UserStore as _,
};

use pqauth_core::store::StoreError;
use pqauth_core::user::User;
use pqauth_types::Email;

use super::ConformanceStore;
use super::fixtures::{at, user, user_id};

/// ARC-13: the store keeps the address as the user typed it.
pub async fn arc_13_create_user_then_find_user_gives_the_same_user<S: ConformanceStore>(case: S) {
    let store = case.store();
    let ada = user(1, Some("Ada@Example.com"));
    store.create_user(&ada, at(0)).await.unwrap();
    assert_eq!(store.find_user(ada.id).await, Ok(Some(ada)));
}

/// ARC-13: a second user with the same identifier is a constraint error.
pub async fn arc_13_create_user_refuses_a_second_user_with_the_same_identifier<
    S: ConformanceStore,
>(
    case: S,
) {
    let store = case.store();
    let ada = user(1, Some("ada@example.com"));
    store.create_user(&ada, at(0)).await.unwrap();
    let copy = User {
        email: Some(Email::new("other@example.com")),
        ..ada.clone()
    };
    assert_eq!(
        store.create_user(&copy, at(1)).await,
        Err(StoreError::Constraint)
    );
    assert_eq!(store.find_user(ada.id).await, Ok(Some(ada)));
}

/// ARC-13: the unique column keeps the lowercase form of the address.
pub async fn arc_13_create_user_compares_the_lowercase_form_of_the_address<S: ConformanceStore>(
    case: S,
) {
    let store = case.store();
    store
        .create_user(&user(1, Some("Ada@Example.com")), at(0))
        .await
        .unwrap();
    let copy = user(2, Some("ada@EXAMPLE.com"));
    assert_eq!(
        store.create_user(&copy, at(0)).await,
        Err(StoreError::Constraint)
    );
    assert_eq!(store.find_user(copy.id).await, Ok(None));
}

/// ARC-13: the address is nullable, and two users with no address do not conflict.
pub async fn arc_13_two_users_with_no_address_can_exist<S: ConformanceStore>(case: S) {
    let store = case.store();
    store.create_user(&user(1, None), at(0)).await.unwrap();
    store.create_user(&user(2, None), at(0)).await.unwrap();
    assert!(store.find_user(user_id(2)).await.unwrap().is_some());
}

/// STO-18: each nullable column of the user row reads back as `None`.
pub async fn sto_18_a_user_with_null_columns_reads_back_with_none<S: ConformanceStore>(case: S) {
    let store = case.store();
    let empty = User {
        id: user_id(1),
        email: None,
        email_verified_at: None,
        name: None,
    };
    store.create_user(&empty, at(0)).await.unwrap();
    assert_eq!(store.find_user(empty.id).await, Ok(Some(empty)));
}

/// STO-19: a deleted user looks like no user.
pub async fn sto_19_find_user_gives_none_for_a_deleted_user<S: ConformanceStore>(case: S) {
    let store = case.store();
    let ada = user(1, Some("ada@example.com"));
    store.create_user(&ada, at(0)).await.unwrap();
    case.mark_user_deleted(ada.id, at(1)).await;
    assert_eq!(store.find_user(ada.id).await, Ok(None));
    // The address stays reserved until the purge.
    assert_eq!(
        store
            .create_user(&user(2, Some("ada@example.com")), at(2))
            .await,
        Err(StoreError::Constraint)
    );
}

/// STO-2: an unknown identifier gives `None`, not an error.
pub async fn sto_2_find_user_gives_none_for_an_unknown_user<S: ConformanceStore>(case: S) {
    let store = case.store();
    assert_eq!(store.find_user(user_id(9)).await, Ok(None));
}
