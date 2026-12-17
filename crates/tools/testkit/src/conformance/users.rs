//! The cases of `UserStore` (ARC-13, CRD-6, STO-19).

#[allow(unused_imports)]
use pqauth_core::{
    challenge::ChallengeStore as _, device::DeviceStore as _, session::SessionStore as _,
    user::UserStore as _,
};

use pqauth_core::challenge::{Challenge, ChallengePurpose};
use pqauth_core::store::StoreError;
use pqauth_core::user::{ProfileUpdate, User, UserProfile};
use pqauth_types::Email;

use super::ConformanceStore;
use super::fixtures::{
    at, challenge, challenge_id, device, given_session, session_id, user, user_id,
};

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

/// CRD-6, STO-3: one batch writes the new address as verified, ends each open link of an
/// email change of the user, and deletes the sessions and the known devices of the user.
/// The rows of a different user stay. An address of a different user writes nothing.
pub async fn crd_6_set_user_email_writes_the_address_and_revokes_the_user<S: ConformanceStore>(
    case: S,
) {
    let store = case.store();
    let ada = user(1, Some("ada@example.com"));
    store.create_user(&ada, at(0)).await.unwrap();
    let bob = user(2, Some("bob@example.com"));
    store.create_user(&bob, at(0)).await.unwrap();
    for (n, owner) in [(1, ada.id), (2, bob.id)] {
        given_session(store, n, owner).await;
        store.create_device(&device(n, owner)).await.unwrap();
        let link = Challenge {
            purpose: ChallengePurpose::EmailChangeApprove,
            ..challenge(n, Some(owner))
        };
        store.create_challenge(&link).await.unwrap();
    }
    assert_eq!(
        store
            .set_user_email(ada.id, &Email::new("BOB@example.com"), at(5))
            .await,
        Err(StoreError::Constraint)
    );
    assert_eq!(store.find_user(ada.id).await, Ok(Some(ada.clone())));
    assert_eq!(
        store
            .set_user_email(ada.id, &Email::new("Ada.New@example.com"), at(10))
            .await,
        Ok(Some((
            Some(Email::new("ada@example.com")),
            vec![session_id(1)]
        )))
    );
    let changed = store.find_user(ada.id).await.unwrap().unwrap();
    assert_eq!(changed.email, Some(Email::new("Ada.New@example.com")));
    assert_eq!(changed.email_verified_at, Some(at(10)));
    assert!(
        !store
            .claim_challenge(challenge_id(1), at(10))
            .await
            .unwrap()
    );
    assert!(
        store
            .claim_challenge(challenge_id(2), at(10))
            .await
            .unwrap()
    );
    assert_eq!(store.list_sessions(ada.id, at(10)).await.unwrap().len(), 0);
    assert_eq!(store.list_devices(ada.id, at(10)).await.unwrap().len(), 0);
    assert_eq!(store.list_sessions(bob.id, at(10)).await.unwrap().len(), 1);
    assert_eq!(store.list_devices(bob.id, at(10)).await.unwrap().len(), 1);
    assert_eq!(
        store
            .set_user_email(user_id(9), &Email::new("eve@example.com"), at(10))
            .await,
        Ok(None)
    );
    case.mark_user_deleted(bob.id, at(11)).await;
    assert_eq!(
        store
            .set_user_email(bob.id, &Email::new("eve@example.com"), at(12))
            .await,
        Ok(None)
    );
}

/// CRD-5, CRD-6, STO-3: the batch of `set_user_email` also ends each open password reset
/// link of the user. A reset link of a different user stays open.
pub async fn crd_6_set_user_email_ends_each_open_reset_link_of_the_user<S: ConformanceStore>(
    case: S,
) {
    let store = case.store();
    let ada = user(1, Some("ada@example.com"));
    store.create_user(&ada, at(0)).await.unwrap();
    let bob = user(2, Some("bob@example.com"));
    store.create_user(&bob, at(0)).await.unwrap();
    for (n, owner) in [(1, ada.id), (2, bob.id)] {
        let link = Challenge {
            purpose: ChallengePurpose::PasswordReset,
            ..challenge(n, Some(owner))
        };
        store.create_challenge(&link).await.unwrap();
    }
    assert_eq!(
        store
            .set_user_email(ada.id, &Email::new("ada.new@example.com"), at(10))
            .await,
        Ok(Some((Some(Email::new("ada@example.com")), vec![])))
    );
    assert!(
        !store
            .claim_challenge(challenge_id(1), at(10))
            .await
            .unwrap()
    );
    assert!(
        store
            .claim_challenge(challenge_id(2), at(10))
            .await
            .unwrap()
    );
}

/// SES-11, CRD-6, STO-3: the batch of `set_user_email` also writes the deny mark on each
/// pending sign-in and each device confirmation of the user. Thus no claim wins after
/// the batch. A sign-in challenge of a different user stays open.
pub async fn crd_6_set_user_email_marks_each_sign_in_challenge_of_the_user<S: ConformanceStore>(
    case: S,
) {
    let store = case.store();
    let ada = user(1, Some("ada@example.com"));
    store.create_user(&ada, at(0)).await.unwrap();
    let bob = user(2, Some("bob@example.com"));
    store.create_user(&bob, at(0)).await.unwrap();
    for (n, owner, purpose) in [
        (1, ada.id, ChallengePurpose::SignInPending),
        (2, ada.id, ChallengePurpose::DeviceConfirmation),
        (3, bob.id, ChallengePurpose::DeviceConfirmation),
    ] {
        let link = Challenge {
            purpose,
            ..challenge(n, Some(owner))
        };
        store.create_challenge(&link).await.unwrap();
    }
    assert_eq!(
        store
            .set_user_email(ada.id, &Email::new("ada.new@example.com"), at(10))
            .await,
        Ok(Some((Some(Email::new("ada@example.com")), vec![])))
    );
    for n in [1, 2] {
        assert!(
            !store
                .claim_challenge(challenge_id(n), at(11))
                .await
                .unwrap()
        );
        // The mark is the mark of a sign-in that did not complete.
        assert_eq!(
            store.deny_challenge(challenge_id(n), at(11)).await,
            Ok(Some(false))
        );
    }
    assert!(
        store
            .claim_challenge(challenge_id(3), at(11))
            .await
            .unwrap()
    );
}

/// PWL-1, SES-11, STO-3: the batch of `set_user_email` also ends each open email sign-in
/// of the user. A claimed email sign-in gets the mark of a completed sign-in. Thus a
/// completion that is in progress gives no session. An email sign-in of a different user
/// stays open.
pub async fn pwl_1_set_user_email_ends_each_email_sign_in_of_the_user<S: ConformanceStore>(
    case: S,
) {
    let store = case.store();
    let ada = user(1, Some("ada@example.com"));
    store.create_user(&ada, at(0)).await.unwrap();
    let bob = user(2, Some("bob@example.com"));
    store.create_user(&bob, at(0)).await.unwrap();
    for (n, owner) in [(1, ada.id), (2, ada.id), (3, bob.id)] {
        let link = Challenge {
            purpose: ChallengePurpose::EmailSignIn,
            ..challenge(n, Some(owner))
        };
        store.create_challenge(&link).await.unwrap();
    }
    assert!(store.claim_challenge(challenge_id(2), at(5)).await.unwrap());
    assert_eq!(
        store
            .set_user_email(ada.id, &Email::new("ada.new@example.com"), at(10))
            .await,
        Ok(Some((Some(Email::new("ada@example.com")), vec![])))
    );
    assert!(
        !store
            .claim_challenge(challenge_id(1), at(11))
            .await
            .unwrap()
    );
    assert_eq!(
        store.deny_challenge(challenge_id(1), at(11)).await,
        Ok(Some(false))
    );
    assert_eq!(
        store.deny_challenge(challenge_id(2), at(11)).await,
        Ok(Some(true))
    );
    assert!(
        store
            .claim_challenge(challenge_id(3), at(11))
            .await
            .unwrap()
    );
}

/// CRD-4, CRD-6, STO-3: the batch of `set_user_email` also ends each open verification
/// link of the user. A verification link of a different user stays open.
pub async fn crd_6_set_user_email_ends_each_open_verification_link_of_the_user<
    S: ConformanceStore,
>(
    case: S,
) {
    let store = case.store();
    let ada = user(1, Some("ada@example.com"));
    store.create_user(&ada, at(0)).await.unwrap();
    let bob = user(2, Some("bob@example.com"));
    store.create_user(&bob, at(0)).await.unwrap();
    for (n, owner) in [(1, ada.id), (2, bob.id)] {
        let link = Challenge {
            purpose: ChallengePurpose::EmailVerification,
            ..challenge(n, Some(owner))
        };
        store.create_challenge(&link).await.unwrap();
    }
    assert_eq!(
        store
            .set_user_email(ada.id, &Email::new("ada.new@example.com"), at(10))
            .await,
        Ok(Some((Some(Email::new("ada@example.com")), vec![])))
    );
    assert!(
        !store
            .claim_challenge(challenge_id(1), at(10))
            .await
            .unwrap()
    );
    assert!(
        store
            .claim_challenge(challenge_id(2), at(10))
            .await
            .unwrap()
    );
}

/// CRD-6, STO-3: the batch of `set_user_email` gives the address that its write replaced.
/// A second call gives the address of the first call. A user with no address gives `None`.
pub async fn crd_6_set_user_email_gives_the_address_that_it_replaced<S: ConformanceStore>(case: S) {
    let store = case.store();
    let ada = user(1, Some("Ada@example.com"));
    store.create_user(&ada, at(0)).await.unwrap();
    let bob = user(2, None);
    store.create_user(&bob, at(0)).await.unwrap();
    let first = store
        .set_user_email(ada.id, &Email::new("middle@example.com"), at(10))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(first.0, Some(Email::new("Ada@example.com")));
    let second = store
        .set_user_email(ada.id, &Email::new("new@example.com"), at(11))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(second.0, Some(Email::new("middle@example.com")));
    let none = store
        .set_user_email(bob.id, &Email::new("bob@example.com"), at(12))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(none.0, None);
}

/// API-9: a new user has no image.
pub async fn api_9_find_user_profile_gives_the_user_and_its_image<S: ConformanceStore>(case: S) {
    let store = case.store();
    let ada = user(1, Some("Ada@Example.com"));
    store.create_user(&ada, at(0)).await.unwrap();
    let expected = UserProfile {
        user: ada.clone(),
        image_url: None,
    };
    assert_eq!(store.find_user_profile(ada.id).await, Ok(Some(expected)));
    assert_eq!(store.find_user_profile(user_id(9)).await, Ok(None));
    let image = "https://img.example.com/ada.png";
    let update = ProfileUpdate {
        image_url: Some(Some(image)),
        ..ProfileUpdate::default()
    };
    store
        .update_user_profile(ada.id, update, at(1))
        .await
        .unwrap();
    let found = store.find_user_profile(ada.id).await.unwrap().unwrap();
    assert_eq!(found.image_url.as_deref(), Some(image));
    assert_eq!(found.user, ada);
}

/// API-9: a field that is not given stays, null clears a field, and no other user changes.
pub async fn api_9_update_user_profile_changes_only_the_given_fields<S: ConformanceStore>(case: S) {
    let store = case.store();
    let (ada, bob) = (
        user(1, Some("ada@example.com")),
        user(2, Some("bob@example.com")),
    );
    store.create_user(&ada, at(0)).await.unwrap();
    store.create_user(&bob, at(0)).await.unwrap();
    let write = async |name, image_url, seconds| {
        let update = ProfileUpdate { name, image_url };
        let written = store.update_user_profile(ada.id, update, at(seconds)).await;
        let written = written.unwrap().unwrap();
        // The answer is the new row.
        assert_eq!(
            store.find_user_profile(ada.id).await,
            Ok(Some(written.clone()))
        );
        assert_eq!(written.user.email, ada.email);
        assert_eq!(written.user.email_verified_at, ada.email_verified_at);
        (written.user.name, written.image_url)
    };
    let some = |text: &str| Some(text.to_owned());
    let image = "https://img.example.com/a";
    assert_eq!(
        write(Some(Some("Ada")), Some(Some(image)), 1).await,
        (some("Ada"), some(image))
    );
    assert_eq!(write(Some(None), None, 2).await, (None, some(image)));
    assert_eq!(
        write(Some(Some("Eve")), Some(None), 3).await,
        (some("Eve"), None)
    );
    let unchanged = store.find_user_profile(bob.id).await.unwrap().unwrap();
    assert_eq!((unchanged.user, unchanged.image_url), (bob, None));
}

/// STO-19: the update of a deleted user or of an unknown user writes nothing.
pub async fn sto_19_update_user_profile_writes_nothing_for_a_deleted_user<S: ConformanceStore>(
    case: S,
) {
    let store = case.store();
    let ada = user(1, Some("ada@example.com"));
    store.create_user(&ada, at(0)).await.unwrap();
    case.mark_user_deleted(ada.id, at(1)).await;
    let update = ProfileUpdate {
        name: Some(None),
        image_url: None,
    };
    assert_eq!(store.find_user_profile(ada.id).await, Ok(None));
    assert_eq!(
        store.update_user_profile(ada.id, update, at(2)).await,
        Ok(None)
    );
    assert_eq!(
        store.update_user_profile(user_id(9), update, at(2)).await,
        Ok(None)
    );
    assert_eq!(store.restore_user(ada.id).await, Ok(true));
    assert_eq!(store.find_user(ada.id).await, Ok(Some(ada)));
}

/// API-9, PLT-2: the batch tells only the fields that changed. An equal value is not a change.
pub async fn plt_2_change_user_profile_tells_the_fields_that_changed<S: ConformanceStore>(case: S) {
    let store = case.store();
    let ada = user(1, Some("ada@example.com"));
    store.create_user(&ada, at(0)).await.unwrap();
    let change = async |name, image_url| {
        let update = ProfileUpdate { name, image_url };
        let changed = store.change_user_profile(ada.id, update, at(1)).await;
        let changed = changed.unwrap().unwrap();
        // The answer is the stored row, also when no field changed.
        assert_eq!(
            store.find_user_profile(ada.id).await,
            Ok(Some(changed.profile))
        );
        changed.fields
    };
    let (x, y) = (
        Some(Some("https://img.example.com/x")),
        Some(Some("https://img.example.com/y")),
    );
    assert_eq!(change(Some(Some("Ada")), x).await, ["name", "image_url"]);
    assert_eq!(change(Some(Some("Ada")), y).await, ["image_url"]);
    assert_eq!(change(Some(Some("Bob")), y).await, ["name"]);
    assert_eq!(change(Some(Some("Bob")), y).await, [""; 0]);
    assert_eq!(change(Some(None), None).await, ["name"]);
    assert_eq!(change(Some(None), Some(None)).await, ["image_url"]);
    assert_eq!(change(Some(None), Some(None)).await, [""; 0]);
    let update = ProfileUpdate::default();
    let unknown = store.change_user_profile(user_id(9), update, at(1)).await;
    assert_eq!(unknown, Ok(None));
}
