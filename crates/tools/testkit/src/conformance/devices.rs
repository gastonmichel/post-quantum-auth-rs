//! The cases of `DeviceStore` (SES-10, SES-11, STO-14).

#[allow(unused_imports)]
use pqauth_core::{
    challenge::ChallengeStore as _, device::DeviceStore as _, session::SessionStore as _,
    user::UserStore as _,
};

use pqauth_core::device::KnownDevice;
use pqauth_core::store::StoreError;

use super::ConformanceStore;
use super::fixtures::{
    assert_same_device, at, challenge, device, device_id, given_pending, given_user, pending,
    user_id,
};

/// SES-10: the store gives back the device that it wrote.
pub async fn ses_10_create_device_then_find_device_gives_the_same_device<S: ConformanceStore>(
    case: S,
) {
    let store = case.store();
    let ada = given_user(store, 1).await;
    let known = device(1, ada.id);
    store.create_device(&known).await.unwrap();
    let found = store
        .find_device(ada.id, &known.token_digest, at(1))
        .await
        .unwrap()
        .unwrap();
    assert_same_device(&found, &known);
}

/// STO-18: each nullable column of the device row reads back as `None`.
pub async fn sto_18_a_device_with_null_columns_reads_back_with_none<S: ConformanceStore>(case: S) {
    let store = case.store();
    let ada = given_user(store, 1).await;
    let known = KnownDevice {
        label: None,
        ip: None,
        skip_second_factor_until: None,
        ..device(1, ada.id)
    };
    store.create_device(&known).await.unwrap();
    let found = store
        .find_device(ada.id, &known.token_digest, at(1))
        .await
        .unwrap()
        .unwrap();
    assert_same_device(&found, &known);
}

/// SES-11: a device ends at its expiry, and only its user finds it.
pub async fn ses_11_find_device_gives_none_at_the_expiry_and_for_a_different_user<
    S: ConformanceStore,
>(
    case: S,
) {
    let store = case.store();
    let ada = given_user(store, 1).await;
    let bob = given_user(store, 2).await;
    let known = device(1, ada.id);
    store.create_device(&known).await.unwrap();
    let digest = &known.token_digest;
    assert!(
        store
            .find_device(ada.id, digest, at(599))
            .await
            .unwrap()
            .is_some()
    );
    assert!(
        store
            .find_device(ada.id, digest, at(600))
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        store
            .find_device(bob.id, digest, at(1))
            .await
            .unwrap()
            .is_none()
    );
}

/// STO-14: the user of a device is a foreign key, and the token digest is unique.
pub async fn sto_14_create_device_refuses_an_unknown_user_and_a_duplicate_digest<
    S: ConformanceStore,
>(
    case: S,
) {
    let store = case.store();
    let ada = given_user(store, 1).await;
    assert_eq!(
        store.create_device(&device(1, user_id(9))).await,
        Err(StoreError::Constraint)
    );
    let known = device(1, ada.id);
    store.create_device(&known).await.unwrap();
    let same_digest = KnownDevice {
        id: device_id(2),
        ..device(1, ada.id)
    };
    assert_eq!(
        store.create_device(&same_digest).await,
        Err(StoreError::Constraint)
    );
    let same_id = device(1, ada.id);
    let same_id = KnownDevice {
        token_digest: pqauth_core::store::TokenDigest::from_bytes([42; 32]),
        ..same_id
    };
    assert_eq!(
        store.create_device(&same_id).await,
        Err(StoreError::Constraint)
    );
    assert_eq!(store.list_devices(ada.id, at(1)).await.unwrap().len(), 1);
}

/// SES-11: a use of the device writes the time, the expiry and the address.
pub async fn ses_11_touch_device_writes_the_time_the_expiry_and_the_address<S: ConformanceStore>(
    case: S,
) {
    let store = case.store();
    let ada = given_user(store, 1).await;
    let known = device(1, ada.id);
    store.create_device(&known).await.unwrap();
    store
        .touch_device(known.id, at(500), at(1100), None)
        .await
        .unwrap();
    let found = store
        .find_device(ada.id, &known.token_digest, at(700))
        .await
        .unwrap()
        .unwrap();
    let expected = KnownDevice {
        last_used_at: at(500),
        expires_at: at(1100),
        ip: None,
        ..known
    };
    assert_same_device(&found, &expected);
    // A device that does not exist is not an error.
    assert_eq!(
        store
            .touch_device(device_id(9), at(500), at(1100), None)
            .await,
        Ok(())
    );
}

/// SES-11: the list has the devices of the user that do not expire before `now`.
pub async fn ses_11_list_devices_gives_the_devices_of_the_user_that_do_not_expire<
    S: ConformanceStore,
>(
    case: S,
) {
    let store = case.store();
    let ada = given_user(store, 1).await;
    let bob = given_user(store, 2).await;
    let live = device(1, ada.id);
    let ended = KnownDevice {
        expires_at: at(50),
        ..device(2, ada.id)
    };
    for row in [&live, &ended, &device(3, bob.id)] {
        store.create_device(row).await.unwrap();
    }
    let listed = store.list_devices(ada.id, at(50)).await.unwrap();
    assert_eq!(listed.len(), 1);
    assert_same_device(&listed[0], &live);
}

/// SES-10: a user can delete only a device of that user.
pub async fn ses_10_delete_device_deletes_only_a_device_of_the_user<S: ConformanceStore>(case: S) {
    let store = case.store();
    let ada = given_user(store, 1).await;
    let bob = given_user(store, 2).await;
    let known = device(1, ada.id);
    store.create_device(&known).await.unwrap();
    assert_eq!(store.delete_device(bob.id, known.id).await, Ok(false));
    assert_eq!(store.delete_device(ada.id, known.id).await, Ok(true));
    assert_eq!(store.delete_device(ada.id, known.id).await, Ok(false));
    assert!(store.list_devices(ada.id, at(1)).await.unwrap().is_empty());
}

/// SES-11: `delete_devices` deletes each device of the user and no device of a different user.
pub async fn ses_11_delete_devices_deletes_each_device_of_the_user_only<S: ConformanceStore>(
    case: S,
) {
    let store = case.store();
    let ada = given_user(store, 1).await;
    let bob = given_user(store, 2).await;
    store.create_device(&device(1, ada.id)).await.unwrap();
    store.create_device(&device(2, ada.id)).await.unwrap();
    store.create_device(&device(3, bob.id)).await.unwrap();
    assert_eq!(store.delete_devices(ada.id).await, Ok(()));
    assert!(store.list_devices(ada.id, at(1)).await.unwrap().is_empty());
    assert_eq!(store.list_devices(bob.id, at(1)).await.unwrap().len(), 1);
    assert_eq!(store.delete_devices(ada.id).await, Ok(()));
}

/// SES-10: a deleted known device also deletes each pending sign-in of that device.
pub async fn ses_10_deleting_a_device_deletes_its_pending_sign_ins<S: ConformanceStore>(case: S) {
    let store = case.store();
    let ada = given_user(store, 1).await;
    store.create_device(&device(1, ada.id)).await.unwrap();
    store.create_device(&device(2, ada.id)).await.unwrap();
    let first = challenge(1, Some(ada.id));
    store
        .create_pending_sign_in(&first, &pending(Some(device_id(1)), 7))
        .await
        .unwrap();
    let second = challenge(2, Some(ada.id));
    store
        .create_pending_sign_in(&second, &pending(Some(device_id(2)), 8))
        .await
        .unwrap();
    let no_device = given_pending(store, 3, ada.id).await;
    assert_eq!(store.delete_device(ada.id, device_id(1)).await, Ok(true));
    assert!(
        store
            .find_pending_sign_in(first.id)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        store
            .find_pending_sign_in(second.id)
            .await
            .unwrap()
            .is_some()
    );
    assert_eq!(store.delete_devices(ada.id).await, Ok(()));
    assert!(
        store
            .find_pending_sign_in(second.id)
            .await
            .unwrap()
            .is_none()
    );
    // A pending sign-in with no known device stays.
    assert!(
        store
            .find_pending_sign_in(no_device.id)
            .await
            .unwrap()
            .is_some()
    );
}

/// TFA-5: the skip of a device needs the completed second-factor challenge of the same user.
/// A device of a different user never gets it. A later use does not extend it.
pub async fn tfa_5_set_device_skip_needs_the_completed_sign_in_of_the_user<S: ConformanceStore>(
    case: S,
) {
    let store = case.store();
    let ada = given_user(store, 1).await;
    let bob = given_user(store, 2).await;
    for (n, user) in [(1, ada.id), (2, bob.id)] {
        let known = KnownDevice {
            skip_second_factor_until: None,
            ..device(n, user)
        };
        store.create_device(&known).await.unwrap();
    }
    let sign_in = given_pending(store, 1, ada.id).await.id;
    let set = |user, n, sign_in| store.set_device_skip(user, device_id(n), sign_in, at(400));
    // The user did not complete the challenge.
    assert_eq!(set(ada.id, 1, sign_in).await, Ok(false));
    assert_eq!(store.claim_challenge(sign_in, at(1)).await, Ok(true));
    // A device or a challenge of a different user, and a challenge that does not exist.
    assert_eq!(set(ada.id, 2, sign_in).await, Ok(false));
    assert_eq!(set(bob.id, 2, sign_in).await, Ok(false));
    assert_eq!(set(ada.id, 1, challenge(9, None).id).await, Ok(false));
    let skips = async |user| {
        let listed = store.list_devices(user, at(1)).await.unwrap();
        listed[0].skip_second_factor_until
    };
    assert_eq!((skips(ada.id).await, skips(bob.id).await), (None, None));
    assert_eq!(set(ada.id, 1, sign_in).await, Ok(true));
    assert_eq!(skips(ada.id).await, Some(at(400)));
    assert_eq!(skips(bob.id).await, None);
    store
        .touch_device(device_id(1), at(2), at(900), None)
        .await
        .unwrap();
    assert_eq!(skips(ada.id).await, Some(at(400)));
}

/// TFA-5, SES-11: a denied sign-in and a different kind of challenge give no skip.
pub async fn tfa_5_set_device_skip_refuses_a_denied_sign_in<S: ConformanceStore>(case: S) {
    let store = case.store();
    let ada = given_user(store, 1).await;
    let known = KnownDevice {
        skip_second_factor_until: None,
        ..device(1, ada.id)
    };
    store.create_device(&known).await.unwrap();
    let denied = given_pending(store, 1, ada.id).await.id;
    store.claim_challenge(denied, at(1)).await.unwrap();
    store.deny_sign_ins(ada.id, at(2)).await.unwrap();
    let confirmation = pqauth_core::challenge::Challenge {
        purpose: pqauth_core::challenge::ChallengePurpose::DeviceConfirmation,
        ..challenge(2, Some(ada.id))
    };
    store
        .create_pending_sign_in(&confirmation, &pending(None, 7))
        .await
        .unwrap();
    store.claim_challenge(confirmation.id, at(1)).await.unwrap();
    for sign_in in [denied, confirmation.id] {
        assert_eq!(
            store
                .set_device_skip(ada.id, known.id, sign_in, at(400))
                .await,
            Ok(false)
        );
    }
    let listed = store.list_devices(ada.id, at(1)).await.unwrap();
    assert_eq!(listed[0].skip_second_factor_until, None);
}

/// TFA-5, STO-14: a skip needs the pending sign-in row of the challenge. The deletion of a
/// known device deletes the row with a cascade, but the challenge stays.
pub async fn tfa_5_set_device_skip_refuses_a_sign_in_whose_pending_row_is_gone<
    S: ConformanceStore,
>(
    case: S,
) {
    let store = case.store();
    let ada = given_user(store, 1).await;
    for n in [1, 2] {
        let known = KnownDevice {
            skip_second_factor_until: None,
            ..device(n, ada.id)
        };
        store.create_device(&known).await.unwrap();
    }
    let sign_in = challenge(1, Some(ada.id));
    store
        .create_pending_sign_in(&sign_in, &pending(Some(device_id(1)), 7))
        .await
        .unwrap();
    assert_eq!(store.claim_challenge(sign_in.id, at(1)).await, Ok(true));
    assert_eq!(store.delete_device(ada.id, device_id(1)).await, Ok(true));
    assert_eq!(
        store
            .set_device_skip(ada.id, device_id(2), sign_in.id, at(400))
            .await,
        Ok(false)
    );
    let listed = store.list_devices(ada.id, at(1)).await.unwrap();
    assert_eq!(listed[0].skip_second_factor_until, None);
}

/// TFA-5: a sign-in that started on a known device sets the skip only on that device.
pub async fn tfa_5_set_device_skip_refuses_a_device_that_is_not_the_device_of_the_sign_in<
    S: ConformanceStore,
>(
    case: S,
) {
    let store = case.store();
    let ada = given_user(store, 1).await;
    for n in [1, 2] {
        let known = KnownDevice {
            skip_second_factor_until: None,
            ..device(n, ada.id)
        };
        store.create_device(&known).await.unwrap();
    }
    let sign_in = challenge(1, Some(ada.id));
    store
        .create_pending_sign_in(&sign_in, &pending(Some(device_id(1)), 7))
        .await
        .unwrap();
    assert_eq!(store.claim_challenge(sign_in.id, at(1)).await, Ok(true));
    let set = |n| store.set_device_skip(ada.id, device_id(n), sign_in.id, at(400));
    assert_eq!(set(2).await, Ok(false));
    assert_eq!(set(1).await, Ok(true));
    let listed = store.list_devices(ada.id, at(1)).await.unwrap();
    let skips: Vec<_> = listed.iter().map(|d| d.skip_second_factor_until).collect();
    assert_eq!(skips, [Some(at(400)), None]);
}

/// TFA-5: a user clears the skip of one device of that user. The device stays known.
pub async fn tfa_5_clear_device_skip_clears_only_the_skip_of_a_device_of_the_user<
    S: ConformanceStore,
>(
    case: S,
) {
    let store = case.store();
    let ada = given_user(store, 1).await;
    let bob = given_user(store, 2).await;
    store.create_device(&device(1, ada.id)).await.unwrap();
    store.create_device(&device(2, ada.id)).await.unwrap();
    assert_eq!(
        store.clear_device_skip(bob.id, device_id(1)).await,
        Ok(false)
    );
    assert_eq!(
        store.clear_device_skip(ada.id, device_id(1)).await,
        Ok(true)
    );
    assert_eq!(
        store.clear_device_skip(ada.id, device_id(1)).await,
        Ok(false)
    );
    let listed = store.list_devices(ada.id, at(1)).await.unwrap();
    let skips: Vec<_> = listed.iter().map(|d| d.skip_second_factor_until).collect();
    assert_eq!(skips, [None, Some(at(300))]);
}
