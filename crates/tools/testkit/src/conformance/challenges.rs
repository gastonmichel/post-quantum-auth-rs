//! The cases of `ChallengeStore` (ARC-6, CRY-7, STO-3, STO-12, STO-14).

#[allow(unused_imports)]
use pqauth_core::{
    challenge::ChallengeStore as _, device::DeviceStore as _, session::SessionStore as _,
    user::UserStore as _,
};

use pqauth_core::Store;
use pqauth_core::challenge::{Challenge, ChallengePurpose, PendingSignIn};
use pqauth_core::contracts::FactorKind;
use pqauth_core::session::{AuthMethod, MethodRecord, Strength};
use pqauth_core::store::StoreError;
use pqauth_types::{IdentityId, Timestamp, UserId};

use super::ConformanceStore;
use super::fixtures::{
    assert_same_challenge, assert_same_pending, at, challenge, device, device_id, given_pending,
    given_user, pending, read_challenge, user_id,
};
use super::join::join_all;

/// STO-12: one batch writes the challenge and its flow row, and one join reads them.
pub async fn sto_12_create_pending_sign_in_then_find_gives_both_rows<S: ConformanceStore>(case: S) {
    let store = case.store();
    let ada = given_user(store, 1).await;
    let known = device(1, ada.id);
    store.create_device(&known).await.unwrap();
    let row = Challenge {
        purpose: ChallengePurpose::DeviceConfirmation,
        attempts: 1,
        max_attempts: 5,
        ..challenge(1, Some(ada.id))
    };
    let flow = pending(Some(known.id), 7);
    store.create_pending_sign_in(&row, &flow).await.unwrap();
    let (found, found_flow) = store.find_pending_sign_in(row.id).await.unwrap().unwrap();
    assert_same_challenge(&found, &row);
    assert_same_pending(&found_flow, &flow);
}

/// STO-18: each nullable column of the challenge and of its flow row reads back as `None`.
pub async fn sto_18_a_challenge_with_null_columns_reads_back_with_none<S: ConformanceStore>(
    case: S,
) {
    let store = case.store();
    let row = Challenge {
        purpose: ChallengePurpose::PasswordReset,
        secret_digest: None,
        ..challenge(1, None)
    };
    let flow = pending(None, 7);
    store.create_pending_sign_in(&row, &flow).await.unwrap();
    let (found, found_flow) = store.find_pending_sign_in(row.id).await.unwrap().unwrap();
    assert_same_challenge(&found, &row);
    assert_same_pending(&found_flow, &flow);
}

/// STO-12: a challenge with no flow row has no pending sign-in.
pub async fn sto_12_find_pending_sign_in_gives_none_for_a_challenge_with_no_flow_row<
    S: ConformanceStore,
>(
    case: S,
) {
    let store = case.store();
    let row = challenge(1, None);
    store.create_challenge(&row).await.unwrap();
    assert!(store.find_pending_sign_in(row.id).await.unwrap().is_none());
    assert!(
        store
            .find_pending_sign_in(super::fixtures::challenge_id(9))
            .await
            .unwrap()
            .is_none()
    );
}

/// STO-3: a duplicate identifier aborts the batch, and the first rows stay.
pub async fn sto_3_a_duplicate_challenge_writes_nothing<S: ConformanceStore>(case: S) {
    let store = case.store();
    let ada = given_user(store, 1).await;
    let first = given_pending(store, 1, ada.id).await;
    let copy = Challenge {
        max_attempts: 9,
        ..challenge(1, None)
    };
    assert_eq!(
        store.create_pending_sign_in(&copy, &pending(None, 8)).await,
        Err(StoreError::Constraint)
    );
    assert_eq!(
        store.create_challenge(&copy).await,
        Err(StoreError::Constraint)
    );
    let (found, flow) = store.find_pending_sign_in(first.id).await.unwrap().unwrap();
    assert_same_challenge(&found, &first);
    assert_same_pending(&flow, &pending(None, 101));
}

/// STO-3: a secret digest is unique. A second challenge with the same digest writes nothing.
pub async fn sto_3_a_challenge_with_a_secret_digest_that_exists_writes_nothing<
    S: ConformanceStore,
>(
    case: S,
) {
    let store = case.store();
    let ada = given_user(store, 1).await;
    let first = given_pending(store, 1, ada.id).await;
    // The identifier 2 is new, but the digest is the digest of the challenge 1.
    let copy = Challenge {
        id: super::fixtures::challenge_id(2),
        ..challenge(1, Some(ada.id))
    };
    assert_eq!(
        store.create_challenge(&copy).await,
        Err(StoreError::Constraint)
    );
    assert_eq!(
        store.create_pending_sign_in(&copy, &pending(None, 8)).await,
        Err(StoreError::Constraint)
    );
    // No challenge row and no pending sign-in row for the identifier 2.
    assert!(store.find_pending_sign_in(copy.id).await.unwrap().is_none());
    assert_eq!(store.claim_challenge(copy.id, at(1)).await, Ok(false));
    let (found, flow) = store.find_pending_sign_in(first.id).await.unwrap().unwrap();
    assert_same_challenge(&found, &first);
    assert_same_pending(&flow, &pending(None, 101));
    // Two challenges with no digest can exist.
    let mut open = challenge(3, None);
    open.secret_digest = None;
    store.create_challenge(&open).await.unwrap();
    let other = Challenge {
        id: super::fixtures::challenge_id(4),
        ..open.clone()
    };
    store.create_challenge(&other).await.unwrap();
}

/// STO-14: the user of a challenge is a foreign key.
pub async fn sto_14_a_challenge_for_an_unknown_user_is_refused<S: ConformanceStore>(case: S) {
    let store = case.store();
    let row = challenge(1, Some(user_id(9)));
    assert_eq!(
        store.create_challenge(&row).await,
        Err(StoreError::Constraint)
    );
    assert_eq!(
        store.create_pending_sign_in(&row, &pending(None, 7)).await,
        Err(StoreError::Constraint)
    );
    assert!(store.find_pending_sign_in(row.id).await.unwrap().is_none());
}

/// STO-14: the known device of a pending sign-in is a foreign key.
pub async fn sto_14_a_pending_sign_in_with_an_unknown_device_is_refused<S: ConformanceStore>(
    case: S,
) {
    let store = case.store();
    let ada = given_user(store, 1).await;
    let row = challenge(1, Some(ada.id));
    assert_eq!(
        store
            .create_pending_sign_in(&row, &pending(Some(device_id(9)), 7))
            .await,
        Err(StoreError::Constraint)
    );
    // The batch writes no challenge row.
    assert_eq!(store.create_challenge(&row).await, Ok(()));
}

/// STO-19: a deleted user looks like no user. Its pending sign-in is not found and its challenge cannot be claimed.
pub async fn sto_19_a_challenge_of_a_deleted_user_is_not_found_and_cannot_be_claimed<
    S: ConformanceStore,
>(
    case: S,
) {
    let store = case.store();
    let ada = given_user(store, 1).await;
    let bob = given_user(store, 2).await;
    let deleted = given_pending(store, 1, ada.id).await;
    let other = given_pending(store, 2, bob.id).await;
    case.mark_user_deleted(ada.id, at(1)).await;
    assert!(
        store
            .find_pending_sign_in(deleted.id)
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(store.claim_challenge(deleted.id, at(2)).await, Ok(false));
    // The challenge of a user that is not deleted stays usable.
    assert!(
        store
            .find_pending_sign_in(other.id)
            .await
            .unwrap()
            .is_some()
    );
    assert_eq!(store.claim_challenge(other.id, at(2)).await, Ok(true));
}

/// STO-19: a deleted user looks like no user. A wrong answer for its challenge counts nothing.
pub async fn sto_19_count_failure_counts_nothing_for_a_challenge_of_a_deleted_user<
    S: ConformanceStore,
>(
    case: S,
) {
    let store = case.store();
    let ada = given_user(store, 1).await;
    let bob = given_user(store, 2).await;
    let deleted = given_pending(store, 1, ada.id).await;
    let other = given_pending(store, 2, bob.id).await;
    assert_eq!(store.count_failure(deleted.id, at(1)).await, Ok(true));
    case.mark_user_deleted(ada.id, at(2)).await;
    assert_eq!(store.count_failure(deleted.id, at(3)).await, Ok(false));
    assert_eq!(case.challenge_attempts(deleted.id).await, Some(1));
    // The challenge of a user that is not deleted still counts a failure.
    assert_eq!(store.count_failure(other.id, at(3)).await, Ok(true));
    assert_eq!(case.challenge_attempts(other.id).await, Some(1));
}

/// ARC-6: when N callers claim one challenge at the same time, exactly one wins.
pub async fn arc_6_exactly_one_of_n_concurrent_claims_wins<S: ConformanceStore>(case: S) {
    let store = case.store();
    let ada = given_user(store, 1).await;
    let row = given_pending(store, 1, ada.id).await;
    let claims = (0..16)
        .map(|_| store.claim_challenge(row.id, at(1)))
        .collect();
    let results = join_all(claims).await;
    let wins = results.iter().filter(|r| **r == Ok(true)).count();
    let losses = results.iter().filter(|r| **r == Ok(false)).count();
    assert_eq!((wins, losses), (1, 15));
    assert_eq!(read_challenge(store, row.id).await.consumed_at, Some(at(1)));
}

/// ARC-6: a claim fails at the expiry, after a claim, and for an unknown challenge.
pub async fn arc_6_a_claim_fails_at_the_expiry_and_after_a_claim<S: ConformanceStore>(case: S) {
    let store = case.store();
    let ada = given_user(store, 1).await;
    let row = given_pending(store, 1, ada.id).await;
    assert_eq!(store.claim_challenge(row.id, at(600)).await, Ok(false));
    assert_eq!(read_challenge(store, row.id).await.consumed_at, None);
    assert_eq!(store.claim_challenge(row.id, at(599)).await, Ok(true));
    assert_eq!(store.claim_challenge(row.id, at(599)).await, Ok(false));
    // The find gives the consumed challenge.
    assert_eq!(
        read_challenge(store, row.id).await.consumed_at,
        Some(at(599))
    );
    let unknown = super::fixtures::challenge_id(9);
    assert_eq!(store.claim_challenge(unknown, at(1)).await, Ok(false));
}

/// TFA-1: the factor kinds of a pending sign-in come back as the store wrote them.
pub async fn tfa_1_the_factor_kinds_of_a_pending_sign_in_come_back_as_stored<
    S: ConformanceStore,
>(
    case: S,
) {
    let store = case.store();
    let ada = given_user(store, 1).await;
    let lists = [
        vec![FactorKind::Totp],
        vec![FactorKind::RecoveryCode],
        vec![
            FactorKind::Totp,
            FactorKind::RecoveryCode,
            FactorKind::EmailCode,
            FactorKind::Passkey,
        ],
        vec![FactorKind::DeviceConfirmation],
    ];
    for (n, factors) in (1_u8..).zip(lists) {
        let row = challenge(n, Some(ada.id));
        let flow = PendingSignIn {
            factors: factors.clone(),
            ..pending(None, 100 + n)
        };
        store.create_pending_sign_in(&row, &flow).await.unwrap();
        let (_, found) = store.find_pending_sign_in(row.id).await.unwrap().unwrap();
        assert_eq!(found.factors, factors);
    }
}

/// SES-12, STO-12: the identity of a pending sign-in comes back as the store wrote it. The
/// row keeps it also when no identity has this identifier.
pub async fn ses_12_the_identity_of_a_pending_sign_in_comes_back_as_stored<S: ConformanceStore>(
    case: S,
) {
    let store = case.store();
    let ada = given_user(store, 1).await;
    let identity = IdentityId::new(at(0), [7; 10]).unwrap();
    for (n, identity) in [(1, Some(identity)), (2, None)] {
        let row = challenge(n, Some(ada.id));
        let flow = PendingSignIn {
            first: provider_method(),
            identity,
            ..pending(None, 100 + n)
        };
        store.create_pending_sign_in(&row, &flow).await.unwrap();
        let (_, found) = store.find_pending_sign_in(row.id).await.unwrap().unwrap();
        assert_same_pending(&found, &flow);
        assert_eq!(found.identity, identity);
    }
}

/// SES-11: an expiry wins for exactly one caller, and it keeps the consumed marker.
pub async fn ses_11_expire_challenge_ends_the_challenge_one_time<S: ConformanceStore>(case: S) {
    let store = case.store();
    let ada = given_user(store, 1).await;
    let row = given_pending(store, 1, ada.id).await;
    assert_eq!(store.claim_challenge(row.id, at(10)).await, Ok(true));
    assert_eq!(store.expire_challenge(row.id, at(20)).await, Ok(true));
    assert_eq!(store.expire_challenge(row.id, at(20)).await, Ok(false));
    let stored = read_challenge(store, row.id).await;
    assert_eq!(stored.expires_at, at(20));
    assert_eq!(stored.consumed_at, Some(at(10)));
    let late = given_pending(store, 2, ada.id).await;
    assert_eq!(store.expire_challenge(late.id, at(600)).await, Ok(false));
    assert_eq!(read_challenge(store, late.id).await.expires_at, at(600));
    let unknown = super::fixtures::challenge_id(9);
    assert_eq!(store.expire_challenge(unknown, at(1)).await, Ok(false));
}

/// CRY-7: the attempt counter never counts too low, and the update at the limit consumes the challenge.
pub async fn cry_7_concurrent_failures_never_count_too_low_and_stop_at_the_limit<
    S: ConformanceStore,
>(
    case: S,
) {
    let store = case.store();
    let ada = given_user(store, 1).await;
    let row = given_pending(store, 1, ada.id).await;
    let failures = (0..8).map(|_| store.count_failure(row.id, at(1))).collect();
    let results = join_all(failures).await;
    assert_eq!(results.iter().filter(|r| **r == Ok(true)).count(), 2);
    assert!(results.iter().all(Result::is_ok));
    let stored = read_challenge(store, row.id).await;
    assert_eq!(stored.attempts, 2);
    assert_eq!(stored.consumed_at, Some(at(1)));
}

/// CRY-7: a consumed or expired challenge counts no more failures.
pub async fn cry_7_count_failure_stops_after_a_claim_and_at_the_expiry<S: ConformanceStore>(
    case: S,
) {
    let store = case.store();
    let ada = given_user(store, 1).await;
    let expired = given_pending(store, 1, ada.id).await;
    assert_eq!(store.count_failure(expired.id, at(600)).await, Ok(false));
    assert_eq!(store.count_failure(expired.id, at(599)).await, Ok(true));
    let stored = read_challenge(store, expired.id).await;
    assert_eq!((stored.attempts, stored.consumed_at), (1, None));
    let claimed = given_pending(store, 2, ada.id).await;
    assert_eq!(store.claim_challenge(claimed.id, at(1)).await, Ok(true));
    assert_eq!(store.count_failure(claimed.id, at(2)).await, Ok(false));
    assert_eq!(read_challenge(store, claimed.id).await.attempts, 0);
}

/// SES-11: the first deny keeps its mark and consumes the challenge. Then no claim wins.
pub async fn ses_11_deny_challenge_keeps_the_first_mark_and_consumes_the_challenge<
    S: ConformanceStore,
>(
    case: S,
) {
    let store = case.store();
    let ada = given_user(store, 1).await;
    let open = given_pending(store, 1, ada.id).await;
    assert_eq!(store.deny_challenge(open.id, at(10)).await, Ok(Some(false)));
    assert_eq!(store.claim_challenge(open.id, at(11)).await, Ok(false));
    assert_eq!(store.deny_challenge(open.id, at(20)).await, Ok(Some(false)));
    let stored = read_challenge(store, open.id).await;
    assert_eq!(stored.denied_after_sign_in, Some(false));
    assert_eq!(stored.consumed_at, Some(at(10)));
    let claimed = given_pending(store, 2, ada.id).await;
    assert_eq!(store.claim_challenge(claimed.id, at(5)).await, Ok(true));
    assert_eq!(
        store.deny_challenge(claimed.id, at(10)).await,
        Ok(Some(true))
    );
    let stored = read_challenge(store, claimed.id).await;
    assert_eq!(stored.denied_after_sign_in, Some(true));
    assert_eq!(stored.consumed_at, Some(at(5)));
    let late = given_pending(store, 3, ada.id).await;
    assert_eq!(store.deny_challenge(late.id, at(600)).await, Ok(None));
    let stored = read_challenge(store, late.id).await;
    assert_eq!(
        (stored.denied_after_sign_in, stored.consumed_at),
        (None, None)
    );
    let unknown = super::fixtures::challenge_id(9);
    assert_eq!(store.deny_challenge(unknown, at(1)).await, Ok(None));
}

/// SES-11: one statement marks each open sign-in challenge of the user, and no other challenge.
pub async fn ses_11_deny_sign_ins_marks_each_sign_in_challenge_of_the_user<S: ConformanceStore>(
    case: S,
) {
    let store = case.store();
    let ada = given_user(store, 1).await;
    let bob = given_user(store, 2).await;
    let open = given_pending(store, 1, ada.id).await;
    let claimed = given_pending(store, 2, ada.id).await;
    assert_eq!(store.claim_challenge(claimed.id, at(5)).await, Ok(true));
    let confirmation = Challenge {
        purpose: ChallengePurpose::DeviceConfirmation,
        ..challenge(3, Some(ada.id))
    };
    store
        .create_pending_sign_in(&confirmation, &pending(None, 103))
        .await
        .unwrap();
    let reset = Challenge {
        purpose: ChallengePurpose::PasswordReset,
        ..challenge(4, Some(ada.id))
    };
    store
        .create_pending_sign_in(&reset, &pending(None, 104))
        .await
        .unwrap();
    let other = given_pending(store, 5, bob.id).await;
    let expired = Challenge {
        expires_at: at(10),
        ..challenge(6, Some(ada.id))
    };
    store
        .create_pending_sign_in(&expired, &pending(None, 106))
        .await
        .unwrap();
    assert_eq!(store.deny_sign_ins(ada.id, at(10)).await, Ok(()));
    let marks = [
        (open.id, Some(false), Some(at(10))),
        (claimed.id, Some(true), Some(at(5))),
        (confirmation.id, Some(false), Some(at(10))),
        (reset.id, None, None),
        (other.id, None, None),
        (expired.id, None, None),
    ];
    for (id, mark, consumed) in marks {
        let stored = read_challenge(store, id).await;
        assert_eq!(
            (stored.denied_after_sign_in, stored.consumed_at),
            (mark, consumed),
            "{id}"
        );
    }
}

/// PKY-9, SES-11: a deny of the sign-ins ends the open passkey registration of the user. The
/// deny of the email sign-ins keeps it.
pub async fn pky_9_deny_sign_ins_ends_an_open_passkey_registration<S: ConformanceStore>(case: S) {
    let store = case.store();
    let ada = given_user(store, 1).await;
    let bob = given_user(store, 2).await;
    for (n, user) in [(1, ada.id), (2, bob.id)] {
        let registration = Challenge {
            purpose: ChallengePurpose::PasskeyRegistration,
            max_attempts: 1,
            ..challenge(n, Some(user))
        };
        store.replace_challenge(&registration).await.unwrap();
    }
    assert_eq!(store.deny_email_sign_ins(ada.id, at(5)).await, Ok(()));
    assert_eq!(store.deny_sign_ins(bob.id, at(5)).await, Ok(()));
    let ended = super::fixtures::challenge_id(2);
    assert_eq!(store.claim_challenge(ended, at(6)).await, Ok(false));
    let kept = super::fixtures::challenge_id(1);
    assert_eq!(store.claim_challenge(kept, at(6)).await, Ok(true));
}

/// PKY-12, SES-11: a deny of the sign-ins ends the open passkey challenge of a second factor
/// and of a step-up. A deny of the email sign-ins keeps them (TFA-7).
pub async fn pky_12_deny_sign_ins_ends_an_open_passkey_factor_challenge<S: ConformanceStore>(
    case: S,
) {
    let store = case.store();
    let ada = given_user(store, 1).await;
    let bob = given_user(store, 2).await;
    let purposes = [
        ChallengePurpose::PasskeySecondFactor,
        ChallengePurpose::PasskeyStepUp,
    ];
    for (n, user, purpose) in [
        (1, ada.id, purposes[0]),
        (2, ada.id, purposes[1]),
        (3, bob.id, purposes[0]),
        (4, bob.id, purposes[1]),
    ] {
        let open = Challenge {
            purpose,
            max_attempts: 5,
            ..challenge(n, Some(user))
        };
        store.replace_challenge(&open).await.unwrap();
    }
    assert_eq!(store.deny_email_sign_ins(ada.id, at(5)).await, Ok(()));
    assert_eq!(store.deny_sign_ins(bob.id, at(5)).await, Ok(()));
    for ended in [3, 4] {
        let id = super::fixtures::challenge_id(ended);
        assert_eq!(store.claim_challenge(id, at(6)).await, Ok(false), "{ended}");
    }
    for kept in [1, 2] {
        let id = super::fixtures::challenge_id(kept);
        assert_eq!(store.claim_challenge(id, at(6)).await, Ok(true), "{kept}");
    }
}

/// PKY-10, STO-13: the store keeps a passkey sign-in challenge with no user, a pending sign-in
/// after a passkey and a session with the method `passkey`.
pub async fn pky_10_the_purpose_and_the_method_of_a_passkey_sign_in_come_back_as_stored<
    S: ConformanceStore,
>(
    case: S,
) {
    let store = case.store();
    let ada = given_user(store, 1).await;
    let options = Challenge {
        purpose: ChallengePurpose::PasskeySignIn,
        max_attempts: 1,
        ..challenge(1, None)
    };
    assert_eq!(store.create_challenge(&options).await, Ok(()));
    assert_eq!(store.claim_challenge(options.id, at(1)).await, Ok(true));
    let passkey = MethodRecord {
        method: AuthMethod::Passkey,
        strength: Strength::PostQuantum,
        at: at(0),
    };
    let flow = PendingSignIn {
        first: passkey,
        ..pending(None, 102)
    };
    let row = challenge(2, Some(ada.id));
    store.create_pending_sign_in(&row, &flow).await.unwrap();
    let (_, found) = store.find_pending_sign_in(row.id).await.unwrap().unwrap();
    assert_eq!(found.first, passkey);
    let session = super::fixtures::session(1, ada.id);
    let rows = super::fixtures::rows(session.clone(), 1, vec![passkey]);
    assert_eq!(store.create_session(&rows).await, Ok(()));
    let listed = store.list_sessions(ada.id, at(1)).await.unwrap();
    assert_eq!(listed, vec![(session, vec![passkey])]);
}

/// SES-11: a sign-in can claim its challenge immediately before the expiry. A deny after the
/// expiry marks that challenge, because the sign-in can still be in progress. A challenge
/// that expired and that no one claimed stays.
pub async fn ses_11_deny_sign_ins_marks_a_claimed_challenge_after_its_expiry<
    S: ConformanceStore,
>(
    case: S,
) {
    let store = case.store();
    let ada = given_user(store, 1).await;
    let purposes = [
        ChallengePurpose::SignInPending,
        ChallengePurpose::DeviceConfirmation,
        ChallengePurpose::EmailSignIn,
    ];
    let mut expected = Vec::new();
    for (n, purpose) in (1..).step_by(2).zip(purposes) {
        for (n, claimed) in [(n, true), (n + 1, false)] {
            let row = Challenge {
                purpose,
                expires_at: at(8),
                ..challenge(n, Some(ada.id))
            };
            store
                .create_pending_sign_in(&row, &pending(None, 100 + n))
                .await
                .unwrap();
            if claimed {
                assert_eq!(store.claim_challenge(row.id, at(7)).await, Ok(true));
                expected.push((row.id, Some(true), Some(at(7))));
            } else {
                expected.push((row.id, None, None));
            }
        }
    }
    assert_eq!(store.deny_sign_ins(ada.id, at(9)).await, Ok(()));
    for (id, mark, consumed) in expected {
        let stored = read_challenge(store, id).await;
        assert_eq!(
            (stored.denied_after_sign_in, stored.consumed_at),
            (mark, consumed),
            "{id}"
        );
    }
}

/// SES-12: the challenge of a provider that answers with a form comes back as the store wrote
/// it.
pub async fn ses_12_a_provider_sign_in_challenge_comes_back_as_stored<S: ConformanceStore>(
    case: S,
) {
    let store = case.store();
    let ada = given_user(store, 1).await;
    let row = given_provider_sign_in(store, 1, ada.id, at(600)).await;
    let (_, found) = store.find_pending_sign_in(row.id).await.unwrap().unwrap();
    assert_eq!(found.factors, [FactorKind::ProviderSignIn]);
    assert_eq!(found.first, provider_method());
}

/// SES-11, SES-12, TFA-7: each deny ends the pending provider sign-ins of the user, as it ends
/// the email sign-ins. A claimed challenge gets the mark of a deny after the sign-in, also
/// after its expiry. A second-factor challenge of a different sign-in, a challenge that
/// expired, and the challenge of a different user stay.
pub async fn ses_12_deny_email_sign_ins_also_marks_the_provider_sign_ins_of_the_user<
    S: ConformanceStore,
>(
    case: S,
) {
    let store = case.store();
    let ada = given_user(store, 1).await;
    let bob = given_user(store, 2).await;
    let open = given_provider_sign_in(store, 1, ada.id, at(600)).await;
    let claimed = given_provider_sign_in(store, 2, ada.id, at(8)).await;
    assert_eq!(store.claim_challenge(claimed.id, at(7)).await, Ok(true));
    let expired = given_provider_sign_in(store, 3, ada.id, at(8)).await;
    let other = given_provider_sign_in(store, 4, bob.id, at(600)).await;
    let second_factor = given_pending(store, 5, ada.id).await;
    assert_eq!(store.deny_email_sign_ins(ada.id, at(10)).await, Ok(()));
    let marks = [
        (open.id, Some(false), Some(at(10))),
        (claimed.id, Some(true), Some(at(7))),
        (expired.id, None, None),
        (other.id, None, None),
        (second_factor.id, None, None),
    ];
    for (id, mark, consumed) in marks {
        let stored = read_challenge(store, id).await;
        assert_eq!(
            (stored.denied_after_sign_in, stored.consumed_at),
            (mark, consumed),
            "{id}"
        );
    }
    assert_eq!(store.claim_challenge(open.id, at(11)).await, Ok(false));
}

/// TFA-8: the challenge of an enrollment comes back as the store wrote it.
pub async fn tfa_8_an_enrollment_challenge_comes_back_as_stored<S: ConformanceStore>(case: S) {
    let store = case.store();
    let ada = given_user(store, 1).await;
    let row = given_factor(store, 1, ada.id, at(600), FactorKind::TotpEnrollment).await;
    let (_, found) = store.find_pending_sign_in(row.id).await.unwrap().unwrap();
    assert_eq!(found.factors, [FactorKind::TotpEnrollment]);
}

/// TFA-8, SES-11: each deny ends the open enrollments of the user, because an enrollment
/// challenge asks for no second factor that the user has. An enrollment in progress gets the mark
/// also after its expiry. The enrollment of a different user stays.
pub async fn tfa_8_ses_11_deny_email_sign_ins_also_marks_the_enrollments_of_the_user<
    S: ConformanceStore,
>(
    case: S,
) {
    let store = case.store();
    let ada = given_user(store, 1).await;
    let bob = given_user(store, 2).await;
    let kind = FactorKind::TotpEnrollment;
    let open = given_factor(store, 1, ada.id, at(600), kind).await;
    let claimed = given_factor(store, 2, ada.id, at(8), kind).await;
    assert_eq!(store.claim_challenge(claimed.id, at(7)).await, Ok(true));
    let other = given_factor(store, 3, bob.id, at(600), kind).await;
    assert_eq!(store.deny_email_sign_ins(ada.id, at(10)).await, Ok(()));
    for (id, mark) in [
        (open.id, Some(false)),
        (claimed.id, Some(true)),
        (other.id, None),
    ] {
        let stored = read_challenge(store, id).await;
        assert_eq!(stored.denied_after_sign_in, mark, "{id}");
    }
    assert_eq!(store.claim_challenge(open.id, at(11)).await, Ok(false));
}

fn provider_method() -> MethodRecord {
    MethodRecord {
        method: AuthMethod::Provider,
        strength: Strength::Classical,
        at: at(0),
    }
}

/// Creates the challenge `n` of a provider sign-in of `user` that waits for its same-site
/// request (SES-12).
async fn given_provider_sign_in<S: Store>(
    store: &S,
    n: u8,
    user: UserId,
    expires_at: Timestamp,
) -> Challenge {
    given_factor(store, n, user, expires_at, FactorKind::ProviderSignIn).await
}

/// Creates the pending sign-in `n` of `user` with the one factor `kind`.
async fn given_factor<S: Store>(
    store: &S,
    n: u8,
    user: UserId,
    expires_at: Timestamp,
    kind: FactorKind,
) -> Challenge {
    let row = Challenge {
        expires_at,
        ..challenge(n, Some(user))
    };
    let flow = PendingSignIn {
        first: provider_method(),
        factors: vec![kind],
        ..pending(None, 100 + n)
    };
    store.create_pending_sign_in(&row, &flow).await.unwrap();
    row
}

/// SES-11, CRD-5, STO-3: one batch ends the earlier challenges of the user with the same
/// purpose and writes the new challenge. The challenges of a different purpose or of a
/// different user stay. A challenge with no user writes nothing.
pub async fn ses_11_replace_challenge_leaves_one_open_challenge_of_the_user_and_purpose<
    S: ConformanceStore,
>(
    case: S,
) {
    let store = case.store();
    let ada = given_user(store, 1).await;
    let bob = given_user(store, 2).await;
    let reset = ChallengePurpose::PasswordReset;
    for (n, owner, purpose) in [
        (1, ada.id, reset),
        (2, ada.id, reset),
        (3, bob.id, reset),
        (4, ada.id, ChallengePurpose::EmailVerification),
    ] {
        let link = Challenge {
            purpose,
            ..challenge(n, Some(owner))
        };
        store.create_challenge(&link).await.unwrap();
    }
    let newest = Challenge {
        purpose: reset,
        created_at: at(10),
        ..challenge(5, Some(ada.id))
    };
    store.replace_challenge(&newest).await.unwrap();
    for (n, open) in [(1, false), (2, false), (3, true), (4, true), (5, true)] {
        assert_eq!(
            store
                .claim_challenge(super::fixtures::challenge_id(n), at(10))
                .await,
            Ok(open),
            "challenge {n}"
        );
    }
    let orphan = Challenge {
        purpose: reset,
        ..challenge(6, None)
    };
    assert_eq!(
        store.replace_challenge(&orphan).await,
        Err(StoreError::Constraint)
    );
}
