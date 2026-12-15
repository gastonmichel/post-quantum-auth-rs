//! The cases of `PasswordlessStore` (PWL-1, PWL-3, CRY-7, STO-3, STO-12, STO-19).

#[allow(unused_imports)]
use pqauth_core::{
    challenge::ChallengeStore as _, maintenance::MaintenanceStore as _, user::UserStore as _,
};

use pqauth_core::challenge::{Challenge, ChallengePurpose};
use pqauth_core::store::StoreError;
use pqauth_core::user::User;
use pqauth_crypto::mac::Tag;
use pqauth_passwordless::store::{PasswordlessStore, PendingEmailSignIn};
use pqauth_types::Email;

use super::ConformanceStore;
use super::fixtures::{assert_same_challenge, at, challenge, digest, user};
use super::join::join_all;

/// A challenge of an email sign-in, of the user `user`, with the code limit of PWL-1.
fn sign_in_challenge(n: u8, user: Option<pqauth_types::UserId>) -> Challenge {
    Challenge {
        purpose: ChallengePurpose::EmailSignIn,
        max_attempts: 5,
        ..challenge(n, user)
    }
}

fn sign_in(email: &str, binding: u8) -> PendingEmailSignIn {
    PendingEmailSignIn {
        email: Email::new(email),
        name: Some(String::from("Ada")),
        persistent: false,
        binding_digest: digest(binding),
        code: Some(Tag::new(3, [binding; 32])),
    }
}

fn assert_same_sign_in(found: &PendingEmailSignIn, expected: &PendingEmailSignIn) {
    assert_eq!(found.email, expected.email);
    assert_eq!(found.name, expected.name);
    assert_eq!(found.persistent, expected.persistent);
    assert_eq!(
        found.binding_digest.as_bytes(),
        expected.binding_digest.as_bytes()
    );
    assert_eq!(
        found.code.map(|tag| (tag.version(), *tag.as_bytes())),
        expected.code.map(|tag| (tag.version(), *tag.as_bytes()))
    );
}

/// STO-12, CRY-7: one batch writes the challenge with the MAC of the code and the flow row.
/// One join reads them by the digest of the link, and one join reads them by the identifier.
pub async fn pwl_1_replace_email_sign_in_then_find_gives_both_rows<S: ConformanceStore>(case: S)
where
    S::Store: PasswordlessStore,
{
    let store = case.store();
    let ada = user(1, Some("ada@example.com"));
    store.create_user(&ada, at(0)).await.unwrap();
    let row = sign_in_challenge(1, Some(ada.id));
    let flow = sign_in("Ada@Example.com", 7);
    store.replace_email_sign_in(&row, &flow).await.unwrap();
    let (found, found_flow) = store
        .find_email_sign_in_by_token(&digest(1))
        .await
        .unwrap()
        .unwrap();
    assert_same_challenge(&found, &row);
    assert_same_sign_in(&found_flow, &flow);
    let (found, found_flow) = store.find_email_sign_in(row.id).await.unwrap().unwrap();
    assert_same_challenge(&found, &row);
    assert_same_sign_in(&found_flow, &flow);
    assert!(
        store
            .find_email_sign_in_by_token(&digest(2))
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        store
            .find_email_sign_in(sign_in_challenge(2, None).id)
            .await
            .unwrap()
            .is_none()
    );
}

/// STO-18: each nullable column of an email sign-in reads back as `None`.
pub async fn sto_18_an_email_sign_in_with_null_columns_reads_back_with_none<S: ConformanceStore>(
    case: S,
) where
    S::Store: PasswordlessStore,
{
    let store = case.store();
    let row = sign_in_challenge(1, None);
    let flow = PendingEmailSignIn {
        name: None,
        code: None,
        persistent: true,
        ..sign_in("ada@example.com", 7)
    };
    store.replace_email_sign_in(&row, &flow).await.unwrap();
    let (found, found_flow) = store.find_email_sign_in(row.id).await.unwrap().unwrap();
    assert_same_challenge(&found, &row);
    assert_same_sign_in(&found_flow, &flow);
}

/// STO-12: the finds of the feature give no challenge that has no email sign-in row.
pub async fn pwl_1_find_email_sign_in_gives_none_for_a_challenge_with_no_flow_row<
    S: ConformanceStore,
>(
    case: S,
) where
    S::Store: PasswordlessStore,
{
    let store = case.store();
    let row = sign_in_challenge(1, None);
    store.create_challenge(&row).await.unwrap();
    assert!(store.find_email_sign_in(row.id).await.unwrap().is_none());
    assert!(
        store
            .find_email_sign_in_by_token(&digest(1))
            .await
            .unwrap()
            .is_none()
    );
}

/// STO-3: an email sign-in with a secret digest that exists writes no row.
pub async fn sto_3_an_email_sign_in_with_a_duplicate_secret_digest_writes_nothing<
    S: ConformanceStore,
>(
    case: S,
) where
    S::Store: PasswordlessStore,
{
    let store = case.store();
    store
        .replace_email_sign_in(&sign_in_challenge(1, None), &sign_in("ada@example.com", 7))
        .await
        .unwrap();
    let copy = Challenge {
        id: sign_in_challenge(2, None).id,
        ..sign_in_challenge(1, None)
    };
    assert_eq!(
        store
            .replace_email_sign_in(&copy, &sign_in("bob@example.com", 8))
            .await,
        Err(StoreError::Constraint)
    );
    assert!(store.find_email_sign_in(copy.id).await.unwrap().is_none());
    // The batch wrote no row: the identifier and the address are still free.
    let free = Challenge {
        secret_digest: Some(digest(3)),
        ..copy
    };
    store
        .replace_email_sign_in(&free, &sign_in("bob@example.com", 8))
        .await
        .unwrap();
    // The first challenge stays open, because the second address is a different address.
    let (first, _) = store
        .find_email_sign_in_by_token(&digest(1))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(first.expires_at, at(600));
}

/// PWL-1: a new request for an address ends the earlier challenges of that address only.
/// The store compares the lowercase form.
pub async fn pwl_1_replace_email_sign_in_leaves_only_the_newest_challenge_of_the_address_active<
    S: ConformanceStore,
>(
    case: S,
) where
    S::Store: PasswordlessStore,
{
    let store = case.store();
    // This challenge expires before the later requests: its expiry does not change.
    let expired = Challenge {
        created_at: at(-2),
        expires_at: at(-1),
        ..sign_in_challenge(4, None)
    };
    store
        .replace_email_sign_in(&expired, &sign_in("ADA@example.com", 10))
        .await
        .unwrap();
    store
        .replace_email_sign_in(&sign_in_challenge(1, None), &sign_in("ada@example.com", 7))
        .await
        .unwrap();
    store
        .replace_email_sign_in(&sign_in_challenge(2, None), &sign_in("bob@example.com", 8))
        .await
        .unwrap();
    let newest = Challenge {
        created_at: at(5),
        ..sign_in_challenge(3, None)
    };
    store
        .replace_email_sign_in(&newest, &sign_in("ADA@example.com", 9))
        .await
        .unwrap();
    let expiry = |n: u8| {
        let store = &store;
        async move {
            store
                .find_email_sign_in_by_token(&digest(n))
                .await
                .unwrap()
                .unwrap()
                .0
                .expires_at
        }
    };
    // The new expiry of a replaced challenge is its own time of creation.
    assert_eq!(expiry(1).await, at(0));
    assert_eq!(expiry(2).await, at(600));
    assert_eq!(expiry(3).await, at(600));
    assert_eq!(expiry(4).await, at(-1));
}

/// PWL-1: a new request ends the earlier challenge of the address for each claim time.
/// Thus a completion that read the clock before the new request cannot claim it.
pub async fn pwl_1_a_replaced_challenge_cannot_be_claimed_at_an_earlier_time<S: ConformanceStore>(
    case: S,
) where
    S::Store: PasswordlessStore,
{
    let store = case.store();
    let first = sign_in_challenge(1, None);
    store
        .replace_email_sign_in(&first, &sign_in("ada@example.com", 7))
        .await
        .unwrap();
    let newest = Challenge {
        created_at: at(5),
        ..sign_in_challenge(2, None)
    };
    store
        .replace_email_sign_in(&newest, &sign_in("ADA@example.com", 8))
        .await
        .unwrap();
    assert_eq!(store.claim_challenge(first.id, at(3)).await, Ok(false));
    assert_eq!(store.claim_challenge(first.id, at(0)).await, Ok(false));
    assert_eq!(store.claim_challenge(newest.id, at(6)).await, Ok(true));
}

/// PWL-1, STO-3: of concurrent requests for one address, exactly one challenge stays
/// active. A batch that loses writes no row.
pub async fn pwl_1_concurrent_replacements_of_one_address_leave_one_active_challenge<
    S: ConformanceStore,
>(
    case: S,
) where
    S::Store: PasswordlessStore,
{
    let store = case.store();
    let rows: Vec<(Challenge, PendingEmailSignIn)> = (1..=8)
        .map(|n| {
            let row = Challenge {
                created_at: at(1),
                ..sign_in_challenge(n, None)
            };
            (row, sign_in("ada@example.com", n + 100))
        })
        .collect();
    let calls = rows
        .iter()
        .map(|(row, flow)| store.replace_email_sign_in(row, flow))
        .collect();
    let results = join_all(calls).await;
    let mut active = Vec::new();
    for (n, result) in (1..=8).zip(&results) {
        let found = store.find_email_sign_in_by_token(&digest(n)).await.unwrap();
        match result {
            Ok(()) => {
                if found.unwrap().0.expires_at > at(1) {
                    active.push(n);
                }
            }
            Err(error) => {
                assert_eq!(*error, StoreError::Constraint);
                assert!(found.is_none(), "a failed batch wrote a row");
            }
        }
    }
    assert_eq!(active.len(), 1, "{active:?} {results:?}");
}

/// SES-11: a deny and a password reset end each open email sign-in of the user. A claimed
/// challenge gets the mark of a deny after the sign-in, and another user keeps its own.
pub async fn ses_11_deny_sign_ins_marks_each_email_sign_in_of_the_user<S: ConformanceStore>(case: S)
where
    S::Store: PasswordlessStore,
{
    let store = case.store();
    let ada = user(1, Some("ada@example.com"));
    store.create_user(&ada, at(0)).await.unwrap();
    let bob = user(2, Some("bob@example.com"));
    store.create_user(&bob, at(0)).await.unwrap();
    let open = sign_in_challenge(1, Some(ada.id));
    let claimed = sign_in_challenge(2, Some(ada.id));
    let other = sign_in_challenge(3, Some(bob.id));
    for (row, email, binding) in [
        (&open, "ada@example.com", 7),
        (&claimed, "ada.old@example.com", 8),
        (&other, "bob@example.com", 9),
    ] {
        store
            .replace_email_sign_in(row, &sign_in(email, binding))
            .await
            .unwrap();
    }
    assert_eq!(store.claim_challenge(claimed.id, at(5)).await, Ok(true));
    assert_eq!(store.deny_sign_ins(ada.id, at(10)).await, Ok(()));
    let marks = [
        (open.id, Some(false), Some(at(10))),
        (claimed.id, Some(true), Some(at(5))),
        (other.id, None, None),
    ];
    for (id, mark, consumed) in marks {
        let (stored, _) = store.find_email_sign_in(id).await.unwrap().unwrap();
        assert_eq!(
            (stored.denied_after_sign_in, stored.consumed_at),
            (mark, consumed),
            "{id}"
        );
    }
    assert_eq!(store.claim_challenge(open.id, at(11)).await, Ok(false));
}

/// PWL-1, SES-11, TFA-7: each deny ends the open email sign-ins of the user. A claimed
/// challenge gets the mark of a deny after the sign-in. An expired challenge, a pending
/// sign-in of the user and the email sign-in of another user stay.
pub async fn pwl_1_deny_email_sign_ins_marks_only_the_email_sign_ins_of_the_user<
    S: ConformanceStore,
>(
    case: S,
) where
    S::Store: PasswordlessStore,
{
    let store = case.store();
    let ada = user(1, Some("ada@example.com"));
    store.create_user(&ada, at(0)).await.unwrap();
    let bob = user(2, Some("bob@example.com"));
    store.create_user(&bob, at(0)).await.unwrap();
    let open = sign_in_challenge(1, Some(ada.id));
    let claimed = sign_in_challenge(2, Some(ada.id));
    let other = sign_in_challenge(3, Some(bob.id));
    let expired = Challenge {
        expires_at: at(10),
        ..sign_in_challenge(4, Some(ada.id))
    };
    for (row, email, binding) in [
        (&open, "ada@example.com", 7),
        (&claimed, "ada.old@example.com", 8),
        (&other, "bob@example.com", 9),
        (&expired, "ada.older@example.com", 10),
    ] {
        store
            .replace_email_sign_in(row, &sign_in(email, binding))
            .await
            .unwrap();
    }
    let mut pending = Vec::new();
    for (n, purpose) in [
        (5, ChallengePurpose::SignInPending),
        (6, ChallengePurpose::DeviceConfirmation),
    ] {
        let row = Challenge {
            purpose,
            ..sign_in_challenge(n, Some(ada.id))
        };
        store.create_challenge(&row).await.unwrap();
        pending.push(row.id);
    }
    assert_eq!(store.claim_challenge(claimed.id, at(5)).await, Ok(true));
    assert_eq!(store.deny_email_sign_ins(ada.id, at(10)).await, Ok(()));
    let marks = [
        (open.id, Some(false), Some(at(10))),
        (claimed.id, Some(true), Some(at(5))),
        (other.id, None, None),
        (expired.id, None, None),
    ];
    for (id, mark, consumed) in marks {
        let (stored, _) = store.find_email_sign_in(id).await.unwrap().unwrap();
        assert_eq!(
            (stored.denied_after_sign_in, stored.consumed_at),
            (mark, consumed),
            "{id}"
        );
    }
    assert_eq!(store.claim_challenge(open.id, at(11)).await, Ok(false));
    for id in pending {
        assert_eq!(store.claim_challenge(id, at(11)).await, Ok(true), "{id}");
    }
}

/// PWL-1, SES-11: an email sign-in can claim its challenge immediately before the expiry. A
/// deny after the expiry marks that challenge, because the sign-in can still be in progress.
/// A challenge that expired and that no one claimed stays.
pub async fn pwl_1_ses_11_deny_email_sign_ins_marks_a_claimed_challenge_after_its_expiry<
    S: ConformanceStore,
>(
    case: S,
) where
    S::Store: PasswordlessStore,
{
    let store = case.store();
    let ada = user(1, Some("ada@example.com"));
    store.create_user(&ada, at(0)).await.unwrap();
    let expiring = |n| Challenge {
        expires_at: at(8),
        ..sign_in_challenge(n, Some(ada.id))
    };
    let (claimed, expired) = (expiring(1), expiring(2));
    for (row, email, binding) in [
        (&claimed, "ada@example.com", 7),
        (&expired, "ada.old@example.com", 8),
    ] {
        store
            .replace_email_sign_in(row, &sign_in(email, binding))
            .await
            .unwrap();
    }
    assert_eq!(store.claim_challenge(claimed.id, at(7)).await, Ok(true));
    assert_eq!(store.deny_email_sign_ins(ada.id, at(9)).await, Ok(()));
    let marks = [
        (claimed.id, Some(true), Some(at(7))),
        (expired.id, None, None),
    ];
    for (id, mark, consumed) in marks {
        let (stored, _) = store.find_email_sign_in(id).await.unwrap().unwrap();
        assert_eq!(
            (stored.denied_after_sign_in, stored.consumed_at),
            (mark, consumed),
            "{id}"
        );
    }
}

/// SES-11, STO-19: a deletion ends each open email sign-in of the user. Thus a restore
/// does not make the link valid again.
pub async fn ses_11_delete_user_ends_the_email_sign_ins_of_the_user<S: ConformanceStore>(case: S)
where
    S::Store: PasswordlessStore,
{
    let store = case.store();
    let ada = user(1, Some("ada@example.com"));
    store.create_user(&ada, at(0)).await.unwrap();
    let row = sign_in_challenge(1, Some(ada.id));
    store
        .replace_email_sign_in(&row, &sign_in("ada@example.com", 7))
        .await
        .unwrap();
    assert_eq!(store.delete_user(ada.id, at(1)).await, Ok(true));
    assert_eq!(store.restore_user(ada.id).await, Ok(true));
    let (stored, _) = store.find_email_sign_in(row.id).await.unwrap().unwrap();
    assert_eq!(stored.consumed_at, Some(at(1)));
    assert_eq!(store.claim_challenge(row.id, at(2)).await, Ok(false));
}

/// STO-19: the finds give no challenge of a deleted user. A challenge with no user stays.
pub async fn sto_19_find_email_sign_in_gives_none_for_a_deleted_user<S: ConformanceStore>(case: S)
where
    S::Store: PasswordlessStore,
{
    let store = case.store();
    let ada = user(1, Some("ada@example.com"));
    store.create_user(&ada, at(0)).await.unwrap();
    let row = sign_in_challenge(1, Some(ada.id));
    store
        .replace_email_sign_in(&row, &sign_in("ada@example.com", 7))
        .await
        .unwrap();
    let other = sign_in_challenge(2, None);
    store
        .replace_email_sign_in(&other, &sign_in("bob@example.com", 8))
        .await
        .unwrap();
    case.mark_user_deleted(ada.id, at(1)).await;
    assert!(store.find_email_sign_in(row.id).await.unwrap().is_none());
    assert!(
        store
            .find_email_sign_in_by_token(&digest(1))
            .await
            .unwrap()
            .is_none()
    );
    assert!(store.find_email_sign_in(other.id).await.unwrap().is_some());
}

/// STO-9, STO-14: the cleanup of expired challenges also removes their email sign-in rows.
pub async fn sto_14_deleting_the_challenge_deletes_the_email_sign_in<S: ConformanceStore>(case: S)
where
    S::Store: PasswordlessStore,
{
    let store = case.store();
    let row = sign_in_challenge(1, None);
    store
        .replace_email_sign_in(&row, &sign_in("ada@example.com", 7))
        .await
        .unwrap();
    assert_eq!(store.delete_expired_challenges(at(600), 5).await, Ok(1));
    assert!(store.find_email_sign_in(row.id).await.unwrap().is_none());
    // The address is free again for a new challenge.
    store
        .replace_email_sign_in(&sign_in_challenge(2, None), &sign_in("ada@example.com", 8))
        .await
        .unwrap();
}

/// ARC-6, CRY-7: the kernel claims an email sign-in challenge one time, and it counts the
/// wrong codes up to the limit of the challenge.
pub async fn cry_7_the_kernel_claims_and_counts_an_email_sign_in_challenge<S: ConformanceStore>(
    case: S,
) where
    S::Store: PasswordlessStore,
{
    let store = case.store();
    let row = Challenge {
        max_attempts: 2,
        ..sign_in_challenge(1, None)
    };
    store
        .replace_email_sign_in(&row, &sign_in("ada@example.com", 7))
        .await
        .unwrap();
    assert_eq!(store.count_failure(row.id, at(1)).await, Ok(true));
    assert_eq!(store.count_failure(row.id, at(1)).await, Ok(true));
    assert_eq!(store.count_failure(row.id, at(1)).await, Ok(false));
    let (found, _) = store.find_email_sign_in(row.id).await.unwrap().unwrap();
    assert_eq!(found.attempts, 2);
    assert_eq!(found.consumed_at, Some(at(1)));

    let second = sign_in_challenge(2, None);
    store
        .replace_email_sign_in(&second, &sign_in("bob@example.com", 8))
        .await
        .unwrap();
    assert_eq!(store.claim_challenge(second.id, at(1)).await, Ok(true));
    assert_eq!(store.claim_challenge(second.id, at(1)).await, Ok(false));
}

/// PWL-1: the store finds a user by the lowercase form of the address, and never a deleted
/// user (STO-19).
pub async fn pwl_1_find_user_by_email_compares_the_lowercase_form<S: ConformanceStore>(case: S)
where
    S::Store: PasswordlessStore,
{
    let store = case.store();
    let ada = user(1, Some("Ada@Example.com"));
    store.create_user(&ada, at(0)).await.unwrap();
    assert_eq!(
        PasswordlessStore::find_user_by_email(store, &Email::new("ada@EXAMPLE.com")).await,
        Ok(Some(ada.clone()))
    );
    assert_eq!(
        PasswordlessStore::find_user_by_email(store, &Email::new("bob@example.com")).await,
        Ok(None)
    );
    case.mark_user_deleted(ada.id, at(1)).await;
    assert_eq!(
        PasswordlessStore::find_user_by_email(store, &Email::new("ada@example.com")).await,
        Ok(None)
    );
}

/// CRD-1, STO-19: the store finds the deleted user that keeps an address until the purge.
/// It compares the lowercase form, and it never gives a user that is not deleted.
pub async fn pwl_3_find_deleted_user_by_email_gives_only_a_deleted_user<S: ConformanceStore>(
    case: S,
) where
    S::Store: PasswordlessStore,
{
    let store = case.store();
    let ada = user(1, Some("Ada@Example.com"));
    store.create_user(&ada, at(0)).await.unwrap();
    let find = |email: &'static str| async move {
        PasswordlessStore::find_deleted_user_by_email(store, &Email::new(email)).await
    };
    assert_eq!(find("ada@example.com").await, Ok(None));
    case.mark_user_deleted(ada.id, at(1)).await;
    assert_eq!(find("ADA@example.com").await, Ok(Some(ada.id)));
    assert_eq!(find("bob@example.com").await, Ok(None));
}

/// STO-2, STO-19: the plan of a purge counts the email sign-in rows of the deleted user.
/// A row of a different user and a row with no user do not count.
pub async fn sto_19_count_purge_counts_the_email_sign_ins_of_a_deleted_user<S: ConformanceStore>(
    case: S,
) where
    S::Store: PasswordlessStore,
{
    let store = case.store();
    let ada = user(1, Some("ada@example.com"));
    store.create_user(&ada, at(0)).await.unwrap();
    let bob = user(2, Some("bob@example.com"));
    store.create_user(&bob, at(0)).await.unwrap();
    let rows = [
        (sign_in_challenge(1, Some(ada.id)), "ada@example.com"),
        (sign_in_challenge(2, Some(bob.id)), "bob@example.com"),
        (sign_in_challenge(3, None), "new@example.com"),
    ];
    for (n, (row, email)) in (7..).zip(&rows) {
        store
            .replace_email_sign_in(row, &sign_in(email, n))
            .await
            .unwrap();
    }
    case.mark_user_deleted(ada.id, at(1)).await;
    let plan = store.count_purge(ada.id).await.unwrap().unwrap();
    let counted = |table: &str| plan.iter().find(|rows| rows.table == table).map(|r| r.rows);
    assert_eq!(counted("pqauth_challenges"), Some(1));
    assert_eq!(
        counted("pqauth_pending_email_sign_ins"),
        Some(1),
        "{plan:?}"
    );
}

/// PWL-3: the store marks the address as verified one time, and it keeps an earlier time.
pub async fn pwl_3_mark_email_verified_keeps_an_earlier_time<S: ConformanceStore>(case: S)
where
    S::Store: PasswordlessStore,
{
    let store = case.store();
    let ada = User {
        email_verified_at: None,
        ..user(1, Some("ada@example.com"))
    };
    store.create_user(&ada, at(0)).await.unwrap();
    let email = Email::new("ada@example.com");
    let verify = |at| PasswordlessStore::mark_email_verified(store, ada.id, &email, at);
    assert_eq!(verify(at(5)).await, Ok(true));
    assert_eq!(verify(at(9)).await, Ok(true));
    let found = store.find_user(ada.id).await.unwrap().unwrap();
    assert_eq!(found.email_verified_at, Some(at(5)));
}

/// PWL-1, PWL-3: the store verifies the address only when the address of the user is still
/// the address of the challenge. It compares the lowercase form. It changes no deleted user.
pub async fn pwl_1_mark_email_verified_needs_the_address_of_the_challenge<S: ConformanceStore>(
    case: S,
) where
    S::Store: PasswordlessStore,
{
    let store = case.store();
    let ada = User {
        email_verified_at: None,
        ..user(1, Some("Ada@Example.com"))
    };
    store.create_user(&ada, at(0)).await.unwrap();
    let verify = |email: &'static str, at| async move {
        PasswordlessStore::mark_email_verified(store, ada.id, &Email::new(email), at).await
    };
    assert_eq!(verify("ada.old@example.com", at(5)).await, Ok(false));
    let found = store.find_user(ada.id).await.unwrap().unwrap();
    assert_eq!(found.email_verified_at, None);
    assert_eq!(verify("ADA@example.com", at(6)).await, Ok(true));
    let found = store.find_user(ada.id).await.unwrap().unwrap();
    assert_eq!(found.email_verified_at, Some(at(6)));
    case.mark_user_deleted(ada.id, at(7)).await;
    assert_eq!(verify("ada@example.com", at(8)).await, Ok(false));
}
