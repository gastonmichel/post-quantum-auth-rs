//! The cases of `PasswordlessStore` (PWL-1, PWL-3, CRY-7, STO-3, STO-12, STO-19).

#[allow(unused_imports)]
use pqauth_core::{
    challenge::ChallengeStore as _, maintenance::MaintenanceStore as _, session::SessionStore,
    user::UserStore as _,
};

use pqauth_core::challenge::{Challenge, ChallengePurpose};
use pqauth_core::session::{AuthMethod, Rotation, Session, SessionRows, Strength};
use pqauth_core::store::StoreError;
use pqauth_core::user::User;
use pqauth_credentials::store::{CredentialStore, StoredPassword};
use pqauth_crypto::mac::Tag;
use pqauth_crypto::password::PasswordHash;
use pqauth_passwordless::store::{Handoff, PasswordlessStore, PendingEmailSignIn, StoredCode};
use pqauth_types::{Email, UserId};

use super::ConformanceStore;
use super::fixtures::{
    assert_same_challenge, at, challenge, digest, given_session, given_user, method, password,
    rows, session, sorted, totp, user,
};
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

/// The challenge `n` of a handoff code of `user`, open from `at(0)` to `at(60)`.
fn handoff_challenge(n: u8, user: UserId) -> Challenge {
    Challenge {
        purpose: ChallengePurpose::Handoff,
        max_attempts: 1,
        expires_at: at(60),
        ..challenge(n, Some(user))
    }
}

/// Writes the handoff code `n` of `source`, and gives its challenge.
async fn given_handoff<S>(store: &S, n: u8, source: &Session) -> Challenge
where
    S: PasswordlessStore,
{
    let row = handoff_challenge(n, source.user_id);
    let handoff = Handoff {
        session_id: source.id,
        code_challenge: [100 + n; 32],
    };
    assert_eq!(store.replace_handoff(&row, &handoff).await, Ok(true));
    row
}

/// The rows of the new session `n` of an exchange at `at(5)`.
fn handed_off(n: u8, user: UserId) -> SessionRows {
    let session = Session {
        created_at: at(5),
        last_seen_at: at(5),
        ..session(n, user)
    };
    let record = method(AuthMethod::Handoff, Strength::Symmetric, 5);
    rows(session, n, vec![password(0), record])
}

/// PWL-7, STO-12, STO-15: one batch writes the code and its flow row. One join gives the
/// source session with its methods and its user.
pub async fn pwl_7_replace_handoff_then_find_gives_the_source_session<S: ConformanceStore>(case: S)
where
    S::Store: PasswordlessStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    let source = session(1, ada.id);
    let methods = vec![password(0), totp(5)];
    store
        .create_session(&rows(source.clone(), 1, methods.clone()))
        .await
        .unwrap();
    let row = given_handoff(store, 1, &source).await;

    let found = store
        .find_handoff(&digest(1), at(1))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(found.challenge_id, row.id);
    assert_eq!(found.code_challenge, [101; 32]);
    assert_eq!(found.session, source);
    assert_eq!(sorted(found.methods), sorted(methods));
    assert_eq!(found.user, ada);
    assert!(
        store
            .find_handoff(&digest(2), at(1))
            .await
            .unwrap()
            .is_none()
    );
}

/// PWL-7: one session has one open code. A new code replaces the earlier code, and it does
/// not change the code of a different session.
pub async fn pwl_7_a_new_code_replaces_the_earlier_code_of_the_session<S: ConformanceStore>(case: S)
where
    S::Store: PasswordlessStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    let source = given_session(store, 1, ada.id).await;
    let other = given_session(store, 2, ada.id).await;
    let first = given_handoff(store, 1, &source).await;
    given_handoff(store, 2, &other).await;
    given_handoff(store, 3, &source).await;

    assert!(
        store
            .find_handoff(&digest(1), at(1))
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(store.claim_challenge(first.id, at(1)).await, Ok(false));
    assert!(
        store
            .find_handoff(&digest(2), at(1))
            .await
            .unwrap()
            .is_some()
    );
    assert!(
        store
            .find_handoff(&digest(3), at(1))
            .await
            .unwrap()
            .is_some()
    );
}

/// PWL-7, STO-3: of concurrent requests of one session, exactly one code stays open.
pub async fn pwl_7_concurrent_requests_of_one_session_leave_one_open_code<S: ConformanceStore>(
    case: S,
) where
    S::Store: PasswordlessStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    let source = given_session(store, 1, ada.id).await;
    let calls = (1..=8).map(|n| given_handoff(store, n, &source)).collect();
    join_all(calls).await;

    let mut open = 0;
    for n in 1..=8 {
        if store
            .find_handoff(&digest(n), at(1))
            .await
            .unwrap()
            .is_some()
        {
            open += 1;
        }
    }
    assert_eq!(open, 1);
}

/// Sessions that cannot be the source of a handoff at `at(5)` (SES-2).
fn ended_sessions(user: UserId) -> [Session; 2] {
    [
        Session {
            idle_expires_at: at(5),
            ..session(11, user)
        },
        Session {
            idle_expires_at: at(5),
            absolute_expires_at: at(5),
            ..session(12, user)
        },
    ]
}

/// PWL-7, SES-2, STO-19: a code must have a source session that is valid. Else the batch
/// writes nothing, and an earlier code of a valid session stays.
pub async fn pwl_7_a_code_needs_a_valid_source_session<S: ConformanceStore>(case: S)
where
    S::Store: PasswordlessStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    let bob = given_user(store, 2).await;
    let source = given_session(store, 1, ada.id).await;
    given_handoff(store, 1, &source).await;
    for (n, ended) in (11..).zip(ended_sessions(ada.id)) {
        store
            .create_session(&rows(ended, n, vec![password(0)]))
            .await
            .unwrap();
    }
    let refused = async |n: u8, user: UserId, session: u8| {
        let row = Challenge {
            created_at: at(5),
            ..handoff_challenge(n, user)
        };
        let handoff = Handoff {
            session_id: super::fixtures::session_id(session),
            code_challenge: [1; 32],
        };
        assert_eq!(store.replace_handoff(&row, &handoff).await, Ok(false));
        assert_eq!(case.challenge_attempts(row.id).await, None);
    };
    // A session past its idle limit, past its absolute limit, unknown, and of a different user.
    refused(2, ada.id, 11).await;
    refused(3, ada.id, 12).await;
    refused(4, ada.id, 9).await;
    refused(5, bob.id, 1).await;
    assert!(
        store
            .find_handoff(&digest(1), at(1))
            .await
            .unwrap()
            .is_some()
    );
    case.mark_user_deleted(ada.id, at(1)).await;
    refused(6, ada.id, 1).await;
}

/// PWL-7: the code stops at its expiry and after a claim. A challenge with no flow row is
/// not a handoff code.
pub async fn pwl_7_find_handoff_gives_only_an_open_code<S: ConformanceStore>(case: S)
where
    S::Store: PasswordlessStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    let source = given_session(store, 1, ada.id).await;
    let row = given_handoff(store, 1, &source).await;
    store
        .create_challenge(&challenge(2, Some(ada.id)))
        .await
        .unwrap();

    assert!(
        store
            .find_handoff(&digest(2), at(1))
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        store
            .find_handoff(&digest(1), at(59))
            .await
            .unwrap()
            .is_some()
    );
    assert!(
        store
            .find_handoff(&digest(1), at(60))
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(store.claim_challenge(row.id, at(1)).await, Ok(true));
    assert!(
        store
            .find_handoff(&digest(1), at(1))
            .await
            .unwrap()
            .is_none()
    );
}

/// Writes one code for each way that a source session ends: its idle limit, its absolute
/// limit, a revocation, and a deletion of its user. Gives the number of each code.
async fn given_handoffs_with_no_valid_source<S: ConformanceStore>(case: &S) -> [(u8, User); 4]
where
    S::Store: PasswordlessStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    let bob = given_user(store, 2).await;
    let [idle, absolute] = ended_sessions(ada.id);
    for (n, source) in [
        (1, idle),
        (2, absolute),
        (3, session(13, ada.id)),
        (4, session(14, bob.id)),
    ] {
        store
            .create_session(&rows(source.clone(), 10 + n, vec![password(0)]))
            .await
            .unwrap();
        given_handoff(store, n, &source).await;
    }
    let revoked = super::fixtures::session_id(13);
    assert_eq!(store.delete_session(ada.id, revoked).await, Ok(true));
    case.mark_user_deleted(bob.id, at(2)).await;
    [(1, ada.clone()), (2, ada.clone()), (3, ada), (4, bob)]
}

/// PWL-7, SES-2, STO-14, STO-19: the source session must be valid at the time of the read,
/// by each of its limits. A revocation and a deletion of the user also stop the code.
pub async fn pwl_7_find_handoff_gives_none_without_a_valid_source_session<S: ConformanceStore>(
    case: S,
) where
    S::Store: PasswordlessStore,
{
    let store = case.store();
    for (n, _) in given_handoffs_with_no_valid_source(&case).await {
        assert!(
            store
                .find_handoff(&digest(n), at(5))
                .await
                .unwrap()
                .is_none(),
            "{n}"
        );
    }
}

/// PWL-7, STO-3: the exchange claims the code and writes the new session with its methods.
/// The second exchange writes nothing. The source session stays.
pub async fn pwl_7_an_exchange_writes_the_session_one_time<S: ConformanceStore>(case: S)
where
    S::Store: PasswordlessStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    let source = given_session(store, 1, ada.id).await;
    let row = given_handoff(store, 1, &source).await;
    let new = handed_off(2, ada.id);

    let exchange = store.exchange_handoff(row.id, source.id, &new, at(5));
    assert_eq!(exchange.await, Ok(true));
    let again = handed_off(3, ada.id);
    let exchange = store.exchange_handoff(row.id, source.id, &again, at(5));
    assert_eq!(exchange.await, Ok(false));

    let mut sessions = store.list_sessions(ada.id, at(5)).await.unwrap();
    sessions.sort_by_key(|(session, _)| session.id);
    let sessions: Vec<_> = sessions
        .into_iter()
        .map(|(session, methods)| (session, sorted(methods)))
        .collect();
    assert_eq!(
        sessions,
        [
            (source, vec![password(0)]),
            (new.session, sorted(new.methods))
        ]
    );
    assert!(
        store
            .find_session(&digest(2), at(5))
            .await
            .unwrap()
            .is_some()
    );
}

/// PWL-7, STO-3: of concurrent exchanges of one code, exactly one writes a session.
pub async fn pwl_7_concurrent_exchanges_give_one_session<S: ConformanceStore>(case: S)
where
    S::Store: PasswordlessStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    let source = given_session(store, 1, ada.id).await;
    let row = given_handoff(store, 1, &source).await;
    let new: Vec<SessionRows> = (2..=9).map(|n| handed_off(n, ada.id)).collect();
    let calls = new
        .iter()
        .map(|rows| store.exchange_handoff(row.id, source.id, rows, at(5)))
        .collect();
    let results = join_all(calls).await;

    let won = results.iter().filter(|result| **result == Ok(true)).count();
    let lost = results
        .iter()
        .filter(|result| **result == Ok(false))
        .count();
    assert_eq!((won, lost), (1, 7), "{results:?}");
    assert_eq!(store.list_sessions(ada.id, at(5)).await.unwrap().len(), 2);
}

/// PWL-7, SES-2, STO-19: the batch examines the source session again. Without a valid
/// source session, it writes no session.
pub async fn pwl_7_an_exchange_without_a_valid_source_session_writes_nothing<S: ConformanceStore>(
    case: S,
) where
    S::Store: PasswordlessStore,
{
    let store = case.store();
    for (n, owner) in given_handoffs_with_no_valid_source(&case).await {
        let new = handed_off(20 + n, owner.id);
        let source = super::fixtures::session_id(10 + n);
        let exchange =
            store.exchange_handoff(super::fixtures::challenge_id(n), source, &new, at(5));
        assert_eq!(exchange.await, Ok(false), "{n}");
        let sessions = store.list_sessions(owner.id, at(5)).await.unwrap();
        assert!(
            sessions
                .iter()
                .all(|(session, _)| session.id != new.session.id)
        );
        let written = store.find_session(&digest(20 + n), at(5)).await.unwrap();
        assert!(written.is_none(), "{n}");
    }
}

/// PWL-7: the batch examines the expiry of the code with its own time.
pub async fn pwl_7_an_exchange_after_the_expiry_of_the_code_writes_nothing<S: ConformanceStore>(
    case: S,
) where
    S::Store: PasswordlessStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    let source = given_session(store, 1, ada.id).await;
    let row = given_handoff(store, 1, &source).await;
    let new = handed_off(2, ada.id);

    let exchange = store.exchange_handoff(row.id, source.id, &new, at(60));
    assert_eq!(exchange.await, Ok(false));
    assert_eq!(store.list_sessions(ada.id, at(5)).await.unwrap().len(), 1);
}

/// STO-3: a constraint violation drops the complete batch. Thus the code stays open.
pub async fn sto_3_an_exchange_with_a_duplicate_token_digest_keeps_the_code<S: ConformanceStore>(
    case: S,
) where
    S::Store: PasswordlessStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    let source = given_session(store, 1, ada.id).await;
    let row = given_handoff(store, 1, &source).await;
    let duplicate = SessionRows {
        token_digest: digest(1),
        ..handed_off(2, ada.id)
    };

    let exchange = store.exchange_handoff(row.id, source.id, &duplicate, at(5));
    assert_eq!(exchange.await, Err(StoreError::Constraint));
    let new = handed_off(2, ada.id);
    let exchange = store.exchange_handoff(row.id, source.id, &new, at(5));
    assert_eq!(exchange.await, Ok(true));
}

/// PWL-1, PWL-7, SES-11: a deny closes the open code of the user, also when the source
/// session stays, as at a password change.
pub async fn pwl_7_ses_11_a_deny_closes_the_code_and_keeps_the_session<S: ConformanceStore>(case: S)
where
    S::Store: PasswordlessStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    let source = given_session(store, 1, ada.id).await;
    let row = given_handoff(store, 1, &source).await;
    store.deny_sign_ins(ada.id, at(1)).await.unwrap();

    assert!(
        store
            .find_handoff(&digest(1), at(5))
            .await
            .unwrap()
            .is_none()
    );
    let new = handed_off(2, ada.id);
    let exchange = store.exchange_handoff(row.id, source.id, &new, at(5));
    assert_eq!(exchange.await, Ok(false));
    assert!(
        store
            .find_session(&digest(1), at(5))
            .await
            .unwrap()
            .is_some()
    );
}

/// STO-2, STO-14, STO-19: the plan of a purge counts the handoff rows of the deleted user.
/// A delete of the source session deletes its row.
pub async fn sto_19_count_purge_counts_the_handoffs_of_a_deleted_user<S: ConformanceStore>(case: S)
where
    S::Store: PasswordlessStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    let bob = given_user(store, 2).await;
    for (n, owner) in [(1, ada.id), (2, ada.id), (3, bob.id)] {
        let source = given_session(store, n, owner).await;
        given_handoff(store, n, &source).await;
    }
    let revoked = super::fixtures::session_id(2);
    assert_eq!(store.delete_session(ada.id, revoked).await, Ok(true));
    case.mark_user_deleted(ada.id, at(1)).await;

    let plan = store.count_purge(ada.id).await.unwrap().unwrap();
    let counted = plan.iter().find(|rows| rows.table == "pqauth_handoffs");
    assert_eq!(counted.map(|rows| rows.rows), Some(1), "{plan:?}");
}

/// A password row of the time `at(seconds)`, with no reset mark.
fn stored_password(hash: &str, seconds: i64) -> StoredPassword {
    StoredPassword {
        hash: PasswordHash::from_phc(hash),
        pepper_version: None,
        reset_required_at: None,
        updated_at: at(seconds),
    }
}

fn old_password() -> StoredPassword {
    stored_password("$argon2id$v=19$m=8,t=1,p=1$c2FsdHNhbHQ$aGFzaGhhc2hoYXNo", 0)
}

fn new_password() -> StoredPassword {
    stored_password(
        "$argon2id$v=19$m=8,t=1,p=1$c2FsdHNhbHQ$bmV3aGFzaG5ld2hhc2g",
        1,
    )
}

/// Makes sure that the code 1 of `source` is closed, and that the session `source` stays.
async fn assert_closed_code_of_a_kept_session<S>(store: &S, row: &Challenge, source: &Session)
where
    S: PasswordlessStore + SessionStore,
{
    let found = store.find_handoff(&digest(1), at(5)).await.unwrap();
    assert!(found.is_none());
    let new = handed_off(2, source.user_id);
    let exchange = store.exchange_handoff(row.id, source.id, &new, at(5));
    assert_eq!(exchange.await, Ok(false));
    let sessions = store.list_sessions(source.user_id, at(5)).await.unwrap();
    let sessions: Vec<_> = sessions.iter().map(|(session, _)| session.id).collect();
    assert_eq!(sessions, [source.id]);
}

/// PWL-7, CRD-6: a password change closes the open code of the user, also when the change
/// keeps the source session.
pub async fn pwl_7_a_password_change_closes_the_code_of_the_kept_session<S: ConformanceStore>(
    case: S,
) where
    S::Store: PasswordlessStore + CredentialStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    let old = old_password();
    store.create_password(ada.id, &old).await.unwrap();
    let source = given_session(store, 1, ada.id).await;
    let row = given_handoff(store, 1, &source).await;

    let changed = store
        .complete_password_change(ada.id, &old.hash, &new_password(), Some(source.id))
        .await;
    assert_eq!(changed, Ok(Some(Vec::new())));
    assert_closed_code_of_a_kept_session(store, &row, &source).await;
}

/// PWL-7, CRD-6: a first password closes the open code of the user, also when the batch
/// keeps the source session.
pub async fn pwl_7_a_first_password_closes_the_code_of_the_kept_session<S: ConformanceStore>(
    case: S,
) where
    S::Store: PasswordlessStore + CredentialStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    let source = given_session(store, 1, ada.id).await;
    let row = given_handoff(store, 1, &source).await;

    let first = store
        .complete_first_password(ada.id, &new_password(), Some(source.id))
        .await;
    assert_eq!(first, Ok(Vec::new()));
    assert_closed_code_of_a_kept_session(store, &row, &source).await;
}

/// PWL-7, CRD-5: a password reset closes the open code of the user. The reset deletes the
/// source session too. Thus the claim of the challenge shows the state of the code.
pub async fn pwl_7_a_password_reset_closes_the_code_of_the_user<S: ConformanceStore>(case: S)
where
    S::Store: PasswordlessStore + CredentialStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    let source = given_session(store, 1, ada.id).await;
    let row = given_handoff(store, 1, &source).await;
    let link = Challenge {
        purpose: ChallengePurpose::PasswordReset,
        ..challenge(2, Some(ada.id))
    };
    store.create_challenge(&link).await.unwrap();

    let reset = store
        .complete_password_reset(link.id, ada.id, &new_password(), at(1))
        .await;
    assert_eq!(reset.unwrap().unwrap().revoked, [source.id]);
    assert_eq!(store.claim_challenge(row.id, at(5)).await, Ok(false));
}

/// The challenge `n` of a step-up link of `user`, open from `at(0)` to `at(600)`.
fn step_up_challenge(n: u8, user: UserId) -> Challenge {
    Challenge {
        purpose: ChallengePurpose::StepUp,
        max_attempts: 1,
        ..challenge(n, Some(user))
    }
}

/// Writes the step-up link `n` of `source`, whose user is `user{owner}@example.com`.
async fn given_step_up<S>(store: &S, n: u8, source: &Session, owner: u8) -> Challenge
where
    S: PasswordlessStore,
{
    let row = step_up_challenge(n, source.user_id);
    let email = Email::new(format!("USER{owner}@example.com"));
    let written = store.replace_step_up(&row, source.id, &email).await;
    assert_eq!(written, Ok(true));
    row
}

/// The rotation of a step-up with an email link at `at(5)`, with the new token digest `n`.
fn link_rotation(n: u8) -> Rotation {
    Rotation {
        new_digest: digest(n),
        authenticated_at: at(5),
        assurance: 1,
        fresh_assurance: 1,
        classical: false,
        method: Some(method(AuthMethod::EmailLink, Strength::Symmetric, 5)),
    }
}

/// Completes the step-up link of `row` at `at(seconds)`: the digest `old` becomes `new`.
async fn complete_step_up<S>(
    store: &S,
    row: &Challenge,
    source: &Session,
    (old, new): (u8, u8),
    seconds: i64,
) -> Result<bool, StoreError>
where
    S: PasswordlessStore,
{
    store
        .complete_step_up(
            row.id,
            source,
            &digest(old),
            &link_rotation(new),
            at(seconds),
        )
        .await
}

/// SES-5, STO-12, STO-15: one batch writes the link and its flow row. One join reads them, also
/// after a claim.
pub async fn ses_5_replace_step_up_then_find_gives_the_challenge_and_the_session<
    S: ConformanceStore,
>(
    case: S,
) where
    S::Store: PasswordlessStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    let source = given_session(store, 1, ada.id).await;
    let row = given_step_up(store, 1, &source, 1).await;

    let (found, session) = store.find_step_up(&digest(1)).await.unwrap().unwrap();
    assert_same_challenge(&found, &row);
    assert_eq!(session, source.id);
    assert!(store.find_step_up(&digest(2)).await.unwrap().is_none());
    assert_eq!(store.claim_challenge(row.id, at(1)).await, Ok(true));
    let (found, _) = store.find_step_up(&digest(1)).await.unwrap().unwrap();
    assert_eq!(found.consumed_at, Some(at(1)));
}

/// SES-5, PWL-1, PWL-7: the three kinds of links do not find each other.
pub async fn ses_5_a_sign_in_link_and_a_handoff_code_are_not_step_up_links<S: ConformanceStore>(
    case: S,
) where
    S::Store: PasswordlessStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    let source = given_session(store, 1, ada.id).await;
    store
        .replace_email_sign_in(
            &sign_in_challenge(1, Some(ada.id)),
            &sign_in("user1@example.com", 7),
        )
        .await
        .unwrap();
    given_handoff(store, 2, &source).await;
    given_step_up(store, 3, &source, 1).await;

    assert!(store.find_step_up(&digest(1)).await.unwrap().is_none());
    assert!(store.find_step_up(&digest(2)).await.unwrap().is_none());
    let sign_in = store.find_email_sign_in_by_token(&digest(3)).await;
    assert!(sign_in.unwrap().is_none());
    let handoff = store.find_handoff(&digest(3), at(1)).await;
    assert!(handoff.unwrap().is_none());
}

/// SES-5: a new link ends the earlier link of the session, and it does not change the link of
/// a different session.
pub async fn ses_5_a_new_step_up_link_ends_the_earlier_link_of_the_session<S: ConformanceStore>(
    case: S,
) where
    S::Store: PasswordlessStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    let source = given_session(store, 1, ada.id).await;
    let other = given_session(store, 2, ada.id).await;
    let first = given_step_up(store, 1, &source, 1).await;
    given_step_up(store, 2, &other, 1).await;
    given_step_up(store, 3, &source, 1).await;

    assert!(store.find_step_up(&digest(1)).await.unwrap().is_none());
    assert_eq!(store.claim_challenge(first.id, at(1)).await, Ok(false));
    assert!(store.find_step_up(&digest(2)).await.unwrap().is_some());
    assert!(store.find_step_up(&digest(3)).await.unwrap().is_some());
}

/// SES-5, STO-3: of concurrent requests of one session, exactly one link stays.
pub async fn ses_5_concurrent_step_up_requests_of_one_session_leave_one_link<S: ConformanceStore>(
    case: S,
) where
    S::Store: PasswordlessStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    let source = given_session(store, 1, ada.id).await;
    let calls = (1..=8)
        .map(|n| given_step_up(store, n, &source, 1))
        .collect();
    join_all(calls).await;

    let mut open = 0;
    for n in 1..=8 {
        open += usize::from(store.find_step_up(&digest(n)).await.unwrap().is_some());
    }
    assert_eq!(open, 1);
}

/// SES-5, SES-2, STO-19: a link must have a valid session of the user and the verified address
/// of the user at this time. Else the batch writes nothing, and the earlier link stays.
pub async fn ses_5_a_step_up_link_needs_a_valid_session_and_the_verified_address<
    S: ConformanceStore,
>(
    case: S,
) where
    S::Store: PasswordlessStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    let bob = given_user(store, 2).await;
    let eve = User {
        email_verified_at: None,
        ..user(3, Some("user3@example.com"))
    };
    store.create_user(&eve, at(0)).await.unwrap();
    let source = given_session(store, 1, ada.id).await;
    given_session(store, 3, eve.id).await;
    given_step_up(store, 1, &source, 1).await;
    for (n, ended) in (11..).zip(ended_sessions(ada.id)) {
        let ended = rows(ended, n, vec![password(0)]);
        store.create_session(&ended).await.unwrap();
    }
    let refused = async |n: u8, user: UserId, session: u8, email: &str| {
        let row = Challenge {
            created_at: at(5),
            ..step_up_challenge(n, user)
        };
        let session = super::fixtures::session_id(session);
        let email = Email::new(email);
        let written = store.replace_step_up(&row, session, &email).await;
        assert_eq!(written, Ok(false), "{n}");
        assert_eq!(case.challenge_attempts(row.id).await, None);
    };
    // A session past its idle limit, past its absolute limit, unknown, and of a different user.
    refused(2, ada.id, 11, "user1@example.com").await;
    refused(3, ada.id, 12, "user1@example.com").await;
    refused(4, ada.id, 9, "user1@example.com").await;
    refused(5, bob.id, 1, "user2@example.com").await;
    // An address that the user does not have, and an address that is not verified.
    refused(6, ada.id, 1, "user2@example.com").await;
    refused(7, eve.id, 3, "user3@example.com").await;
    assert!(store.find_step_up(&digest(1)).await.unwrap().is_some());
    case.mark_user_deleted(ada.id, at(1)).await;
    refused(8, ada.id, 1, "user1@example.com").await;
    assert!(store.find_step_up(&digest(1)).await.unwrap().is_none());
}

/// SES-3, SES-5, STO-3: the completion claims the link, rotates the token and writes the method,
/// in one batch. The second completion writes nothing.
pub async fn ses_5_a_step_up_completion_rotates_the_token_one_time<S: ConformanceStore>(case: S)
where
    S::Store: PasswordlessStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    let source = given_session(store, 1, ada.id).await;
    let row = given_step_up(store, 1, &source, 1).await;

    let complete = complete_step_up(store, &row, &source, (1, 50), 5).await;
    assert_eq!(complete, Ok(true));
    let again = complete_step_up(store, &row, &source, (50, 51), 5).await;
    assert_eq!(again, Ok(false));

    assert_eq!(store.find_session(&digest(1), at(5)).await, Ok(None));
    assert_eq!(store.find_session(&digest(51), at(5)).await, Ok(None));
    let (found, _) = store
        .find_session(&digest(50), at(5))
        .await
        .unwrap()
        .unwrap();
    let expected = Session {
        authenticated_at: at(5),
        ..source
    };
    assert_eq!(found, expected);
    let sessions = store.list_sessions(ada.id, at(5)).await.unwrap();
    assert_eq!(
        sorted(sessions[0].1.clone()),
        sorted(vec![
            password(0),
            method(AuthMethod::EmailLink, Strength::Symmetric, 5)
        ])
    );
}

/// SES-5, STO-3: of concurrent completions of one link, exactly one rotates the token.
pub async fn ses_5_concurrent_step_up_completions_rotate_one_time<S: ConformanceStore>(case: S)
where
    S::Store: PasswordlessStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    let source = given_session(store, 1, ada.id).await;
    let row = given_step_up(store, 1, &source, 1).await;
    let old = digest(1);
    let rotations: Vec<Rotation> = (50..58).map(link_rotation).collect();
    let calls = rotations
        .iter()
        .map(|new| store.complete_step_up(row.id, &source, &old, new, at(5)))
        .collect();
    let results = join_all(calls).await;
    let count = |value| {
        results
            .iter()
            .filter(|result| **result == Ok(value))
            .count()
    };
    assert_eq!((count(true), count(false)), (1, 7), "{results:?}");
}

/// SES-3, SES-5, STO-3: a completion with an earlier token digest, after the expiry or with no
/// valid session writes nothing. The link stays open.
pub async fn ses_5_a_step_up_completion_that_does_not_apply_writes_nothing<S: ConformanceStore>(
    case: S,
) where
    S::Store: PasswordlessStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    let source = given_session(store, 1, ada.id).await;
    let row = given_step_up(store, 1, &source, 1).await;
    let wrong = complete_step_up(store, &row, &source, (9, 50), 5).await;
    assert_eq!(wrong, Ok(false));
    let late = complete_step_up(store, &row, &source, (1, 50), 600).await;
    assert_eq!(late, Ok(false));
    let (link, _) = store.find_step_up(&digest(1)).await.unwrap().unwrap();
    assert_eq!(link.consumed_at, None);
    let found = store.find_session(&digest(1), at(5)).await.unwrap();
    assert_eq!(found.map(|(session, _)| session), Some(source.clone()));

    assert_eq!(store.delete_session(ada.id, source.id).await, Ok(true));
    let revoked = complete_step_up(store, &row, &source, (1, 50), 5).await;
    assert_eq!(revoked, Ok(false));
}

/// SES-2, SES-5: a completion writes nothing when the session is past one of its limits, or when
/// it is the session of a different user. The link stays open.
pub async fn ses_5_a_step_up_completion_after_the_end_of_the_session_writes_nothing<
    S: ConformanceStore,
>(
    case: S,
) where
    S::Store: PasswordlessStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    let bob = given_user(store, 2).await;
    let idle = Session {
        idle_expires_at: at(100),
        ..session(1, ada.id)
    };
    let absolute = Session {
        absolute_expires_at: at(100),
        ..session(2, ada.id)
    };
    for (n, source) in [(1, idle), (2, absolute)] {
        let new = rows(source.clone(), n, vec![password(0)]);
        store.create_session(&new).await.unwrap();
        let row = given_step_up(store, n, &source, 1).await;
        let late = complete_step_up(store, &row, &source, (n, 50 + n), 100).await;
        assert_eq!(late, Ok(false), "{n}");
        let of_bob = Session {
            user_id: bob.id,
            ..source.clone()
        };
        let different = complete_step_up(store, &row, &of_bob, (n, 50 + n), 99).await;
        assert_eq!(different, Ok(false), "{n}");
        let complete = complete_step_up(store, &row, &source, (n, 50 + n), 99).await;
        assert_eq!(complete, Ok(true), "{n}");
    }
}

/// SES-5, SES-11, PWL-1: each of the two deny statements ends the step-up link, and the session
/// stays.
pub async fn ses_5_ses_11_a_deny_ends_the_step_up_link_and_keeps_the_session<S: ConformanceStore>(
    case: S,
) where
    S::Store: PasswordlessStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    let source = given_session(store, 1, ada.id).await;
    for (n, email_only) in [(1, false), (2, true)] {
        let row = given_step_up(store, n, &source, 1).await;
        if email_only {
            store.deny_email_sign_ins(ada.id, at(1)).await.unwrap();
        } else {
            store.deny_sign_ins(ada.id, at(1)).await.unwrap();
        }
        let (link, _) = store.find_step_up(&digest(n)).await.unwrap().unwrap();
        assert_eq!(link.consumed_at, Some(at(1)));
        let complete = complete_step_up(store, &row, &source, (1, 50), 5).await;
        assert_eq!(complete, Ok(false));
    }
    let found = store.find_session(&digest(1), at(5)).await.unwrap();
    assert_eq!(found.map(|(session, _)| session), Some(source));
}

/// SES-5, CRD-6, STO-19: a change of the address and a deletion of the user end the link.
pub async fn ses_5_a_change_of_the_address_and_a_deletion_end_the_step_up_link<
    S: ConformanceStore,
>(
    case: S,
) where
    S::Store: PasswordlessStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    let bob = given_user(store, 2).await;
    let first = given_session(store, 1, ada.id).await;
    let second = given_session(store, 2, bob.id).await;
    let changed = given_step_up(store, 1, &first, 1).await;
    let deleted = given_step_up(store, 2, &second, 2).await;

    let email = Email::new("new@example.com");
    store
        .set_user_email(ada.id, &email, at(1))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(store.delete_user(bob.id, at(1)).await, Ok(true));
    // A restore does not open the link again.
    assert_eq!(store.restore_user(bob.id).await, Ok(true));
    for row in [changed, deleted] {
        assert_eq!(store.claim_challenge(row.id, at(2)).await, Ok(false));
    }
}

/// STO-2, STO-14, STO-19: the plan of a purge counts the step-up rows of the deleted user. A
/// delete of the session deletes its row.
pub async fn sto_19_count_purge_counts_the_step_up_links_of_a_deleted_user<S: ConformanceStore>(
    case: S,
) where
    S::Store: PasswordlessStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    let bob = given_user(store, 2).await;
    for (n, owner, address) in [(1, ada.id, 1), (2, ada.id, 1), (3, bob.id, 2)] {
        let source = given_session(store, n, owner).await;
        given_step_up(store, n, &source, address).await;
    }
    let revoked = super::fixtures::session_id(2);
    assert_eq!(store.delete_session(ada.id, revoked).await, Ok(true));
    case.mark_user_deleted(ada.id, at(1)).await;

    let plan = store.count_purge(ada.id).await.unwrap().unwrap();
    let counted = plan
        .iter()
        .find(|rows| rows.table == "pqauth_pending_step_ups");
    assert_eq!(counted.map(|rows| rows.rows), Some(1), "{plan:?}");
}

/// SES-5, CRD-5, CRD-6: a password change and a first password end the link of the session that
/// the batch keeps. A reset ends the link too.
pub async fn ses_5_each_password_batch_ends_the_step_up_link<S: ConformanceStore>(case: S)
where
    S::Store: PasswordlessStore + CredentialStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    let source = given_session(store, 1, ada.id).await;

    let row = given_step_up(store, 1, &source, 1).await;
    let (old, new) = (old_password(), new_password());
    let first = store.complete_first_password(ada.id, &old, Some(source.id));
    assert_eq!(first.await, Ok(Vec::new()));
    assert_eq!(store.claim_challenge(row.id, at(2)).await, Ok(false));

    let row = given_step_up(store, 2, &source, 1).await;
    let changed = store.complete_password_change(ada.id, &old.hash, &new, Some(source.id));
    assert_eq!(changed.await, Ok(Some(Vec::new())));
    assert_eq!(store.claim_challenge(row.id, at(2)).await, Ok(false));

    let row = given_step_up(store, 3, &source, 1).await;
    let link = Challenge {
        purpose: ChallengePurpose::PasswordReset,
        ..challenge(4, Some(ada.id))
    };
    store.create_challenge(&link).await.unwrap();
    let reset = store.complete_password_reset(link.id, ada.id, &new, at(1));
    assert_eq!(reset.await.unwrap().unwrap().revoked, [source.id]);
    assert_eq!(store.claim_challenge(row.id, at(2)).await, Ok(false));
}

/// The email code `n` for the address `email`, open to `at(600)`.
fn emailed_code(n: u8, email: &str) -> StoredCode {
    StoredCode {
        email: Email::new(email),
        code: Tag::new(u32::from(n), [n; 32]),
        expires_at: at(600),
    }
}

/// Examines the number of a code that the store gives, with its address and its expiry.
fn assert_same_code(found: &StoredCode, n: u8, email: &str) {
    let expected = emailed_code(n, email);
    assert_eq!(found.email, expected.email);
    assert_eq!(found.code.version(), expected.code.version());
    assert_eq!(found.code.as_bytes(), expected.code.as_bytes());
    assert_eq!(found.expires_at, expected.expires_at);
}

/// Writes the code `n` of the step-up of `source`, whose user is `user{owner}@example.com`.
async fn given_step_up_code<S>(store: &S, n: u8, source: &Session, owner: u8) -> Challenge
where
    S: PasswordlessStore,
{
    let row = Challenge {
        secret_digest: None,
        max_attempts: 5,
        ..step_up_challenge(n, source.user_id)
    };
    let code = emailed_code(n, &format!("USER{owner}@example.com"));
    let written = store.replace_step_up_code(&row, source.id, &code).await;
    assert_eq!(written, Ok(true));
    row
}

/// TFA-6, STO-12: the newest code of a sign-in replaces the earlier code. The attempt counter
/// of the challenge stays. The code belongs to one challenge.
pub async fn tfa_6_a_new_sign_in_code_replaces_the_earlier_code_of_the_challenge<
    S: ConformanceStore,
>(
    case: S,
) where
    S::Store: PasswordlessStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    for n in [1, 2] {
        let row = challenge(n, Some(ada.id));
        store.create_challenge(&row).await.unwrap();
    }
    let id = super::fixtures::challenge_id;
    assert_eq!(store.count_failure(id(1), at(1)).await, Ok(true));
    assert!(store.find_sign_in_code(id(1)).await.unwrap().is_none());
    for n in [3, 4] {
        let code = emailed_code(n, "USER1@example.com");
        let written = store.replace_sign_in_code(id(1), ada.id, &code, at(1));
        assert_eq!(written.await, Ok(true));
        let found = store.find_sign_in_code(id(1)).await.unwrap().unwrap();
        assert_same_code(&found, n, "user1@example.com");
    }
    assert!(store.find_sign_in_code(id(2)).await.unwrap().is_none());
    assert_eq!(case.challenge_attempts(id(1)).await, Some(1));
}

/// TFA-6, CRY-7, STO-19: a code must have an open sign-in challenge of the user and the
/// verified address of the user at this time. Else the batch writes nothing.
pub async fn tfa_6_a_sign_in_code_needs_an_open_challenge_and_the_verified_address<
    S: ConformanceStore,
>(
    case: S,
) where
    S::Store: PasswordlessStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    let bob = given_user(store, 2).await;
    let eve = User {
        email_verified_at: None,
        ..user(3, Some("user3@example.com"))
    };
    store.create_user(&eve, at(0)).await.unwrap();
    let id = super::fixtures::challenge_id;
    let open = |n, user: &User| challenge(n, Some(user.id));
    let device = Challenge {
        purpose: ChallengePurpose::DeviceConfirmation,
        ..open(3, &ada)
    };
    for row in [open(1, &ada), open(2, &ada), device, open(4, &eve)] {
        store.create_challenge(&row).await.unwrap();
    }
    assert_eq!(store.claim_challenge(id(2), at(1)).await, Ok(true));
    let code = emailed_code(1, "user1@example.com");
    let written = store.replace_sign_in_code(id(1), ada.id, &code, at(1));
    assert_eq!(written.await, Ok(true));

    let refused = async |n: u8, owner: &User, email: &str, seconds: i64| {
        let code = emailed_code(9, email);
        let written = store.replace_sign_in_code(id(n), owner.id, &code, at(seconds));
        assert_eq!(written.await, Ok(false), "{n} {email} {seconds}");
    };
    // A claimed challenge, a different purpose, an unknown challenge, an expired challenge.
    refused(2, &ada, "user1@example.com", 1).await;
    refused(3, &ada, "user1@example.com", 1).await;
    refused(8, &ada, "user1@example.com", 1).await;
    refused(1, &ada, "user1@example.com", 600).await;
    // The challenge of a different user, a different address, an address with no verification.
    refused(1, &bob, "user2@example.com", 1).await;
    refused(1, &ada, "user2@example.com", 1).await;
    refused(4, &eve, "user3@example.com", 1).await;
    for n in [2, 3, 4, 8] {
        assert!(store.find_sign_in_code(id(n)).await.unwrap().is_none());
    }
    let found = store.find_sign_in_code(id(1)).await.unwrap().unwrap();
    assert_same_code(&found, 1, "user1@example.com");
    case.mark_user_deleted(ada.id, at(1)).await;
    refused(1, &ada, "user1@example.com", 1).await;
    assert!(store.find_sign_in_code(id(1)).await.unwrap().is_none());
}

/// TFA-6, STO-3: concurrent requests of one sign-in each succeed, and one code stays.
pub async fn tfa_6_concurrent_codes_of_one_sign_in_leave_one_code<S: ConformanceStore>(case: S)
where
    S::Store: PasswordlessStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    let row = challenge(1, Some(ada.id));
    store.create_challenge(&row).await.unwrap();
    let codes: Vec<_> = (1..=8)
        .map(|n| emailed_code(n, "user1@example.com"))
        .collect();
    let calls = codes
        .iter()
        .map(|code| store.replace_sign_in_code(row.id, ada.id, code, at(1)))
        .collect();
    let results = join_all(calls).await;
    assert!(
        results.iter().all(|result| *result == Ok(true)),
        "{results:?}"
    );
    let found = store.find_sign_in_code(row.id).await.unwrap().unwrap();
    let n = found.code.as_bytes()[0];
    assert_same_code(&found, n, "user1@example.com");
}

/// TFA-6, STO-12, STO-14: the cleanup of a challenge deletes its code.
pub async fn tfa_6_the_cleanup_of_a_challenge_deletes_its_code<S: ConformanceStore>(case: S)
where
    S::Store: PasswordlessStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    let row = challenge(1, Some(ada.id));
    store.create_challenge(&row).await.unwrap();
    let code = emailed_code(1, "user1@example.com");
    let written = store.replace_sign_in_code(row.id, ada.id, &code, at(1));
    assert_eq!(written.await, Ok(true));
    let source = given_session(store, 1, ada.id).await;
    given_step_up_code(store, 2, &source, 1).await;

    assert_eq!(store.delete_expired_challenges(at(600), 9).await, Ok(2));
    assert!(store.find_sign_in_code(row.id).await.unwrap().is_none());
    assert!(store.find_step_up_code(source.id).await.unwrap().is_none());
    // The same challenge identifier can have a code again. Thus no earlier row stays.
    store.create_challenge(&row).await.unwrap();
    assert!(store.find_sign_in_code(row.id).await.unwrap().is_none());
}

/// TFA-6, SES-5: a step-up code belongs to its session. A new code ends the earlier code of
/// the session only.
pub async fn tfa_6_a_new_step_up_code_ends_the_earlier_code_of_the_session<S: ConformanceStore>(
    case: S,
) where
    S::Store: PasswordlessStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    let source = given_session(store, 1, ada.id).await;
    let other = given_session(store, 2, ada.id).await;
    let first = given_step_up_code(store, 1, &source, 1).await;
    let kept = given_step_up_code(store, 2, &other, 1).await;
    let next = given_step_up_code(store, 3, &source, 1).await;

    assert_eq!(store.claim_challenge(first.id, at(1)).await, Ok(false));
    for (session, n, row) in [(&source, 3, next), (&other, 2, kept)] {
        let (found, code) = store.find_step_up_code(session.id).await.unwrap().unwrap();
        assert_same_challenge(&found, &row);
        assert_same_code(&code, n, "user1@example.com");
        // The code of a step-up is not the code of a sign-in.
        assert!(store.find_sign_in_code(row.id).await.unwrap().is_none());
        assert_eq!(store.claim_challenge(row.id, at(1)).await, Ok(true));
        let (found, _) = store.find_step_up_code(session.id).await.unwrap().unwrap();
        assert_eq!(found.consumed_at, Some(at(1)));
    }
}

/// TFA-6, SES-5: a link and a code of one session do not end each other, and they do not find
/// each other.
pub async fn tfa_6_a_step_up_code_and_a_step_up_link_stay_separate<S: ConformanceStore>(case: S)
where
    S::Store: PasswordlessStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    let source = given_session(store, 1, ada.id).await;
    given_step_up(store, 1, &source, 1).await;
    assert!(store.find_step_up_code(source.id).await.unwrap().is_none());
    given_step_up_code(store, 2, &source, 1).await;
    given_step_up(store, 3, &source, 1).await;

    assert!(store.find_step_up(&digest(3)).await.unwrap().is_some());
    let (found, _) = store.find_step_up_code(source.id).await.unwrap().unwrap();
    assert_eq!(found.id, super::fixtures::challenge_id(2));
}

/// TFA-6, STO-3: of concurrent requests of one session, exactly one code stays.
pub async fn tfa_6_concurrent_step_up_codes_of_one_session_leave_one_code<S: ConformanceStore>(
    case: S,
) where
    S::Store: PasswordlessStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    let source = given_session(store, 1, ada.id).await;
    let calls = (1..=8)
        .map(|n| given_step_up_code(store, n, &source, 1))
        .collect();
    let rows = join_all(calls).await;

    let mut open = 0;
    for row in rows {
        let claimed = store.claim_challenge(row.id, at(1)).await;
        open += usize::from(claimed.unwrap());
    }
    assert_eq!(open, 1);
}

/// TFA-6, SES-2, STO-19: a step-up code must have a valid session of the user and the verified
/// address of the user at this time. Else the batch writes nothing, and the earlier code stays.
pub async fn tfa_6_a_step_up_code_needs_a_valid_session_and_the_verified_address<
    S: ConformanceStore,
>(
    case: S,
) where
    S::Store: PasswordlessStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    let bob = given_user(store, 2).await;
    let eve = User {
        email_verified_at: None,
        ..user(3, Some("user3@example.com"))
    };
    store.create_user(&eve, at(0)).await.unwrap();
    let source = given_session(store, 1, ada.id).await;
    given_session(store, 3, eve.id).await;
    given_step_up_code(store, 1, &source, 1).await;
    for (n, ended) in (11..).zip(ended_sessions(ada.id)) {
        let ended = rows(ended, n, vec![password(0)]);
        store.create_session(&ended).await.unwrap();
    }
    let refused = async |n: u8, user: UserId, session: u8, email: &str| {
        let row = Challenge {
            created_at: at(5),
            ..step_up_challenge(n, user)
        };
        let session = super::fixtures::session_id(session);
        let code = emailed_code(n, email);
        let written = store.replace_step_up_code(&row, session, &code).await;
        assert_eq!(written, Ok(false), "{n}");
        assert_eq!(case.challenge_attempts(row.id).await, None);
    };
    // A session past its idle limit, past its absolute limit, unknown, and of a different user.
    refused(2, ada.id, 11, "user1@example.com").await;
    refused(3, ada.id, 12, "user1@example.com").await;
    refused(4, ada.id, 9, "user1@example.com").await;
    refused(5, bob.id, 1, "user2@example.com").await;
    // An address that the user does not have, and an address that is not verified.
    refused(6, ada.id, 1, "user2@example.com").await;
    refused(7, eve.id, 3, "user3@example.com").await;
    assert!(store.find_step_up_code(source.id).await.unwrap().is_some());
    case.mark_user_deleted(ada.id, at(1)).await;
    refused(8, ada.id, 1, "user1@example.com").await;
    assert!(store.find_step_up_code(source.id).await.unwrap().is_none());
}

/// TFA-6, SES-11, CRD-6, STO-19: each deny, a change of the address and a deletion of the user
/// end the step-up code, as they end the step-up link.
pub async fn tfa_6_a_deny_a_new_address_and_a_deletion_end_the_step_up_code<S: ConformanceStore>(
    case: S,
) where
    S::Store: PasswordlessStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    let bob = given_user(store, 2).await;
    let first = given_session(store, 1, ada.id).await;
    let second = given_session(store, 2, bob.id).await;

    let row = given_step_up_code(store, 1, &first, 1).await;
    store.deny_email_sign_ins(ada.id, at(1)).await.unwrap();
    assert_eq!(store.claim_challenge(row.id, at(2)).await, Ok(false));
    let row = given_step_up_code(store, 2, &first, 1).await;
    store.deny_sign_ins(ada.id, at(1)).await.unwrap();
    assert_eq!(store.claim_challenge(row.id, at(2)).await, Ok(false));

    let changed = given_step_up_code(store, 3, &first, 1).await;
    let deleted = given_step_up_code(store, 4, &second, 2).await;
    let email = Email::new("new@example.com");
    let set = store.set_user_email(ada.id, &email, at(1)).await;
    assert!(set.unwrap().is_some());
    assert_eq!(store.delete_user(bob.id, at(1)).await, Ok(true));
    // A restore does not open the code again.
    assert_eq!(store.restore_user(bob.id).await, Ok(true));
    for row in [changed, deleted] {
        assert_eq!(store.claim_challenge(row.id, at(2)).await, Ok(false));
    }
}

/// STO-2, STO-14, STO-19: the plan of a purge counts the code of a sign-in and the code of a
/// step-up of the deleted user. A delete of the session deletes its row.
pub async fn sto_19_count_purge_counts_the_second_factor_codes_of_a_deleted_user<
    S: ConformanceStore,
>(
    case: S,
) where
    S::Store: PasswordlessStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    let bob = given_user(store, 2).await;
    for (n, owner, address) in [(1, ada.id, 1), (2, ada.id, 1), (3, bob.id, 2)] {
        let source = given_session(store, n, owner).await;
        given_step_up_code(store, n, &source, address).await;
    }
    let row = challenge(4, Some(ada.id));
    store.create_challenge(&row).await.unwrap();
    let code = emailed_code(4, "user1@example.com");
    let written = store.replace_sign_in_code(row.id, ada.id, &code, at(1));
    assert_eq!(written.await, Ok(true));
    let revoked = super::fixtures::session_id(2);
    assert_eq!(store.delete_session(ada.id, revoked).await, Ok(true));
    case.mark_user_deleted(ada.id, at(1)).await;

    let plan = store.count_purge(ada.id).await.unwrap().unwrap();
    let counted = plan
        .iter()
        .find(|rows| rows.table == "pqauth_second_factor_codes");
    assert_eq!(counted.map(|rows| rows.rows), Some(2), "{plan:?}");
}

/// TFA-6, CRD-5, CRD-6: a password change and a first password end the step-up code of the
/// session that the batch keeps. A reset ends the code too.
pub async fn tfa_6_each_password_batch_ends_the_step_up_code<S: ConformanceStore>(case: S)
where
    S::Store: PasswordlessStore + CredentialStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    let source = given_session(store, 1, ada.id).await;

    let row = given_step_up_code(store, 1, &source, 1).await;
    let (old, new) = (old_password(), new_password());
    let first = store.complete_first_password(ada.id, &old, Some(source.id));
    assert_eq!(first.await, Ok(Vec::new()));
    assert_eq!(store.claim_challenge(row.id, at(2)).await, Ok(false));

    let row = given_step_up_code(store, 2, &source, 1).await;
    let changed = store.complete_password_change(ada.id, &old.hash, &new, Some(source.id));
    assert_eq!(changed.await, Ok(Some(Vec::new())));
    assert_eq!(store.claim_challenge(row.id, at(2)).await, Ok(false));

    let row = given_step_up_code(store, 3, &source, 1).await;
    let link = Challenge {
        purpose: ChallengePurpose::PasswordReset,
        ..challenge(4, Some(ada.id))
    };
    store.create_challenge(&link).await.unwrap();
    let reset = store.complete_password_reset(link.id, ada.id, &new, at(1));
    assert_eq!(reset.await.unwrap().unwrap().revoked, [source.id]);
    assert_eq!(store.claim_challenge(row.id, at(2)).await, Ok(false));
}
