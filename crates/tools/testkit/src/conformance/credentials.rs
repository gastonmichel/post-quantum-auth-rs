//! The cases of `CredentialStore` (CRD-1, CRD-4, STO-3, STO-12, STO-14, STO-19).

#[allow(unused_imports)]
use pqauth_core::{
    challenge::ChallengeStore as _, device::DeviceStore as _, session::SessionStore as _,
    user::UserStore as _,
};

use pqauth_core::challenge::{Challenge, ChallengePurpose};
use pqauth_core::store::StoreError;
use pqauth_core::user::User;
use pqauth_credentials::store::{
    CompletedReset, CredentialStore, EmailChangeStep, PendingEmailChange, PendingSignUp,
    StoredPassword,
};
use pqauth_crypto::password::PasswordHash;
use pqauth_types::{Email, PrincipalId, SessionId, UserId};

use super::ConformanceStore;
use super::fixtures::{
    self, assert_same_challenge, at, before_1970, challenge, challenge_id, device, digest,
    given_pending, read_challenge, rows, session, session_id, user,
};
use super::join::join_all;

/// A challenge of a sign-up: it has no user, and its purpose is `email_verification`.
fn sign_up_challenge(n: u8) -> Challenge {
    Challenge {
        purpose: ChallengePurpose::EmailVerification,
        ..challenge(n, None)
    }
}

fn sign_up(email: &str, binding: u8) -> PendingSignUp {
    PendingSignUp {
        email: Email::new(email),
        name: Some(String::from("Ada")),
        invitation_digest: Some(digest(200)),
        binding_digest: digest(binding),
    }
}

fn assert_same_sign_up(found: &PendingSignUp, expected: &PendingSignUp) {
    assert_eq!(found.email, expected.email);
    assert_eq!(found.name, expected.name);
    assert_eq!(
        found.invitation_digest.map(|d| *d.as_bytes()),
        expected.invitation_digest.map(|d| *d.as_bytes())
    );
    assert_eq!(
        found.binding_digest.as_bytes(),
        expected.binding_digest.as_bytes()
    );
}

fn password(seconds: i64) -> StoredPassword {
    StoredPassword {
        hash: PasswordHash::from_phc("$argon2id$v=19$m=8,t=1,p=1$c2FsdHNhbHQ$aGFzaGhhc2hoYXNo"),
        pepper_version: Some(3),
        reset_required_at: Some(before_1970()),
        updated_at: at(seconds),
    }
}

/// STO-12: one batch writes the challenge and the pending sign-up, and one join reads them by the digest.
pub async fn crd_1_create_pending_sign_up_then_find_gives_both_rows<S: ConformanceStore>(case: S)
where
    S::Store: CredentialStore,
{
    let store = case.store();
    let row = sign_up_challenge(1);
    let flow = sign_up("Ada@Example.com", 7);
    store.create_pending_sign_up(&row, &flow).await.unwrap();
    let (found, found_flow) = store
        .find_pending_sign_up(&digest(1))
        .await
        .unwrap()
        .unwrap();
    assert_same_challenge(&found, &row);
    assert_same_sign_up(&found_flow, &flow);
    assert!(
        store
            .find_pending_sign_up(&digest(2))
            .await
            .unwrap()
            .is_none()
    );
}

/// STO-18: each nullable column of a pending sign-up reads back as `None`.
pub async fn sto_18_a_pending_sign_up_with_null_columns_reads_back_with_none<S: ConformanceStore>(
    case: S,
) where
    S::Store: CredentialStore,
{
    let store = case.store();
    let row = sign_up_challenge(1);
    let flow = PendingSignUp {
        name: None,
        invitation_digest: None,
        ..sign_up("ada@example.com", 7)
    };
    store.create_pending_sign_up(&row, &flow).await.unwrap();
    let (_, found_flow) = store
        .find_pending_sign_up(&digest(1))
        .await
        .unwrap()
        .unwrap();
    assert_same_sign_up(&found_flow, &flow);
}

/// STO-3: a pending sign-up with a secret digest that exists writes no row.
pub async fn sto_3_a_pending_sign_up_with_a_duplicate_secret_digest_writes_nothing<
    S: ConformanceStore,
>(
    case: S,
) where
    S::Store: CredentialStore,
{
    let store = case.store();
    store
        .create_pending_sign_up(&sign_up_challenge(1), &sign_up("ada@example.com", 7))
        .await
        .unwrap();
    let copy = Challenge {
        id: sign_up_challenge(2).id,
        ..sign_up_challenge(1)
    };
    assert_eq!(
        store
            .create_pending_sign_up(&copy, &sign_up("bob@example.com", 8))
            .await,
        Err(StoreError::Constraint)
    );
    // The batch wrote no challenge row: the identifier is still free.
    let free = Challenge {
        secret_digest: Some(digest(3)),
        ..copy
    };
    assert_eq!(
        store
            .create_pending_sign_up(&free, &sign_up("bob@example.com", 8))
            .await,
        Ok(())
    );
}

/// CRD-4: a new message ends the open challenges of the same address, and only of that address.
pub async fn crd_4_expire_pending_sign_ups_ends_the_challenges_of_the_address_only<
    S: ConformanceStore,
>(
    case: S,
) where
    S::Store: CredentialStore,
{
    let store = case.store();
    store
        .create_pending_sign_up(&sign_up_challenge(1), &sign_up("Ada@Example.com", 7))
        .await
        .unwrap();
    store
        .create_pending_sign_up(&sign_up_challenge(2), &sign_up("bob@example.com", 8))
        .await
        .unwrap();
    let ended = Challenge {
        expires_at: at(10),
        ..sign_up_challenge(3)
    };
    store
        .create_pending_sign_up(&ended, &sign_up("ada@example.com", 9))
        .await
        .unwrap();
    store
        .expire_pending_sign_ups(&Email::new("ADA@example.com"), at(60))
        .await
        .unwrap();
    let expires = |found: Option<(Challenge, PendingSignUp)>| found.unwrap().0.expires_at;
    assert_eq!(
        expires(store.find_pending_sign_up(&digest(1)).await.unwrap()),
        at(60)
    );
    assert_eq!(
        expires(store.find_pending_sign_up(&digest(2)).await.unwrap()),
        at(600)
    );
    // A challenge that expired before `now` keeps its expiry.
    assert_eq!(
        expires(store.find_pending_sign_up(&digest(3)).await.unwrap()),
        at(10)
    );
}

/// CRD-4: a replacement ends the earlier challenges of the address at the time of the new
/// challenge. Only the newest token of the address stays active.
pub async fn crd_4_replace_pending_sign_up_leaves_only_the_newest_token_of_the_address_active<
    S: ConformanceStore,
>(
    case: S,
) where
    S::Store: CredentialStore,
{
    let store = case.store();
    store
        .replace_pending_sign_up(&sign_up_challenge(1), &sign_up("Ada@Example.com", 7))
        .await
        .unwrap();
    store
        .replace_pending_sign_up(&sign_up_challenge(2), &sign_up("bob@example.com", 8))
        .await
        .unwrap();
    let newest = Challenge {
        created_at: at(60),
        ..sign_up_challenge(3)
    };
    store
        .replace_pending_sign_up(&newest, &sign_up("ada@EXAMPLE.com", 9))
        .await
        .unwrap();
    let expires = |found: Option<(Challenge, PendingSignUp)>| found.unwrap().0.expires_at;
    assert_eq!(
        expires(store.find_pending_sign_up(&digest(1)).await.unwrap()),
        at(60)
    );
    assert_eq!(
        expires(store.find_pending_sign_up(&digest(2)).await.unwrap()),
        at(600)
    );
    let (found, found_flow) = store
        .find_pending_sign_up(&digest(3))
        .await
        .unwrap()
        .unwrap();
    assert_same_challenge(&found, &newest);
    assert_same_sign_up(&found_flow, &sign_up("ada@EXAMPLE.com", 9));
}

/// CRD-4, STO-3: replacements of one address at the same time leave at most one active
/// token. A batch that loses the race gives `Constraint` and writes no row.
pub async fn crd_4_concurrent_replacements_of_one_address_leave_one_active_token<
    S: ConformanceStore,
>(
    case: S,
) where
    S::Store: CredentialStore,
{
    let store = case.store();
    let rows: Vec<(Challenge, PendingSignUp)> = (1..=8)
        .map(|n| {
            let row = Challenge {
                created_at: at(1),
                ..sign_up_challenge(n)
            };
            (row, sign_up("ada@example.com", n + 100))
        })
        .collect();
    let calls = rows
        .iter()
        .map(|(row, flow)| store.replace_pending_sign_up(row, flow))
        .collect();
    let results = join_all(calls).await;
    let mut active = Vec::new();
    for (n, result) in (1..=8).zip(&results) {
        let found = store.find_pending_sign_up(&digest(n)).await.unwrap();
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

/// CRD-1: the store finds a user by the lowercase form of the address.
pub async fn crd_1_find_user_by_email_compares_the_lowercase_form<S: ConformanceStore>(case: S)
where
    S::Store: CredentialStore,
{
    let store = case.store();
    let ada = user(1, Some("Ada@Example.com"));
    store.create_user(&ada, at(0)).await.unwrap();
    assert_eq!(
        store
            .find_user_by_email(&Email::new("ada@EXAMPLE.com"))
            .await,
        Ok(Some(ada))
    );
    assert_eq!(
        store
            .find_user_by_email(&Email::new("bob@example.com"))
            .await,
        Ok(None)
    );
}

/// STO-19: the lookup by address gives no deleted user.
pub async fn sto_19_find_user_by_email_gives_none_for_a_deleted_user<S: ConformanceStore>(case: S)
where
    S::Store: CredentialStore,
{
    let store = case.store();
    let ada = user(1, Some("ada@example.com"));
    store.create_user(&ada, at(0)).await.unwrap();
    case.mark_user_deleted(ada.id, at(1)).await;
    assert_eq!(
        store
            .find_user_by_email(&Email::new("ada@example.com"))
            .await,
        Ok(None)
    );
}

/// STO-3, STO-20: one batch writes the principal, the user and the password.
pub async fn sto_3_create_user_with_password_writes_the_user_and_its_password<S: ConformanceStore>(
    case: S,
) where
    S::Store: CredentialStore,
{
    let store = case.store();
    let ada = user(1, Some("ada@example.com"));
    store
        .create_user_with_password(&ada, &password(5), at(5))
        .await
        .unwrap();
    assert_eq!(store.find_user(ada.id).await, Ok(Some(ada.clone())));
    assert_eq!(store.find_password(ada.id).await, Ok(Some(password(5))));
    assert_eq!(
        case.principal_kind(PrincipalId::from(ada.id)).await,
        Some(pqauth_types::PrincipalKind::USER)
    );
}

/// STO-18: each nullable column of a password reads back as `None`.
pub async fn sto_18_a_password_with_null_columns_reads_back_with_none<S: ConformanceStore>(case: S)
where
    S::Store: CredentialStore,
{
    let store = case.store();
    let ada = user(1, None);
    let row = StoredPassword {
        pepper_version: None,
        reset_required_at: None,
        ..password(5)
    };
    store
        .create_user_with_password(&ada, &row, at(5))
        .await
        .unwrap();
    assert_eq!(store.find_password(ada.id).await, Ok(Some(row)));
}

/// STO-3: a duplicate address aborts the batch, and no user, principal or password stays.
pub async fn sto_3_a_user_with_password_and_a_duplicate_address_writes_nothing<
    S: ConformanceStore,
>(
    case: S,
) where
    S::Store: CredentialStore,
{
    let store = case.store();
    store
        .create_user(&user(1, Some("ada@example.com")), at(0))
        .await
        .unwrap();
    let copy = user(2, Some("ADA@example.com"));
    assert_eq!(
        store
            .create_user_with_password(&copy, &password(5), at(5))
            .await,
        Err(StoreError::Constraint)
    );
    assert_eq!(store.find_user(copy.id).await, Ok(None));
    assert_eq!(store.find_password(copy.id).await, Ok(None));
    assert_eq!(case.principal_kind(PrincipalId::from(copy.id)).await, None);
}

/// STO-19: the password of a deleted user is not found.
pub async fn sto_19_find_password_gives_none_for_a_deleted_user<S: ConformanceStore>(case: S)
where
    S::Store: CredentialStore,
{
    let store = case.store();
    let ada = user(1, Some("ada@example.com"));
    store
        .create_user_with_password(&ada, &password(5), at(5))
        .await
        .unwrap();
    case.mark_user_deleted(ada.id, at(6)).await;
    assert_eq!(store.find_password(ada.id).await, Ok(None));
}

/// CRY-3, CRY-9: the count of password rows for a pepper version. A row with no version
/// is not counted. The row of a deleted user still uses its version until the purge.
pub async fn cry_3_count_passwords_with_pepper_version_counts_the_rows_of_the_version<
    S: ConformanceStore,
>(
    case: S,
) where
    S::Store: CredentialStore,
{
    let store = case.store();
    assert_eq!(store.count_passwords_with_pepper_version(3).await, Ok(0));
    let ada = user(1, Some("ada@example.com"));
    let bob = user(2, Some("bob@example.com"));
    let eve = user(3, Some("eve@example.com"));
    let no_pepper = StoredPassword {
        pepper_version: None,
        ..password(5)
    };
    let version_4 = StoredPassword {
        pepper_version: Some(4),
        ..password(5)
    };
    store
        .create_user_with_password(&ada, &password(5), at(5))
        .await
        .unwrap();
    store
        .create_user_with_password(&bob, &no_pepper, at(5))
        .await
        .unwrap();
    store
        .create_user_with_password(&eve, &version_4, at(5))
        .await
        .unwrap();
    case.mark_user_deleted(eve.id, at(6)).await;
    assert_eq!(store.count_passwords_with_pepper_version(3).await, Ok(1));
    assert_eq!(store.count_passwords_with_pepper_version(4).await, Ok(1));
    assert_eq!(store.count_passwords_with_pepper_version(5).await, Ok(0));
}

/// STO-14: a purge deletes the principal, and the cascade deletes the password.
pub async fn sto_14_deleting_the_principal_deletes_the_password<S: ConformanceStore>(case: S)
where
    S::Store: CredentialStore,
{
    let store = case.store();
    let ada = user(1, Some("ada@example.com"));
    store
        .create_user_with_password(&ada, &password(5), at(5))
        .await
        .unwrap();
    case.delete_principal(PrincipalId::from(ada.id)).await;
    // A new user with the same identifier has no password.
    store.create_user(&ada, at(7)).await.unwrap();
    assert_eq!(store.find_password(ada.id).await, Ok(None));
}

/// CRD-6: a user with no password gets a first password. A second password and an
/// unknown user are refused, and the first password stays.
pub async fn crd_6_create_password_writes_only_a_first_password<S: ConformanceStore>(case: S)
where
    S::Store: CredentialStore,
{
    let store = case.store();
    let ada = user(1, Some("ada@example.com"));
    store.create_user(&ada, at(0)).await.unwrap();
    assert_eq!(store.find_password(ada.id).await, Ok(None));
    store.create_password(ada.id, &password(5)).await.unwrap();
    assert_eq!(store.find_password(ada.id).await, Ok(Some(password(5))));
    assert_eq!(
        store.create_password(ada.id, &password(9)).await,
        Err(StoreError::Constraint)
    );
    assert_eq!(store.find_password(ada.id).await, Ok(Some(password(5))));
    let unknown = user(2, None);
    assert_eq!(
        store.create_password(unknown.id, &password(5)).await,
        Err(StoreError::Constraint)
    );
}

/// SES-11, ARC-5: the mark of a forced reset keeps its first time, and a user with no
/// password gets no row.
pub async fn ses_11_require_password_reset_keeps_the_first_mark<S: ConformanceStore>(case: S)
where
    S::Store: CredentialStore,
{
    let store = case.store();
    let ada = user(1, Some("ada@example.com"));
    let row = StoredPassword {
        reset_required_at: None,
        ..password(5)
    };
    store
        .create_user_with_password(&ada, &row, at(5))
        .await
        .unwrap();
    store.require_password_reset(ada.id, at(7)).await.unwrap();
    store.require_password_reset(ada.id, at(9)).await.unwrap();
    let found = store.find_password(ada.id).await.unwrap().unwrap();
    assert_eq!(found.reset_required_at, Some(at(7)));
    assert_eq!(found.hash, row.hash);
    let bob = user(2, None);
    store.create_user(&bob, at(0)).await.unwrap();
    store.require_password_reset(bob.id, at(7)).await.unwrap();
    assert_eq!(store.find_password(bob.id).await, Ok(None));
}

/// CRY-9: a new hash replaces the old hash and keeps the reset mark. A stale old hash
/// writes nothing.
pub async fn cry_9_rehash_password_replaces_only_the_expected_hash<S: ConformanceStore>(case: S)
where
    S::Store: CredentialStore,
{
    let store = case.store();
    let ada = user(1, Some("ada@example.com"));
    store
        .create_user_with_password(&ada, &password(5), at(5))
        .await
        .unwrap();
    let new = StoredPassword {
        hash: PasswordHash::from_phc("$argon2id$v=19$m=16,t=1,p=1$c2FsdHNhbHQ$bmV3aGFzaG5ld2hhc2g"),
        pepper_version: None,
        reset_required_at: None,
        updated_at: at(9),
    };
    let stale =
        PasswordHash::from_phc("$argon2id$v=19$m=8,t=1,p=1$c2FsdHNhbHQ$c3RhbGVzdGFsZXN0YWxl");
    assert_eq!(store.rehash_password(ada.id, &stale, &new).await, Ok(false));
    assert_eq!(store.find_password(ada.id).await, Ok(Some(password(5))));
    assert_eq!(
        store.rehash_password(ada.id, &password(5).hash, &new).await,
        Ok(true)
    );
    let expected = StoredPassword {
        reset_required_at: password(5).reset_required_at,
        ..new
    };
    assert_eq!(store.find_password(ada.id).await, Ok(Some(expected)));
}

/// STO-12, STO-19: a challenge of a user is found by its digest and its purpose. A
/// different purpose, a challenge with no user and a deleted user give `None`.
pub async fn crd_5_find_user_challenge_gives_the_challenge_of_a_live_user<S: ConformanceStore>(
    case: S,
) where
    S::Store: CredentialStore,
{
    let store = case.store();
    let ada = user(1, Some("ada@example.com"));
    store.create_user(&ada, at(0)).await.unwrap();
    let reset = Challenge {
        purpose: ChallengePurpose::PasswordReset,
        consumed_at: Some(at(3)),
        ..challenge(1, Some(ada.id))
    };
    store.create_challenge(&reset).await.unwrap();
    store.create_challenge(&sign_up_challenge(2)).await.unwrap();
    let found = store
        .find_user_challenge(&digest(1), ChallengePurpose::PasswordReset)
        .await
        .unwrap()
        .unwrap();
    assert_same_challenge(&found, &reset);
    assert!(
        store
            .find_user_challenge(&digest(1), ChallengePurpose::EmailVerification)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        store
            .find_user_challenge(&digest(2), ChallengePurpose::EmailVerification)
            .await
            .unwrap()
            .is_none()
    );
    case.mark_user_deleted(ada.id, at(4)).await;
    assert!(
        store
            .find_user_challenge(&digest(1), ChallengePurpose::PasswordReset)
            .await
            .unwrap()
            .is_none()
    );
}

/// CRD-4: the mark keeps an earlier time.
pub async fn crd_4_mark_email_verified_keeps_an_earlier_time<S: ConformanceStore>(case: S)
where
    S::Store: CredentialStore,
{
    let store = case.store();
    let ada = User {
        email_verified_at: None,
        ..user(1, Some("ada@example.com"))
    };
    store.create_user(&ada, at(0)).await.unwrap();
    store.mark_email_verified(ada.id, at(5)).await.unwrap();
    store.mark_email_verified(ada.id, at(9)).await.unwrap();
    let found = store.find_user(ada.id).await.unwrap().unwrap();
    assert_eq!(found.email_verified_at, Some(at(5)));
}

/// CRD-5, CRD-6: a new password replaces each column of the row, also the reset mark. A
/// user with no password row gets `false` and no row.
pub async fn crd_5_replace_password_replaces_the_row_of_the_user<S: ConformanceStore>(case: S)
where
    S::Store: CredentialStore,
{
    let store = case.store();
    let ada = user(1, Some("ada@example.com"));
    store
        .create_user_with_password(&ada, &password(5), at(5))
        .await
        .unwrap();
    let new = StoredPassword {
        hash: PasswordHash::from_phc("$argon2id$v=19$m=8,t=1,p=1$c2FsdHNhbHQ$bmV3aGFzaG5ld2hhc2g"),
        pepper_version: None,
        reset_required_at: None,
        updated_at: at(9),
    };
    assert_eq!(store.replace_password(ada.id, &new).await, Ok(true));
    assert_eq!(store.find_password(ada.id).await, Ok(Some(new.clone())));
    let bob = user(2, None);
    store.create_user(&bob, at(0)).await.unwrap();
    assert_eq!(store.replace_password(bob.id, &new).await, Ok(false));
    assert_eq!(store.find_password(bob.id).await, Ok(None));
}

/// CRD-6, SES-11: a new password replaces the row only if the stored hash is the old hash
/// and the row has no reset mark. A stale hash and a reset mark write nothing.
pub async fn crd_6_replace_unchanged_password_needs_the_hash_that_the_flow_read<
    S: ConformanceStore,
>(
    case: S,
) where
    S::Store: CredentialStore,
{
    let store = case.store();
    let ada = user(1, Some("ada@example.com"));
    let unmarked = StoredPassword {
        reset_required_at: None,
        ..password(5)
    };
    store
        .create_user_with_password(&ada, &unmarked, at(5))
        .await
        .unwrap();
    let new = StoredPassword {
        hash: PasswordHash::from_phc("$argon2id$v=19$m=8,t=1,p=1$c2FsdHNhbHQ$bmV3aGFzaG5ld2hhc2g"),
        pepper_version: None,
        reset_required_at: None,
        updated_at: at(9),
    };
    let stale =
        PasswordHash::from_phc("$argon2id$v=19$m=8,t=1,p=1$c2FsdHNhbHQ$c3RhbGVzdGFsZXN0YWxl");
    assert_eq!(
        store.replace_unchanged_password(ada.id, &stale, &new).await,
        Ok(false)
    );
    assert_eq!(
        store.find_password(ada.id).await,
        Ok(Some(unmarked.clone()))
    );
    store.require_password_reset(ada.id, at(7)).await.unwrap();
    assert_eq!(
        store
            .replace_unchanged_password(ada.id, &unmarked.hash, &new)
            .await,
        Ok(false)
    );
    let marked = StoredPassword {
        reset_required_at: Some(at(7)),
        ..unmarked.clone()
    };
    assert_eq!(store.find_password(ada.id).await, Ok(Some(marked)));
    let bob = user(2, Some("bob@example.com"));
    store
        .create_user_with_password(&bob, &unmarked, at(5))
        .await
        .unwrap();
    assert_eq!(
        store
            .replace_unchanged_password(bob.id, &unmarked.hash, &new)
            .await,
        Ok(true)
    );
    assert_eq!(store.find_password(bob.id).await, Ok(Some(new)));
}

/// The new password of the reset cases.
fn reset_password() -> StoredPassword {
    StoredPassword {
        hash: PasswordHash::from_phc("$argon2id$v=19$m=8,t=1,p=1$c2FsdHNhbHQ$bmV3aGFzaG5ld2hhc2g"),
        pepper_version: None,
        reset_required_at: None,
        updated_at: at(9),
    }
}

/// Writes for `user` the reset challenge `n`, the pending sign-in `n + 1`, the session `n`
/// and the device `n`. Gives the two challenges.
async fn given_reset<S: ConformanceStore>(case: &S, n: u8, user: UserId) -> (Challenge, Challenge)
where
    S::Store: CredentialStore,
{
    let store = case.store();
    let reset = Challenge {
        purpose: ChallengePurpose::PasswordReset,
        ..challenge(n, Some(user))
    };
    store.create_challenge(&reset).await.unwrap();
    let sign_in = given_pending(store, n + 1, user).await;
    let methods = vec![fixtures::password(0)];
    store
        .create_session(&rows(session(n, user), n, methods))
        .await
        .unwrap();
    store.create_device(&device(n, user)).await.unwrap();
    (reset, sign_in)
}

/// Gives the count of live sessions and of known devices of `user` at `at(10)`.
async fn sessions_and_devices<S: ConformanceStore>(case: &S, user: UserId) -> (usize, usize) {
    let store = case.store();
    let sessions = store.list_sessions(user, at(10)).await.unwrap().len();
    let devices = store.list_devices(user, at(10)).await.unwrap().len();
    (sessions, devices)
}

/// The result of a reset that deleted the sessions `revoked` of a user with a verified address.
fn completed_reset(revoked: Vec<SessionId>) -> CompletedReset {
    CompletedReset {
        revoked,
        email_verified: false,
    }
}

/// CRD-5, SES-6, SES-11, STO-3: one batch claims the link, replaces the password, marks
/// each sign-in challenge of the user, and deletes each session and device of the user.
/// The rows of a different user stay. A second batch with the same link writes nothing.
pub async fn crd_5_complete_password_reset_claims_the_link_and_revokes_the_user<
    S: ConformanceStore,
>(
    case: S,
) where
    S::Store: CredentialStore,
{
    let store = case.store();
    let ada = user(1, Some("ada@example.com"));
    store
        .create_user_with_password(&ada, &password(5), at(5))
        .await
        .unwrap();
    let bob = user(2, Some("bob@example.com"));
    store.create_user(&bob, at(0)).await.unwrap();
    let (reset, sign_in) = given_reset(&case, 1, ada.id).await;
    let (_, other_sign_in) = given_reset(&case, 3, bob.id).await;
    let new = reset_password();
    assert_eq!(
        store
            .complete_password_reset(reset.id, ada.id, &new, at(10))
            .await,
        Ok(Some(completed_reset(vec![session_id(1)])))
    );
    assert_eq!(store.find_password(ada.id).await, Ok(Some(new.clone())));
    let stored = read_challenge(store, sign_in.id).await;
    assert_eq!(
        (stored.denied_after_sign_in, stored.consumed_at),
        (Some(false), Some(at(10)))
    );
    let stored = read_challenge(store, other_sign_in.id).await;
    assert_eq!(
        (stored.denied_after_sign_in, stored.consumed_at),
        (None, None)
    );
    assert_eq!(sessions_and_devices(&case, ada.id).await, (0, 0));
    assert_eq!(sessions_and_devices(&case, bob.id).await, (1, 1));
    assert_eq!(
        store
            .complete_password_reset(reset.id, ada.id, &password(11), at(11))
            .await,
        Ok(None)
    );
    assert_eq!(store.find_password(ada.id).await, Ok(Some(new)));
}

/// CRD-5: a reset for a user with no password writes a first password.
pub async fn crd_5_complete_password_reset_writes_a_first_password<S: ConformanceStore>(case: S)
where
    S::Store: CredentialStore,
{
    let store = case.store();
    let ada = user(1, Some("ada@example.com"));
    store.create_user(&ada, at(0)).await.unwrap();
    let (reset, _) = given_reset(&case, 1, ada.id).await;
    let new = reset_password();
    assert_eq!(
        store
            .complete_password_reset(reset.id, ada.id, &new, at(10))
            .await,
        Ok(Some(completed_reset(vec![session_id(1)])))
    );
    assert_eq!(store.find_password(ada.id).await, Ok(Some(new)));
}

/// SES-11: each batch that writes the deny mark also marks a challenge that a sign-in claimed
/// before its expiry. The batches are a password reset, a password change, the two changes
/// of the address and a deletion.
pub async fn ses_11_each_batch_with_a_deny_marks_a_claimed_challenge_after_its_expiry<
    S: ConformanceStore,
>(
    case: S,
) where
    S::Store: CredentialStore,
{
    let store = case.store();
    let old = StoredPassword {
        reset_required_at: None,
        ..password(5)
    };
    let mut claimed = Vec::new();
    for n in 1..=5 {
        let row = user(n, None);
        store
            .create_user_with_password(&row, &old, at(5))
            .await
            .unwrap();
        let sign_in = Challenge {
            expires_at: at(8),
            ..challenge(n, Some(row.id))
        };
        store
            .create_pending_sign_in(&sign_in, &fixtures::pending(None, 100 + n))
            .await
            .unwrap();
        assert_eq!(store.claim_challenge(sign_in.id, at(7)).await, Ok(true));
        claimed.push((row.id, sign_in.id));
    }
    let [reset, change, answer, set, deletion] = claimed.try_into().unwrap();
    let new = reset_password();

    let link = user_challenge(21, reset.0, ChallengePurpose::PasswordReset, 0);
    store.create_challenge(&link).await.unwrap();
    let revoked = store
        .complete_password_reset(link.id, reset.0, &new, at(9))
        .await;
    assert_eq!(revoked, Ok(Some(completed_reset(Vec::new()))));
    // The batch uses the time of the new password.
    assert_eq!(new.updated_at, at(9));
    let revoked = store
        .complete_password_change(change.0, &old.hash, &new, None)
        .await;
    assert_eq!(revoked, Ok(Some(Vec::new())));
    fixtures::given_session(store, 1, answer.0).await;
    let (pending, links) = email_change(answer.0, "new3@example.com", false);
    store
        .create_email_change(&pending, &links[0], None)
        .await
        .unwrap();
    let step = store
        .answer_email_change(answer.0, pending.verify, at(9))
        .await;
    assert!(matches!(step, Ok(EmailChangeStep::Applied { .. })));
    let replaced = store
        .set_user_email(set.0, &Email::new("new4@example.com"), at(9))
        .await;
    assert!(matches!(replaced, Ok(Some(_))));
    assert_eq!(store.delete_user(deletion.0, at(9)).await, Ok(true));
    assert_eq!(store.restore_user(deletion.0).await, Ok(true));

    let mut marks = Vec::new();
    for (batch, (_, id)) in [
        ("reset", reset),
        ("change", change),
        ("answer", answer),
        ("set", set),
        ("deletion", deletion),
    ] {
        let stored = read_challenge(store, id).await;
        marks.push((batch, stored.denied_after_sign_in, stored.consumed_at));
    }
    let expected = ["reset", "change", "answer", "set", "deletion"]
        .map(|batch| (batch, Some(true), Some(at(7))));
    assert_eq!(marks, expected);
}

/// CRD-5, STO-3: a batch in which a step fails writes no row. The link stays valid, and a
/// later batch with the same link completes the reset.
pub async fn crd_5_a_complete_password_reset_that_fails_writes_no_row<S: ConformanceStore>(case: S)
where
    S::Store: CredentialStore,
{
    let store = case.store();
    let ada = user(1, Some("ada@example.com"));
    store
        .create_user_with_password(&ada, &password(5), at(5))
        .await
        .unwrap();
    let (reset, sign_in) = given_reset(&case, 1, ada.id).await;
    let new = reset_password();
    // The password row of an unknown user fails the foreign key after the claim.
    let unknown = fixtures::user_id(9);
    assert_eq!(
        store
            .complete_password_reset(reset.id, unknown, &new, at(10))
            .await,
        Err(StoreError::Constraint)
    );
    assert_eq!(store.find_password(ada.id).await, Ok(Some(password(5))));
    let stored = read_challenge(store, sign_in.id).await;
    assert_eq!(
        (stored.denied_after_sign_in, stored.consumed_at),
        (None, None)
    );
    assert_eq!(sessions_and_devices(&case, ada.id).await, (1, 1));
    assert_eq!(
        store
            .complete_password_reset(reset.id, ada.id, &new, at(10))
            .await,
        Ok(Some(completed_reset(vec![session_id(1)])))
    );
}

/// Gives the challenge `reset` of the password reset again, also if it expired.
async fn read_reset<S: ConformanceStore>(case: &S, reset: &Challenge) -> Challenge
where
    S::Store: CredentialStore,
{
    let digest = reset.secret_digest.unwrap();
    case.store()
        .find_user_challenge(&digest, ChallengePurpose::PasswordReset)
        .await
        .unwrap()
        .unwrap()
}

/// CRD-6, CRD-5, SES-6, SES-11, STO-3: one batch writes the new password, marks each
/// sign-in challenge of the user, ends each open reset link of the user, and deletes each
/// session of the user but the kept one. The known devices and the rows of a different user
/// stay. A batch with a stale hash writes no row.
pub async fn crd_6_complete_password_change_writes_the_password_and_revokes_the_other_sessions<
    S: ConformanceStore,
>(
    case: S,
) where
    S::Store: CredentialStore,
{
    let store = case.store();
    let unmarked = StoredPassword {
        reset_required_at: None,
        ..password(5)
    };
    let ada = user(1, Some("ada@example.com"));
    store
        .create_user_with_password(&ada, &unmarked, at(5))
        .await
        .unwrap();
    let bob = user(2, Some("bob@example.com"));
    store
        .create_user_with_password(&bob, &unmarked, at(5))
        .await
        .unwrap();
    let (reset, sign_in) = given_reset(&case, 1, ada.id).await;
    let (other_reset, other_sign_in) = given_reset(&case, 3, bob.id).await;
    let kept = fixtures::given_session(store, 5, ada.id).await;
    let stale =
        PasswordHash::from_phc("$argon2id$v=19$m=8,t=1,p=1$c2FsdHNhbHQ$c3RhbGVzdGFsZXN0YWxl");
    let new = StoredPassword {
        updated_at: at(10),
        ..reset_password()
    };
    assert_eq!(
        store
            .complete_password_change(ada.id, &stale, &new, Some(kept.id))
            .await,
        Ok(None)
    );
    assert_eq!(
        store.find_password(ada.id).await,
        Ok(Some(unmarked.clone()))
    );
    assert_eq!(read_challenge(store, sign_in.id).await.consumed_at, None);
    assert_eq!(sessions_and_devices(&case, ada.id).await, (2, 1));
    assert_eq!(
        store
            .complete_password_change(ada.id, &unmarked.hash, &new, Some(kept.id))
            .await,
        Ok(Some(vec![session_id(1)]))
    );
    assert_eq!(store.find_password(ada.id).await, Ok(Some(new)));
    let stored = read_challenge(store, sign_in.id).await;
    assert_eq!(
        (stored.denied_after_sign_in, stored.consumed_at),
        (Some(false), Some(at(10)))
    );
    assert_eq!(read_reset(&case, &reset).await.expires_at, at(10));
    assert_eq!(sessions_and_devices(&case, ada.id).await, (1, 1));
    assert_eq!(
        read_challenge(store, other_sign_in.id).await.consumed_at,
        None
    );
    assert_eq!(read_reset(&case, &other_reset).await.expires_at, at(600));
    assert_eq!(sessions_and_devices(&case, bob.id).await, (1, 1));
    assert_eq!(store.find_password(bob.id).await, Ok(Some(unmarked)));
}

/// CRD-6, SES-6, STO-3: one batch writes a first password and deletes each session of the
/// user but the kept one. The known devices stay. A user with a password gets
/// `Constraint`, and then the batch writes no row.
pub async fn crd_6_complete_first_password_writes_the_password_and_revokes_the_other_sessions<
    S: ConformanceStore,
>(
    case: S,
) where
    S::Store: CredentialStore,
{
    let store = case.store();
    let ada = user(1, Some("ada@example.com"));
    store.create_user(&ada, at(0)).await.unwrap();
    given_reset(&case, 1, ada.id).await;
    let kept = fixtures::given_session(store, 5, ada.id).await;
    let bob = user(2, Some("bob@example.com"));
    store
        .create_user_with_password(&bob, &password(5), at(5))
        .await
        .unwrap();
    given_reset(&case, 3, bob.id).await;
    let first = reset_password();
    assert_eq!(
        store
            .complete_first_password(ada.id, &first, Some(kept.id))
            .await,
        Ok(vec![session_id(1)])
    );
    assert_eq!(store.find_password(ada.id).await, Ok(Some(first.clone())));
    assert_eq!(sessions_and_devices(&case, ada.id).await, (1, 1));
    assert_eq!(
        store.complete_first_password(bob.id, &first, None).await,
        Err(StoreError::Constraint)
    );
    assert_eq!(store.find_password(bob.id).await, Ok(Some(password(5))));
    assert_eq!(sessions_and_devices(&case, bob.id).await, (1, 1));
}

/// A challenge of `user` with the purpose `purpose`, the identifier and the digest `n`, and
/// the time of creation `created`.
fn user_challenge(n: u8, user: UserId, purpose: ChallengePurpose, created: i64) -> Challenge {
    Challenge {
        purpose,
        created_at: at(created),
        ..challenge(n, Some(user))
    }
}

/// Gives the expiry of the challenge `n` with the purpose `purpose`, also if it expired.
async fn expiry_of<S: ConformanceStore>(case: &S, n: u8, purpose: ChallengePurpose) -> i64
where
    S::Store: CredentialStore,
{
    let found = case
        .store()
        .find_user_challenge(&digest(n), purpose)
        .await
        .unwrap()
        .unwrap();
    (found.expires_at.unix_micros() - at(0).unix_micros()) / 1_000_000
}

/// CRD-4, CRD-5, STO-3: one batch ends the earlier challenges of the user with the same
/// purpose and writes the new challenge. The challenges of a different purpose or of a
/// different user stay. A batch that fails writes no row.
pub async fn crd_5_replace_user_challenge_leaves_one_open_challenge_of_the_user_and_purpose<
    S: ConformanceStore,
>(
    case: S,
) where
    S::Store: CredentialStore,
{
    let store = case.store();
    let ada = fixtures::given_user(store, 1).await;
    let bob = fixtures::given_user(store, 2).await;
    let reset = ChallengePurpose::PasswordReset;
    let verify = ChallengePurpose::EmailVerification;
    store
        .create_challenge(&user_challenge(1, ada.id, reset, 0))
        .await
        .unwrap();
    store
        .create_challenge(&user_challenge(2, ada.id, verify, 0))
        .await
        .unwrap();
    store
        .create_challenge(&user_challenge(3, bob.id, reset, 0))
        .await
        .unwrap();
    let newest = user_challenge(4, ada.id, reset, 10);
    store.replace_user_challenge(&newest).await.unwrap();
    assert_eq!(expiry_of(&case, 1, reset).await, 10);
    assert_eq!(expiry_of(&case, 2, verify).await, 600);
    assert_eq!(expiry_of(&case, 3, reset).await, 600);
    assert_eq!(expiry_of(&case, 4, reset).await, 600);
    // The secret digest 4 exists. Thus the batch fails, and the newest challenge stays open.
    let duplicate = Challenge {
        id: fixtures::challenge_id(5),
        ..user_challenge(4, ada.id, reset, 20)
    };
    assert_eq!(
        store.replace_user_challenge(&duplicate).await,
        Err(StoreError::Constraint)
    );
    assert_eq!(expiry_of(&case, 4, reset).await, 600);
    let unknown = user_challenge(6, fixtures::user_id(9), reset, 20);
    assert_eq!(
        store.replace_user_challenge(&unknown).await,
        Err(StoreError::Constraint)
    );
}

/// CRD-5, SES-11: the statement ends each open reset link of the user, and no other
/// challenge.
pub async fn crd_5_end_reset_links_ends_the_reset_links_of_the_user_only<S: ConformanceStore>(
    case: S,
) where
    S::Store: CredentialStore,
{
    let store = case.store();
    let ada = fixtures::given_user(store, 1).await;
    let bob = fixtures::given_user(store, 2).await;
    let reset = ChallengePurpose::PasswordReset;
    let verify = ChallengePurpose::EmailVerification;
    for (n, user, purpose) in [(1, ada.id, reset), (2, ada.id, verify), (3, bob.id, reset)] {
        store
            .create_challenge(&user_challenge(n, user, purpose, 0))
            .await
            .unwrap();
    }
    store.end_reset_links(ada.id, at(10)).await.unwrap();
    assert_eq!(expiry_of(&case, 1, reset).await, 10);
    assert_eq!(expiry_of(&case, 2, verify).await, 600);
    assert_eq!(expiry_of(&case, 3, reset).await, 600);
}

/// CRD-5: a completed reset ends each other open reset link of the user.
pub async fn crd_5_complete_password_reset_ends_each_other_reset_link_of_the_user<
    S: ConformanceStore,
>(
    case: S,
) where
    S::Store: CredentialStore,
{
    let store = case.store();
    let ada = user(1, Some("ada@example.com"));
    store
        .create_user_with_password(&ada, &password(5), at(5))
        .await
        .unwrap();
    let (reset, _) = given_reset(&case, 1, ada.id).await;
    let reset_purpose = ChallengePurpose::PasswordReset;
    store
        .create_challenge(&user_challenge(9, ada.id, reset_purpose, 0))
        .await
        .unwrap();
    store
        .complete_password_reset(reset.id, ada.id, &reset_password(), at(10))
        .await
        .unwrap();
    assert_eq!(expiry_of(&case, 9, reset_purpose).await, 10);
}

/// ADM-4: a completed reset verifies the address, because the link went to this address. The
/// batch keeps the time of an earlier verification. A batch that does not claim the link
/// verifies nothing.
pub async fn adm_4_complete_password_reset_verifies_the_address<S: ConformanceStore>(case: S)
where
    S::Store: CredentialStore,
{
    let store = case.store();
    let mut new = user(1, Some("ada@example.com"));
    new.email_verified_at = None;
    let mut known = user(2, Some("bob@example.com"));
    known.email_verified_at = Some(at(1));
    for (n, row, expected) in [(1, new, at(10)), (2, known, at(1))] {
        let first = row.email_verified_at.is_none();
        store.create_user(&row, at(0)).await.unwrap();
        let link = user_challenge(n, row.id, ChallengePurpose::PasswordReset, 0);
        store.create_challenge(&link).await.unwrap();
        let mut seen = Vec::new();
        for (claim, now) in [(challenge_id(9), 9), (link.id, 10)] {
            let written = store
                .complete_password_reset(claim, row.id, &reset_password(), at(now))
                .await;
            let found = store.find_user(row.id).await.unwrap().unwrap();
            // The batch tells the caller if it verified the address. Thus the event has one source.
            let verified = written.unwrap().map(|reset| reset.email_verified);
            seen.push((verified, found.email_verified_at));
        }
        let expected = vec![(None, row.email_verified_at), (Some(first), Some(expected))];
        assert_eq!(seen, expected);
    }
}

/// ADM-4, CRD-5: the first password of a signed-in user ends each open link to set a password.
pub async fn adm_4_complete_first_password_ends_each_open_reset_link_of_the_user<
    S: ConformanceStore,
>(
    case: S,
) where
    S::Store: CredentialStore,
{
    let store = case.store();
    let reset = ChallengePurpose::PasswordReset;
    for n in [1, 2] {
        let row = user(n, None);
        store.create_user(&row, at(0)).await.unwrap();
        let link = user_challenge(n, row.id, reset, 0);
        store.create_challenge(&link).await.unwrap();
    }
    let new = reset_password();
    let written = store.complete_first_password(fixtures::user_id(1), &new, None);
    assert_eq!(written.await, Ok(Vec::new()));
    assert_eq!(expiry_of(&case, 1, reset).await, 9);
    assert_eq!(expiry_of(&case, 2, reset).await, 600);
}

/// CRD-1, STO-19: the statement finds a deleted user by the lowercase form of the address,
/// and gives `None` for a user that is not deleted and for an unknown address.
pub async fn crd_1_find_deleted_user_by_email_gives_only_a_deleted_user<S: ConformanceStore>(
    case: S,
) where
    S::Store: CredentialStore,
{
    let store = case.store();
    let ada = user(1, Some("Ada@Example.com"));
    store.create_user(&ada, at(0)).await.unwrap();
    let bob = user(2, Some("bob@example.com"));
    store.create_user(&bob, at(0)).await.unwrap();
    case.mark_user_deleted(ada.id, at(1)).await;
    assert_eq!(
        store
            .find_deleted_user_by_email(&Email::new("ada@EXAMPLE.com"))
            .await,
        Ok(Some(ada.id))
    );
    assert_eq!(
        store
            .find_deleted_user_by_email(&Email::new("bob@example.com"))
            .await,
        Ok(None)
    );
    assert_eq!(
        store
            .find_deleted_user_by_email(&Email::new("eve@example.com"))
            .await,
        Ok(None)
    );
}

/// The pending email change of `user` to `new`, with the link challenges 11 and 12 (or
/// only 11 when `approve` is `false`), for the session 1.
fn email_change(user: UserId, new: &str, approve: bool) -> (PendingEmailChange, Vec<Challenge>) {
    let verify = user_challenge(11, user, ChallengePurpose::EmailChangeVerify, 0);
    let mut links = vec![verify.clone()];
    if approve {
        links.push(user_challenge(
            12,
            user,
            ChallengePurpose::EmailChangeApprove,
            0,
        ));
    }
    let pending = PendingEmailChange {
        user_id: user,
        email: Email::new(new),
        verify: verify.id,
        approve: approve.then(|| challenge_id(12)),
        session: Some(session_id(1)),
    };
    (pending, links)
}

/// CRD-6, STO-3, STO-12: one batch writes the challenges and the pending email change. A
/// new change of the user replaces the earlier row. Each link finds the row with one
/// statement. A batch that fails writes no row.
pub async fn crd_6_create_email_change_then_find_gives_the_change_from_each_link<
    S: ConformanceStore,
>(
    case: S,
) where
    S::Store: CredentialStore,
{
    let store = case.store();
    let ada = user(1, Some("ada@example.com"));
    store.create_user(&ada, at(0)).await.unwrap();
    fixtures::given_session(store, 1, ada.id).await;
    let (pending, links) = email_change(ada.id, "Ada.New@example.com", true);
    store
        .create_email_change(&pending, &links[0], links.get(1))
        .await
        .unwrap();
    for (n, link) in [(11, &links[0]), (12, &links[1])] {
        let (found, row) = store.find_email_change(&digest(n)).await.unwrap().unwrap();
        assert_same_challenge(&found, link);
        assert_eq!(row, pending);
    }
    assert!(
        store
            .find_email_change(&digest(99))
            .await
            .unwrap()
            .is_none()
    );
    let verify = user_challenge(13, ada.id, ChallengePurpose::EmailChangeVerify, 5);
    let newer = PendingEmailChange {
        verify: verify.id,
        approve: None,
        session: None,
        ..pending.clone()
    };
    store
        .create_email_change(&newer, &verify, None)
        .await
        .unwrap();
    assert!(
        store
            .find_email_change(&digest(11))
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        store
            .find_email_change(&digest(12))
            .await
            .unwrap()
            .is_none()
    );
    let (_, row) = store.find_email_change(&digest(13)).await.unwrap().unwrap();
    assert_eq!(row, newer);
    let failed = PendingEmailChange {
        verify: challenge_id(14),
        session: Some(session_id(9)),
        ..newer.clone()
    };
    let link = user_challenge(14, ada.id, ChallengePurpose::EmailChangeVerify, 6);
    assert_eq!(
        store.create_email_change(&failed, &link, None).await,
        Err(StoreError::Constraint)
    );
    assert!(
        store
            .find_email_change(&digest(14))
            .await
            .unwrap()
            .is_none()
    );
    let (_, row) = store.find_email_change(&digest(13)).await.unwrap().unwrap();
    assert_eq!(row, newer);
}

/// CRD-6, SES-6, STO-3: the change applies only after the two links. Then the batch writes
/// the new address as verified, deletes the pending change and deletes each other session.
/// The known devices stay.
pub async fn crd_6_answer_email_change_applies_the_change_after_both_links<S: ConformanceStore>(
    case: S,
) where
    S::Store: CredentialStore,
{
    let store = case.store();
    let ada = user(1, Some("ada@example.com"));
    store.create_user(&ada, at(0)).await.unwrap();
    fixtures::given_session(store, 1, ada.id).await;
    fixtures::given_session(store, 2, ada.id).await;
    store.create_device(&device(1, ada.id)).await.unwrap();
    let (pending, links) = email_change(ada.id, "Ada.New@example.com", true);
    store
        .create_email_change(&pending, &links[0], links.get(1))
        .await
        .unwrap();
    assert_eq!(
        store.answer_email_change(ada.id, links[1].id, at(10)).await,
        Ok(EmailChangeStep::Waiting)
    );
    assert_eq!(
        store.answer_email_change(ada.id, links[1].id, at(11)).await,
        Ok(EmailChangeStep::NotClaimed)
    );
    assert_eq!(
        store.find_user(ada.id).await.unwrap().unwrap().email,
        ada.email
    );
    assert_eq!(
        store.answer_email_change(ada.id, links[0].id, at(12)).await,
        Ok(EmailChangeStep::Applied {
            old: ada.email.clone(),
            new: Email::new("Ada.New@example.com"),
            revoked: vec![session_id(2)],
        })
    );
    let changed = store.find_user(ada.id).await.unwrap().unwrap();
    assert_eq!(changed.email, Some(Email::new("Ada.New@example.com")));
    assert_eq!(changed.email_verified_at, Some(at(12)));
    assert_eq!(
        store
            .find_user_by_email(&Email::new("ada.new@EXAMPLE.com"))
            .await
            .unwrap()
            .map(|u| u.id),
        Some(ada.id)
    );
    assert!(
        store
            .find_email_change(&digest(11))
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(sessions_and_devices(&case, ada.id).await, (1, 1));
    assert_eq!(
        store.answer_email_change(ada.id, links[0].id, at(13)).await,
        Ok(EmailChangeStep::Replaced)
    );
}

/// CRD-6, STO-3: when a different user has the new address, the batch writes no row, and
/// the link stays open. A link after its expiry is not claimed.
pub async fn crd_6_answer_email_change_with_a_taken_address_writes_no_row<S: ConformanceStore>(
    case: S,
) where
    S::Store: CredentialStore,
{
    let store = case.store();
    let ada = user(1, Some("ada@example.com"));
    store.create_user(&ada, at(0)).await.unwrap();
    fixtures::given_session(store, 1, ada.id).await;
    store
        .create_user(&user(2, Some("new@example.com")), at(0))
        .await
        .unwrap();
    let (pending, links) = email_change(ada.id, "NEW@example.com", false);
    store
        .create_email_change(&pending, &links[0], None)
        .await
        .unwrap();
    assert_eq!(
        store.answer_email_change(ada.id, links[0].id, at(10)).await,
        Err(StoreError::Constraint)
    );
    let (link, _) = store.find_email_change(&digest(11)).await.unwrap().unwrap();
    assert_eq!(link.consumed_at, None);
    assert_eq!(
        store.find_user(ada.id).await.unwrap().unwrap().email,
        ada.email
    );
    assert_eq!(
        store
            .answer_email_change(ada.id, links[0].id, at(600))
            .await,
        Ok(EmailChangeStep::NotClaimed)
    );
}

/// CRD-5, CRD-6, STO-3: the batch that applies an email change also ends each open
/// password reset link of the user. A reset link of a different user stays open. A step
/// that only waits for the other link ends no reset link.
pub async fn crd_6_answer_email_change_ends_each_open_reset_link_of_the_user<S: ConformanceStore>(
    case: S,
) where
    S::Store: CredentialStore,
{
    let store = case.store();
    let ada = user(1, Some("ada@example.com"));
    store.create_user(&ada, at(0)).await.unwrap();
    let bob = fixtures::given_user(store, 2).await;
    fixtures::given_session(store, 1, ada.id).await;
    let reset = ChallengePurpose::PasswordReset;
    for (n, owner) in [(1, ada.id), (2, bob.id)] {
        store
            .create_challenge(&user_challenge(n, owner, reset, 0))
            .await
            .unwrap();
    }
    let (pending, links) = email_change(ada.id, "ada.new@example.com", true);
    store
        .create_email_change(&pending, &links[0], links.get(1))
        .await
        .unwrap();
    assert_eq!(
        store.answer_email_change(ada.id, links[1].id, at(10)).await,
        Ok(EmailChangeStep::Waiting)
    );
    assert_eq!(expiry_of(&case, 1, reset).await, 600);
    assert!(matches!(
        store.answer_email_change(ada.id, links[0].id, at(12)).await,
        Ok(EmailChangeStep::Applied { .. })
    ));
    assert_eq!(expiry_of(&case, 1, reset).await, 12);
    assert_eq!(expiry_of(&case, 2, reset).await, 600);
}

/// SES-11, CRD-6, STO-3: the batch that applies an email change also writes the deny mark
/// on each pending sign-in and each device confirmation of the user. A sign-in challenge
/// of a different user stays open.
pub async fn crd_6_answer_email_change_marks_each_sign_in_challenge_of_the_user<
    S: ConformanceStore,
>(
    case: S,
) where
    S::Store: CredentialStore,
{
    let store = case.store();
    let ada = user(1, Some("ada@example.com"));
    store.create_user(&ada, at(0)).await.unwrap();
    let bob = fixtures::given_user(store, 2).await;
    fixtures::given_session(store, 1, ada.id).await;
    for (n, owner, purpose) in [
        (1, ada.id, ChallengePurpose::SignInPending),
        (2, ada.id, ChallengePurpose::DeviceConfirmation),
        (3, bob.id, ChallengePurpose::DeviceConfirmation),
    ] {
        store
            .create_challenge(&user_challenge(n, owner, purpose, 0))
            .await
            .unwrap();
    }
    let (pending, links) = email_change(ada.id, "ada.new@example.com", true);
    store
        .create_email_change(&pending, &links[0], links.get(1))
        .await
        .unwrap();
    assert_eq!(
        store.answer_email_change(ada.id, links[1].id, at(10)).await,
        Ok(EmailChangeStep::Waiting)
    );
    assert!(matches!(
        store.answer_email_change(ada.id, links[0].id, at(12)).await,
        Ok(EmailChangeStep::Applied { .. })
    ));
    for n in [1, 2] {
        assert!(
            !store
                .claim_challenge(challenge_id(n), at(13))
                .await
                .unwrap()
        );
        assert_eq!(
            store.deny_challenge(challenge_id(n), at(13)).await,
            Ok(Some(false))
        );
    }
    assert!(
        store
            .claim_challenge(challenge_id(3), at(13))
            .await
            .unwrap()
    );
}

/// PWL-1, SES-11, CRD-6: the batch that applies an email change also ends each open email
/// sign-in of the user. A claimed email sign-in gets the mark of a completed sign-in. Thus
/// a completion that is in progress gives no session. An email sign-in of a different
/// user stays open.
pub async fn pwl_1_answer_email_change_ends_each_email_sign_in_of_the_user<S: ConformanceStore>(
    case: S,
) where
    S::Store: CredentialStore,
{
    let store = case.store();
    let ada = user(1, Some("ada@example.com"));
    store.create_user(&ada, at(0)).await.unwrap();
    let bob = fixtures::given_user(store, 2).await;
    fixtures::given_session(store, 1, ada.id).await;
    let sign_in = ChallengePurpose::EmailSignIn;
    for (n, owner) in [(1, ada.id), (2, ada.id), (3, bob.id)] {
        store
            .create_challenge(&user_challenge(n, owner, sign_in, 0))
            .await
            .unwrap();
    }
    assert!(store.claim_challenge(challenge_id(2), at(5)).await.unwrap());
    let (pending, links) = email_change(ada.id, "ada.new@example.com", false);
    store
        .create_email_change(&pending, &links[0], links.get(1))
        .await
        .unwrap();
    assert!(matches!(
        store.answer_email_change(ada.id, links[0].id, at(10)).await,
        Ok(EmailChangeStep::Applied { .. })
    ));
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

/// PWL-1: a password change ends each open email sign-in of the user, in the same batch. A
/// first password does the same. A claimed challenge gets the mark of a deny after the
/// sign-in, and another user keeps its own.
pub async fn pwl_1_a_password_change_ends_each_email_sign_in_of_the_user<S: ConformanceStore>(
    case: S,
) where
    S::Store: CredentialStore,
{
    let store = case.store();
    let unmarked = StoredPassword {
        reset_required_at: None,
        ..password(5)
    };
    let new = StoredPassword {
        updated_at: at(10),
        ..reset_password()
    };
    // The user 1 changes a password. The user 2 writes a first password. The user 3 does
    // neither.
    let ada = user(1, Some("ada@example.com"));
    store
        .create_user_with_password(&ada, &unmarked, at(0))
        .await
        .unwrap();
    let bob = fixtures::given_user(store, 2).await;
    let eve = fixtures::given_user(store, 3).await;
    let sign_in = ChallengePurpose::EmailSignIn;
    for (n, owner) in [
        (1, ada.id),
        (2, ada.id),
        (3, bob.id),
        (4, bob.id),
        (5, eve.id),
    ] {
        store
            .create_challenge(&user_challenge(n, owner, sign_in, 0))
            .await
            .unwrap();
    }
    for claimed in [2, 4] {
        let id = challenge_id(claimed);
        assert_eq!(store.claim_challenge(id, at(5)).await, Ok(true));
    }
    let changed = store
        .complete_password_change(ada.id, &unmarked.hash, &new, None)
        .await;
    assert_eq!(changed, Ok(Some(Vec::new())));
    let first = store.complete_first_password(bob.id, &new, None).await;
    assert_eq!(first, Ok(Vec::new()));
    for (n, completed) in [(1, false), (2, true), (3, false), (4, true)] {
        let id = challenge_id(n);
        assert_eq!(store.claim_challenge(id, at(11)).await, Ok(false), "{n}");
        // `deny_challenge` keeps the first mark. Thus it shows the mark of the batch.
        let mark = store.deny_challenge(id, at(11)).await;
        assert_eq!(mark, Ok(Some(completed)), "{n}");
    }
    let other = challenge_id(5);
    assert_eq!(store.claim_challenge(other, at(11)).await, Ok(true));
}

/// SES-11, CRD-4: `mark_email_verified` gives `true` only when it writes the row. An
/// address that is already verified, an unknown user and a deleted user give `false`.
pub async fn ses_11_mark_email_verified_gives_false_when_it_changes_no_row<S: ConformanceStore>(
    case: S,
) where
    S::Store: CredentialStore,
{
    let store = case.store();
    let ada = User {
        email_verified_at: None,
        ..user(1, Some("ada@example.com"))
    };
    store.create_user(&ada, at(0)).await.unwrap();
    let bob = User {
        email_verified_at: None,
        ..user(2, Some("bob@example.com"))
    };
    store.create_user(&bob, at(0)).await.unwrap();
    assert_eq!(store.mark_email_verified(ada.id, at(5)).await, Ok(true));
    assert_eq!(store.mark_email_verified(ada.id, at(9)).await, Ok(false));
    assert_eq!(
        store.mark_email_verified(fixtures::user_id(9), at(9)).await,
        Ok(false)
    );
    case.mark_user_deleted(bob.id, at(9)).await;
    assert_eq!(store.mark_email_verified(bob.id, at(10)).await, Ok(false));
}

/// CRD-4, CRD-6, STO-3: the batch that applies an email change also ends each open
/// verification link of the user. A verification link of a different user stays open.
pub async fn crd_6_answer_email_change_ends_each_open_verification_link_of_the_user<
    S: ConformanceStore,
>(
    case: S,
) where
    S::Store: CredentialStore,
{
    let store = case.store();
    let ada = user(1, Some("ada@example.com"));
    store.create_user(&ada, at(0)).await.unwrap();
    let bob = fixtures::given_user(store, 2).await;
    fixtures::given_session(store, 1, ada.id).await;
    let verification = ChallengePurpose::EmailVerification;
    for (n, owner) in [(1, ada.id), (2, bob.id)] {
        store
            .create_challenge(&user_challenge(n, owner, verification, 0))
            .await
            .unwrap();
    }
    let (pending, links) = email_change(ada.id, "ada.new@example.com", false);
    store
        .create_email_change(&pending, &links[0], links.get(1))
        .await
        .unwrap();
    assert!(matches!(
        store.answer_email_change(ada.id, links[0].id, at(12)).await,
        Ok(EmailChangeStep::Applied { .. })
    ));
    assert_eq!(expiry_of(&case, 1, verification).await, 12);
    assert_eq!(expiry_of(&case, 2, verification).await, 600);
}

/// CRD-4: the newest pending sign-up is the row of the last replacement, also when it expired.
/// A row of `create_pending_sign_up` is never the newest row.
pub async fn crd_4_find_newest_pending_sign_up_gives_the_row_of_the_last_replacement<
    S: ConformanceStore,
>(
    case: S,
) where
    S::Store: CredentialStore,
{
    let store = case.store();
    let ada = Email::new("ADA@example.com");
    store
        .create_pending_sign_up(&sign_up_challenge(1), &sign_up("ada@example.com", 7))
        .await
        .unwrap();
    assert_eq!(
        store
            .find_newest_pending_sign_up(&ada)
            .await
            .unwrap()
            .map(|_| ()),
        None
    );
    for n in [2, 3] {
        store
            .replace_pending_sign_up(&sign_up_challenge(n), &sign_up("Ada@Example.com", n))
            .await
            .unwrap();
    }
    store
        .replace_pending_sign_up(&sign_up_challenge(4), &sign_up("bob@example.com", 4))
        .await
        .unwrap();
    store.expire_pending_sign_ups(&ada, at(60)).await.unwrap();
    let found = store.find_newest_pending_sign_up(&ada).await.unwrap();
    let (challenge, pending) = found.unwrap();
    let expected = Challenge {
        expires_at: at(60),
        ..sign_up_challenge(3)
    };
    assert_same_challenge(&challenge, &expected);
    assert_same_sign_up(&pending, &sign_up("Ada@Example.com", 3));
}

/// CRD-6: a cancel deletes the pending change and ends its two links. The change of a different
/// user stays. A cancel with no pending change is not an error.
pub async fn crd_6_cancel_email_change_ends_the_two_links_of_the_user_only<S: ConformanceStore>(
    case: S,
) where
    S::Store: CredentialStore,
{
    let store = case.store();
    let ada = fixtures::given_user(store, 1).await;
    let bob = fixtures::given_user(store, 2).await;
    fixtures::given_session(store, 1, ada.id).await;
    let (pending, links) = email_change(ada.id, "ada.new@example.com", true);
    store
        .create_email_change(&pending, &links[0], links.get(1))
        .await
        .unwrap();
    assert_eq!(store.cancel_email_change(bob.id, at(5)).await, Ok(()));
    let found = store.find_email_change(&digest(11)).await.unwrap();
    assert!(found.is_some());
    assert_eq!(store.cancel_email_change(ada.id, at(5)).await, Ok(()));
    for (n, link) in [(11, &links[0]), (12, &links[1])] {
        let found = store.find_email_change(&digest(n)).await.unwrap();
        assert!(found.is_none());
        assert_eq!(
            store.answer_email_change(ada.id, link.id, at(6)).await,
            Ok(EmailChangeStep::Replaced)
        );
        // The challenge is at its end also for a caller that does not read the change.
        assert_eq!(store.claim_challenge(link.id, at(6)).await, Ok(false));
    }
    assert_eq!(store.cancel_email_change(ada.id, at(7)).await, Ok(()));
    let user = store.find_user(ada.id).await.unwrap().unwrap();
    assert_eq!(user.email, ada.email);
}

/// CRD-4: the renewal replaces a pending sign-up only while it is the newest sign-up of the
/// address and no caller consumed it. A renewal that fails writes no row.
pub async fn crd_4_renew_pending_sign_up_replaces_only_the_newest_open_sign_up<
    S: ConformanceStore,
>(
    case: S,
) where
    S::Store: CredentialStore,
{
    let store = case.store();
    let at_time = |n: u8, seconds: i64| Challenge {
        created_at: at(seconds),
        ..sign_up_challenge(n)
    };
    let renew = async |earlier: u8, n: u8, seconds: i64| {
        let (row, flow) = (at_time(n, seconds), sign_up("ada@EXAMPLE.com", n));
        store
            .renew_pending_sign_up(challenge_id(earlier), &row, &flow)
            .await
    };
    // The address has no pending sign-up.
    assert_eq!(renew(1, 2, 10).await, Ok(false));
    store
        .replace_pending_sign_up(&at_time(1, 0), &sign_up("Ada@Example.com", 1))
        .await
        .unwrap();
    store
        .replace_pending_sign_up(&at_time(9, 0), &sign_up("bob@example.com", 9))
        .await
        .unwrap();
    // The newest sign-up of a different address is not a sign-up of this address.
    assert_eq!(renew(9, 2, 10).await, Ok(false));
    assert_eq!(renew(1, 2, 10).await, Ok(true));
    let find = async |n: u8| store.find_pending_sign_up(&digest(n)).await.unwrap();
    assert_eq!(find(1).await.unwrap().0.expires_at, at(10));
    // The sign-up 1 is not the newest. The failed renewal does not end the link 2.
    assert_eq!(renew(1, 3, 20).await, Ok(false));
    assert!(find(3).await.is_none());
    let ada = Email::new("ada@example.com");
    let newest = store.find_newest_pending_sign_up(&ada).await.unwrap();
    let (row, flow) = newest.unwrap();
    assert_same_challenge(&row, &at_time(2, 10));
    assert_same_sign_up(&flow, &sign_up("ada@EXAMPLE.com", 2));
    // An expired sign-up gets a new link (CRD-4).
    assert_eq!(renew(2, 4, 700).await, Ok(true));
    assert_eq!(find(2).await.unwrap().0.expires_at, at(600));
    let open = Challenge {
        expires_at: at(1300),
        ..at_time(5, 700)
    };
    let flow = sign_up("ada@example.com", 5);
    let renewed = store.renew_pending_sign_up(challenge_id(4), &open, &flow);
    assert_eq!(renewed.await, Ok(true));
    // A caller consumed the link.
    assert_eq!(
        store.claim_challenge(challenge_id(5), at(710)).await,
        Ok(true)
    );
    assert_eq!(renew(5, 6, 720).await, Ok(false));
    assert!(find(6).await.is_none());
    assert_eq!(find(5).await.unwrap().0.expires_at, at(1300));
}

/// CRD-4, CRD-1: a renewal writes no row when an account has the address, also a deleted one.
pub async fn crd_4_renew_pending_sign_up_writes_nothing_when_an_account_has_the_address<
    S: ConformanceStore,
>(
    case: S,
) where
    S::Store: CredentialStore,
{
    let store = case.store();
    let earlier = sign_up_challenge(1);
    let flow = sign_up("ada@example.com", 1);
    store
        .replace_pending_sign_up(&earlier, &flow)
        .await
        .unwrap();
    let ada = user(1, Some("Ada@Example.com"));
    store.create_user(&ada, at(0)).await.unwrap();
    let row = Challenge {
        created_at: at(10),
        ..sign_up_challenge(2)
    };
    for deleted in [false, true] {
        if deleted {
            case.mark_user_deleted(ada.id, at(1)).await;
        }
        let renewed = store.renew_pending_sign_up(earlier.id, &row, &flow).await;
        assert_eq!(renewed, Ok(false), "{deleted}");
        let found = store.find_pending_sign_up(&digest(2)).await.unwrap();
        assert!(found.is_none());
        let found = store.find_pending_sign_up(&digest(1)).await.unwrap();
        assert_eq!(found.unwrap().0.expires_at, earlier.expires_at);
    }
}

/// CRD-4, SES-11: the store writes a verification link only for the present address of the
/// user, and only while the address is not verified.
pub async fn crd_4_renew_verification_link_needs_the_same_address_that_is_not_verified<
    S: ConformanceStore,
>(
    case: S,
) where
    S::Store: CredentialStore,
{
    let store = case.store();
    let [ada, bob, eve] = [
        (1, "Ada@example.com"),
        (2, "bob@example.com"),
        (3, "eve@example.com"),
    ]
    .map(|(n, address)| User {
        email_verified_at: None,
        ..user(n, Some(address))
    });
    for row in [&ada, &bob, &eve] {
        store.create_user(row, at(0)).await.unwrap();
    }
    let renew = async |n: u8, user: UserId, address: &str| {
        let link = Challenge {
            created_at: at(i64::from(n)),
            purpose: ChallengePurpose::EmailVerification,
            ..challenge(n, Some(user))
        };
        store
            .renew_verification_link(&link, &Email::new(address))
            .await
    };
    let find = async |n: u8| {
        store
            .find_user_challenge(&digest(n), ChallengePurpose::EmailVerification)
            .await
            .unwrap()
    };
    assert_eq!(renew(1, ada.id, "Ada@example.com").await, Ok(true));
    assert_eq!(renew(2, ada.id, "Ada@example.com").await, Ok(true));
    assert_eq!(find(1).await.unwrap().expires_at, at(2));
    let link = find(2).await.unwrap();
    assert_eq!((link.created_at, link.user_id), (at(2), Some(ada.id)));
    // The flow read a different address.
    assert_eq!(renew(3, ada.id, "old@example.com").await, Ok(false));
    assert_eq!(store.mark_email_verified(ada.id, at(5)).await, Ok(true));
    assert_eq!(renew(3, ada.id, "Ada@example.com").await, Ok(false));
    // A renewal that fails writes no row, and it does not end the earlier link.
    assert!(find(3).await.is_none());
    assert_eq!(find(2).await.unwrap().expires_at, link.expires_at);
    // A deleted user and an unknown user get no link (STO-19).
    case.mark_user_deleted(eve.id, at(1)).await;
    assert_eq!(renew(4, eve.id, "eve@example.com").await, Ok(false));
    assert_eq!(
        renew(4, fixtures::user_id(9), "x@example.com").await,
        Ok(false)
    );
    assert_eq!(renew(4, bob.id, "bob@example.com").await, Ok(true));
    let no_user = sign_up_challenge(5);
    let address = Email::new("x@example.com");
    let refused = store.renew_verification_link(&no_user, &address);
    assert_eq!(refused.await, Err(StoreError::Constraint));
}
