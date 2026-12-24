//! The cases of the soft delete, the restore and the purge of a user (STO-19, STO-20, CRD-10).

#[allow(unused_imports)]
use pqauth_core::{
    challenge::ChallengeStore as _, device::DeviceStore as _, session::SessionStore as _,
    user::UserStore as _,
};

use pqauth_core::challenge::{Challenge, ChallengePurpose};
use pqauth_core::store::StoreError;
use pqauth_core::user::TableRows;
use pqauth_credentials::store::{CredentialStore, PendingEmailChange};
use pqauth_types::{Email, PrincipalId};

use super::ConformanceStore;
use super::fixtures::{
    at, challenge, device, digest, given_pending, given_session, given_user, password, rows,
    session, user_id,
};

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

/// STO-19: the plan of a purge counts the rows that the purge removes in each table.
/// The store counts only for a deleted user.
#[allow(clippy::too_many_lines)] // It is a table of the rows of each feature.
pub async fn sto_19_count_purge_counts_the_rows_of_each_table_for_a_deleted_user_only<
    S: ConformanceStore,
>(
    case: S,
) where
    S::Store: CredentialStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    let bob = given_user(store, 2).await;
    given_session(store, 1, ada.id).await;
    given_session(store, 2, bob.id).await;
    given_pending(store, 1, ada.id).await;
    given_pending(store, 2, bob.id).await;
    store.create_device(&device(1, ada.id)).await.unwrap();
    // The pending email change of the user, with its link challenge (CRD-6).
    let verify = Challenge {
        purpose: ChallengePurpose::EmailChangeVerify,
        ..challenge(9, Some(ada.id))
    };
    let change = PendingEmailChange {
        user_id: ada.id,
        email: Email::new("ada.new@example.com"),
        verify: verify.id,
        approve: None,
        session: None,
    };
    store
        .create_email_change(&change, &verify, None)
        .await
        .unwrap();
    assert_eq!(store.count_purge(ada.id).await, Ok(None));

    // The fixture keeps the sessions and the devices. Thus each table has a row to count.
    case.mark_user_deleted(ada.id, at(1)).await;

    let expected = [
        ("pqauth_principals", 1),
        ("pqauth_users", 1),
        ("pqauth_sessions", 1),
        ("pqauth_session_methods", 1),
        ("pqauth_challenges", 2),
        ("pqauth_pending_sign_ins", 1),
        ("pqauth_devices", 1),
        ("pqauth_passwords", 0),
        ("pqauth_pending_email_changes", 1),
    ]
    .map(|(table, rows)| TableRows { table, rows })
    .to_vec();
    // The passwordless feature counts its own table. Its case shows that count (STO-2).
    // A store with the two-factor feature also counts its tables, after these entries (STO-2).
    // The user has no second factor. Thus each table of that feature has no row.
    let with_two_factor: Vec<TableRows> = expected
        .iter()
        .copied()
        .chain(
            [
                ("pqauth_totp", 0),
                ("pqauth_recovery_codes", 0),
                ("pqauth_passkey_factors", 0),
            ]
            .map(|(table, rows)| TableRows { table, rows }),
        )
        .collect();
    let plan: Vec<TableRows> = store
        .count_purge(ada.id)
        .await
        .unwrap()
        .unwrap()
        .into_iter()
        .filter(|rows| rows.table != "pqauth_pending_email_sign_ins")
        // The case of the session handoff shows the count of its table (STO-2, PWL-7).
        .filter(|rows| rows.table != "pqauth_handoffs")
        // The case of the step-up link shows the count of its table (STO-2, SES-5).
        .filter(|rows| rows.table != "pqauth_pending_step_ups")
        // The case of the email codes shows the count of its table (STO-2, TFA-6).
        .filter(|rows| rows.table != "pqauth_second_factor_codes")
        // The case of the provider sign-in shows the counts of its tables (STO-2).
        .filter(|rows| {
            ![
                "pqauth_identities",
                "pqauth_identity_scopes",
                "pqauth_oauth_states",
                "pqauth_oauth_state_scopes",
            ]
            .contains(&rows.table)
        })
        // The case of the API keys shows the counts of their tables (STO-2, AKY-3).
        .filter(|rows| !["pqauth_api_keys", "pqauth_api_key_scopes"].contains(&rows.table))
        // The case of the organizations shows the counts of their tables (STO-2, ORG-1).
        .filter(|rows| {
            ![
                "pqauth_memberships",
                "pqauth_membership_roles",
                "pqauth_session_organizations",
                "pqauth_invitations",
                "pqauth_invitation_roles",
            ]
            .contains(&rows.table)
        })
        // The case of the admin feature shows the counts of its tables (STO-2, ADM-1).
        .filter(|rows| !["pqauth_global_roles", "pqauth_bans"].contains(&rows.table))
        // The case of the OAuth provider shows the counts of its tables (STO-2, OAP-7, OAP-12).
        .filter(|rows| {
            ![
                "pqauth_oauth_authorization_codes",
                "pqauth_oauth_authorization_code_scopes",
                "pqauth_oauth_consents",
                "pqauth_oauth_consent_scopes",
                "pqauth_oauth_grants",
                "pqauth_oauth_grant_scopes",
                "pqauth_oauth_refresh_tokens",
                "pqauth_oauth_access_tokens",
                "pqauth_oauth_access_token_scopes",
                "pqauth_oauth_logout_requests",
            ]
            .contains(&rows.table)
        })
        // The case of the passkeys shows the counts of their tables (STO-2, PKY-4).
        .filter(|rows| !["pqauth_passkeys", "pqauth_passkey_transports"].contains(&rows.table))
        .collect();
    assert!(plan == expected || plan == with_two_factor, "{plan:?}");
    assert_eq!(store.count_purge(bob.id).await, Ok(None));
    assert_eq!(store.count_purge(user_id(9)).await, Ok(None));
}

/// STO-19: only a deleted user can be purged. The purge deletes the principal, and the
/// foreign keys delete each row that the user owns (STO-14, STO-20).
pub async fn sto_19_purge_user_deletes_only_a_deleted_user_and_each_row_that_it_owns<
    S: ConformanceStore,
>(
    case: S,
) {
    let store = case.store();
    let ada = given_user(store, 1).await;
    let bob = given_user(store, 2).await;
    given_session(store, 1, ada.id).await;
    let challenge = given_pending(store, 1, ada.id).await;

    assert_eq!(store.purge_user(ada.id).await, Ok(false));
    assert_eq!(store.find_user(ada.id).await, Ok(Some(ada.clone())));

    case.mark_user_deleted(ada.id, at(1)).await;
    assert_eq!(store.purge_user(ada.id).await, Ok(true));

    assert_eq!(case.principal_kind(PrincipalId::from(ada.id)).await, None);
    assert_eq!(case.challenge_attempts(challenge.id).await, None);
    assert_eq!(store.count_purge(ada.id).await, Ok(None));
    assert_eq!(store.purge_user(ada.id).await, Ok(false));
    assert_eq!(store.purge_user(user_id(9)).await, Ok(false));
    // The identifier and the address are free again, and the new user owns nothing.
    store.create_user(&ada, at(2)).await.unwrap();
    assert_eq!(store.list_sessions(ada.id, at(2)).await.unwrap().len(), 0);
    assert_eq!(store.find_user(bob.id).await, Ok(Some(bob)));
}

/// STO-19: the store refuses a session for a deleted user, and it writes no row. Thus a
/// sign-in that read the user before the delete gets no session that a restore brings back.
pub async fn sto_19_a_session_for_a_deleted_user_is_not_written<S: ConformanceStore>(case: S) {
    let store = case.store();
    let ada = given_user(store, 1).await;
    case.mark_user_deleted(ada.id, at(1)).await;

    let written = store
        .create_session(&rows(session(1, ada.id), 1, vec![password(0)]))
        .await;

    assert_eq!(written, Err(StoreError::Deleted));
    assert_eq!(store.restore_user(ada.id).await, Ok(true));
    assert_eq!(store.find_session(&digest(1), at(1)).await, Ok(None));
    assert_eq!(store.list_sessions(ada.id, at(1)).await.unwrap().len(), 0);
}

/// STO-19: the store refuses a known device for a deleted user, and it writes no row.
pub async fn sto_19_a_known_device_for_a_deleted_user_is_not_written<S: ConformanceStore>(case: S) {
    let store = case.store();
    let ada = given_user(store, 1).await;
    case.mark_user_deleted(ada.id, at(1)).await;

    assert_eq!(
        store.create_device(&device(1, ada.id)).await,
        Err(StoreError::Deleted)
    );
    assert_eq!(store.restore_user(ada.id).await, Ok(true));
    assert!(store.list_devices(ada.id, at(1)).await.unwrap().is_empty());
}
