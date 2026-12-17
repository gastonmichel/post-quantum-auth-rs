//! Calls of `OAuthClientStore` at the same time, on a database file with more than one connection
//! (OAC-5, OAC-6, STO-3). The tests on D1 in `crates/tools/worker-tests/src/oauth_client.rs` give
//! the same results. One more test examines an input that is not valid.

use pqauth_core::challenge::{Challenge, ChallengePurpose, ChallengeStore as _};
use pqauth_core::session::SessionStore as _;
use pqauth_core::store::{StoreError, TokenDigest};
use pqauth_core::user::UserStore as _;
use pqauth_crypto::seal::Sealed;
use pqauth_oauth_client::store::{
    Identity, IdentityWithScopes, LinkGuard, OAuthClientStore as _, OAuthFlow, SealedTokens,
};
use pqauth_store_sqlite::SqliteStore;
use pqauth_types::{ChallengeId, Email, IdentityId, UserId};

use crate::races::{CALLS, at, given, race, session, user, user_id};

const ADDRESS: &str = "user@example.com";

fn sealed(n: u8) -> Sealed {
    Sealed::from_bytes(&[1, 1, 0, 0, 0, 7, n, n])
}

/// Sealed tokens. The refresh token has the byte `100 + n`.
fn tokens(n: u8) -> SealedTokens {
    SealedTokens {
        access: sealed(n),
        refresh: Some(sealed(100 + n)),
        access_expires_at: Some(at(900)),
    }
}

fn identity_id(n: u8) -> IdentityId {
    IdentityId::new(at(0), [n; 10]).unwrap()
}

/// The identity `n` of `user`, with the subject `n`.
fn identity(n: u8, user: UserId) -> Identity {
    Identity {
        id: identity_id(n),
        user_id: user,
        provider: "github".to_owned(),
        subject: n.to_string(),
        email: None,
        email_verified: false,
        tokens: Some(tokens(n)),
        created_at: at(i64::from(n)),
        updated_at: at(i64::from(n)),
    }
}

/// The identity 1 after the write `n`, which has its own tokens, time and scope.
fn written(n: u8) -> IdentityWithScopes {
    let row = Identity {
        tokens: Some(tokens(n)),
        updated_at: at(i64::from(n)),
        ..identity(1, user_id(1))
    };
    (row, scope(n))
}

/// One scope that only the call `n` writes.
fn scope(n: u8) -> Vec<String> {
    vec![format!("scope{n}")]
}

/// Links `row` to its user, which has the verified address `address`.
async fn link(
    store: &SqliteStore,
    row: &Identity,
    n: u8,
    address: &str,
) -> Result<bool, StoreError> {
    let email = Email::new(address);
    let guard = LinkGuard::VerifiedEmail(&email);
    store.link_identity(row, &scope(n), guard).await
}

/// Verifies the address of the user 1, and links the identities `numbers`.
async fn linked(store: &SqliteStore, numbers: &[u8]) {
    let email = Email::new(ADDRESS);
    let verified = store.set_user_email(user_id(1), &email, at(0)).await;
    assert!(verified.unwrap().is_some());
    for n in numbers {
        let row = identity(*n, user_id(1));
        assert_eq!(link(store, &row, *n, ADDRESS).await, Ok(true));
    }
}

/// Gives the numbers of the calls with the result `expected`.
fn numbers<T: PartialEq>(found: &[T], expected: &T) -> Vec<u8> {
    (0..CALLS)
        .filter(|number| found[usize::from(*number)] == *expected)
        .collect()
}

/// Gives the number of the one call with the result `won`. Each other call must have the result
/// `lost`.
fn winner<T: PartialEq + core::fmt::Debug>(found: &[T], won: &T, lost: &T) -> u8 {
    assert_eq!(numbers(found, lost).len(), 7, "{found:?}");
    let [winner] = numbers(found, won)[..] else {
        panic!("{found:?}");
    };
    winner
}

#[test]
fn oac_6_one_of_the_claims_of_a_refresh_at_the_same_time_wins() {
    given("refresh-claims", |store| async move {
        linked(&store, &[1]).await;
        let found = race(&store, |store, _| async move {
            let refresh = sealed(101);
            let claim = store.claim_refresh(identity_id(1), &refresh, at(1), at(31));
            claim.await
        })
        .await;
        winner(&found, &Ok(true), &Ok(false));
    });
}

#[test]
fn oac_6_one_of_the_refreshes_at_the_same_time_writes_its_tokens_and_its_scopes() {
    given("refreshes", |store| async move {
        linked(&store, &[1]).await;
        let found = race(&store, |store, number| async move {
            let (n, old) = (10 + number, sealed(101));
            let (new, scopes) = (tokens(n), scope(n));
            let time = at(i64::from(n));
            let finish = store.finish_refresh(identity_id(1), &old, &new, Some(&scopes), time);
            finish.await
        })
        .await;
        let winner = winner(&found, &Ok(true), &Ok(false));
        let listed = store.list_identities(user_id(1)).await;
        assert_eq!(listed, Ok(vec![written(10 + winner)]));
    });
}

#[test]
fn oac_6_a_sign_in_keeps_its_tokens_when_refreshes_occur_at_the_same_time() {
    given("sign-in-refresh", |store| async move {
        linked(&store, &[1]).await;
        let found = race(&store, |store, number| async move {
            let n = 10 + number;
            let (row, scopes) = written(n);
            if number == 0 {
                return store.update_identity(&row, &scopes).await;
            }
            let (old, new) = (sealed(101), tokens(n));
            let time = at(i64::from(n));
            let finish = store.finish_refresh(identity_id(1), &old, &new, Some(&scopes), time);
            finish.await
        })
        .await;
        // The sign-in always writes. Before it, at most one refresh can write.
        assert_eq!(found[0], Ok(true));
        let refreshed = numbers(&found[..], &Ok(true)).len() - 1;
        assert!(refreshed <= 1, "{found:?}");
        assert_eq!(numbers(&found, &Ok(false)).len(), 7 - refreshed);
        let listed = store.list_identities(user_id(1)).await;
        assert_eq!(listed, Ok(vec![written(10)]));
    });
}

#[test]
fn sto_19_no_sign_in_writes_the_identity_of_a_user_that_a_call_deleted_at_the_same_time() {
    given("sign-in-delete", |store| async move {
        linked(&store, &[1]).await;
        let found = race(&store, |store, number| async move {
            let (row, scopes) = written(10 + number);
            let before = store.update_identity(&row, &scopes).await;
            let deleted = store.delete_user(user_id(1), at(1)).await;
            let (row, scopes) = written(20 + number);
            let after = store.update_identity(&row, &scopes).await;
            (before, deleted, after)
        })
        .await;
        let deletes: Vec<_> = found.iter().map(|calls| calls.1).collect();
        let winner = winner(&deletes, &Ok(true), &Ok(false));
        assert!(found.iter().all(|calls| calls.2 == Ok(false)), "{found:?}");
        let updates: Vec<_> = found.iter().map(|calls| calls.0).collect();
        let won = numbers(&updates, &Ok(true));
        assert_eq!(won.len() + numbers(&updates, &Ok(false)).len(), 8);
        // The call that deleted the user made its first update before the deletion.
        assert!(won.contains(&winner), "{found:?}");

        // The identity has the time and the scope of one update that won, and no tokens (OAC-6).
        assert_eq!(store.restore_user(user_id(1)).await, Ok(true));
        let listed = store.list_identities(user_id(1)).await.unwrap();
        let expected = won.iter().map(|number| {
            let (row, scopes) = written(10 + number);
            (
                Identity {
                    tokens: None,
                    ..row
                },
                scopes,
            )
        });
        assert_eq!(listed.len(), 1);
        assert!(
            expected.into_iter().any(|row| row == listed[0]),
            "{listed:?}"
        );
    });
}

#[test]
fn oac_5_one_of_the_unlinks_of_the_two_last_identities_at_the_same_time_wins() {
    given("unlinks", |store| async move {
        linked(&store, &[1, 2]).await;
        let found = race(&store, |store, number| async move {
            let (this, other) = if number.is_multiple_of(2) {
                (1, 2)
            } else {
                (2, 1)
            };
            let other = Some(identity_id(other));
            store
                .delete_identity(user_id(1), identity_id(this), other)
                .await
        })
        .await;
        let winner = winner(&found, &Ok(true), &Ok(false));
        let stays = if winner.is_multiple_of(2) { 2 } else { 1 };
        let listed = store.list_identities(user_id(1)).await;
        assert_eq!(
            listed,
            Ok(vec![(identity(stays, user_id(1)), scope(stays))])
        );
    });
}

/// Each call links its first identity, removes the condition of the links, and then links its
/// second identity. Examines that the second link never wins, and that the rows are the rows of
/// the first links that won. The call `winner` removed the condition. It made its first link
/// before that, thus this link must win.
async fn only_the_first_links(
    store: &SqliteStore,
    found: &[[Result<bool, StoreError>; 2]],
    winner: u8,
) {
    assert!(found.iter().all(|links| links[1] == Ok(false)), "{found:?}");
    let first: Vec<_> = found.iter().map(|links| links[0]).collect();
    let won = numbers(&first, &Ok(true));
    assert_eq!(won.len() + numbers(&first, &Ok(false)).len(), 8);
    assert!(won.contains(&winner), "{winner} {found:?}");
    let expected: Vec<_> = won
        .iter()
        .map(|number| (identity(10 + number, user_id(1)), scope(10 + number)))
        .collect();
    assert_ne!(expected, []);
    assert_eq!(store.list_identities(user_id(1)).await, Ok(expected));
}

#[test]
fn oac_5_no_link_is_written_after_a_call_deleted_its_session_at_the_same_time() {
    given("link-session", |store| async move {
        store.create_session(&session(1)).await.unwrap();
        let id = session(1).session.id;
        let found = race(&store, move |store, number| async move {
            let link = async |n| {
                let row = identity(n, user_id(1));
                store
                    .link_identity(&row, &scope(n), LinkGuard::Session(id))
                    .await
            };
            let first = link(10 + number).await;
            let deleted = store.delete_session(user_id(1), id).await;
            ([first, link(20 + number).await], deleted)
        })
        .await;
        let (links, deletes): (Vec<_>, Vec<_>) = found.into_iter().unzip();
        let winner = winner(&deletes, &Ok(true), &Ok(false));
        only_the_first_links(&store, &links, winner).await;
    });
}

#[test]
fn oac_5_no_link_is_written_after_a_call_changed_the_address_at_the_same_time() {
    given("link-address", |store| async move {
        linked(&store, &[]).await;
        let found = race(&store, |store, number| async move {
            let user = user_id(1);
            let first = link(&store, &identity(10 + number, user), 10 + number, ADDRESS).await;
            let email = Email::new(format!("new{number}@example.com"));
            let replaced = store.set_user_email(user, &email, at(1)).await;
            let (old, _) = replaced.unwrap().unwrap();
            let second = link(&store, &identity(20 + number, user), 20 + number, ADDRESS).await;
            ([first, second], old.unwrap().as_str() == ADDRESS)
        })
        .await;
        // One call replaced the address of the links. Each other call replaced a later address.
        let (links, replaced): (Vec<_>, Vec<_>) = found.into_iter().unzip();
        let winner = winner(&replaced, &true, &false);
        only_the_first_links(&store, &links, winner).await;
    });
}

#[test]
fn oac_5_one_of_the_links_of_one_subject_to_two_users_at_the_same_time_is_written() {
    given("subject", |store| async move {
        linked(&store, &[]).await;
        let mut second = user(2, "second@example.com");
        second.email_verified_at = Some(at(0));
        store.create_user(&second, at(0)).await.unwrap();
        let row = |number: u8| Identity {
            subject: "shared".to_owned(),
            ..identity(10 + number, user_id(1 + number % 2))
        };
        let found = race(&store, move |store, number| async move {
            let address = [ADDRESS, "second@example.com"][usize::from(number % 2)];
            link(&store, &row(number), 10 + number, address).await
        })
        .await;
        let winner = winner(&found, &Ok(true), &Err(StoreError::Constraint));
        let (owner, other) = (1 + winner % 2, 2 - winner % 2);
        let listed = store.list_identities(user_id(owner)).await;
        assert_eq!(listed, Ok(vec![(row(winner), scope(10 + winner))]));
        assert_eq!(store.list_identities(user_id(other)).await, Ok(vec![]));
    });
}

#[test]
fn oac_5_one_of_the_sign_ups_of_one_subject_at_the_same_time_is_written() {
    given("sign-ups", |store| async move {
        let create = async |store: SqliteStore, number: u8, subject: String| {
            let new = user(10 + number, &format!("new{number}@example.com"));
            let row = Identity {
                subject,
                ..identity(10 + number, new.id)
            };
            let scopes = scope(number);
            store
                .create_user_with_identity(&new, &row, &scopes, at(1))
                .await
        };
        let found = race(&store, move |store, number| {
            create(store, number, "shared".to_owned())
        })
        .await;
        let winner = winner(&found, &Ok(()), &Err(StoreError::Constraint));
        let written = store.find_identity("github", "shared").await.unwrap();
        assert_eq!(written.unwrap().user_id, user_id(10 + winner));
        // No row of a refused sign-up stays. Thus the same identifiers and addresses are free.
        for number in (0..CALLS).filter(|number| *number != winner) {
            let again = create(store.clone(), number, number.to_string()).await;
            assert_eq!(again, Ok(()));
        }
    });
}

/// Rust examines the input before the first statement. Thus the challenge that exists gives no
/// error.
#[test]
fn sto_3_a_flow_with_a_verifier_that_is_not_valid_gives_its_error_before_the_list() {
    given("flow-input", |store| async move {
        let challenge = Challenge {
            id: ChallengeId::new(at(0), [1; 10]).unwrap(),
            purpose: ChallengePurpose::OAuthState,
            user_id: None,
            secret_digest: None,
            attempts: 0,
            max_attempts: 1,
            created_at: at(0),
            expires_at: at(1000),
            consumed_at: None,
            denied_after_sign_in: None,
        };
        store.create_challenge(&challenge).await.unwrap();
        let flow = OAuthFlow {
            provider: "github".to_owned(),
            verifier: Sealed::from_bytes(&[]),
            binding_digest: TokenDigest::from_bytes([1; 32]),
            redirect_to: String::new(),
            error_redirect_to: String::new(),
            link: None,
            step_up: None,
            scopes: Vec::new(),
        };
        let created = store.create_flow(&challenge, &flow).await;
        assert_eq!(created, Err(StoreError::InvalidRow));
    });
}
