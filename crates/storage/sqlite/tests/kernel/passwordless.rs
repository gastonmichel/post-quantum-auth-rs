//! Calls of `PasswordlessStore` at the same time, on a database file with more than one
//! connection (PWL-1, PWL-7, SES-5, TFA-6, STO-3).

use core::future::Future;

use pqauth_core::challenge::{Challenge, ChallengePurpose, ChallengeStore as _};
use pqauth_core::session::{AuthMethod, MethodRecord, Rotation, SessionStore as _, Strength};
use pqauth_core::store::StoreError;
use pqauth_core::user::UserStore as _;
use pqauth_crypto::mac::Tag;
use pqauth_passwordless::store::{Handoff, PasswordlessStore as _, PendingEmailSignIn, StoredCode};
use pqauth_store_sqlite::SqliteStore;
use pqauth_types::{ChallengeId, Email};

use crate::races::{CALLS, at, digest, given, race, session, user_id};

/// The address of the user of the tests.
const ADDRESS: &str = "user@example.com";

/// The number of the call that does a different operation. It is in the middle. Thus other calls
/// can occur before it and after it.
const MIDDLE: u8 = 4;

fn challenge_id(n: u8) -> ChallengeId {
    ChallengeId::new(at(0), [n; 10]).unwrap()
}

/// The challenge `n` of the user 1. Its secret digest is also `n`. One wrong answer ends it.
fn challenge(n: u8, purpose: ChallengePurpose) -> Challenge {
    Challenge {
        id: challenge_id(n),
        purpose,
        user_id: Some(user_id(1)),
        secret_digest: Some(digest(n)),
        attempts: 0,
        max_attempts: 1,
        created_at: at(0),
        expires_at: at(900),
        consumed_at: None,
        denied_after_sign_in: None,
    }
}

/// The code of the call `n` for [`ADDRESS`]. The version of its key is also `n`.
fn code(n: u8) -> StoredCode {
    StoredCode {
        email: Email::new(ADDRESS),
        code: Tag::new(u32::from(n), [n; 32]),
        expires_at: at(900),
    }
}

/// The rotation of the call `n`. Its new token digest is `100 + n`.
fn rotation(n: u8) -> Rotation {
    Rotation {
        new_digest: digest(100 + n),
        authenticated_at: at(1),
        assurance: 1,
        fresh_assurance: 1,
        classical: false,
        method: Some(MethodRecord {
            method: AuthMethod::EmailLink,
            strength: Strength::Symmetric,
            at: at(i64::from(n)),
        }),
    }
}

/// Runs a test on a new database file that has the user 1 with a verified address, and its
/// session 1.
fn given_session<F: Future<Output = ()>>(name: &str, test: impl FnOnce(SqliteStore) -> F) {
    given(name, |store| async move {
        let email = Email::new(ADDRESS);
        let verified = store.mark_email_verified(user_id(1), &email, at(0)).await;
        assert_eq!(verified, Ok(true));
        store.create_session(&session(1)).await.unwrap();
        test(store).await;
    });
}

/// Writes the handoff code `n` of the session 1.
async fn write_handoff(store: &SqliteStore, n: u8) -> Result<bool, StoreError> {
    let handoff = Handoff {
        session_id: session(1).session.id,
        code_challenge: [n; 32],
    };
    let row = challenge(n, ChallengePurpose::Handoff);
    store.replace_handoff(&row, &handoff).await
}

/// Writes the step-up link `n` of the session 1.
async fn write_step_up(store: &SqliteStore, n: u8) -> Result<bool, StoreError> {
    let row = challenge(n, ChallengePurpose::StepUp);
    let source = session(1).session.id;
    store
        .replace_step_up(&row, source, &Email::new(ADDRESS))
        .await
}

/// Completes the step-up link 50 of the session 1, whose token digest is `old`.
async fn complete(store: &SqliteStore, old: u8, new: u8) -> Result<bool, StoreError> {
    let (id, source, old) = (challenge_id(50), session(1).session, digest(old));
    store
        .complete_step_up(id, &source, &old, &rotation(new), at(1))
        .await
}

/// Exchanges the handoff code 50 for the session `100 + n`.
async fn exchange(store: &SqliteStore, n: u8) -> Result<bool, StoreError> {
    let (source, new) = (session(1).session.id, session(100 + n));
    store
        .exchange_handoff(challenge_id(50), source, &new, at(1))
        .await
}

/// Gives the numbers of the calls that won. Each other call must give `Ok(false)`.
fn winners(found: &[Result<bool, StoreError>]) -> Vec<u8> {
    let mut winners = Vec::new();
    for (number, result) in (0..).zip(found) {
        match result {
            Ok(true) => winners.push(number),
            lost => assert_eq!(*lost, Ok(false), "{found:?}"),
        }
    }
    winners
}

/// Gives the winners without the call [`MIDDLE`], which must give `Ok(true)`.
fn other_winners(found: &[Result<bool, StoreError>]) -> Vec<u8> {
    let mut winners = winners(found);
    let middle = winners.iter().position(|n| *n == MIDDLE);
    winners.remove(middle.unwrap());
    winners
}

#[test]
fn pwl_1_each_email_sign_in_at_the_same_time_is_written_and_one_stays_open() {
    given("email-sign-ins", |store| async move {
        let found = race(&store, |store, n| async move {
            let pending = PendingEmailSignIn {
                email: Email::new(ADDRESS),
                name: None,
                persistent: false,
                binding_digest: digest(n),
                code: None,
            };
            let row = challenge(n, ChallengePurpose::EmailSignIn);
            store.replace_email_sign_in(&row, &pending).await
        })
        .await;
        assert_eq!(found, [Ok(()); 8]);
        let mut claims = Vec::new();
        for n in 0..CALLS {
            claims.push(store.claim_challenge(challenge_id(n), at(1)).await);
        }
        assert_eq!(winners(&claims).len(), 1);
    });
}

#[test]
fn pwl_1_a_new_address_ends_the_verification_of_the_old_address_at_the_same_time() {
    given("verifications", |store| async move {
        let found = race(&store, |store, n| async move {
            if n == MIDDLE {
                let new = Email::new("new@example.com");
                let replaced = store.set_user_email(user_id(1), &new, at(7)).await;
                return replaced.map(|old| old.is_some());
            }
            let email = Email::new(ADDRESS);
            store.mark_email_verified(user_id(1), &email, at(1)).await
        })
        .await;
        other_winners(&found);
        let user = store.find_user(user_id(1)).await.unwrap().unwrap();
        assert_eq!(user.email, Some(Email::new("new@example.com")));
        assert_eq!(user.email_verified_at, Some(at(7)));
        // The old address is not the address of the user.
        let old = Email::new(ADDRESS);
        let verified = store.mark_email_verified(user.id, &old, at(8)).await;
        assert_eq!(verified, Ok(false));
    });
}

#[test]
fn pwl_7_one_of_the_handoff_exchanges_at_the_same_time_writes_its_session() {
    given_session("exchanges", |store| async move {
        assert_eq!(write_handoff(&store, 50).await, Ok(true));
        let found = race(&store, |store, n| async move { exchange(&store, n).await }).await;
        let [winner] = winners(&found)[..] else {
            panic!("{found:?}");
        };
        let listed = store.list_sessions(user_id(1), at(2)).await.unwrap();
        let mut listed: Vec<_> = listed.iter().map(|(session, _)| session.id).collect();
        listed.sort_unstable();
        let expected = [1, 100 + winner].map(|n| session(n).session.id);
        assert_eq!(listed, expected);
    });
}

#[test]
fn pwl_7_no_session_stays_when_a_revocation_and_exchanges_occur_at_the_same_time() {
    // Each round can have a different sequence of the calls.
    for _ in 0..8 {
        given_session("exchange-revocation", |store| async move {
            assert_eq!(write_handoff(&store, 50).await, Ok(true));
            let found = race(&store, |store, n| async move {
                // Only one exchange can win. Thus the revocation must be able to occur before all of
                // them.
                if n == 0 {
                    let deleted = store.delete_sessions(user_id(1), None).await;
                    return (deleted.unwrap().len(), Ok(false));
                }
                (0, exchange(&store, n).await)
            })
            .await;
            let results: Vec<_> = found.iter().map(|(_, result)| *result).collect();
            let won = winners(&results);
            assert!(won.len() <= 1, "{found:?}");
            // The revocation deletes the source session, and the new session if an exchange was
            // first.
            assert_eq!(found[0].0, 1 + won.len());
            assert_eq!(store.list_sessions(user_id(1), at(2)).await, Ok(vec![]));
        });
    }
}

/// Examines requests for a code or a link of the session 1, while the call [`MIDDLE`] revokes the
/// session. A request before the revocation wins, and each other request loses. The last winner
/// replaced the challenge of each other winner.
async fn revocation<F: Future<Output = Result<bool, StoreError>> + Send + 'static>(
    store: &SqliteStore,
    request: impl Fn(SqliteStore, u8) -> F,
) {
    let found = race(store, |store, n| {
        let request = request(store.clone(), n);
        async move {
            if n == MIDDLE {
                let deleted = store.delete_sessions(user_id(1), None).await;
                return deleted.map(|deleted| deleted.len() == 1);
            }
            request.await
        }
    })
    .await;
    let won = other_winners(&found);
    let mut claims = Vec::new();
    for n in 0..CALLS {
        claims.push(store.claim_challenge(challenge_id(n), at(1)).await);
    }
    let open = winners(&claims);
    assert_eq!(open.len(), won.len().min(1));
    assert!(open.iter().all(|n| won.contains(n)), "{open:?} {won:?}");
}

#[test]
fn pwl_7_no_handoff_code_stays_when_a_revocation_and_requests_occur_at_the_same_time() {
    given_session("handoff-revocation", |store| async move {
        revocation(
            &store,
            |store, n| async move { write_handoff(&store, n).await },
        )
        .await;
        for n in 0..CALLS {
            let found = store.find_handoff(&digest(n), at(0)).await.unwrap();
            assert!(found.is_none(), "{n}");
        }
    });
}

#[test]
fn ses_5_no_step_up_link_stays_when_a_revocation_and_requests_occur_at_the_same_time() {
    given_session("step-up-revocation", |store| async move {
        revocation(
            &store,
            |store, n| async move { write_step_up(&store, n).await },
        )
        .await;
        for n in 0..CALLS {
            let found = store.find_step_up(&digest(n)).await.unwrap();
            assert!(found.is_none(), "{n}");
        }
    });
}

#[test]
fn tfa_6_no_step_up_code_stays_when_a_revocation_and_requests_occur_at_the_same_time() {
    given_session("step-up-code-revocation", |store| async move {
        let source = session(1).session.id;
        revocation(&store, move |store, n| async move {
            let row = challenge(n, ChallengePurpose::StepUp);
            store.replace_step_up_code(&row, source, &code(n)).await
        })
        .await;
        assert!(store.find_step_up_code(source).await.unwrap().is_none());
    });
}

#[test]
fn ses_5_one_of_the_step_up_completions_at_the_same_time_writes_its_digest() {
    given_session("completions", |store| async move {
        assert_eq!(write_step_up(&store, 50).await, Ok(true));
        let found = race(
            &store,
            |store, n| async move { complete(&store, 1, n).await },
        )
        .await;
        let [winner] = winners(&found)[..] else {
            panic!("{found:?}");
        };
        let rotated = store.find_session(&digest(100 + winner), at(2)).await;
        assert!(rotated.unwrap().is_some());
        let listed = store.list_sessions(user_id(1), at(2)).await.unwrap();
        let methods = listed.into_iter().flat_map(|(_, methods)| methods);
        let times: Vec<_> = methods.map(|method| method.at).collect();
        assert_eq!(times, [at(i64::from(winner))]);
    });
}

/// The calls with an even number rotate the token with no link. The other calls complete the
/// link. All of them have the same earlier token.
#[test]
fn ses_5_a_completion_that_loses_to_a_rotation_at_the_same_time_keeps_the_link() {
    given_session("rotation-completion", |store| async move {
        assert_eq!(write_step_up(&store, 50).await, Ok(true));
        let found = race(&store, |store, n| async move {
            if n.is_multiple_of(2) {
                let id = session(1).session.id;
                return store.rotate_session(id, &digest(1), &rotation(n)).await;
            }
            complete(&store, 1, n).await
        })
        .await;
        let [winner] = winners(&found)[..] else {
            panic!("{found:?}");
        };
        // The link is open only if a rotation with no link won.
        let again = complete(&store, 100 + winner, 99).await;
        assert_eq!(again, Ok(winner.is_multiple_of(2)));
    });
}

#[test]
fn tfa_6_the_last_wrong_answer_ends_the_sign_in_codes_at_the_same_time() {
    given_session("sign-in-codes", |store| async move {
        let row = challenge(50, ChallengePurpose::SignInPending);
        store.create_challenge(&row).await.unwrap();
        let id = row.id;
        let found = race(&store, move |store, n| async move {
            if n == MIDDLE {
                return store.count_failure(id, at(1)).await;
            }
            let code = code(n);
            store
                .replace_sign_in_code(id, user_id(1), &code, at(1))
                .await
        })
        .await;
        let won = other_winners(&found);
        // The code of one winner stays. With no winner, there is no code.
        let stored = store.find_sign_in_code(id).await.unwrap();
        let version = stored.map(|code| code.code.version());
        assert_eq!(version.is_some(), !won.is_empty());
        assert!(version.is_none_or(|version| won.iter().any(|n| u32::from(*n) == version)));
        let code = code(9);
        let late = store.replace_sign_in_code(id, user_id(1), &code, at(1));
        assert_eq!(late.await, Ok(false));
    });
}

/// Writes the deny mark `mark` on the challenge `n`, with no CHECK constraint. `consumed_at`
/// stays empty. pqauth never writes such a row, but a different program can (SES-11, STO-3).
async fn write_mark(pool: &sqlx::SqlitePool, n: u8, mark: i64) {
    let mut connection = pool.acquire().await.unwrap();
    let off = sqlx::query(include_str!("../sql/check_constraints_off.sql"));
    off.execute(&mut *connection).await.unwrap();
    let write = sqlx::query(include_str!("../sql/challenge_mark_write.sql"))
        .bind(mark)
        .bind(challenge_id(n).to_string());
    write.execute(&mut *connection).await.unwrap();
    let on = sqlx::query(include_str!("../sql/check_constraints_on.sql"));
    on.execute(&mut *connection).await.unwrap();
}

/// Runs a test on a new database in memory that has the user 1 with a verified address, and
/// its session 1.
fn given_marked<F: Future<Output = ()>>(test: impl FnOnce(SqliteStore, sqlx::SqlitePool) -> F) {
    crate::support::run(async {
        let pool = crate::support::memory_pool().await;
        let store = SqliteStore::new(pool.clone());
        store.migrate(at(0)).await.unwrap();
        let first = crate::races::user(1, ADDRESS);
        store.create_user(&first, at(0)).await.unwrap();
        let email = Email::new(ADDRESS);
        let verified = store.mark_email_verified(user_id(1), &email, at(0)).await;
        assert_eq!(verified, Ok(true));
        store.create_session(&session(1)).await.unwrap();
        test(store, pool).await;
    });
}

/// Deny marks on a challenge with no `consumed_at` (SES-11, STO-3).
const MARKS_OF_AN_OPEN_CHALLENGE: [i64; 2] = [2, 0];

/// SES-11: an exchange of a handoff code with a deny mark writes no session, also with no
/// `consumed_at`.
#[test]
fn sto_3_ses_11_pwl_7_an_exchange_of_a_handoff_with_a_mark_and_no_consumed_at_writes_nothing() {
    for mark in MARKS_OF_AN_OPEN_CHALLENGE {
        given_marked(|store, pool| async move {
            assert_eq!(write_handoff(&store, 50).await, Ok(true));
            write_mark(&pool, 50, mark).await;
            assert_eq!(exchange(&store, 1).await, Ok(false));
            let found = store.find_session(&digest(101), at(2)).await;
            assert!(found.unwrap().is_none());
        });
    }
}

/// SES-11: a step-up link with a deny mark rotates no token, also with no `consumed_at`.
#[test]
fn sto_3_ses_11_ses_5_a_step_up_with_a_mark_and_no_consumed_at_writes_nothing() {
    for mark in MARKS_OF_AN_OPEN_CHALLENGE {
        given_marked(|store, pool| async move {
            assert_eq!(write_step_up(&store, 50).await, Ok(true));
            write_mark(&pool, 50, mark).await;
            assert_eq!(complete(&store, 1, 1).await, Ok(false));
            let found = store.find_session(&digest(101), at(2)).await;
            assert!(found.unwrap().is_none());
        });
    }
}
