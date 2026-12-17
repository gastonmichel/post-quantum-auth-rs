//! Calls of the credential functions at the same time, on a database file with more than one
//! connection (STO-3). Each test examines the answer of each call, also of a call that loses.

use core::future::Future;
use std::collections::VecDeque;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU32, Ordering};

use pqauth_core::challenge::{Challenge, ChallengePurpose, ChallengeStore as _};
use pqauth_core::ports::BoxFuture;
use pqauth_core::session::SessionStore as _;
use pqauth_core::store::StoreError;
use pqauth_core::user::{User, UserStore as _};
use pqauth_credentials::store::{
    CompletedReset, CredentialStore as _, EmailChangeStep, PendingEmailChange, PendingSignUp,
    StoredPassword,
};
use pqauth_crypto::password::PasswordHash;
use pqauth_store_sqlite::SqliteStore;
use pqauth_store_sqlite::list::{List, ListStore, Results, Statement, Value};
use pqauth_types::{ChallengeId, Email, SessionId, Timestamp};

use crate::races::{CALLS, at, digest, given, race, session, user_id};

fn challenge_id(n: u8) -> ChallengeId {
    ChallengeId::new(at(0), [n; 10]).unwrap()
}

fn session_id(n: u8) -> SessionId {
    session(n).session.id
}

/// The open challenge `n` of the user 1. Its secret digest is also `n`.
fn link(n: u8, purpose: ChallengePurpose) -> Challenge {
    Challenge {
        id: challenge_id(n),
        purpose,
        user_id: Some(user_id(1)),
        secret_digest: Some(digest(n)),
        attempts: 0,
        max_attempts: 1,
        created_at: at(0),
        expires_at: at(1000),
        consumed_at: None,
        denied_after_sign_in: None,
    }
}

fn password(n: u8) -> StoredPassword {
    StoredPassword {
        hash: PasswordHash::from_phc(&format!("password-{n}")),
        pepper_version: None,
        reset_required_at: None,
        updated_at: at(1),
    }
}

/// The pending sign-up `n` and its challenge.
fn sign_up(n: u8) -> (Challenge, PendingSignUp) {
    let challenge = Challenge {
        user_id: None,
        ..link(n, ChallengePurpose::EmailVerification)
    };
    let pending = PendingSignUp {
        email: Email::new("Ada@example.com"),
        name: None,
        invitation_digest: None,
        binding_digest: digest(n),
    };
    (challenge, pending)
}

/// Writes a change of the address of the user 1 to `email`. The link to the new address is the
/// challenge `n`, and the link to the old address is the challenge `n + 1`, if `approve` is true.
/// The session 1 asked for the change.
async fn given_email_change(store: &SqliteStore, n: u8, email: &str, approve: bool) {
    given_email_change_of(store, Some(session_id(1)), n, email, approve).await;
}

/// As [`given_email_change`], but the session `session` asked for the change.
async fn given_email_change_of(
    store: &SqliteStore,
    session: Option<SessionId>,
    n: u8,
    email: &str,
    approve: bool,
) {
    let verify = link(n, ChallengePurpose::EmailChangeVerify);
    let approve = approve.then(|| link(n + 1, ChallengePurpose::EmailChangeApprove));
    let pending = PendingEmailChange {
        user_id: user_id(1),
        email: Email::new(email),
        verify: verify.id,
        approve: approve.as_ref().map(|link| link.id),
        session,
    };
    let written = store.create_email_change(&pending, &verify, approve.as_ref());
    assert_eq!(written.await, Ok(()));
}

/// Gives the number of the one call with a result that is not `lost`, and the result. Each other
/// call must have the result `lost`.
fn one_winner<T: Clone + PartialEq + core::fmt::Debug>(found: &[T], lost: &T) -> (u8, T) {
    let others = found.iter().filter(|result| *result == lost).count();
    assert_eq!(others, found.len() - 1, "{found:?}");
    let winner = found.iter().position(|result| result != lost).unwrap();
    (u8::try_from(winner).unwrap(), found[winner].clone())
}

async fn assert_password(store: &SqliteStore, n: u8) {
    let stored = store.find_password(user_id(1)).await.unwrap().unwrap();
    assert_eq!(stored.hash, password(n).hash);
}

#[test]
fn crd_5_one_of_the_resets_with_one_link_at_the_same_time_writes_its_password() {
    given("resets", |store| async move {
        store.create_session(&session(1)).await.unwrap();
        let reset = link(1, ChallengePurpose::PasswordReset);
        store.create_challenge(&reset).await.unwrap();
        let found = race(&store, |store, number| async move {
            let new = password(number);
            store
                .complete_password_reset(challenge_id(1), user_id(1), &new, at(1))
                .await
        })
        .await;
        let (winner, done) = one_winner(&found, &Ok(None));
        let expected = CompletedReset {
            revoked: vec![session_id(1)],
            email_verified: true,
        };
        assert_eq!(done, Ok(Some(expected)));
        assert_password(&store, winner).await;
    });
}

#[test]
fn crd_6_one_of_the_password_changes_at_the_same_time_writes_its_password() {
    given("password-changes", |store| async move {
        store.create_session(&session(1)).await.unwrap();
        let old = password(100);
        store.create_password(user_id(1), &old).await.unwrap();
        let found = race(&store, |store, number| async move {
            let (old, new) = (password(100).hash, password(number));
            store
                .complete_password_change(user_id(1), &old, &new, None)
                .await
        })
        .await;
        let (winner, done) = one_winner(&found, &Ok(None));
        assert_eq!(done, Ok(Some(vec![session_id(1)])));
        assert_password(&store, winner).await;
    });
}

#[test]
fn crd_6_one_of_the_first_passwords_at_the_same_time_is_written() {
    given("first-passwords", |store| async move {
        store.create_session(&session(1)).await.unwrap();
        let found = race(&store, |store, number| async move {
            let new = password(number);
            store.complete_first_password(user_id(1), &new, None).await
        })
        .await;
        let (winner, done) = one_winner(&found, &Err(StoreError::Constraint));
        assert_eq!(done, Ok(vec![session_id(1)]));
        assert_password(&store, winner).await;
    });
}

#[test]
fn cry_9_one_of_the_rehashes_at_the_same_time_writes_its_hash() {
    given("rehashes", |store| async move {
        let old = password(100);
        store.create_password(user_id(1), &old).await.unwrap();
        let found = race(&store, |store, number| async move {
            let (old, new) = (password(100).hash, password(number));
            store.rehash_password(user_id(1), &old, &new).await
        })
        .await;
        let (winner, done) = one_winner(&found, &Ok(false));
        assert_eq!(done, Ok(true));
        assert_password(&store, winner).await;
    });
}

#[test]
fn crd_4_one_of_the_renewals_of_a_sign_up_at_the_same_time_replaces_it() {
    given("sign-up-renewals", |store| async move {
        let (challenge, pending) = sign_up(1);
        let written = store.replace_pending_sign_up(&challenge, &pending);
        assert_eq!(written.await, Ok(()));
        let found = race(&store, |store, number| async move {
            let (challenge, pending) = sign_up(10 + number);
            store
                .renew_pending_sign_up(challenge_id(1), &challenge, &pending)
                .await
        })
        .await;
        let (winner, done) = one_winner(&found, &Ok(false));
        assert_eq!(done, Ok(true));
        for number in 0..CALLS {
            let row = store.find_pending_sign_up(&digest(10 + number)).await;
            assert_eq!(row.unwrap().is_some(), number == winner);
        }
        let newest = store.find_newest_pending_sign_up(&pending.email).await;
        assert_eq!(newest.unwrap().unwrap().0.id, challenge_id(10 + winner));
    });
}

/// Each call verifies the address, and then it asks for a new link.
#[test]
fn crd_4_no_verification_link_is_written_after_a_verification_at_the_same_time() {
    given("verifications", |store| async move {
        let found = race(&store, |store, number| async move {
            let verified = store.mark_email_verified(user_id(1), at(1)).await;
            let new = link(10 + number, ChallengePurpose::EmailVerification);
            let email = Email::new("user@example.com");
            (verified, store.renew_verification_link(&new, &email).await)
        })
        .await;
        let (_, done) = one_winner(&found, &(Ok(false), Ok(false)));
        assert_eq!(done, (Ok(true), Ok(false)));
        for number in 0..CALLS {
            let (secret, purpose) = (digest(10 + number), ChallengePurpose::EmailVerification);
            let row = store.find_user_challenge(&secret, purpose).await;
            assert!(row.unwrap().is_none());
        }
    });
}

/// The end of a challenge, and the time of its claim.
type LinkState = (Timestamp, Option<Timestamp>);

async fn link_state(store: &SqliteStore, n: u8, purpose: ChallengePurpose) -> Option<LinkState> {
    let found = store.find_user_challenge(&digest(n), purpose).await;
    found
        .unwrap()
        .map(|link| (link.expires_at, link.consumed_at))
}

/// The calls 3 and 7 only verify the address, and each other call only asks for a new link. The
/// trigger writes the count of the links at the time of the verification. Thus the test knows that
/// each written link came before the verification.
#[test]
fn crd_4_each_verification_link_is_written_before_a_verification_at_the_same_time() {
    for _ in 0..10 {
        given("verification-and-renewals", |store| async move {
            let mut list = List::<()>::default();
            list.write(Statement {
                sql: include_str!("../sql/verification_count_trigger.sql"),
                values: vec![],
            });
            assert_eq!(list.run(&store, |_| Ok(())).await, Ok(()));
            let found = race(&store, |store, number| async move {
                if number % 4 == 3 {
                    return store.mark_email_verified(user_id(1), at(1)).await;
                }
                let new = link(10 + number, ChallengePurpose::EmailVerification);
                let email = Email::new("user@example.com");
                store.renew_verification_link(&new, &email).await
            })
            .await;
            let (_, done) = one_winner(&[found[3], found[7]], &Ok(false));
            assert_eq!(done, Ok(true));

            let (mut written, mut open) = (0, 0);
            for number in (0..CALLS).filter(|number| number % 4 != 3) {
                let purpose = ChallengePurpose::EmailVerification;
                let state = link_state(&store, 10 + number, purpose).await;
                // A later link ends an earlier one at its own time of creation.
                let expected = match state {
                    Some((end, None)) if end == at(1000) => {
                        open += 1;
                        true
                    }
                    Some((end, None)) if end == at(0) => true,
                    None => false,
                    state => panic!("the link of the call {number} is {state:?}"),
                };
                written += u32::from(expected);
                assert_eq!(
                    found[usize::from(number)],
                    Ok(expected),
                    "{number}: {found:?}"
                );
            }
            assert_eq!(open, written.min(1), "{found:?}");
            let user = store.find_user(user_id(1)).await.unwrap().unwrap();
            assert_eq!(user.email_verified_at, Some(at(1)));
            let at_verification = user.name.unwrap();
            assert_eq!(at_verification, written.to_string(), "{found:?}");
        });
    }
}

/// A store that makes one change before its first list.
struct ChangeBeforeList {
    store: SqliteStore,
    change: Mutex<Option<BoxFuture<'static, ()>>>,
}

impl ListStore for ChangeBeforeList {
    fn run_list<'a, T: Send + 'a>(
        &'a self,
        list: List<T>,
    ) -> BoxFuture<'a, Result<Results, Result<T, StoreError>>> {
        Box::pin(async move {
            let change = self.change.lock().unwrap().take();
            if let Some(change) = change {
                change.await;
            }
            self.store.run_list(list).await
        })
    }
}

#[test]
fn crd_4_a_renewal_after_the_verification_of_the_address_changes_no_row() {
    given("verification-before-renewal", |store| async move {
        let purpose = ChallengePurpose::EmailVerification;
        store.create_challenge(&link(1, purpose)).await.unwrap();
        let other = store.clone();
        let store = ChangeBeforeList {
            store,
            change: Mutex::new(Some(Box::pin(async move {
                let verified = other.mark_email_verified(user_id(1), at(1)).await;
                assert_eq!(verified, Ok(true));
            }))),
        };
        let (new, email) = (link(2, purpose), Email::new("user@example.com"));
        let renew = pqauth_store_sqlite::credentials::renew_verification_link;
        assert_eq!(renew(&store, &new, &email).await, Ok(false));
        assert!(store.change.lock().unwrap().is_none());
        let store = store.store;
        assert_eq!(link_state(&store, 1, purpose).await, Some((at(1000), None)));
        assert_eq!(link_state(&store, 2, purpose).await, None);
        let user = store.find_user(user_id(1)).await.unwrap().unwrap();
        assert_eq!(user.email_verified_at, Some(at(1)));
    });
}

#[test]
fn crd_6_one_of_the_answers_with_one_link_of_two_at_the_same_time_claims_it() {
    given("one-link-of-two", |store| async move {
        store.create_session(&session(1)).await.unwrap();
        given_email_change(&store, 1, "new@example.com", true).await;
        let found = race(&store, |store, _| async move {
            store
                .answer_email_change(user_id(1), challenge_id(1), at(1))
                .await
        })
        .await;
        let (_, done) = one_winner(&found, &Ok(EmailChangeStep::NotClaimed));
        assert_eq!(done, Ok(EmailChangeStep::Waiting));
    });
}

#[test]
fn crd_6_one_of_the_answers_with_the_only_link_at_the_same_time_applies_the_change() {
    given("only-link", |store| async move {
        store.create_session(&session(1)).await.unwrap();
        store.create_session(&session(2)).await.unwrap();
        given_email_change(&store, 1, "new@example.com", false).await;
        let found = race(&store, |store, _| async move {
            store
                .answer_email_change(user_id(1), challenge_id(1), at(1))
                .await
        })
        .await;
        let (_, done) = one_winner(&found, &Ok(EmailChangeStep::Replaced));
        let expected = EmailChangeStep::Applied {
            old: Some(Email::new("user@example.com")),
            new: Email::new("new@example.com"),
            revoked: vec![session_id(2)],
        };
        assert_eq!(done, Ok(expected));
    });
}

/// Each round has a new change. The calls of a round use the two links at the same time, thus
/// the second one must apply the change.
#[test]
fn crd_6_one_of_the_two_links_at_the_same_time_waits_and_the_other_applies_the_change() {
    given("two-links", |store| async move {
        store.create_session(&session(1)).await.unwrap();
        let mut old = "user@example.com".to_owned();
        for round in 1..=20 {
            let new = format!("new{round}@example.com");
            given_email_change(&store, 10 * round, &new, true).await;
            let answer = |n: u8| {
                let store = store.clone();
                tokio::spawn(async move {
                    store
                        .answer_email_change(user_id(1), challenge_id(n), at(1))
                        .await
                })
            };
            let calls = [answer(10 * round), answer(10 * round + 1)];
            let mut found = Vec::new();
            for call in calls {
                found.push(call.await.unwrap());
            }
            let (_, done) = one_winner(&found, &Ok(EmailChangeStep::Waiting));
            let expected = EmailChangeStep::Applied {
                old: Some(Email::new(old.as_str())),
                new: Email::new(new.as_str()),
                revoked: vec![],
            };
            assert_eq!(done, Ok(expected), "round {round}");
            old = new;
        }
    });
}

/// A store that makes the next change after each read of `answer_email_change`. An attempt of that
/// function has two lists, and the first one is the read. Thus each change is always between the
/// read of an attempt and its second list.
struct ChangeAfterRead {
    store: SqliteStore,
    changes: Mutex<VecDeque<BoxFuture<'static, ()>>>,
    lists: AtomicU32,
}

impl ListStore for ChangeAfterRead {
    fn run_list<'a, T: Send + 'a>(
        &'a self,
        list: List<T>,
    ) -> BoxFuture<'a, Result<Results, Result<T, StoreError>>> {
        Box::pin(async move {
            let lists = self.lists.fetch_add(1, Ordering::Relaxed);
            assert!(lists < 10, "the function reads again with no end");
            let found = self.store.run_list(list).await;
            if lists.is_multiple_of(2) {
                let change = self.changes.lock().unwrap().pop_front();
                if let Some(change) = change {
                    change.await;
                }
            }
            found
        })
    }
}

/// Answers the link 1 of a change to `new@example.com`, and runs `change` after the read. The
/// change has the link 2 to the old address if `approve` is true, and the session 1 asked for it if
/// `by_session` is true. Gives the result and the count of the lists.
fn answer_with_change<F: Future<Output = ()> + Send + 'static>(
    approve: bool,
    by_session: bool,
    change: impl FnOnce(SqliteStore) -> F,
) -> (Result<EmailChangeStep, StoreError>, u32) {
    let mut result = None;
    given("change-after-read", |store| {
        let result = &mut result;
        async move {
            store.create_session(&session(1)).await.unwrap();
            store.create_session(&session(2)).await.unwrap();
            let session = by_session.then(|| session_id(1));
            given_email_change_of(&store, session, 1, "new@example.com", approve).await;
            let store = ChangeAfterRead {
                changes: Mutex::new(VecDeque::from([
                    Box::pin(change(store.clone())) as BoxFuture<'static, ()>
                ])),
                store,
                lists: AtomicU32::new(0),
            };
            let (user, link) = (user_id(1), challenge_id(1));
            let step = pqauth_store_sqlite::credentials::answer_email_change;
            let step = step(&store, user, link, at(1)).await;
            *result = Some((step, store.lists.into_inner()));
        }
    });
    result.unwrap()
}

fn applied(old: &str, new: &str, revoked: &[u8]) -> EmailChangeStep {
    EmailChangeStep::Applied {
        old: Some(Email::new(old)),
        new: Email::new(new),
        revoked: revoked.iter().map(|n| session_id(*n)).collect(),
    }
}

#[test]
fn sto_3_an_answer_reads_again_after_an_answer_with_the_other_link() {
    let found = answer_with_change(true, true, |store| async move {
        let other = store.answer_email_change(user_id(1), challenge_id(2), at(1));
        assert_eq!(other.await, Ok(EmailChangeStep::Waiting));
    });
    let expected = applied("user@example.com", "new@example.com", &[2]);
    assert_eq!(found, (Ok(expected), 4));
}

#[test]
fn sto_3_an_answer_reads_again_after_the_end_of_the_session_of_the_change() {
    let found = answer_with_change(false, true, |store| async move {
        let deleted = store.delete_session(user_id(1), session_id(1)).await;
        assert_eq!(deleted, Ok(true));
    });
    let expected = applied("user@example.com", "new@example.com", &[2]);
    assert_eq!(found, (Ok(expected), 4));
}

/// The other change of the address has a later time. Thus the link is still open for the answer. It
/// also ends the sessions, thus no session asked for the change.
#[test]
fn sto_3_an_answer_reads_again_after_a_change_of_the_current_address() {
    let found = answer_with_change(false, false, |store| async move {
        let other = Email::new("other@example.com");
        let written = store.set_user_email(user_id(1), &other, at(2)).await;
        assert!(written.unwrap().is_some());
    });
    let expected = applied("other@example.com", "new@example.com", &[]);
    assert_eq!(found, (Ok(expected), 4));
}

/// Changes the new address of the pending change of the user 1.
async fn set_new_address(store: &SqliteStore, email: &str) {
    let mut list = List::default();
    let set = Statement {
        sql: include_str!("../sql/email_change_set_email.sql"),
        values: vec![Value::from(email), Value::from(user_id(1).to_string())],
    };
    list.write_one(set, Err(StoreError::InvalidRow));
    assert_eq!(list.run(store, |_| Ok(())).await, Ok(()));
}

#[test]
fn sto_3_an_answer_reads_again_after_a_change_of_the_new_address() {
    let found = answer_with_change(false, true, |store| async move {
        set_new_address(&store, "other@example.com").await;
    });
    let expected = applied("user@example.com", "other@example.com", &[2]);
    assert_eq!(found, (Ok(expected), 4));
}

/// The rows that an answer of the user 1 can change.
#[derive(Debug, Clone, PartialEq)]
struct AnswerRows {
    user: Option<User>,
    change: Option<(LinkState, PendingEmailChange)>,
    /// The open links that an answer ends: a reset link and a verification link.
    links: Vec<Option<LinkState>>,
    /// If each of the sessions 1 and 2 is there.
    sessions: Vec<bool>,
}

async fn answer_rows(store: &SqliteStore) -> AnswerRows {
    let mut links = Vec::new();
    for (n, purpose) in [
        (20, ChallengePurpose::PasswordReset),
        (21, ChallengePurpose::EmailVerification),
    ] {
        links.push(link_state(store, n, purpose).await);
    }
    let mut sessions = Vec::new();
    for n in [1, 2] {
        let found = store.find_session(&digest(n), at(1)).await.unwrap();
        sessions.push(found.is_some());
    }
    let change = store.find_email_change(&digest(1)).await.unwrap();
    AnswerRows {
        user: store.find_user(user_id(1)).await.unwrap(),
        change: change.map(|(link, change)| ((link.expires_at, link.consumed_at), change)),
        links,
        sessions,
    }
}

/// Answers the only link of a change to `new@example.com`. A different call changes the new address
/// to `other<n>@example.com` after the read `n`, for each `n` from 1 to `changes`. Gives the
/// result, the count of the lists, and the rows before and after the answer.
fn answer_with_changes(changes: u8) -> (Result<EmailChangeStep, StoreError>, u32, [AnswerRows; 2]) {
    let mut result = None;
    given("change-after-each-read", |store| {
        let result = &mut result;
        async move {
            store.create_session(&session(1)).await.unwrap();
            store.create_session(&session(2)).await.unwrap();
            for (n, purpose) in [
                (20, ChallengePurpose::PasswordReset),
                (21, ChallengePurpose::EmailVerification),
            ] {
                store.create_challenge(&link(n, purpose)).await.unwrap();
            }
            given_email_change(&store, 1, "new@example.com", false).await;
            let before = answer_rows(&store).await;
            let changes = (1..=changes).map(|n| {
                let store = store.clone();
                let email = format!("other{n}@example.com");
                let change = async move { set_new_address(&store, &email).await };
                Box::pin(change) as BoxFuture<'static, ()>
            });
            let store = ChangeAfterRead {
                changes: Mutex::new(changes.collect()),
                store,
                lists: AtomicU32::new(0),
            };
            let (user, link) = (user_id(1), challenge_id(1));
            let step = pqauth_store_sqlite::credentials::answer_email_change;
            let step = step(&store, user, link, at(1)).await;
            let after = answer_rows(&store.store).await;
            *result = Some((step, store.lists.into_inner(), [before, after]));
        }
    });
    result.unwrap()
}

/// An attempt has two lists, thus 10 lists are 5 attempts.
#[test]
fn sto_3_an_answer_gives_unavailable_after_five_attempts_and_changes_no_row() {
    let (found, lists, [before, after]) = answer_with_changes(5);
    assert_eq!((found, lists), (Err(StoreError::Unavailable), 10));
    // Only the new address is different, because the other call wrote it.
    let mut expected = before;
    expected.change.as_mut().unwrap().1.email = Email::new("other5@example.com");
    assert_eq!(expected.links, [Some((at(1000), None)); 2]);
    assert_eq!(expected.sessions, [true, true]);
    assert_eq!(after, expected);
}

#[test]
fn sto_3_an_answer_applies_the_change_in_the_fifth_attempt() {
    let (found, lists, [_, after]) = answer_with_changes(4);
    let expected = applied("user@example.com", "other4@example.com", &[2]);
    assert_eq!((found, lists), (Ok(expected), 10));
    let address = after.user.unwrap().email;
    assert_eq!(address, Some(Email::new("other4@example.com")));
    assert_eq!(after.change, None);
    assert_eq!(after.links, [Some((at(1), None)); 2]);
    assert_eq!(after.sessions, [true, false]);
}

/// The deletion also ends the sessions, thus no session asked for the change.
#[test]
fn sto_19_an_answer_gives_replaced_after_the_deletion_of_the_user() {
    let found = answer_with_change(false, false, |store| async move {
        assert_eq!(store.delete_user(user_id(1), at(1)).await, Ok(true));
    });
    assert_eq!(found, (Ok(EmailChangeStep::Replaced), 3));
}

#[test]
fn crd_6_an_answer_gives_replaced_after_a_cancellation_or_a_new_change() {
    let found = answer_with_change(false, true, |store| async move {
        assert_eq!(store.cancel_email_change(user_id(1), at(1)).await, Ok(()));
    });
    assert_eq!(found, (Ok(EmailChangeStep::Replaced), 3));
    // The new change has one open link, as the earlier change after a claim of its link 1.
    for approve in [false, true] {
        let found = answer_with_change(approve, true, |store| async move {
            given_email_change(&store, 3, "new@example.com", false).await;
        });
        assert_eq!(found, (Ok(EmailChangeStep::Replaced), 3));
    }
}

#[test]
fn arc_6_an_answer_gives_not_claimed_after_a_claim_of_its_link() {
    for approve in [false, true] {
        let found = answer_with_change(approve, true, |store| async move {
            let claimed = store.claim_challenge(challenge_id(1), at(1)).await;
            assert_eq!(claimed, Ok(true));
        });
        assert_eq!(found, (Ok(EmailChangeStep::NotClaimed), 2));
    }
}

/// The session and the current address of the change are NULL.
#[test]
fn crd_6_an_answer_applies_a_change_with_no_session_and_no_current_address() {
    given("null-columns", |store| async move {
        let owner = User {
            id: user_id(2),
            email: None,
            email_verified_at: None,
            name: None,
        };
        store.create_user(&owner, at(0)).await.unwrap();
        let verify = Challenge {
            user_id: Some(owner.id),
            ..link(1, ChallengePurpose::EmailChangeVerify)
        };
        let pending = PendingEmailChange {
            user_id: owner.id,
            email: Email::new("new@example.com"),
            verify: verify.id,
            approve: None,
            session: None,
        };
        let written = store.create_email_change(&pending, &verify, None).await;
        assert_eq!(written, Ok(()));
        let store = ChangeAfterRead {
            store,
            changes: Mutex::default(),
            lists: AtomicU32::new(0),
        };
        let step = pqauth_store_sqlite::credentials::answer_email_change;
        let expected = EmailChangeStep::Applied {
            old: None,
            new: pending.email,
            revoked: vec![],
        };
        assert_eq!(step(&store, owner.id, verify.id, at(1)).await, Ok(expected));
        assert_eq!(store.lists.into_inner(), 2);
    });
}
