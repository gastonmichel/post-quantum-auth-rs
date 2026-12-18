//! Calls of the kernel functions at the same time, on a database file with more than one
//! connection (STO-3).

use core::future::Future;

use pqauth_core::challenge::{Challenge, ChallengePurpose, ChallengeStore as _};
use pqauth_core::session::{
    AuthMethod, MethodRecord, Rotation, Session, SessionRows, SessionStore as _, Strength,
};
use pqauth_core::store::{StoreError, TokenDigest};
use pqauth_core::user::{ProfileUpdate, User, UserStore as _};
use pqauth_store_sqlite::SqliteStore;
use pqauth_types::{ChallengeId, Email, SessionId, Timestamp, UserId};

use crate::support::{TestFile, run};

/// The count of the calls at the same time.
pub const CALLS: u8 = 8;

pub fn at(seconds: i64) -> Timestamp {
    Timestamp::from_unix_micros(1_796_460_191_000_000 + seconds * 1_000_000).unwrap()
}

pub fn user_id(n: u8) -> UserId {
    UserId::new(at(0), [n; 10]).unwrap()
}

pub fn user(n: u8, email: &str) -> User {
    User {
        id: user_id(n),
        email: Some(Email::new(email)),
        email_verified_at: None,
        name: None,
    }
}

pub fn digest(n: u8) -> TokenDigest {
    TokenDigest::from_bytes([n; 32])
}

/// The session `n` of the user 1. Its digest is also `n`.
pub fn session(n: u8) -> SessionRows {
    SessionRows {
        session: Session {
            id: SessionId::new(at(0), [n; 10]).unwrap(),
            user_id: user_id(1),
            created_at: at(0),
            last_seen_at: at(0),
            idle_expires_at: at(1000),
            absolute_expires_at: at(1000),
            authenticated_at: at(0),
            assurance: 1,
            fresh_assurance: 1,
            classical: false,
            persistent: false,
            ip: None,
            user_agent: None,
        },
        token_digest: digest(n),
        methods: Vec::new(),
    }
}

/// Runs a test on a new database file that has the user 1 with the address `user@example.com`.
pub fn given<F: Future<Output = ()>>(name: &str, test: impl FnOnce(SqliteStore) -> F) {
    let file = TestFile::new(name);
    run(async {
        let pool = file.pool().await;
        let store = SqliteStore::new(pool.clone());
        store.migrate(at(0)).await.unwrap();
        let first = user(1, "user@example.com");
        store.create_user(&first, at(0)).await.unwrap();
        test(store).await;
        pool.close().await;
    });
}

/// Calls `call` in [`CALLS`] tasks at the same time. Each task has its own connection. Gives the
/// results in the sequence of the numbers.
pub async fn race<T: Send + 'static, F: Future<Output = T> + Send + 'static>(
    store: &SqliteStore,
    call: impl Fn(SqliteStore, u8) -> F,
) -> Vec<T> {
    let tasks: Vec<_> = (0..CALLS)
        .map(|number| tokio::spawn(call(store.clone(), number)))
        .collect();
    let mut found = Vec::new();
    for task in tasks {
        found.push(task.await.unwrap());
    }
    found
}

/// Gives the number of the one call that gave `Ok(true)`. Each other call must give `Ok(false)`.
#[cfg(any(feature = "api-keys", feature = "tokens"))]
pub fn winner(found: &[Result<bool, StoreError>]) -> u8 {
    let won = found.iter().position(|result| *result == Ok(true));
    let won = won.unwrap_or_else(|| panic!("no call won: {found:?}"));
    let mut expected = vec![Ok(false); usize::from(CALLS)];
    expected[won] = Ok(true);
    assert_eq!(found, expected);
    u8::try_from(won).unwrap()
}

#[test]
fn arc_6_one_of_the_claims_at_the_same_time_wins() {
    given("claims", |store| async move {
        let id = ChallengeId::new(at(0), [1; 10]).unwrap();
        let challenge = Challenge {
            id,
            purpose: ChallengePurpose::PasswordReset,
            user_id: Some(user_id(1)),
            secret_digest: None,
            attempts: 0,
            max_attempts: 1,
            created_at: at(0),
            expires_at: at(1000),
            consumed_at: None,
            denied_after_sign_in: None,
        };
        store.create_challenge(&challenge).await.unwrap();
        let mut found = race(&store, move |store, _| async move {
            store.claim_challenge(id, at(1)).await.unwrap()
        })
        .await;
        found.sort_unstable();
        assert_eq!(
            found,
            [false, false, false, false, false, false, false, true]
        );
    });
}

#[test]
fn ses_3_one_of_the_rotations_at_the_same_time_writes_its_digest_and_its_method() {
    given("rotations", |store| async move {
        store.create_session(&session(1)).await.unwrap();
        let found = race(&store, |store, number| async move {
            let rotation = Rotation {
                new_digest: digest(100 + number),
                authenticated_at: at(1),
                assurance: 2,
                fresh_assurance: 2,
                classical: false,
                method: Some(MethodRecord {
                    method: AuthMethod::Totp,
                    strength: Strength::Symmetric,
                    at: at(i64::from(number)),
                }),
            };
            let id = session(1).session.id;
            store.rotate_session(id, &digest(1), &rotation).await
        })
        .await;
        let winners: Vec<u8> = (0..CALLS)
            .filter(|number| found[usize::from(*number)] == Ok(true))
            .collect();
        let [winner] = winners[..] else {
            panic!("{found:?}");
        };
        // Each other call gives an answer and not an error.
        let lost = found.iter().filter(|result| **result == Ok(false)).count();
        assert_eq!(lost, 7, "{found:?}");
        let rotated = store.find_session(&digest(100 + winner), at(2)).await;
        assert!(rotated.unwrap().is_some());
        let listed = store.list_sessions(user_id(1), at(2)).await.unwrap();
        let methods = listed.into_iter().flat_map(|(_, methods)| methods);
        let times: Vec<_> = methods.map(|method| method.at).collect();
        assert_eq!(times, [at(i64::from(winner))]);
    });
}

#[test]
fn sto_3_one_of_the_users_with_one_address_at_the_same_time_is_written() {
    given("users", |store| async move {
        let found = race(&store, |store, number| async move {
            let new = user(10 + number, "Ada@example.com");
            store.create_user(&new, at(1)).await
        })
        .await;
        let refused = Err(StoreError::Constraint);
        assert_eq!(found.iter().filter(|result| result.is_ok()).count(), 1);
        assert_eq!(found.iter().filter(|result| **result == refused).count(), 7);
        // No principal is there without its user. Thus the same identifiers are free again.
        for number in (0..CALLS).filter(|number| found[usize::from(*number)].is_err()) {
            let new = user(10 + number, &format!("user{number}@example.com"));
            assert_eq!(store.create_user(&new, at(2)).await, Ok(()));
        }
    });
}

#[test]
fn plt_2_one_of_the_equal_changes_at_the_same_time_tells_the_field() {
    given("profiles", |store| async move {
        let mut found = race(&store, |store, _| async move {
            let update = ProfileUpdate {
                name: Some(Some("Ada")),
                image_url: None,
            };
            let changed = store.change_user_profile(user_id(1), update, at(1)).await;
            changed.unwrap().unwrap().fields.len()
        })
        .await;
        found.sort_unstable();
        assert_eq!(found, [0, 0, 0, 0, 0, 0, 0, 1]);
    });
}

#[test]
fn crd_6_each_change_of_the_address_at_the_same_time_gives_a_different_old_address() {
    given("addresses", |store| async move {
        let mut found = race(&store, |store, number| async move {
            let email = Email::new(format!("new{number}@example.com"));
            let replaced = store.set_user_email(user_id(1), &email, at(1)).await;
            replaced.unwrap().unwrap().0.unwrap().as_str().to_owned()
        })
        .await;
        // Each new address is there one time: a later change replaced it, or it is the last one.
        let last = store.find_user(user_id(1)).await.unwrap().unwrap().email;
        found.push(last.unwrap().as_str().to_owned());
        found.sort();
        let mut expected: Vec<_> = (0..CALLS)
            .map(|number| format!("new{number}@example.com"))
            .collect();
        expected.push("user@example.com".to_owned());
        assert_eq!(found, expected);
    });
}

#[test]
fn sto_19_no_session_stays_when_a_delete_and_sign_ins_occur_at_the_same_time() {
    given("deletion", |store| async move {
        race(&store, |store, number| async move {
            if number == 0 {
                assert_eq!(store.delete_user(user_id(1), at(1)).await, Ok(true));
            } else {
                let written = store.create_session(&session(number)).await;
                assert!(matches!(written, Ok(()) | Err(StoreError::Deleted)));
            }
        })
        .await;
        // A restore shows each session that the delete did not remove.
        assert_eq!(store.restore_user(user_id(1)).await, Ok(true));
        assert_eq!(store.list_sessions(user_id(1), at(2)).await, Ok(vec![]));
    });
}

#[test]
fn sto_19_one_of_the_deletes_at_the_same_time_marks_the_user() {
    given("deletes", |store| async move {
        let mut found = race(&store, |store, number| async move {
            let now = at(i64::from(number));
            store.delete_user(user_id(1), now).await.unwrap()
        })
        .await;
        found.sort_unstable();
        assert_eq!(
            found,
            [false, false, false, false, false, false, false, true]
        );
    });
}
