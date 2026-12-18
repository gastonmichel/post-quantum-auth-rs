//! The guards of the admin functions, and their calls at the same time on a database file with more
//! than one connection (ADM-1, ADM-2, ADM-4, STO-3). Each test examines the answer of each call,
//! also of a call that loses.

use pqauth_admin::store::{
    AdminStore as _, Authority, NewAccount, StoredBan, Target, UserFilter, UserUpdate, Written,
};
use pqauth_core::challenge::{Challenge, ChallengePurpose, ChallengeStore as _};
use pqauth_core::session::SessionStore as _;
use pqauth_core::store::StoreError;
use pqauth_core::user::{User, UserStore as _};
use pqauth_store_sqlite::SqliteStore;
use pqauth_types::{ChallengeId, Email, SessionId, UserId};

use crate::races::{CALLS, at, given, race, session, user, user_id};

/// The rounds of a test whose calls do different operations.
const ROUNDS: u8 = 10;

fn names(names: &[&str]) -> Vec<String> {
    names.iter().map(|name| (*name).to_owned()).collect()
}

/// The target of a server-side call.
fn system(user: UserId, roles: &[String]) -> Target<'_> {
    Target {
        user,
        roles,
        authority: None,
        seen: None,
    }
}

/// The change of `user` by the administrator `caller`. Each of the two has the roles `roles`.
fn by(caller: UserId, user: UserId, roles: &[String]) -> Target<'_> {
    Target {
        authority: Some(Authority { caller, roles }),
        ..system(user, roles)
    }
}

fn ban(by: Option<UserId>) -> StoredBan {
    StoredBan {
        reason: "a reason".to_owned(),
        banned_by: by,
        created_at: at(1),
        expires_at: None,
    }
}

fn name(new: &str) -> UserUpdate<'_> {
    UserUpdate {
        name: Some(Some(new)),
        email: None,
    }
}

/// Gives the roles `roles` to the user `n`, who has no role.
async fn given_roles(store: &SqliteStore, n: u8, roles: &[&str]) {
    let roles = names(roles);
    let written = store.set_global_roles(system(user_id(n), &[]), &roles, at(0));
    assert_eq!(written.await, Ok(Written::Done(())));
}

/// Makes the user 2. The users 1 and 2 are administrators.
async fn given_two_administrators(store: &SqliteStore) {
    let second = user(2, "second@example.com");
    store.create_user(&second, at(0)).await.unwrap();
    given_roles(store, 1, &["admin"]).await;
    given_roles(store, 2, &["admin"]).await;
}

/// Gives the number of the one call with a result that is not `lost`, and the result. Each other
/// call must have the result `lost`.
fn one_winner<T: Clone + PartialEq + core::fmt::Debug>(found: &[T], lost: &T) -> (u8, T) {
    let others = found.iter().filter(|result| *result == lost).count();
    assert_eq!(others, found.len() - 1, "{found:?}");
    let winner = found.iter().position(|result| result != lost).unwrap();
    (u8::try_from(winner).unwrap(), found[winner].clone())
}

/// The roles that a feature reads are in alphabetical sequence with no duplicate.
#[test]
fn adm_1_a_change_with_different_roles_of_the_same_count_or_in_a_different_sequence_is_stale() {
    given("roles-compare", |store| async move {
        given_roles(&store, 1, &["admin", "support"]).await;
        let ada = user_id(1);
        for roles in [
            &["admin", "writer"][..],
            &["support", "writer"],
            &["support", "admin"],
            &["admin", "admin"],
            &["support", "support"],
        ] {
            let roles = names(roles);
            let target = system(ada, &roles);
            let (new, ban) = (names(&["other"]), ban(None));
            let stale = store.set_global_roles(target, &new, at(1)).await;
            assert_eq!(stale, Ok(Written::Stale), "{roles:?}");
            let stale = store.update_user(target, name("Ada"), at(1)).await;
            assert_eq!(stale, Ok(Written::Stale), "{roles:?}");
            let stale = store.ban_user(target, &ban).await;
            assert_eq!(stale, Ok(Written::Stale), "{roles:?}");
            let stale = store.unban_user(target, at(1)).await;
            assert_eq!(stale, Ok(Written::Stale), "{roles:?}");
            let new = user(3, "new@example.com");
            let new = NewAccount {
                user: &new,
                roles: &[],
                link: None,
                authority: Some(Authority {
                    caller: ada,
                    roles: &roles,
                }),
            };
            let stale = store.create_account(new, at(1)).await;
            assert_eq!(stale, Ok(Written::Stale), "{roles:?}");
        }
        let found = store.find_any_user(ada, at(1)).await.unwrap().unwrap();
        assert_eq!(found.user, user(1, "user@example.com"));
        assert_eq!(
            (found.roles, found.ban),
            (names(&["admin", "support"]), None)
        );
        assert_eq!(store.find_user(user_id(3)).await, Ok(None));
    });
}

/// The row of the feature is the row of the user with its identifier, and that user is not deleted.
#[test]
fn adm_1_a_change_with_the_row_of_a_deleted_or_unknown_user_is_stale() {
    given("seen-compare", |store| async move {
        let second = user(2, "second@example.com");
        store.create_user(&second, at(0)).await.unwrap();
        let change = async |seen: &User| {
            let target = Target {
                seen: Some(seen),
                ..system(user_id(1), &[])
            };
            let written = store.update_user(target, name("Ada"), at(1)).await;
            written.map(|written| written != Written::Stale)
        };
        // The user 3 is unknown, and the row has the values of the user 2.
        let unknown = User {
            id: user_id(3),
            ..second.clone()
        };
        assert_eq!(change(&unknown).await, Ok(false));
        assert_eq!(change(&second).await, Ok(true));
        assert_eq!(store.delete_user(second.id, at(1)).await, Ok(true));
        assert_eq!(change(&second).await, Ok(false));
    });
}

#[test]
fn adm_1_one_of_the_role_changes_at_the_same_time_writes_its_roles() {
    given("role-changes", |store| async move {
        let found = race(&store, |store, number| async move {
            let new = names(&["admin", &format!("role_{number}")]);
            store
                .set_global_roles(system(user_id(1), &[]), &new, at(1))
                .await
        })
        .await;
        let (winner, done) = one_winner(&found, &Ok(Written::Stale));
        assert_eq!(done, Ok(Written::Done(())));
        let expected = names(&["admin", &format!("role_{winner}")]);
        assert_eq!(store.find_global_roles(user_id(1)).await, Ok(expected));
    });
}

#[test]
fn adm_1_one_of_the_changes_of_one_row_at_the_same_time_is_written() {
    given("row-changes", |store| async move {
        let found = race(&store, |store, number| async move {
            let seen = user(1, "user@example.com");
            let target = Target {
                seen: Some(&seen),
                ..system(seen.id, &[])
            };
            let new = format!("name {number}");
            store.update_user(target, name(&new), at(1)).await
        })
        .await;
        let (winner, done) = one_winner(&found, &Ok(Written::Stale));
        assert_eq!(done, Ok(Written::Done((None, vec![]))));
        let expected = User {
            name: Some(format!("name {winner}")),
            ..user(1, "user@example.com")
        };
        assert_eq!(store.find_user(user_id(1)).await, Ok(Some(expected)));
    });
}

/// Each call gives the same address to a different user.
#[test]
fn adm_1_one_of_the_users_gets_an_address_at_the_same_time() {
    given("one-address", |store| async move {
        let old = |n: u8| format!("old{n}@example.com");
        for n in 0..CALLS {
            let new = user(10 + n, &old(n));
            store.create_user(&new, at(0)).await.unwrap();
        }
        let found = race(&store, |store, number| async move {
            let email = Email::new("Shared@example.com");
            let update = UserUpdate {
                name: Some(Some("New")),
                email: Some(&email),
            };
            let target = system(user_id(10 + number), &[]);
            store.update_user(target, update, at(1)).await
        })
        .await;
        let (winner, done) = one_winner(&found, &Err(StoreError::Constraint));
        let replaced = (Some(Email::new(old(winner))), vec![]);
        assert_eq!(done, Ok(Written::Done(replaced)));
        for n in 0..CALLS {
            let expected = if n == winner {
                User {
                    email_verified_at: Some(at(1)),
                    name: Some("New".to_owned()),
                    ..user(10 + n, "Shared@example.com")
                }
            } else {
                user(10 + n, &old(n))
            };
            assert_eq!(store.find_user(user_id(10 + n)).await, Ok(Some(expected)));
        }
    });
}

/// The calls with an even number are calls of the administrator 1, and the other calls are calls
/// of the administrator 2. Each one removes the roles of the other administrator.
#[test]
fn adm_1_one_of_two_administrators_who_remove_the_roles_of_each_other_stays() {
    for _ in 0..ROUNDS {
        given("remove-each-other", |store| async move {
            given_two_administrators(&store).await;
            let found = race(&store, |store, number| async move {
                let (caller, other) = (user_id(1 + number % 2), user_id(2 - number % 2));
                let admin = names(&["admin"]);
                store
                    .set_global_roles(by(caller, other, &admin), &[], at(1))
                    .await
            })
            .await;
            let (winner, done) = one_winner(&found, &Ok(Written::Stale));
            assert_eq!(done, Ok(Written::Done(())));
            let stays = store.find_global_roles(user_id(1 + winner % 2)).await;
            assert_eq!(stays, Ok(names(&["admin"])));
            let other = store.find_global_roles(user_id(2 - winner % 2)).await;
            assert_eq!(other, Ok(vec![]));
        });
    }
}

/// As the test before, but each administrator bans the other one. The second ban of the same
/// administrator replaces the first one. Thus each call of one administrator wins.
#[test]
fn adm_2_one_of_two_administrators_who_ban_each_other_stays() {
    for _ in 0..ROUNDS {
        given("ban-each-other", |store| async move {
            given_two_administrators(&store).await;
            let found = race(&store, |store, number| async move {
                let (caller, other) = (user_id(1 + number % 2), user_id(2 - number % 2));
                let admin = names(&["admin"]);
                store
                    .ban_user(by(caller, other, &admin), &ban(Some(caller)))
                    .await
            })
            .await;
            let winner = found
                .iter()
                .position(|result| *result != Ok(Written::Stale));
            let winner = winner.unwrap() % 2;
            for (number, result) in found.iter().enumerate() {
                let expected = if number % 2 == winner {
                    Written::Done(vec![])
                } else {
                    Written::Stale
                };
                assert_eq!(*result, Ok(expected), "{number}: {found:?}");
            }
            let winner = u8::try_from(winner).unwrap();
            let (stays, other) = (user_id(1 + winner), user_id(2 - winner));
            assert_eq!(store.find_ban(stays, at(2)).await, Ok(None));
            assert_eq!(
                store.find_ban(other, at(2)).await,
                Ok(Some(ban(Some(stays))))
            );
        });
    }
}

#[test]
fn adm_2_one_of_the_bans_at_the_same_time_gives_the_deleted_sessions() {
    given("bans", |store| async move {
        for n in [1, 2] {
            store.create_session(&session(n)).await.unwrap();
        }
        let found = race(&store, |store, _| async move {
            store
                .ban_user(system(user_id(1), &[]), &ban(None))
                .await
                .map(sorted)
        })
        .await;
        let (_, done) = one_winner(&found, &Ok(Written::Done(vec![])));
        let expected = [1, 2].map(|n| session(n).session.id).to_vec();
        assert_eq!(done, Ok(Written::Done(expected)));
        let listed = store.list_sessions(user_id(1), at(2)).await;
        assert_eq!(listed, Ok(vec![]));
        assert_eq!(store.find_ban(user_id(1), at(2)).await, Ok(Some(ban(None))));
    });
}

/// The database gives the deleted sessions in no fixed sequence.
fn sorted(written: Written<Vec<SessionId>>) -> Written<Vec<SessionId>> {
    match written {
        Written::Done(mut sessions) => {
            sessions.sort_unstable();
            Written::Done(sessions)
        }
        Written::Stale => Written::Stale,
    }
}

#[test]
fn adm_2_one_of_the_ends_of_a_ban_at_the_same_time_deletes_it() {
    given("unbans", |store| async move {
        let written = store.ban_user(system(user_id(1), &[]), &ban(None)).await;
        assert_eq!(written, Ok(Written::Done(vec![])));
        let found = race(&store, |store, _| async move {
            store.unban_user(system(user_id(1), &[]), at(2)).await
        })
        .await;
        let (_, done) = one_winner(&found, &Ok(Written::Done(false)));
        assert_eq!(done, Ok(Written::Done(true)));
        assert_eq!(store.find_ban(user_id(1), at(2)).await, Ok(None));
    });
}

fn link(n: u8, user: UserId) -> Challenge {
    Challenge {
        id: ChallengeId::new(at(0), [n; 10]).unwrap(),
        purpose: ChallengePurpose::PasswordReset,
        user_id: Some(user),
        secret_digest: None,
        attempts: 0,
        max_attempts: 1,
        created_at: at(0),
        expires_at: at(1000),
        consumed_at: None,
        denied_after_sign_in: None,
    }
}

/// Makes the account `10 + n` with the role `support` and with a link. The administrator 1 does
/// it, with the role `admin`.
async fn create(store: &SqliteStore, n: u8, email: &str) -> Result<Written<()>, StoreError> {
    let new = user(10 + n, email);
    let (roles, admin) = (names(&["support"]), names(&["admin"]));
    let link = link(10 + n, new.id);
    let account = NewAccount {
        user: &new,
        roles: &roles,
        link: Some(&link),
        authority: Some(Authority {
            caller: user_id(1),
            roles: &admin,
        }),
    };
    store.create_account(account, at(1)).await
}

/// Examines that the account `10 + n` has all its rows, or that it has no row.
async fn assert_account(store: &SqliteStore, n: u8, exists: bool) {
    let id = user_id(10 + n);
    let found = store.find_any_user(id, at(1)).await.unwrap();
    let roles = found.map(|found| found.roles);
    assert_eq!(roles, exists.then(|| names(&["support"])), "{n}");
    let claimed = store.claim_challenge(link(10 + n, id).id, at(1)).await;
    assert_eq!(claimed, Ok(exists), "{n}");
}

#[test]
fn adm_4_one_of_the_accounts_with_one_address_at_the_same_time_is_written() {
    given("accounts", |store| async move {
        given_roles(&store, 1, &["admin"]).await;
        let found = race(&store, |store, number| async move {
            create(&store, number, "Ada@example.com").await
        })
        .await;
        let (winner, done) = one_winner(&found, &Err(StoreError::Constraint));
        assert_eq!(done, Ok(Written::Done(())));
        for n in 0..CALLS {
            assert_account(&store, n, n == winner).await;
        }
        // No principal is there without its user. Thus the same identifiers are free again.
        for n in (0..CALLS).filter(|n| *n != winner) {
            let again = create(&store, n, &format!("new{n}@example.com")).await;
            assert_eq!(again, Ok(Written::Done(())));
        }
    });
}

async fn users(store: &SqliteStore, deleted: bool) -> u64 {
    let filter = UserFilter {
        deleted,
        ..UserFilter::default()
    };
    store.count_users(&filter, at(1)).await.unwrap()
}

/// One call removes the roles of the administrator 1, bans or deletes this user. Each other call
/// makes an account as this administrator. After the first call ended, no account is written.
#[test]
fn adm_1_no_account_is_written_after_the_end_of_its_administrator_at_the_same_time() {
    for round in 0..3 * ROUNDS {
        given("administrator-end", |store| async move {
            given_roles(&store, 1, &["admin"]).await;
            let found = race(&store, move |store, number| async move {
                if number != 3 {
                    let email = format!("new{number}@example.com");
                    return (create(&store, number, &email).await, None);
                }
                let (ada, admin) = (user_id(1), names(&["admin"]));
                let target = system(ada, &admin);
                let ended = match round % 3 {
                    0 => store.set_global_roles(target, &[], at(1)).await,
                    1 => {
                        let banned = store.ban_user(target, &ban(None)).await;
                        assert_eq!(banned, Ok(Written::Done(vec![])));
                        Ok(Written::Done(()))
                    }
                    _ => {
                        assert_eq!(store.delete_user(ada, at(1)).await, Ok(true));
                        Ok(Written::Done(()))
                    }
                };
                (ended, Some(users(&store, false).await))
            })
            .await;
            assert_eq!(found[3].0, Ok(Written::Done(())));
            let mut written = 0;
            for n in (0..CALLS).filter(|n| *n != 3) {
                let exists = match &found[usize::from(n)].0 {
                    Ok(Written::Done(())) => true,
                    Ok(Written::Stale) => false,
                    Err(error) => panic!("the call {n} gives {error:?}"),
                };
                written += u64::from(exists);
                assert_account(&store, n, exists).await;
            }
            // The administrator is also a user, if the first call did not delete this user.
            let all = written + u64::from(round % 3 != 2);
            assert_eq!(found[3].1, Some(all), "{round}: {found:?}");
            assert_eq!(users(&store, false).await, all);
        });
    }
}
