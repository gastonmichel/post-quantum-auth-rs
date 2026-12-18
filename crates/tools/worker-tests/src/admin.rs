//! The cases of the admin feature on D1 (QA-3), with no change of a case. Then the guards of
//! `AdminStore`, and its calls at the same time (ADM-1, ADM-2, ADM-4, STO-3). Each call is a
//! different request to the Worker. The tests of the SQLite store in
//! `crates/storage/sqlite/tests/kernel/admin_races.rs` give the same results.

use pqauth_admin::store::{
    AdminStore as _, Authority, NewAccount, StoredBan, Target, UserFilter, UserUpdate, Written,
};
use pqauth_core::challenge::{Challenge, ChallengePurpose, ChallengeStore as _};
use pqauth_core::session::SessionStore as _;
use pqauth_core::store::StoreError;
use pqauth_core::user::{User, UserStore as _};
use pqauth_store_d1::D1Store;
use pqauth_types::{ChallengeId, Email, UserId};
use worker::D1Database;

use crate::check::{Check, equal};
use crate::kernel::cases;
use crate::kernel_races::{REQUESTS, at, given, one_of, session, session_id, text, user, user_id};
use crate::races::race_of;
use crate::serve::Context;

cases! { qa_3_d1_runs_each_case_of_the_admin_suite, ADMIN_CASES;
    adm_1_set_global_roles_replaces_the_roles,
    adm_1_a_deleted_user_has_no_global_role,
    adm_1_a_change_with_roles_that_changed_after_the_read_writes_nothing,
    adm_1_a_change_of_a_deleted_user_or_by_a_deleted_administrator_writes_nothing,
    adm_1_a_change_by_a_banned_administrator_writes_nothing,
    adm_1_adm_4_a_change_of_a_user_who_changed_after_the_read_writes_nothing,
    adm_1_two_role_changes_at_the_same_time_write_one_time,
    adm_1_find_any_user_gives_the_roles_the_ban_and_the_time_of_the_deletion,
    adm_1_the_list_gives_the_pages_in_sequence_and_only_the_users_who_are_not_deleted,
    adm_1_the_pages_of_the_list_have_the_filter,
    adm_1_each_filter_of_the_list_is_also_a_filter_of_the_count,
    adm_1_the_filter_for_the_address_has_no_special_character,
    adm_1_update_user_changes_only_the_given_fields,
    adm_1_update_user_with_an_address_has_the_effects_of_set_user_email,
    adm_1_update_user_refuses_the_address_of_a_different_user,
    adm_2_ban_user_deletes_the_sessions_and_ends_the_open_sign_ins,
    adm_2_a_second_ban_replaces_the_first_ban,
    adm_2_a_ban_stops_at_its_end_time,
    adm_2_unban_user_deletes_only_a_ban_in_effect,
    sto_14_the_purge_of_an_administrator_keeps_the_ban,
    sto_14_the_purge_of_a_user_deletes_the_roles_and_the_ban,
    sto_19_count_purge_counts_the_roles_and_the_ban,
    adm_4_find_user_id_by_email_gives_only_an_active_user,
    adm_4_find_deleted_user_id_by_email_gives_only_a_deleted_user,
    adm_4_create_account_writes_the_user_the_roles_and_the_link,
    adm_4_a_create_account_that_fails_writes_nothing,
    adm_4_create_account_by_an_administrator_who_changed_writes_nothing,
    adm_4_two_create_accounts_at_the_same_time_write_one_user,
}

/// The start of the name of each operation of this module.
pub(crate) const PREFIX: &str = "admin_";

/// The count of the requests of one race.
const CALLS: u8 = 8;

/// The text of the result of a call that writes nothing.
const STALE: &str = "Ok(Stale)";
const DONE: &str = "Ok(Done(()))";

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

fn ban(by: Option<UserId>) -> Check<StoredBan> {
    Ok(StoredBan {
        reason: "a reason".to_owned(),
        banned_by: by,
        created_at: at(1)?,
        expires_at: None,
    })
}

fn name(new: &str) -> UserUpdate<'_> {
    UserUpdate {
        name: Some(Some(new)),
        email: None,
    }
}

fn link(n: u8, user: UserId) -> Check<Challenge> {
    Ok(Challenge {
        id: ChallengeId::new(at(0)?, [n; 10]).map_err(text)?,
        purpose: ChallengePurpose::PasswordReset,
        user_id: Some(user),
        secret_digest: None,
        attempts: 0,
        max_attempts: 1,
        created_at: at(0)?,
        expires_at: at(1000)?,
        consumed_at: None,
        denied_after_sign_in: None,
    })
}

/// Makes the account `10 + n` with the role `support` and with a link. The administrator 1 does
/// it, with the role `admin`.
async fn create(store: &D1Store, n: u8, email: &str) -> Check<String> {
    let new = user(10 + n, email)?;
    let (roles, admin) = (names(&["support"]), names(&["admin"]));
    let link = link(10 + n, new.id)?;
    let account = NewAccount {
        user: &new,
        roles: &roles,
        link: Some(&link),
        authority: Some(Authority {
            caller: user_id(1)?,
            roles: &admin,
        }),
    };
    Ok(text(store.create_account(account, at(1)?).await))
}

/// Examines that the account `10 + n` has all its rows, or that it has no row.
async fn account(store: &D1Store, n: u8, exists: bool) -> Check {
    let id = user_id(10 + n)?;
    let found = store.find_any_user(id, at(1)?).await.map_err(text)?;
    let roles = found.map(|found| found.roles);
    equal(&roles, &exists.then(|| names(&["support"])))?;
    let claimed = store.claim_challenge(link(10 + n, id)?.id, at(1)?).await;
    equal(&claimed, &Ok(exists))
}

async fn users(store: &D1Store) -> Check<u64> {
    let counted = store.count_users(&UserFilter::default(), at(1)?).await;
    counted.map_err(text)
}

/// Runs the operation of the request `number`. Gives the number, then the result.
pub(crate) async fn call(db: D1Database, operation: &str, number: &str) -> Check<String> {
    let store = D1Store::new(db);
    let number: u8 = number.parse().map_err(text)?;
    let (ada, now, admin) = (user_id(1)?, at(1)?, names(&["admin"]));
    // The two administrators of a change: the user 1 for an even number, and the user 2.
    let (caller, other) = (user_id(1 + number % 2)?, user_id(2 - number % 2)?);
    let found = match operation.trim_start_matches(PREFIX) {
        "roles" => {
            let new = names(&["admin", &format!("role_{number}")]);
            text(store.set_global_roles(system(ada, &[]), &new, now).await)
        }
        "row" => {
            let seen = user(1, "user@example.com")?;
            let target = Target {
                seen: Some(&seen),
                ..system(ada, &[])
            };
            let new = format!("name{number}");
            text(store.update_user(target, name(&new), now).await)
        }
        "address" => {
            let email = Email::new("Shared@example.com");
            let update = UserUpdate {
                name: Some(Some("New")),
                email: Some(&email),
            };
            let target = user_id(10 + number)?;
            text(store.update_user(system(target, &[]), update, now).await)
        }
        "remove" => {
            let target = by(caller, other, &admin);
            text(store.set_global_roles(target, &[], now).await)
        }
        "ban_other" => {
            let ban = ban(Some(caller))?;
            text(store.ban_user(by(caller, other, &admin), &ban).await)
        }
        "ban" => {
            // The database gives the deleted sessions in no fixed sequence.
            let mut written = store.ban_user(system(ada, &[]), &ban(None)?).await;
            if let Ok(Written::Done(sessions)) = &mut written {
                sessions.sort_unstable();
            }
            text(written)
        }
        "unban" => text(store.unban_user(system(ada, &[]), at(2)?).await),
        "account" => create(&store, number, "Ada@example.com").await?,
        // The request 3 ends the administrator, and it then counts the users.
        "end_roles" | "end_ban" | "end_delete" if number == 3 => {
            let target = system(ada, &admin);
            let ended = if operation.ends_with("roles") {
                text(store.set_global_roles(target, &[], now).await)
            } else if operation.ends_with("ban") {
                text(store.ban_user(target, &ban(None)?).await)
            } else {
                text(store.delete_user(ada, now).await)
            };
            format!("{ended} {}", users(&store).await?)
        }
        "end_roles" | "end_ban" | "end_delete" => {
            create(&store, number, &format!("new{number}@example.com")).await?
        }
        _ => return Err(format!("no operation {operation}")),
    };
    Ok(format!("{number} {found}"))
}

/// Runs the requests at the same time. Gives the result of the request `n` at the index `n`.
async fn race(context: &Context, operation: &str) -> Check<Vec<String>> {
    let found = race_of(context, &format!("{PREFIX}{operation}"), REQUESTS).await?;
    // The sequence of the rows is the sequence of the numbers, because each number is one digit.
    let rows = found.iter().map(|row| row.split_once(' '));
    let rows = rows.map(|row| row.map(|(_, found)| found.to_owned()));
    rows.collect::<Option<_>>()
        .ok_or_else(|| "a request has no result".to_owned())
}

/// Gives the number of the one request with a result that is not `lost`, and the result. Each
/// other request must have the result `lost`.
fn one_winner(found: &[String], lost: &str) -> Check<(u8, String)> {
    let winner = (0..).zip(found).find(|(_, result)| *result != lost);
    let (number, won) = winner.ok_or_else(|| text(found))?;
    let mut sorted = found.to_vec();
    sorted.sort();
    equal(&sorted, &one_of(won, lost))?;
    Ok((number, won.clone()))
}

/// Gives the roles `roles` to the user `n`, who has no role.
async fn given_roles(store: &D1Store, n: u8, roles: &[&str]) -> Check {
    let (user, roles) = (user_id(n)?, names(roles));
    let written = store.set_global_roles(system(user, &[]), &roles, at(0)?);
    equal(&written.await, &Ok(Written::Done(())))
}

/// Makes the user 2. The users 1 and 2 are administrators.
async fn given_two_administrators(context: &Context) -> Check<D1Store> {
    let store = given(context).await?;
    let second = user(2, "second@example.com")?;
    equal(&store.create_user(&second, at(0)?).await, &Ok(()))?;
    given_roles(&store, 1, &["admin"]).await?;
    given_roles(&store, 2, &["admin"]).await?;
    Ok(store)
}

/// The roles that a feature reads are in alphabetical sequence with no duplicate.
pub(crate) async fn adm_1_a_change_with_different_roles_of_the_same_count_or_in_a_different_sequence_is_stale(
    context: Context,
) -> Check {
    let store = given(&context).await?;
    given_roles(&store, 1, &["admin", "support"]).await?;
    let (ada, now) = (user_id(1)?, at(1)?);
    for roles in [
        &["admin", "writer"][..],
        &["support", "writer"],
        &["support", "admin"],
        &["admin", "admin"],
        &["support", "support"],
    ] {
        let roles = names(roles);
        let target = system(ada, &roles);
        let new = user(3, "new@example.com")?;
        let new = NewAccount {
            user: &new,
            roles: &[],
            link: None,
            authority: Some(Authority {
                caller: ada,
                roles: &roles,
            }),
        };
        let found = [
            text(
                store
                    .set_global_roles(target, &names(&["other"]), now)
                    .await,
            ),
            text(store.update_user(target, name("Ada"), now).await),
            text(store.ban_user(target, &ban(None)?).await),
            text(store.unban_user(target, now).await),
            text(store.create_account(new, now).await),
        ];
        equal(&found.to_vec(), &names(&[STALE; 5]))?;
    }
    let found = store.find_any_user(ada, now).await.map_err(text)?;
    let found = found.map(|found| (found.user, found.roles, found.ban));
    let expected = (
        user(1, "user@example.com")?,
        names(&["admin", "support"]),
        None,
    );
    equal(&found, &Some(expected))?;
    equal(&store.find_user(user_id(3)?).await, &Ok(None))
}

/// The row of the feature is the row of the user with its identifier, and that user is not deleted.
pub(crate) async fn adm_1_a_change_with_the_row_of_a_deleted_or_unknown_user_is_stale(
    context: Context,
) -> Check {
    let store = given(&context).await?;
    let second = user(2, "second@example.com")?;
    equal(&store.create_user(&second, at(0)?).await, &Ok(()))?;
    let (ada, now) = (user_id(1)?, at(1)?);
    let change = async |seen: &User| {
        let target = Target {
            seen: Some(seen),
            ..system(ada, &[])
        };
        let written = store.update_user(target, name("Ada"), now).await;
        written.map(|written| written != Written::Stale)
    };
    // The user 3 is unknown, and the row has the values of the user 2.
    let unknown = User {
        id: user_id(3)?,
        ..second.clone()
    };
    equal(&change(&unknown).await, &Ok(false))?;
    equal(&change(&second).await, &Ok(true))?;
    equal(&store.delete_user(second.id, now).await, &Ok(true))?;
    equal(&change(&second).await, &Ok(false))
}

pub(crate) async fn adm_1_one_of_the_role_changes_at_the_same_time_writes_its_roles(
    context: Context,
) -> Check {
    let store = given(&context).await?;
    let (winner, done) = one_winner(&race(&context, "roles").await?, STALE)?;
    equal(&done.as_str(), &DONE)?;
    let expected = names(&["admin", &format!("role_{winner}")]);
    equal(&store.find_global_roles(user_id(1)?).await, &Ok(expected))
}

pub(crate) async fn adm_1_one_of_the_changes_of_one_row_at_the_same_time_is_written(
    context: Context,
) -> Check {
    let store = given(&context).await?;
    let (winner, done) = one_winner(&race(&context, "row").await?, STALE)?;
    equal(&done.as_str(), &"Ok(Done((None, [])))")?;
    let expected = User {
        name: Some(format!("name{winner}")),
        ..user(1, "user@example.com")?
    };
    equal(&store.find_user(user_id(1)?).await, &Ok(Some(expected)))
}

/// Each request gives the same address to a different user.
pub(crate) async fn adm_1_one_of_the_users_gets_an_address_at_the_same_time(
    context: Context,
) -> Check {
    let store = given(&context).await?;
    let old = |n: u8| format!("old{n}@example.com");
    for n in 0..CALLS {
        let new = user(10 + n, &old(n))?;
        equal(&store.create_user(&new, at(0)?).await, &Ok(()))?;
    }
    let found = race(&context, "address").await?;
    let (winner, done) = one_winner(&found, "Err(Constraint)")?;
    let replaced = (Some(Email::new(old(winner))), Vec::<()>::new());
    equal(&done, &text(Ok::<_, StoreError>(Written::Done(replaced))))?;
    for n in 0..CALLS {
        let expected = if n == winner {
            User {
                email_verified_at: Some(at(1)?),
                name: Some("New".to_owned()),
                ..user(10 + n, "Shared@example.com")?
            }
        } else {
            user(10 + n, &old(n))?
        };
        let found = store.find_user(user_id(10 + n)?).await;
        equal(&found, &Ok(Some(expected)))?;
    }
    Ok(())
}

/// The requests with an even number are requests of the administrator 1, and the other requests are
/// requests of the administrator 2. Each one removes the roles of the other administrator.
pub(crate) async fn adm_1_one_of_two_administrators_who_remove_the_roles_of_each_other_stays(
    context: Context,
) -> Check {
    let store = given_two_administrators(&context).await?;
    let (winner, done) = one_winner(&race(&context, "remove").await?, STALE)?;
    equal(&done.as_str(), &DONE)?;
    let stays = store.find_global_roles(user_id(1 + winner % 2)?).await;
    equal(&stays, &Ok(names(&["admin"])))?;
    let other = store.find_global_roles(user_id(2 - winner % 2)?).await;
    equal(&other, &Ok(vec![]))
}

/// As the test before, but each administrator bans the other one. The second ban of the same
/// administrator replaces the first one. Thus each request of one administrator wins.
pub(crate) async fn adm_2_one_of_two_administrators_who_ban_each_other_stays(
    context: Context,
) -> Check {
    let store = given_two_administrators(&context).await?;
    let found = race(&context, "ban_other").await?;
    let winner = u8::from(found.first().is_some_and(|result| result == STALE));
    let expected = (0..CALLS).map(|n| {
        if n % 2 == winner {
            "Ok(Done([]))"
        } else {
            STALE
        }
    });
    equal(&found, &expected.map(str::to_owned).collect())?;
    let (stays, other) = (user_id(1 + winner)?, user_id(2 - winner)?);
    equal(&store.find_ban(stays, at(2)?).await, &Ok(None))?;
    let expected = ban(Some(stays))?;
    equal(&store.find_ban(other, at(2)?).await, &Ok(Some(expected)))
}

pub(crate) async fn adm_2_one_of_the_bans_at_the_same_time_gives_the_deleted_sessions(
    context: Context,
) -> Check {
    let store = given(&context).await?;
    for n in [1, 2] {
        equal(&store.create_session(&session(n)?).await, &Ok(()))?;
    }
    let (_, done) = one_winner(&race(&context, "ban").await?, "Ok(Done([]))")?;
    let expected = vec![session_id(1)?, session_id(2)?];
    equal(&done, &text(Ok::<_, StoreError>(Written::Done(expected))))?;
    let listed = store.list_sessions(user_id(1)?, at(2)?).await;
    equal(&listed, &Ok(vec![]))?;
    let found = store.find_ban(user_id(1)?, at(2)?).await;
    equal(&found, &Ok(Some(ban(None)?)))
}

pub(crate) async fn adm_2_one_of_the_ends_of_a_ban_at_the_same_time_deletes_it(
    context: Context,
) -> Check {
    let store = given(&context).await?;
    let written = store.ban_user(system(user_id(1)?, &[]), &ban(None)?).await;
    equal(&written, &Ok(Written::Done(vec![])))?;
    let (_, done) = one_winner(&race(&context, "unban").await?, "Ok(Done(false))")?;
    equal(&done.as_str(), &"Ok(Done(true))")?;
    equal(&store.find_ban(user_id(1)?, at(2)?).await, &Ok(None))
}

pub(crate) async fn adm_4_one_of_the_accounts_with_one_address_at_the_same_time_is_written(
    context: Context,
) -> Check {
    let store = given(&context).await?;
    given_roles(&store, 1, &["admin"]).await?;
    let found = race(&context, "account").await?;
    let (winner, done) = one_winner(&found, "Err(Constraint)")?;
    equal(&done.as_str(), &DONE)?;
    for n in 0..CALLS {
        account(&store, n, n == winner).await?;
    }
    // No principal is there without its user. Thus the same identifiers are free again.
    for n in (0..CALLS).filter(|n| *n != winner) {
        let again = create(&store, n, &format!("new{n}@example.com")).await?;
        equal(&again.as_str(), &DONE)?;
    }
    Ok(())
}

/// The request 3 ends the administrator 1 with `operation`. Each other request makes an account as
/// this administrator. After the request 3 ended, no account is written. `stays` is the count of
/// the administrators who are not deleted after the request.
async fn no_account_after(context: &Context, operation: &str, ended: &str, stays: u64) -> Check {
    let store = given(context).await?;
    given_roles(&store, 1, &["admin"]).await?;
    let found = race(context, operation).await?;
    let mut written = 0;
    for (n, result) in (0..).zip(&found).filter(|(n, _)| *n != 3) {
        let exists = result == DONE;
        if !exists {
            equal(&result.as_str(), &STALE)?;
        }
        written += u64::from(exists);
        account(&store, n, exists).await?;
    }
    let all = written + stays;
    equal(&found.get(3), &Some(&format!("{ended} {all}")))?;
    equal(&users(&store).await?, &all)
}

pub(crate) async fn adm_1_no_account_is_written_after_the_end_of_the_roles_at_the_same_time(
    context: Context,
) -> Check {
    no_account_after(&context, "end_roles", DONE, 1).await
}

pub(crate) async fn adm_1_no_account_is_written_after_the_ban_of_its_administrator_at_the_same_time(
    context: Context,
) -> Check {
    no_account_after(&context, "end_ban", "Ok(Done([]))", 1).await
}

pub(crate) async fn sto_19_no_account_is_written_after_the_deletion_of_its_administrator_at_the_same_time(
    context: Context,
) -> Check {
    no_account_after(&context, "end_delete", "Ok(true)", 0).await
}
