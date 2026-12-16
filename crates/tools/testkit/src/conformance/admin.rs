//! The cases of `AdminStore` (ADM-1, ADM-2).

use pqauth_admin::store::{
    AdminStore, Authority, NewAccount, StoredBan, StoredUser, Target, UserFilter, UserUpdate,
    Written,
};
use pqauth_core::challenge::{ChallengePurpose, ChallengeStore};
use pqauth_core::device::DeviceStore as _;
use pqauth_core::session::SessionStore as _;
use pqauth_core::store::StoreError;
use pqauth_core::user::{User, UserStore as _};
use pqauth_types::{Email, SessionId, Timestamp, UserId};

use super::ConformanceStore;
use super::fixtures::{
    Challenge, at, challenge, challenge_id, device, given_session, given_user, session_id, user,
    user_id,
};
use super::join::join_all;

/// The name of each case that uses the admin feature (ADM-1, STO-2).
pub const ADMIN_CASES: &[&str] = &[
    "adm_1_set_global_roles_replaces_the_roles",
    "adm_1_a_deleted_user_has_no_global_role",
    "adm_1_a_change_with_roles_that_changed_after_the_read_writes_nothing",
    "adm_1_a_change_of_a_deleted_user_or_by_a_deleted_administrator_writes_nothing",
    "adm_1_a_change_by_a_banned_administrator_writes_nothing",
    "adm_1_adm_4_a_change_of_a_user_who_changed_after_the_read_writes_nothing",
    "adm_1_two_role_changes_at_the_same_time_write_one_time",
    "adm_1_find_any_user_gives_the_roles_the_ban_and_the_time_of_the_deletion",
    "adm_1_the_list_gives_the_pages_in_sequence_and_only_the_users_who_are_not_deleted",
    "adm_1_the_pages_of_the_list_have_the_filter",
    "adm_1_each_filter_of_the_list_is_also_a_filter_of_the_count",
    "adm_1_the_filter_for_the_address_has_no_special_character",
    "adm_1_update_user_changes_only_the_given_fields",
    "adm_1_update_user_with_an_address_has_the_effects_of_set_user_email",
    "adm_1_update_user_refuses_the_address_of_a_different_user",
    "adm_2_ban_user_deletes_the_sessions_and_ends_the_open_sign_ins",
    "adm_2_a_second_ban_replaces_the_first_ban",
    "adm_2_a_ban_stops_at_its_end_time",
    "adm_2_unban_user_deletes_only_a_ban_in_effect",
    "sto_14_the_purge_of_an_administrator_keeps_the_ban",
    "sto_14_the_purge_of_a_user_deletes_the_roles_and_the_ban",
    "sto_19_count_purge_counts_the_roles_and_the_ban",
    "adm_4_find_user_id_by_email_gives_only_an_active_user",
    "adm_4_find_deleted_user_id_by_email_gives_only_a_deleted_user",
    "adm_4_create_account_writes_the_user_the_roles_and_the_link",
    "adm_4_a_create_account_that_fails_writes_nothing",
    "adm_4_create_account_by_an_administrator_who_changed_writes_nothing",
    "adm_4_two_create_accounts_at_the_same_time_write_one_user",
];

const MANY: u32 = 100;

fn names(names: &[&str]) -> Vec<String> {
    names.iter().map(|name| (*name).to_owned()).collect()
}

fn ban(by: Option<UserId>, seconds: i64, until: Option<i64>) -> StoredBan {
    StoredBan {
        reason: format!("reason é {seconds}\nline 2"),
        banned_by: by,
        created_at: at(seconds),
        expires_at: until.map(at),
    }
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

/// The target of a server-side call that depends on the row `user`, for a user with no role.
fn seen(user: &User) -> Target<'_> {
    Target {
        seen: Some(user),
        ..system(user.id, &[])
    }
}

/// Gives the roles `new` to a user with no role.
async fn given_roles<S: AdminStore>(store: &S, user: UserId, new: &[&str]) {
    let written = store
        .set_global_roles(system(user, &[]), &names(new), at(0))
        .await;
    assert_eq!(written, Ok(Written::Done(())));
}

async fn given_ban<S: AdminStore>(store: &S, user: UserId, ban: &StoredBan) {
    let roles = store.find_global_roles(user).await.unwrap();
    let written = store.ban_user(system(user, &roles), ban).await.unwrap();
    assert!(matches!(written, Written::Done(_)));
}

async fn find<S: AdminStore>(store: &S, user: UserId, now: Timestamp) -> StoredUser {
    store.find_any_user(user, now).await.unwrap().unwrap()
}

/// Runs each change of `target`, and makes sure that none of them writes (ADM-1).
async fn assert_stale<S: AdminStore>(store: &S, target: Target<'_>) {
    let before = store.find_any_user(target.user, at(5)).await.unwrap();
    let roles = store
        .set_global_roles(target, &names(&["other"]), at(5))
        .await;
    assert_eq!(roles, Ok(Written::Stale));
    let email = Email::new("stale@example.com");
    let update = UserUpdate {
        name: Some(Some("Stale")),
        email: Some(&email),
    };
    assert_eq!(
        store.update_user(target, update, at(5)).await,
        Ok(Written::Stale)
    );
    let written = store.ban_user(target, &ban(None, 5, None)).await;
    assert_eq!(written, Ok(Written::Stale));
    let written = store.unban_user(target, at(5)).await;
    assert_eq!(written, Ok(Written::Stale));
    let after = store.find_any_user(target.user, at(5)).await.unwrap();
    assert_eq!(after, before);
}

/// ADM-1: the new roles replace each role, and an empty list removes them.
pub async fn adm_1_set_global_roles_replaces_the_roles<S: ConformanceStore<Store: AdminStore>>(
    case: S,
) {
    let store = case.store();
    let ada = given_user(store, 1).await.id;
    let bob = given_user(store, 2).await.id;
    assert_eq!(store.find_global_roles(ada).await, Ok(vec![]));
    given_roles(store, ada, &["support", "admin"]).await;
    given_roles(store, bob, &["support"]).await;
    let mut before = names(&["admin", "support"]);
    for new in [&["a", "support", "z_2"][..], &[]] {
        let new = names(new);
        let written = store
            .set_global_roles(system(ada, &before), &new, at(1))
            .await;
        assert_eq!(written, Ok(Written::Done(())));
        assert_eq!(store.find_global_roles(ada).await, Ok(new.clone()));
        before = new;
    }
    assert_eq!(store.find_global_roles(bob).await, Ok(names(&["support"])));
}

/// STO-19: the roles of a deleted user do not operate. The rows stay.
pub async fn adm_1_a_deleted_user_has_no_global_role<S: ConformanceStore<Store: AdminStore>>(
    case: S,
) {
    let store = case.store();
    let ada = given_user(store, 1).await.id;
    given_roles(store, ada, &["admin"]).await;
    assert_eq!(store.delete_user(ada, at(1)).await, Ok(true));
    assert_eq!(store.find_global_roles(ada).await, Ok(vec![]));
    assert_eq!(store.restore_user(ada).await, Ok(true));
    assert_eq!(store.find_global_roles(ada).await, Ok(names(&["admin"])));
    assert_eq!(store.find_global_roles(user_id(9)).await, Ok(vec![]));
}

/// ADM-1: the batch compares the roles of the two users with the roles that the feature read.
pub async fn adm_1_a_change_with_roles_that_changed_after_the_read_writes_nothing<
    S: ConformanceStore<Store: AdminStore>,
>(
    case: S,
) {
    let store = case.store();
    let ada = given_user(store, 1).await.id;
    let bob = given_user(store, 2).await.id;
    given_roles(store, ada, &["admin"]).await;
    given_roles(store, bob, &["support", "writer"]).await;
    given_ban(store, bob, &ban(None, 1, None)).await;
    let (admin, both) = (names(&["admin"]), names(&["support", "writer"]));
    let target = |caller, roles, caller_roles| Target {
        user: bob,
        roles,
        authority: Some(Authority {
            caller,
            roles: caller_roles,
        }),
        seen: None,
    };
    let (one, more) = (names(&["support"]), names(&["admin", "support", "writer"]));
    for other in [&[][..], &one, &more] {
        assert_stale(store, target(ada, other, &admin)).await;
    }
    for other in [&[][..], &one, &more] {
        assert_stale(store, target(ada, &both, other)).await;
    }
    let written = store
        .set_global_roles(target(ada, &both, &admin), &names(&["support"]), at(5))
        .await;
    assert_eq!(written, Ok(Written::Done(())));
}

/// STO-19: the two users of a change must not be deleted.
pub async fn adm_1_a_change_of_a_deleted_user_or_by_a_deleted_administrator_writes_nothing<
    S: ConformanceStore<Store: AdminStore>,
>(
    case: S,
) {
    let store = case.store();
    let ada = given_user(store, 1).await.id;
    let bob = given_user(store, 2).await.id;
    let eve = given_user(store, 3).await.id;
    given_roles(store, ada, &["admin"]).await;
    let admin = names(&["admin"]);
    let target = |user| Target {
        user,
        roles: &[],
        authority: Some(Authority {
            caller: ada,
            roles: &admin,
        }),
        seen: None,
    };
    assert_eq!(store.delete_user(bob, at(1)).await, Ok(true));
    assert_stale(store, target(bob)).await;
    assert_stale(store, system(bob, &[])).await;
    assert_stale(store, target(user_id(9))).await;
    assert_eq!(store.delete_user(ada, at(1)).await, Ok(true));
    assert_stale(store, target(eve)).await;
}

/// ADM-2: a ban of the administrator at the same time stops the change.
pub async fn adm_1_a_change_by_a_banned_administrator_writes_nothing<
    S: ConformanceStore<Store: AdminStore>,
>(
    case: S,
) {
    let store = case.store();
    let ada = given_user(store, 1).await.id;
    let bob = given_user(store, 2).await.id;
    given_roles(store, ada, &["admin"]).await;
    given_ban(store, ada, &ban(None, 1, Some(10))).await;
    let admin = names(&["admin"]);
    let target = Target {
        user: bob,
        roles: &[],
        authority: Some(Authority {
            caller: ada,
            roles: &admin,
        }),
        seen: None,
    };
    let update = UserUpdate {
        name: Some(None),
        email: None,
    };
    assert_eq!(
        store.update_user(target, update, at(9)).await,
        Ok(Written::Stale)
    );
    assert_eq!(
        store.ban_user(target, &ban(Some(ada), 9, None)).await,
        Ok(Written::Stale)
    );
    assert_eq!(store.unban_user(target, at(9)).await, Ok(Written::Stale));
    let written = store.set_global_roles(target, &admin, at(9)).await;
    assert_eq!(written, Ok(Written::Stale));
    let written = store.update_user(target, update, at(10)).await;
    assert!(matches!(written, Ok(Written::Done(_))), "{written:?}");
}

/// ADM-1, ADM-4: the batch compares the name, the address and the verification with the row that
/// the feature read, if the feature gives this row.
pub async fn adm_1_adm_4_a_change_of_a_user_who_changed_after_the_read_writes_nothing<
    S: ConformanceStore<Store: AdminStore>,
>(
    case: S,
) {
    let store = case.store();
    let ada = given_user(store, 1).await;
    let empty = User {
        id: user_id(2),
        email: None,
        email_verified_at: None,
        name: None,
    };
    store.create_user(&empty, at(0)).await.unwrap();
    for old in [
        User {
            name: Some(String::from("Old")),
            ..ada.clone()
        },
        User {
            name: None,
            ..ada.clone()
        },
        User {
            email: Some(Email::new("old@example.com")),
            ..ada.clone()
        },
        User {
            email: None,
            ..ada.clone()
        },
        User {
            email_verified_at: None,
            ..ada.clone()
        },
        User {
            email_verified_at: Some(at(-9)),
            ..ada.clone()
        },
        User {
            email: Some(Email::new("old@example.com")),
            ..empty.clone()
        },
        User {
            name: Some(String::from("Old")),
            ..empty.clone()
        },
    ] {
        assert_stale(store, seen(&old)).await;
    }
    for user in [&ada, &empty] {
        let written = store
            .set_global_roles(seen(user), &names(&["admin"]), at(5))
            .await;
        assert_eq!(written, Ok(Written::Done(())));
    }
}

/// ADM-1, STO-3: each batch compares the roles after its lock.
pub async fn adm_1_two_role_changes_at_the_same_time_write_one_time<
    S: ConformanceStore<Store: AdminStore>,
>(
    case: S,
) {
    let store = case.store();
    let ada = given_user(store, 1).await.id;
    let new: Vec<_> = (0..8).map(|n| names(&[&format!("role_{n}")])).collect();
    let writes = new
        .iter()
        .map(|new| store.set_global_roles(system(ada, &[]), new, at(1)));
    let written = join_all(writes.collect()).await;
    let done: Vec<_> = written
        .iter()
        .zip(&new)
        .filter(|(written, _)| **written == Ok(Written::Done(())))
        .collect();
    assert_eq!(done.len(), 1, "{written:?}");
    let stale = written.iter().filter(|w| **w == Ok(Written::Stale));
    assert_eq!(stale.count(), 7);
    let expected = done[0].1.clone();
    assert_eq!(store.find_global_roles(ada).await, Ok(expected));
}

/// ADM-1: the row of an administrator has each value, also for a deleted user.
pub async fn adm_1_find_any_user_gives_the_roles_the_ban_and_the_time_of_the_deletion<
    S: ConformanceStore<Store: AdminStore>,
>(
    case: S,
) {
    let store = case.store();
    let admin = given_user(store, 1).await.id;
    let ada = user(2, Some("Ada@example.com"));
    store.create_user(&ada, at(-7)).await.unwrap();
    let empty = User {
        id: user_id(3),
        email: None,
        email_verified_at: None,
        name: None,
    };
    store.create_user(&empty, at(3)).await.unwrap();
    given_roles(store, ada.id, &["support", "admin"]).await;
    let note = ban(Some(admin), 2, Some(50));
    given_ban(store, ada.id, &note).await;
    let mut expected = StoredUser {
        user: ada.clone(),
        created_at: at(-7),
        deleted_at: None,
        roles: names(&["admin", "support"]),
        ban: Some(note),
    };
    assert_eq!(find(store, ada.id, at(4)).await, expected);
    assert_eq!(store.delete_user(ada.id, at(4)).await, Ok(true));
    expected.deleted_at = Some(at(4));
    assert_eq!(find(store, ada.id, at(4)).await, expected);
    let found = find(store, empty.id, at(4)).await;
    assert_eq!(found.user, empty);
    assert_eq!((found.roles, found.ban), (vec![], None));
    assert_eq!(store.find_any_user(user_id(9), at(4)).await, Ok(None));
}

async fn ids<S: AdminStore>(
    store: &S,
    filter: &UserFilter,
    after: Option<UserId>,
    limit: u32,
) -> Vec<UserId> {
    let rows = store.list_users(filter, at(5), after, limit).await.unwrap();
    rows.iter().map(|row| row.user.id).collect()
}

/// ADM-1, API-8: the limit counts the users, not the roles.
pub async fn adm_1_the_list_gives_the_pages_in_sequence_and_only_the_users_who_are_not_deleted<
    S: ConformanceStore<Store: AdminStore>,
>(
    case: S,
) {
    let store = case.store();
    for n in [3, 1, 5, 2, 4] {
        given_user(store, n).await;
    }
    given_roles(store, user_id(1), &["a", "b", "c"]).await;
    assert_eq!(store.delete_user(user_id(3), at(1)).await, Ok(true));
    let all = UserFilter::default();
    assert_eq!(ids(store, &all, None, 2).await, [user_id(1), user_id(2)]);
    let next = ids(store, &all, Some(user_id(2)), 2).await;
    assert_eq!(next, [user_id(4), user_id(5)]);
    assert_eq!(ids(store, &all, Some(user_id(5)), 2).await.len(), 0);
    let rows = store.list_users(&all, at(5), None, 1).await.unwrap();
    assert_eq!(rows, [find(store, user_id(1), at(5)).await]);
    let deleted = UserFilter {
        deleted: true,
        ..UserFilter::default()
    };
    let rows = store.list_users(&deleted, at(5), None, MANY).await.unwrap();
    assert_eq!(rows, [find(store, user_id(3), at(5)).await]);
    assert_eq!(rows[0].deleted_at, Some(at(1)));
}

/// ADM-1, API-8: a page with a filter has only users of the filter, also after a cursor.
pub async fn adm_1_the_pages_of_the_list_have_the_filter<S: ConformanceStore<Store: AdminStore>>(
    case: S,
) {
    let store = case.store();
    for n in 1..=7 {
        let id = given_user(store, n).await.id;
        if n % 2 == 1 {
            given_roles(store, id, &["support", "writer"]).await;
        }
    }
    let filter = UserFilter {
        role: Some(String::from("support")),
        ..UserFilter::default()
    };
    assert_eq!(ids(store, &filter, None, 2).await, [user_id(1), user_id(3)]);
    let next = ids(store, &filter, Some(user_id(3)), 2).await;
    assert_eq!(next, [user_id(5), user_id(7)]);
    assert_eq!(store.count_users(&filter, at(5)).await, Ok(4));
    let rows = store.list_users(&filter, at(5), None, 1).await.unwrap();
    assert_eq!(rows[0].roles, ["support", "writer"]);
}

/// ADM-1: the list and the count have the same filters, and the filters add together.
pub async fn adm_1_each_filter_of_the_list_is_also_a_filter_of_the_count<
    S: ConformanceStore<Store: AdminStore>,
>(
    case: S,
) {
    let store = case.store();
    for (n, email) in [
        (1, Some("Ada@example.com")),
        (2, Some("adam@example.com")),
        (3, Some("bob@example.com")),
        (4, None),
        (5, Some("ada.old@example.com")),
        (6, Some("ad@example.com")),
    ] {
        store.create_user(&user(n, email), at(0)).await.unwrap();
    }
    given_roles(store, user_id(1), &["support"]).await;
    given_roles(store, user_id(3), &["admin", "support"]).await;
    given_ban(store, user_id(2), &ban(None, 1, None)).await;
    given_ban(store, user_id(3), &ban(None, 1, Some(6))).await;
    // This ban is not in effect at the time of the list.
    given_ban(store, user_id(6), &ban(None, 1, Some(5))).await;
    assert_eq!(store.delete_user(user_id(5), at(1)).await, Ok(true));
    let filter = |email: Option<&str>, role: Option<&str>, banned, deleted| UserFilter {
        email: email.map(str::to_owned),
        role: role.map(str::to_owned),
        banned,
        deleted,
    };
    let cases: [(UserFilter, &[u8]); 12] = [
        (filter(None, None, None, false), &[1, 2, 3, 4, 6]),
        (filter(None, None, None, true), &[5]),
        (filter(Some("ada"), None, None, false), &[1, 2]),
        (filter(Some("ada"), None, None, true), &[5]),
        (filter(Some("ada@example.com"), None, None, false), &[1]),
        (filter(Some("da@"), None, None, false), &[]),
        (filter(None, Some("support"), None, false), &[1, 3]),
        (filter(None, Some("suppor"), None, false), &[]),
        (filter(None, None, Some(true), false), &[2, 3]),
        (filter(None, None, Some(false), false), &[1, 4, 6]),
        (filter(None, Some("support"), Some(true), false), &[3]),
        (filter(Some("b"), Some("support"), Some(false), false), &[]),
    ];
    for (filter, expected) in cases {
        let expected: Vec<_> = expected.iter().map(|n| user_id(*n)).collect();
        assert_eq!(
            ids(store, &filter, None, MANY).await,
            expected,
            "{filter:?}"
        );
        let count = u64::try_from(expected.len()).unwrap();
        let counted = store.count_users(&filter, at(5)).await;
        assert_eq!(counted, Ok(count), "{filter:?}");
    }
}

/// ADM-1: `%`, `_` and `\` have a special meaning in a SQL pattern, and `*`, `?` and `[` in a
/// pattern of SQLite. In the filter, each of them is usual text.
pub async fn adm_1_the_filter_for_the_address_has_no_special_character<
    S: ConformanceStore<Store: AdminStore>,
>(
    case: S,
) {
    let store = case.store();
    let starts = ["a_b", "a%b", "a\\b", "a*b", "a?b", "a[b", "axb", "é_x"];
    for (n, start) in (1..).zip(starts) {
        let email = format!("{start}@example.com");
        store
            .create_user(&user(n, Some(&email)), at(0))
            .await
            .unwrap();
    }
    for (n, start) in (1..).zip(starts) {
        let filter = UserFilter {
            email: Some(start.to_owned()),
            ..UserFilter::default()
        };
        assert_eq!(
            ids(store, &filter, None, MANY).await,
            [user_id(n)],
            "{start}"
        );
        assert_eq!(store.count_users(&filter, at(5)).await, Ok(1), "{start}");
    }
}

/// ADM-1: a field that is not given stays, and a change of only the name revokes nothing.
pub async fn adm_1_update_user_changes_only_the_given_fields<
    S: ConformanceStore<Store: AdminStore>,
>(
    case: S,
) {
    let store = case.store();
    let ada = given_user(store, 1).await;
    let bob = given_user(store, 2).await;
    given_session(store, 1, ada.id).await;
    let target = system(ada.id, &[]);
    for name in [Some("New é"), None] {
        let update = UserUpdate {
            name: Some(name),
            email: None,
        };
        let written = store.update_user(target, update, at(1)).await;
        assert_eq!(written, Ok(Written::Done((None, vec![]))));
        let found = store.find_user(ada.id).await.unwrap().unwrap();
        let expected = User {
            name: name.map(str::to_owned),
            ..ada.clone()
        };
        assert_eq!(found, expected);
    }
    assert_eq!(store.list_sessions(ada.id, at(1)).await.unwrap().len(), 1);
    assert_eq!(store.find_user(bob.id).await, Ok(Some(bob)));
}

/// CRD-6, ADM-1: the new address is verified, and the sessions, the devices and the open sign-ins
/// of only this user stop.
pub async fn adm_1_update_user_with_an_address_has_the_effects_of_set_user_email<
    S: ConformanceStore<Store: AdminStore>,
>(
    case: S,
) {
    let store = case.store();
    let ada = given_user(store, 1).await;
    let bob = given_user(store, 2).await;
    for (n, owner) in [(1, ada.id), (2, bob.id)] {
        given_session(store, n, owner).await;
        store.create_device(&device(n, owner)).await.unwrap();
        for (n, purpose) in [
            (n, ChallengePurpose::EmailChangeApprove),
            (10 + n, ChallengePurpose::DeviceConfirmation),
        ] {
            let link = Challenge {
                purpose,
                ..challenge(n, Some(owner))
            };
            store.create_challenge(&link).await.unwrap();
        }
    }
    let email = Email::new("Ada.New@example.com");
    let update = UserUpdate {
        name: Some(Some("Ada")),
        email: Some(&email),
    };
    let written = store.update_user(system(ada.id, &[]), update, at(5)).await;
    let replaced = (ada.email.clone(), vec![session_id(1)]);
    assert_eq!(written, Ok(Written::Done(replaced)));
    let found = store.find_user(ada.id).await.unwrap().unwrap();
    let expected = User {
        id: ada.id,
        email: Some(email),
        email_verified_at: Some(at(5)),
        name: Some(String::from("Ada")),
    };
    assert_eq!(found, expected);
    for (n, user, stays) in [(1, ada.id, false), (2, bob.id, true)] {
        let count = usize::from(stays);
        let sessions = store.list_sessions(user, at(5)).await.unwrap();
        assert_eq!(sessions.len(), count);
        assert_eq!(store.list_devices(user, at(5)).await.unwrap().len(), count);
        for n in [n, 10 + n] {
            let claimed = store.claim_challenge(challenge_id(n), at(5)).await;
            assert_eq!(claimed, Ok(stays), "{n}");
        }
    }
}

/// STO-3: the refused address also does not change the name.
pub async fn adm_1_update_user_refuses_the_address_of_a_different_user<
    S: ConformanceStore<Store: AdminStore>,
>(
    case: S,
) {
    let store = case.store();
    let ada = given_user(store, 1).await;
    let bob = given_user(store, 2).await;
    given_session(store, 1, ada.id).await;
    let email = Email::new(bob.email.unwrap().as_str().to_uppercase());
    let update = UserUpdate {
        name: Some(None),
        email: Some(&email),
    };
    let written = store.update_user(system(ada.id, &[]), update, at(5)).await;
    assert_eq!(written, Err(StoreError::Constraint));
    assert_eq!(store.find_user(ada.id).await, Ok(Some(ada.clone())));
    assert_eq!(store.list_sessions(ada.id, at(5)).await.unwrap().len(), 1);
}

/// ADM-2, SES-11: one batch writes the ban, deletes the sessions and marks the open sign-ins. The
/// known devices stay. A different user does not change.
pub async fn adm_2_ban_user_deletes_the_sessions_and_ends_the_open_sign_ins<
    S: ConformanceStore<Store: AdminStore>,
>(
    case: S,
) {
    let store = case.store();
    let admin = given_user(store, 8).await.id;
    given_roles(store, admin, &["admin"]).await;
    let ada = given_user(store, 1).await.id;
    let bob = given_user(store, 2).await.id;
    for (n, owner) in [(1, ada), (2, ada), (3, bob)] {
        given_session(store, n, owner).await;
    }
    for (n, owner) in [(1, ada), (3, bob)] {
        store.create_device(&device(n, owner)).await.unwrap();
    }
    for (n, owner, purpose) in [
        (1, ada, ChallengePurpose::SignInPending),
        (2, ada, ChallengePurpose::DeviceConfirmation),
        (3, bob, ChallengePurpose::SignInPending),
        (4, ada, ChallengePurpose::EmailSignIn),
        (5, ada, ChallengePurpose::Handoff),
        (6, ada, ChallengePurpose::StepUp),
    ] {
        let open = Challenge {
            purpose,
            ..challenge(n, Some(owner))
        };
        store.create_challenge(&open).await.unwrap();
    }
    let note = ban(Some(admin), 5, None);
    let roles = names(&["admin"]);
    let target = Target {
        user: ada,
        roles: &[],
        authority: Some(Authority {
            caller: admin,
            roles: &roles,
        }),
        seen: None,
    };
    let Written::Done(mut sessions) = store.ban_user(target, &note).await.unwrap() else {
        panic!("the batch must write");
    };
    sessions.sort_unstable();
    let expected: [SessionId; 2] = [session_id(1), session_id(2)];
    assert_eq!(sessions, expected);
    assert_eq!(store.find_ban(ada, at(5)).await, Ok(Some(note)));
    assert_eq!(store.find_ban(bob, at(5)).await, Ok(None));
    assert_eq!(store.list_sessions(ada, at(5)).await.unwrap().len(), 0);
    assert_eq!(store.list_devices(ada, at(5)).await.unwrap().len(), 1);
    assert_eq!(store.list_sessions(bob, at(5)).await.unwrap().len(), 1);
    for (n, open) in [
        (1, false),
        (2, false),
        (3, true),
        (4, false),
        (5, false),
        (6, false),
    ] {
        let claimed = store.claim_challenge(challenge_id(n), at(6)).await;
        assert_eq!(claimed, Ok(open), "{n}");
    }
}

/// ADM-2: a second ban replaces each value of the first ban.
pub async fn adm_2_a_second_ban_replaces_the_first_ban<S: ConformanceStore<Store: AdminStore>>(
    case: S,
) {
    let store = case.store();
    let ada = given_user(store, 1).await.id;
    let bob = given_user(store, 2).await.id;
    for second in [ban(Some(bob), 3, None), ban(None, 4, Some(20))] {
        given_ban(store, ada, &ban(Some(ada), 2, Some(10))).await;
        given_ban(store, ada, &second).await;
        assert_eq!(store.find_ban(ada, at(5)).await, Ok(Some(second)));
    }
}

/// ADM-2: the ban examines the time at each check. It has no effect at its end time.
pub async fn adm_2_a_ban_stops_at_its_end_time<S: ConformanceStore<Store: AdminStore>>(case: S) {
    let store = case.store();
    let ada = given_user(store, 1).await.id;
    let note = ban(None, 1, Some(10));
    given_ban(store, ada, &note).await;
    for (seconds, expected) in [(9, Some(note)), (10, None), (11, None)] {
        let found = store.find_ban(ada, at(seconds)).await;
        assert_eq!(found, Ok(expected.clone()), "{seconds}");
        assert_eq!(find(store, ada, at(seconds)).await.ban, expected);
    }
}

/// ADM-2: a user with no ban, or with a ban that ended, gives `false`.
pub async fn adm_2_unban_user_deletes_only_a_ban_in_effect<
    S: ConformanceStore<Store: AdminStore>,
>(
    case: S,
) {
    let store = case.store();
    let ada = given_user(store, 1).await.id;
    let bob = given_user(store, 2).await.id;
    given_ban(store, ada, &ban(None, 1, Some(10))).await;
    given_ban(store, bob, &ban(None, 1, None)).await;
    let target = system(ada, &[]);
    let unban = async |seconds| store.unban_user(target, at(seconds)).await;
    assert_eq!(unban(10).await, Ok(Written::Done(false)));
    assert_eq!(unban(9).await, Ok(Written::Done(true)));
    assert_eq!(unban(9).await, Ok(Written::Done(false)));
    assert_eq!(store.find_ban(ada, at(5)).await, Ok(None));
    assert!(store.find_ban(bob, at(5)).await.unwrap().is_some());
}

/// STO-14: `banned_by` uses SET NULL.
pub async fn sto_14_the_purge_of_an_administrator_keeps_the_ban<
    S: ConformanceStore<Store: AdminStore>,
>(
    case: S,
) {
    let store = case.store();
    let admin = given_user(store, 1).await.id;
    let ada = given_user(store, 2).await.id;
    given_ban(store, ada, &ban(Some(admin), 1, None)).await;
    assert_eq!(store.delete_user(admin, at(2)).await, Ok(true));
    assert_eq!(store.purge_user(admin).await, Ok(true));
    let expected = ban(None, 1, None);
    assert_eq!(store.find_ban(ada, at(5)).await, Ok(Some(expected)));
}

/// STO-14: `user_id` uses CASCADE.
pub async fn sto_14_the_purge_of_a_user_deletes_the_roles_and_the_ban<
    S: ConformanceStore<Store: AdminStore>,
>(
    case: S,
) {
    let store = case.store();
    let ada = given_user(store, 1).await;
    given_roles(store, ada.id, &["admin"]).await;
    given_ban(store, ada.id, &ban(None, 1, None)).await;
    assert_eq!(store.delete_user(ada.id, at(2)).await, Ok(true));
    assert_eq!(store.purge_user(ada.id).await, Ok(true));
    assert_eq!(store.find_any_user(ada.id, at(5)).await, Ok(None));
    store.create_user(&ada, at(3)).await.unwrap();
    let found = find(store, ada.id, at(5)).await;
    assert_eq!((found.roles, found.ban), (vec![], None));
}

/// STO-19: the plan of a purge has the two tables of the feature.
pub async fn sto_19_count_purge_counts_the_roles_and_the_ban<
    S: ConformanceStore<Store: AdminStore>,
>(
    case: S,
) {
    let store = case.store();
    let ada = given_user(store, 1).await.id;
    let bob = given_user(store, 2).await.id;
    given_roles(store, ada, &["admin", "support"]).await;
    given_ban(store, ada, &ban(Some(bob), 1, Some(2))).await;
    for (user, roles, bans) in [(ada, 2, 1), (bob, 0, 0)] {
        assert_eq!(store.delete_user(user, at(3)).await, Ok(true));
        let plan = store.count_purge(user).await.unwrap().unwrap();
        let count = |table| plan.iter().find(|rows| rows.table == table).map(|r| r.rows);
        assert_eq!(count("pqauth_global_roles"), Some(roles));
        assert_eq!(count("pqauth_bans"), Some(bans));
    }
}

/// The link of the new user `n`: the purpose is the purpose of the password reset (ADM-4).
fn link(n: u8, user: UserId) -> Challenge {
    Challenge {
        purpose: ChallengePurpose::PasswordReset,
        ..challenge(n, Some(user))
    }
}

/// The new user of `user`, with no role and no link, from a server-side call.
fn account(user: &User) -> NewAccount<'_> {
    NewAccount {
        user,
        roles: &[],
        link: None,
        authority: None,
    }
}

/// Makes sure that the store has no user, no role and no challenge of the new user `n`.
async fn assert_no_account<S: AdminStore + ChallengeStore>(store: &S, n: u8) {
    let found = store.find_any_user(user_id(n), at(5)).await;
    assert_eq!(found, Ok(None));
    let claimed = store.claim_challenge(challenge_id(n), at(1)).await;
    assert_eq!(claimed, Ok(false));
}

/// ADM-4, STO-3: one batch writes the user, the global roles and the link.
pub async fn adm_4_create_account_writes_the_user_the_roles_and_the_link<
    S: ConformanceStore<Store: AdminStore>,
>(
    case: S,
) {
    let store = case.store();
    let ada = user(1, Some("Ada@example.com"));
    let (roles, link) = (names(&["support", "admin"]), link(1, ada.id));
    let new = NewAccount {
        roles: &roles,
        link: Some(&link),
        ..account(&ada)
    };
    assert_eq!(
        store.create_account(new, at(3)).await,
        Ok(Written::Done(()))
    );
    let found = find(store, ada.id, at(5)).await;
    let expected = StoredUser {
        user: ada.clone(),
        created_at: at(3),
        deleted_at: None,
        roles: names(&["admin", "support"]),
        ban: None,
    };
    assert_eq!(found, expected);
    assert_eq!(store.claim_challenge(link.id, at(5)).await, Ok(true));
    // The roles and the link are not necessary.
    let bob = user(2, None);
    let written = store.create_account(account(&bob), at(3)).await;
    assert_eq!(written, Ok(Written::Done(())));
    let found = find(store, bob.id, at(5)).await;
    assert_eq!((found.user, found.roles), (bob, vec![]));
}

/// ADM-4, STO-19: a constraint violation writes no row. The address of a deleted user stays
/// reserved.
pub async fn adm_4_a_create_account_that_fails_writes_nothing<
    S: ConformanceStore<Store: AdminStore>,
>(
    case: S,
) {
    let store = case.store();
    let ada = user(1, Some("ada@example.com"));
    store.create_user(&ada, at(0)).await.unwrap();
    let roles = names(&["admin"]);
    let create = async |n: u8, email: &str, link: &Challenge| {
        let new = user(n, Some(email));
        let new = NewAccount {
            roles: &roles,
            link: Some(link),
            ..account(&new)
        };
        store.create_account(new, at(1)).await
    };
    for deleted in [false, true] {
        if deleted {
            assert_eq!(store.delete_user(ada.id, at(1)).await, Ok(true));
        }
        let written = create(2, "ADA@example.com", &link(2, user_id(2))).await;
        assert_eq!(written, Err(StoreError::Constraint));
        assert_no_account(store, 2).await;
    }
    // The challenge is the last row of the batch.
    let written = create(3, "eve@example.com", &link(3, user_id(3))).await;
    assert_eq!(written, Ok(Written::Done(())));
    let duplicate = Challenge {
        user_id: Some(user_id(4)),
        ..link(3, user_id(3))
    };
    let written = create(4, "bob@example.com", &duplicate).await;
    assert_eq!(written, Err(StoreError::Constraint));
    assert_no_account(store, 4).await;
}

/// ADM-1, ADM-4: the batch examines the roles, the ban and the state of the administrator again.
pub async fn adm_4_create_account_by_an_administrator_who_changed_writes_nothing<
    S: ConformanceStore<Store: AdminStore>,
>(
    case: S,
) {
    let store = case.store();
    let admins = [1, 2, 3].map(user_id);
    for n in 1..=3 {
        given_user(store, n).await;
        given_roles(store, user_id(n), &["admin"]).await;
    }
    given_ban(store, admins[1], &ban(None, 1, None)).await;
    assert_eq!(store.delete_user(admins[2], at(1)).await, Ok(true));
    let (admin, more) = (names(&["admin"]), names(&["admin", "support"]));
    let new = user(9, Some("new@example.com"));
    let link = link(9, new.id);
    let create = async |caller, roles| {
        let new = NewAccount {
            roles: &admin,
            link: Some(&link),
            authority: Some(Authority { caller, roles }),
            ..account(&new)
        };
        store.create_account(new, at(5)).await
    };
    let calls: [(UserId, &[String]); 5] = [
        (admins[0], &[]),
        (admins[0], &more),
        (admins[1], &admin),
        (admins[2], &admin),
        (user_id(8), &admin),
    ];
    for (caller, roles) in calls {
        assert_eq!(create(caller, roles).await, Ok(Written::Stale));
        assert_no_account(store, 9).await;
    }
    let written = create(admins[0], admin.as_slice()).await;
    assert_eq!(written, Ok(Written::Done(())));
}

/// ADM-4, STO-3: two creations of one address at the same time write one user.
pub async fn adm_4_two_create_accounts_at_the_same_time_write_one_user<
    S: ConformanceStore<Store: AdminStore>,
>(
    case: S,
) {
    let store = case.store();
    let new: Vec<_> = (1..=8).map(|n| user(n, Some("ada@example.com"))).collect();
    let links: Vec<_> = (1..=8).map(|n| link(n, user_id(n))).collect();
    let roles = names(&["admin"]);
    let writes = new.iter().zip(&links).map(|(new, link)| {
        let new = NewAccount {
            roles: &roles,
            link: Some(link),
            ..account(new)
        };
        store.create_account(new, at(1))
    });
    let written = join_all(writes.collect()).await;
    let done = written.iter().filter(|w| **w == Ok(Written::Done(())));
    assert_eq!(done.count(), 1, "{written:?}");
    let refused = written
        .iter()
        .filter(|w| **w == Err(StoreError::Constraint));
    assert_eq!(refused.count(), 7, "{written:?}");
    let filter = UserFilter::default();
    assert_eq!(store.count_users(&filter, at(1)).await, Ok(1));
}

/// ADM-4, CRD-1: the search compares the lower-case form.
pub async fn adm_4_find_user_id_by_email_gives_only_an_active_user<
    S: ConformanceStore<Store: AdminStore>,
>(
    case: S,
) {
    let store = case.store();
    let ada = user(1, Some("Ada@example.com"));
    store.create_user(&ada, at(0)).await.unwrap();
    for text in ["ada@example.com", "ADA@example.com"] {
        let found = store.find_user_id_by_email(&Email::new(text)).await;
        assert_eq!(found, Ok(Some(ada.id)), "{text}");
    }
    let found = store
        .find_user_id_by_email(&Email::new("ada@example.co"))
        .await;
    assert_eq!(found, Ok(None));
    assert_eq!(store.delete_user(ada.id, at(1)).await, Ok(true));
    let found = store
        .find_user_id_by_email(&Email::new("ada@example.com"))
        .await;
    assert_eq!(found, Ok(None));
}

/// ADM-4, CRD-1, STO-19: the search compares the lower-case form.
pub async fn adm_4_find_deleted_user_id_by_email_gives_only_a_deleted_user<
    S: ConformanceStore<Store: AdminStore>,
>(
    case: S,
) {
    let store = case.store();
    let ada = user(1, Some("Ada@example.com"));
    store.create_user(&ada, at(0)).await.unwrap();
    let email = Email::new("ADA@example.com");
    let find = || store.find_deleted_user_id_by_email(&email);
    assert_eq!(find().await, Ok(None));
    assert_eq!(store.delete_user(ada.id, at(1)).await, Ok(true));
    assert_eq!(find().await, Ok(Some(ada.id)));
    let other = Email::new("ada@example.co");
    assert_eq!(store.find_deleted_user_id_by_email(&other).await, Ok(None));
    assert_eq!(store.restore_user(ada.id).await, Ok(true));
    assert_eq!(find().await, Ok(None));
}
