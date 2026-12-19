//! The lists of `AdminStore` for SQLite and D1 (ADM-1, ADM-2, ADM-4, STO-3, STO-18).
//!
//! The guards of a list compare the roles and the row of the user with the data that the feature
//! read. SQLite and D1 have one writer. Thus no different change can come between the guards and
//! the writes (ADM-1).
//!
//! The macro [`admin_store!`](crate::admin_store) makes the implementation of the trait for a store
//! that runs lists.

#[doc(hidden)]
pub use pqauth_admin::store as types;
use pqauth_admin::store::{
    Authority, NewAccount, StoredBan, StoredUser, Target, UserFilter, UserUpdate, Written,
};
use pqauth_core::store::{Committed, StoreError};
use pqauth_core::user::{EmailReplaced, User};
use pqauth_store_sql::rules::normalized_email;
use pqauth_types::{Email, SessionId, Timestamp, UserId};

use crate::challenges::{deny_user_sign_ins, insert_challenge};
use crate::convert::{id, optional_micros, optional_timestamp, text, timestamp};
use crate::list::{List, ListStore, Query, row, statement};
use crate::sessions::{delete_user_sessions, deleted_ids};
use crate::users::{insert_user, replace_user_email};

row! { RoleRow { role: String } }
row! { IdRow { id: String } }
row! { CountRow { users: i64 } }
row! { BanRow {
    reason: String,
    banned_by: Option<String>,
    created_at: i64,
    expires_at: Option<i64>,
} }
row! {
    /// The columns of the statements that give a user. Each row has one role.
    UserRow {
        id: String,
        email: Option<String>,
        email_verified_at: Option<i64>,
        name: Option<String>,
        created_at: i64,
        deleted_at: Option<i64>,
        role: Option<String>,
        reason: Option<String>,
        banned_by: Option<String>,
        banned_at: Option<i64>,
        expires_at: Option<i64>,
    }
}

/// Gives each user of `rows` with the roles and the ban. The rows of one user are together.
fn users(rows: Vec<UserRow>) -> Result<Vec<StoredUser>, StoreError> {
    let mut found: Vec<StoredUser> = Vec::new();
    for row in rows {
        let user: UserId = id(&row.id)?;
        match found.last_mut() {
            Some(last) if last.user.id == user => last.roles.extend(row.role),
            _ => found.push(StoredUser {
                user: User {
                    id: user,
                    email: row.email.map(Email::new),
                    email_verified_at: optional_timestamp(row.email_verified_at)?,
                    name: row.name,
                },
                created_at: timestamp(row.created_at)?,
                deleted_at: optional_timestamp(row.deleted_at)?,
                roles: row.role.into_iter().collect(),
                ban: match (row.reason, row.banned_at) {
                    (Some(reason), Some(banned_at)) => Some(StoredBan {
                        reason,
                        banned_by: row.banned_by.as_deref().map(id).transpose()?,
                        created_at: timestamp(banned_at)?,
                        expires_at: optional_timestamp(row.expires_at)?,
                    }),
                    _ => None,
                },
            }),
        }
    }
    Ok(found)
}

pub async fn find_global_roles(
    store: &impl ListStore,
    user: UserId,
) -> Result<Vec<String>, StoreError> {
    let mut list = List::default();
    let rows = list.read(statement!("sql/admin/global_roles_find.sql" => RoleRow, text(user)));
    list.run(store, |mut results| {
        let rows = results.all(&rows)?;
        Ok(rows.into_iter().map(|row| row.role).collect())
    })
    .await
}

pub async fn list_users(
    store: &impl ListStore,
    filter: &UserFilter,
    now: Timestamp,
    after: Option<UserId>,
    limit: u32,
) -> Result<Vec<StoredUser>, StoreError> {
    let (email, role) = (filter.email.as_deref(), filter.role.as_deref());
    let banned = filter.banned.map(i64::from);
    let now = now.unix_micros();
    let mut list = List::default();
    let rows = list.read(statement!(
        "sql/admin/users_list.sql" => UserRow,
        i64::from(filter.deleted),
        email,
        email,
        email,
        role,
        role,
        banned,
        banned,
        now,
        after.map_or_else(String::new, text),
        i64::from(limit),
        now,
    ));
    list.run(store, |mut results| users(results.all(&rows)?))
        .await
}

pub async fn count_users(
    store: &impl ListStore,
    filter: &UserFilter,
    now: Timestamp,
) -> Result<u64, StoreError> {
    let (email, role) = (filter.email.as_deref(), filter.role.as_deref());
    let banned = filter.banned.map(i64::from);
    let mut list = List::default();
    let rows = list.read(statement!(
        "sql/admin/users_count.sql" => CountRow,
        i64::from(filter.deleted),
        email,
        email,
        email,
        role,
        role,
        banned,
        banned,
        now.unix_micros(),
    ));
    list.run(store, |mut results| {
        let row = results.first(&rows)?.ok_or(StoreError::InvalidRow)?;
        u64::try_from(row.users).map_err(|_| StoreError::InvalidRow)
    })
    .await
}

pub async fn find_any_user(
    store: &impl ListStore,
    user: UserId,
    now: Timestamp,
) -> Result<Option<StoredUser>, StoreError> {
    let mut list = List::default();
    let rows = list.read(statement!(
        "sql/admin/user_find_any.sql" => UserRow,
        now.unix_micros(),
        text(user)
    ));
    list.run(store, |mut results| Ok(users(results.all(&rows)?)?.pop()))
        .await
}

pub async fn find_user_id_by_email(
    store: &impl ListStore,
    email: &Email,
) -> Result<Option<UserId>, StoreError> {
    let normalized = normalized_email(email);
    read_id(
        store,
        statement!("sql/admin/user_id_find_by_email.sql" => IdRow, normalized),
    )
    .await
}

pub async fn find_deleted_user_id_by_email(
    store: &impl ListStore,
    email: &Email,
) -> Result<Option<UserId>, StoreError> {
    let normalized = normalized_email(email);
    read_id(
        store,
        statement!("sql/admin/user_id_find_deleted_by_email.sql" => IdRow, normalized),
    )
    .await
}

pub async fn create_account(
    store: &impl ListStore,
    new: NewAccount<'_>,
    at: Timestamp,
) -> Result<Written<()>, StoreError> {
    // The principal and the user, the roles, then the link (ADM-4).
    let mut list = List::default();
    if let Some(by) = new.authority
        && !compare_authority(&mut list, by, at)?
    {
        return Ok(Written::Stale);
    }
    insert_user(&mut list, new.user, at);
    write_roles(&mut list, new.user.id, new.roles);
    if let Some(link) = new.link {
        list.write(insert_challenge(link));
    }
    list.run(store, |_| Ok(Written::Done(()))).await
}

pub async fn set_global_roles(
    store: &impl ListStore,
    target: Target<'_>,
    roles: &[String],
    now: Timestamp,
) -> Result<Written<()>, StoreError> {
    let mut list = List::default();
    if !compare(&mut list, target, now)? {
        return Ok(Written::Stale);
    }
    list.write(statement!(
        "sql/admin/global_roles_delete.sql",
        text(target.user)
    ));
    write_roles(&mut list, target.user, roles);
    list.run(store, |_| Ok(Written::Done(()))).await
}

pub async fn update_user(
    store: &impl ListStore,
    target: Target<'_>,
    update: UserUpdate<'_>,
    at: Timestamp,
) -> Result<Written<EmailReplaced>, StoreError> {
    let written = update_user_committed(store, target, update, at);
    written.await?.into_result()
}

pub async fn update_user_committed(
    store: &impl ListStore,
    target: Target<'_>,
    update: UserUpdate<'_>,
    at: Timestamp,
) -> Result<Committed<Written<EmailReplaced>>, StoreError> {
    let mut list = List::default();
    if !compare(&mut list, target, at)? {
        return Ok(Committed::readable(Written::Stale));
    }
    let email = update
        .email
        .map(|email| replace_user_email(&mut list, target.user, email, at, Ok(Written::Stale)));
    if let Some(name) = update.name {
        list.write(statement!(
            "sql/admin/user_name_set.sql",
            name,
            at.unix_micros(),
            text(target.user)
        ));
    }
    list.run_committed(store, |results| {
        let replaced = email.map(|rows| rows.replaced(results));
        Written::Done(replaced.unwrap_or_default())
    })
    .await
}

pub async fn ban_user(
    store: &impl ListStore,
    target: Target<'_>,
    ban: &StoredBan,
) -> Result<Written<Vec<SessionId>>, StoreError> {
    let written = ban_user_committed(store, target, ban);
    written.await?.into_result()
}

pub async fn ban_user_committed(
    store: &impl ListStore,
    target: Target<'_>,
    ban: &StoredBan,
) -> Result<Committed<Written<Vec<SessionId>>>, StoreError> {
    // Mark the sign-ins, delete the sessions, then write the ban (ADM-2, SES-11).
    let mut list = List::default();
    if !compare(&mut list, target, ban.created_at)? {
        return Ok(Committed::readable(Written::Stale));
    }
    list.write(deny_user_sign_ins(target.user, ban.created_at));
    let revoked = list.read(delete_user_sessions(target.user, None));
    list.write(statement!(
        "sql/admin/ban_set.sql",
        text(target.user),
        ban.reason.as_str(),
        ban.banned_by.map(text),
        ban.created_at.unix_micros(),
        optional_micros(ban.expires_at),
    ));
    list.run_committed(store, |results| {
        Written::Done(deleted_ids(results, &revoked))
    })
    .await
}

pub async fn unban_user(
    store: &impl ListStore,
    target: Target<'_>,
    now: Timestamp,
) -> Result<Written<bool>, StoreError> {
    let mut list = List::default();
    if !compare(&mut list, target, now)? {
        return Ok(Written::Stale);
    }
    // The last guard is false if no ban is in effect.
    list.write_one(
        statement!(
            "sql/admin/ban_delete.sql",
            text(target.user),
            now.unix_micros()
        ),
        Ok(Written::Done(false)),
    );
    list.run(store, |_| Ok(Written::Done(true))).await
}

pub async fn find_ban(
    store: &impl ListStore,
    user: UserId,
    now: Timestamp,
) -> Result<Option<StoredBan>, StoreError> {
    let mut list = List::default();
    let rows =
        list.read(statement!("sql/admin/ban_find.sql" => BanRow, text(user), now.unix_micros()));
    list.run(store, |mut results| {
        let row = results.first(&rows)?;
        row.map(|row| {
            Ok(StoredBan {
                reason: row.reason,
                banned_by: row.banned_by.as_deref().map(id).transpose()?,
                created_at: timestamp(row.created_at)?,
                expires_at: optional_timestamp(row.expires_at)?,
            })
        })
        .transpose()
    })
    .await
}

/// Runs a statement that finds the identifier of a user.
async fn read_id(store: &impl ListStore, find: Query<IdRow>) -> Result<Option<UserId>, StoreError> {
    let mut list = List::default();
    let rows = list.read(find);
    list.run(store, |mut results| {
        results.first(&rows)?.map(|row| id(&row.id)).transpose()
    })
    .await
}

/// Adds the guards of a change (ADM-1). Each user of `target` is not deleted and has exactly the
/// roles that the feature examined, the user is the same as `target.seen`, and the administrator
/// has no ban at `now`. A false guard gives [`Written::Stale`].
///
/// Gives `false` if the data of `target` cannot be equal to the rows. See [`compare_roles`].
fn compare<T>(
    list: &mut List<Written<T>>,
    target: Target<'_>,
    now: Timestamp,
) -> Result<bool, StoreError> {
    if !compare_roles(list, target.user, target.roles)? {
        return Ok(false);
    }
    if let Some(seen) = target.seen {
        list.must_exist(
            statement!(
                "sql/admin/user_unchanged.sql" => exists,
                text(seen.id),
                seen.email.as_ref().map(Email::as_str),
                optional_micros(seen.email_verified_at),
                seen.name.as_deref(),
            ),
            Ok(Written::Stale),
        );
    }
    match target.authority {
        Some(by) => compare_authority(list, by, now),
        None => Ok(true),
    }
}

/// Adds the guards for the administrator `by`, as [`compare`].
fn compare_authority<T>(
    list: &mut List<Written<T>>,
    by: Authority<'_>,
    now: Timestamp,
) -> Result<bool, StoreError> {
    list.must_exist(
        statement!(
            "sql/admin/ban_is_absent.sql" => exists,
            text(by.caller),
            now.unix_micros()
        ),
        Ok(Written::Stale),
    );
    compare_roles(list, by.caller, by.roles)
}

/// Adds the guards that `user` is not deleted and has exactly the roles `roles`: the count of the
/// roles, and then each role.
///
/// Gives `false` if `roles` is not in alphabetical sequence or has a duplicate. The store never
/// gives such a list, thus it is not equal to the roles of the user.
fn compare_roles<T>(
    list: &mut List<Written<T>>,
    user: UserId,
    roles: &[String],
) -> Result<bool, StoreError> {
    if !roles.is_sorted_by(|one, next| one < next) {
        return Ok(false);
    }
    let count = i64::try_from(roles.len()).map_err(|_| StoreError::InvalidRow)?;
    list.must_exist(
        statement!("sql/admin/user_role_count_is.sql" => exists, text(user), count),
        Ok(Written::Stale),
    );
    for role in roles {
        list.must_exist(
            statement!("sql/admin/global_role_exists.sql" => exists, text(user), role.as_str()),
            Ok(Written::Stale),
        );
    }
    Ok(true)
}

/// Writes the global roles of a user who has none.
fn write_roles<T>(list: &mut List<T>, user: UserId, roles: &[String]) {
    for role in roles {
        list.write(statement!(
            "sql/admin/global_role_create.sql",
            text(user),
            role.as_str()
        ));
    }
}

/// Implements `AdminStore` for a store that implements
/// [`ListStore`](crate::list::ListStore) (STO-2, STO-18).
#[doc(hidden)]
#[macro_export]
macro_rules! admin_store {
    ($store:ty) => {
        const _: () = {
            use $crate::admin as lists;
            use $crate::admin::reexport::{
                BoxFuture, Committed, Email, EmailReplaced, SessionId, StoreError, Timestamp,
                UserId,
            };
            use $crate::admin::types::{
                AdminStore, NewAccount, StoredBan, StoredUser, Target, UserFilter, UserUpdate,
                Written,
            };

            impl AdminStore for $store {
                fn find_global_roles(
                    &self,
                    user: UserId,
                ) -> BoxFuture<'_, Result<Vec<String>, StoreError>> {
                    Box::pin(lists::find_global_roles(self, user))
                }

                fn list_users<'a>(
                    &'a self,
                    filter: &'a UserFilter,
                    now: Timestamp,
                    after: Option<UserId>,
                    limit: u32,
                ) -> BoxFuture<'a, Result<Vec<StoredUser>, StoreError>> {
                    Box::pin(lists::list_users(self, filter, now, after, limit))
                }

                fn count_users<'a>(
                    &'a self,
                    filter: &'a UserFilter,
                    now: Timestamp,
                ) -> BoxFuture<'a, Result<u64, StoreError>> {
                    Box::pin(lists::count_users(self, filter, now))
                }

                fn find_any_user(
                    &self,
                    user: UserId,
                    now: Timestamp,
                ) -> BoxFuture<'_, Result<Option<StoredUser>, StoreError>> {
                    Box::pin(lists::find_any_user(self, user, now))
                }

                fn find_user_id_by_email<'a>(
                    &'a self,
                    email: &'a Email,
                ) -> BoxFuture<'a, Result<Option<UserId>, StoreError>> {
                    Box::pin(lists::find_user_id_by_email(self, email))
                }

                fn find_deleted_user_id_by_email<'a>(
                    &'a self,
                    email: &'a Email,
                ) -> BoxFuture<'a, Result<Option<UserId>, StoreError>> {
                    Box::pin(lists::find_deleted_user_id_by_email(self, email))
                }

                fn create_account<'a>(
                    &'a self,
                    new: NewAccount<'a>,
                    at: Timestamp,
                ) -> BoxFuture<'a, Result<Written<()>, StoreError>> {
                    Box::pin(lists::create_account(self, new, at))
                }

                fn set_global_roles<'a>(
                    &'a self,
                    target: Target<'a>,
                    roles: &'a [String],
                    now: Timestamp,
                ) -> BoxFuture<'a, Result<Written<()>, StoreError>> {
                    Box::pin(lists::set_global_roles(self, target, roles, now))
                }

                fn update_user<'a>(
                    &'a self,
                    target: Target<'a>,
                    update: UserUpdate<'a>,
                    at: Timestamp,
                ) -> BoxFuture<'a, Result<Written<EmailReplaced>, StoreError>> {
                    Box::pin(lists::update_user(self, target, update, at))
                }

                fn update_user_committed<'a>(
                    &'a self,
                    target: Target<'a>,
                    update: UserUpdate<'a>,
                    at: Timestamp,
                ) -> BoxFuture<'a, Result<Committed<Written<EmailReplaced>>, StoreError>> {
                    Box::pin(lists::update_user_committed(self, target, update, at))
                }

                fn ban_user<'a>(
                    &'a self,
                    target: Target<'a>,
                    ban: &'a StoredBan,
                ) -> BoxFuture<'a, Result<Written<Vec<SessionId>>, StoreError>> {
                    Box::pin(lists::ban_user(self, target, ban))
                }

                fn ban_user_committed<'a>(
                    &'a self,
                    target: Target<'a>,
                    ban: &'a StoredBan,
                ) -> BoxFuture<'a, Result<Committed<Written<Vec<SessionId>>>, StoreError>> {
                    Box::pin(lists::ban_user_committed(self, target, ban))
                }

                fn unban_user<'a>(
                    &'a self,
                    target: Target<'a>,
                    now: Timestamp,
                ) -> BoxFuture<'a, Result<Written<bool>, StoreError>> {
                    Box::pin(lists::unban_user(self, target, now))
                }

                fn find_ban(
                    &self,
                    user: UserId,
                    now: Timestamp,
                ) -> BoxFuture<'_, Result<Option<StoredBan>, StoreError>> {
                    Box::pin(lists::find_ban(self, user, now))
                }
            }
        };
    };
}

/// The types of the signatures, for the macro `admin_store!`.
#[doc(hidden)]
pub mod reexport {
    pub use pqauth_core::ports::BoxFuture;
    pub use pqauth_core::store::{Committed, StoreError};
    pub use pqauth_core::user::EmailReplaced;
    pub use pqauth_types::{Email, SessionId, Timestamp, UserId};
}

#[cfg(not(target_arch = "wasm32"))]
admin_store!(crate::SqliteStore);
