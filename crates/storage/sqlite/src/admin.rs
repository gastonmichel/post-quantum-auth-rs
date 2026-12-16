//! `AdminStore` on SQLite (ADM-1, ADM-2, STO-3).
//!
//! Each batch has the write lock of the database from its start (`BEGIN IMMEDIATE`). Thus no
//! different change can come between the compare of the roles and the write (ADM-1).

use pqauth_admin::store::{
    AdminStore, NewAccount, StoredBan, StoredUser, Target, UserFilter, UserUpdate, Written,
};
use pqauth_core::ports::BoxFuture;
use pqauth_core::store::StoreError;
use pqauth_core::user::{EmailReplaced, User};
use pqauth_store_sql::rules::normalized_email;
use pqauth_types::{Email, SessionId, Timestamp, UserId};
use sqlx::{SqliteConnection, SqliteExecutor};

use crate::challenges::{deny_user_sign_ins, insert_challenge};
use crate::convert::{flag, id, optional_micros, optional_timestamp, text, timestamp};
use crate::error::store_error;
use crate::sessions::delete_user_sessions;
use crate::store::SqliteStore;
use crate::users::{insert_user, replace_user_email};

/// The columns of the statements that give a user. Each row has one role.
struct UserRow {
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

async fn roles_of<'e>(
    executor: impl SqliteExecutor<'e>,
    user: UserId,
) -> Result<Vec<String>, StoreError> {
    sqlx::query_file_scalar!("sql/admin/global_roles_find.sql", text(user))
        .fetch_all(executor)
        .await
        .map_err(|e| store_error(&e))
}

async fn ban_of<'e>(
    executor: impl SqliteExecutor<'e>,
    user: UserId,
    now: Timestamp,
) -> Result<Option<StoredBan>, StoreError> {
    let row = sqlx::query_file!("sql/admin/ban_find.sql", text(user), now.unix_micros())
        .fetch_optional(executor)
        .await
        .map_err(|e| store_error(&e))?;
    row.map(|row| {
        Ok(StoredBan {
            reason: row.reason,
            banned_by: row.banned_by.as_deref().map(id).transpose()?,
            created_at: timestamp(row.created_at)?,
            expires_at: optional_timestamp(row.expires_at)?,
        })
    })
    .transpose()
}

async fn is_active(transaction: &mut SqliteConnection, user: UserId) -> Result<bool, StoreError> {
    let active = sqlx::query_file_scalar!("sql/admin/user_is_active.sql", text(user))
        .fetch_one(transaction)
        .await
        .map_err(|e| store_error(&e))?;
    flag(active)
}

/// Gives `true` if the user still has the name, the address and the time of verification of `seen`
/// (ADM-1, ADM-4).
async fn is_unchanged(transaction: &mut SqliteConnection, seen: &User) -> Result<bool, StoreError> {
    let row = sqlx::query_file!("sql/admin/user_seen.sql", text(seen.id))
        .fetch_optional(transaction)
        .await
        .map_err(|e| store_error(&e))?;
    let Some(row) = row else {
        return Ok(false);
    };
    Ok(
        row.email.as_deref() == seen.email.as_ref().map(Email::as_str)
            && optional_timestamp(row.email_verified_at)? == seen.email_verified_at
            && row.name == seen.name,
    )
}

/// Gives `true` if each user of `target` is active and has exactly the roles that the feature
/// examined, the user is the same as `target.seen`, and the administrator has no ban at `now`
/// (ADM-1).
async fn is_current(
    transaction: &mut SqliteConnection,
    target: Target<'_>,
    now: Timestamp,
) -> Result<bool, StoreError> {
    if !is_active(transaction, target.user).await? {
        return Ok(false);
    }
    if let Some(by) = target.authority
        && !is_active(transaction, by.caller).await?
    {
        return Ok(false);
    }
    if let Some(seen) = target.seen
        && !is_unchanged(&mut *transaction, seen).await?
    {
        return Ok(false);
    }
    if roles_of(&mut *transaction, target.user).await? != target.roles {
        return Ok(false);
    }
    let Some(by) = target.authority else {
        return Ok(true);
    };
    Ok(roles_of(&mut *transaction, by.caller).await? == by.roles
        && ban_of(transaction, by.caller, now).await?.is_none())
}

/// Writes the global roles of a user who has none.
async fn write_roles(
    transaction: &mut SqliteConnection,
    user: UserId,
    roles: &[String],
) -> Result<(), StoreError> {
    for role in roles {
        sqlx::query_file!("sql/admin/global_role_create.sql", text(user), role)
            .execute(&mut *transaction)
            .await
            .map_err(|e| store_error(&e))?;
    }
    Ok(())
}

impl AdminStore for SqliteStore {
    fn find_global_roles(&self, user: UserId) -> BoxFuture<'_, Result<Vec<String>, StoreError>> {
        Box::pin(roles_of(&self.pool, user))
    }

    fn list_users<'a>(
        &'a self,
        filter: &'a UserFilter,
        now: Timestamp,
        after: Option<UserId>,
        limit: u32,
    ) -> BoxFuture<'a, Result<Vec<StoredUser>, StoreError>> {
        Box::pin(async move {
            let (email, role) = (filter.email.as_deref(), filter.role.as_deref());
            let banned = filter.banned.map(i64::from);
            let now = now.unix_micros();
            let rows = sqlx::query_file_as!(
                UserRow,
                "sql/admin/users_list.sql",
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
            )
            .fetch_all(&self.pool)
            .await
            .map_err(|e| store_error(&e))?;
            users(rows)
        })
    }

    fn count_users<'a>(
        &'a self,
        filter: &'a UserFilter,
        now: Timestamp,
    ) -> BoxFuture<'a, Result<u64, StoreError>> {
        Box::pin(async move {
            let (email, role) = (filter.email.as_deref(), filter.role.as_deref());
            let banned = filter.banned.map(i64::from);
            let now = now.unix_micros();
            let count = sqlx::query_file_scalar!(
                "sql/admin/users_count.sql",
                i64::from(filter.deleted),
                email,
                email,
                email,
                role,
                role,
                banned,
                banned,
                now,
            )
            .fetch_one(&self.pool)
            .await
            .map_err(|e| store_error(&e))?;
            u64::try_from(count).map_err(|_| StoreError::InvalidRow)
        })
    }

    fn find_any_user(
        &self,
        user: UserId,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<Option<StoredUser>, StoreError>> {
        Box::pin(async move {
            let rows = sqlx::query_file_as!(
                UserRow,
                "sql/admin/user_find_any.sql",
                now.unix_micros(),
                text(user),
            )
            .fetch_all(&self.pool)
            .await
            .map_err(|e| store_error(&e))?;
            Ok(users(rows)?.pop())
        })
    }

    fn find_user_id_by_email<'a>(
        &'a self,
        email: &'a Email,
    ) -> BoxFuture<'a, Result<Option<UserId>, StoreError>> {
        Box::pin(async move {
            let found = sqlx::query_file_scalar!(
                "sql/admin/user_id_find_by_email.sql",
                normalized_email(email)
            )
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| store_error(&e))?;
            found.as_deref().map(id).transpose()
        })
    }

    fn find_deleted_user_id_by_email<'a>(
        &'a self,
        email: &'a Email,
    ) -> BoxFuture<'a, Result<Option<UserId>, StoreError>> {
        Box::pin(async move {
            let found = sqlx::query_file_scalar!(
                "sql/admin/user_id_find_deleted_by_email.sql",
                normalized_email(email)
            )
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| store_error(&e))?;
            found.as_deref().map(id).transpose()
        })
    }

    fn create_account<'a>(
        &'a self,
        new: NewAccount<'a>,
        at: Timestamp,
    ) -> BoxFuture<'a, Result<Written<()>, StoreError>> {
        Box::pin(async move {
            // One batch (STO-3). An early return drops the transaction.
            let mut transaction = self.begin().await.map_err(|e| store_error(&e))?;
            if let Some(by) = new.authority {
                // The target is the administrator. Thus the compare is the same as for a change.
                let caller = Target {
                    user: by.caller,
                    roles: by.roles,
                    authority: Some(by),
                    seen: None,
                };
                if !is_current(&mut transaction, caller, at).await? {
                    return Ok(Written::Stale);
                }
            }
            insert_user(&mut transaction, new.user, at).await?;
            write_roles(&mut transaction, new.user.id, new.roles).await?;
            if let Some(link) = new.link {
                insert_challenge(&mut *transaction, link).await?;
            }
            transaction.commit().await.map_err(|e| store_error(&e))?;
            Ok(Written::Done(()))
        })
    }

    fn set_global_roles<'a>(
        &'a self,
        target: Target<'a>,
        roles: &'a [String],
        now: Timestamp,
    ) -> BoxFuture<'a, Result<Written<()>, StoreError>> {
        Box::pin(async move {
            // One batch (STO-3). An early return drops the transaction.
            let mut transaction = self.begin().await.map_err(|e| store_error(&e))?;
            if !is_current(&mut transaction, target, now).await? {
                return Ok(Written::Stale);
            }
            sqlx::query_file!("sql/admin/global_roles_delete.sql", text(target.user))
                .execute(&mut *transaction)
                .await
                .map_err(|e| store_error(&e))?;
            write_roles(&mut transaction, target.user, roles).await?;
            transaction.commit().await.map_err(|e| store_error(&e))?;
            Ok(Written::Done(()))
        })
    }

    fn update_user<'a>(
        &'a self,
        target: Target<'a>,
        update: UserUpdate<'a>,
        at: Timestamp,
    ) -> BoxFuture<'a, Result<Written<EmailReplaced>, StoreError>> {
        Box::pin(async move {
            // One batch (STO-3). An early return drops the transaction.
            let mut transaction = self.begin().await.map_err(|e| store_error(&e))?;
            if !is_current(&mut transaction, target, at).await? {
                return Ok(Written::Stale);
            }
            let mut replaced = (None, Vec::new());
            if let Some(email) = update.email {
                let written = replace_user_email(&mut transaction, target.user, email, at);
                let Some(written) = written.await? else {
                    return Ok(Written::Stale);
                };
                replaced = written;
            }
            if let Some(name) = update.name {
                let user = text(target.user);
                let at = at.unix_micros();
                sqlx::query_file!("sql/admin/user_name_set.sql", name, at, user)
                    .execute(&mut *transaction)
                    .await
                    .map_err(|e| store_error(&e))?;
            }
            transaction.commit().await.map_err(|e| store_error(&e))?;
            Ok(Written::Done(replaced))
        })
    }

    fn ban_user<'a>(
        &'a self,
        target: Target<'a>,
        ban: &'a StoredBan,
    ) -> BoxFuture<'a, Result<Written<Vec<SessionId>>, StoreError>> {
        Box::pin(async move {
            // One batch (STO-3). An early return drops the transaction.
            let mut transaction = self.begin().await.map_err(|e| store_error(&e))?;
            if !is_current(&mut transaction, target, ban.created_at).await? {
                return Ok(Written::Stale);
            }
            deny_user_sign_ins(&mut *transaction, target.user, ban.created_at).await?;
            let revoked = delete_user_sessions(&mut *transaction, target.user, None).await?;
            sqlx::query_file!(
                "sql/admin/ban_set.sql",
                text(target.user),
                ban.reason,
                ban.banned_by.map(text),
                ban.created_at.unix_micros(),
                optional_micros(ban.expires_at),
            )
            .execute(&mut *transaction)
            .await
            .map_err(|e| store_error(&e))?;
            transaction.commit().await.map_err(|e| store_error(&e))?;
            Ok(Written::Done(revoked))
        })
    }

    fn unban_user<'a>(
        &'a self,
        target: Target<'a>,
        now: Timestamp,
    ) -> BoxFuture<'a, Result<Written<bool>, StoreError>> {
        Box::pin(async move {
            // One batch (STO-3). An early return drops the transaction.
            let mut transaction = self.begin().await.map_err(|e| store_error(&e))?;
            if !is_current(&mut transaction, target, now).await? {
                return Ok(Written::Stale);
            }
            let deleted = sqlx::query_file!(
                "sql/admin/ban_delete.sql",
                text(target.user),
                now.unix_micros()
            )
            .execute(&mut *transaction)
            .await
            .map_err(|e| store_error(&e))?;
            transaction.commit().await.map_err(|e| store_error(&e))?;
            Ok(Written::Done(deleted.rows_affected() == 1))
        })
    }

    fn find_ban(
        &self,
        user: UserId,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<Option<StoredBan>, StoreError>> {
        Box::pin(ban_of(&self.pool, user, now))
    }
}

/// Counts the rows of `pqauth_global_roles` and `pqauth_bans` that a purge of `user` removes
/// (STO-2, STO-19).
pub(crate) async fn count_purge(
    store: &SqliteStore,
    user: UserId,
) -> Result<(i64, i64), StoreError> {
    let user = text(user);
    let row = sqlx::query_file!("sql/admin/user_count_purge.sql", user, user)
        .fetch_one(&store.pool)
        .await
        .map_err(|e| store_error(&e))?;
    Ok((row.global_roles, row.bans))
}
