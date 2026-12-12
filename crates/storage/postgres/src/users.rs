//! `UserStore` on Postgres (ARC-13, STO-19).

use pqauth_core::ports::BoxFuture;
use pqauth_core::store::StoreError;
use pqauth_core::user::{User, UserStore};
use pqauth_store_sql::rules::normalized_email;
use pqauth_types::{Email, Timestamp, UserId};
use sqlx::PgExecutor;

use crate::convert::{id, optional_time, optional_timestamp, time, uuid};
use crate::error::store_error;
use crate::store::PgStore;

impl UserStore for PgStore {
    fn find_user(&self, user: UserId) -> BoxFuture<'_, Result<Option<User>, StoreError>> {
        Box::pin(async move {
            let row = sqlx::query_file!("sql/kernel/user_find.sql", uuid(user)?)
                .fetch_optional(&self.pool)
                .await
                .map_err(|e| store_error(&e))?;
            row.map(|row| {
                Ok(User {
                    id: id(row.id)?,
                    email: row.email.map(Email::new),
                    email_verified_at: optional_timestamp(row.email_verified_at)?,
                    name: row.name,
                })
            })
            .transpose()
        })
    }

    fn create_user<'a>(
        &'a self,
        user: &'a User,
        created_at: Timestamp,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        Box::pin(insert_user(&self.pool, user, created_at))
    }

    fn delete_user(&self, user: UserId, at: Timestamp) -> BoxFuture<'_, Result<bool, StoreError>> {
        Box::pin(async move {
            let row = sqlx::query_file!("sql/kernel/user_delete.sql", uuid(user)?, time(at)?)
                .fetch_optional(&self.pool)
                .await
                .map_err(|e| store_error(&e))?;
            Ok(row.is_some())
        })
    }

    fn restore_user(&self, user: UserId) -> BoxFuture<'_, Result<bool, StoreError>> {
        Box::pin(async move {
            let result = sqlx::query_file!("sql/kernel/user_restore.sql", uuid(user)?)
                .execute(&self.pool)
                .await
                .map_err(|e| store_error(&e))?;
            Ok(result.rows_affected() == 1)
        })
    }
}

/// Writes the principal and the user row of `user` (ARC-13, STO-20).
///
/// This is the one helper that writes the user rows. A batch of a feature that also
/// writes a user calls it in its transaction (STO-2).
pub(crate) async fn insert_user<'e>(
    executor: impl PgExecutor<'e>,
    user: &User,
    created_at: Timestamp,
) -> Result<(), StoreError> {
    sqlx::query_file!(
        "sql/kernel/user_create.sql",
        uuid(user.id)?,
        user.email.as_ref().map(Email::as_str),
        user.email.as_ref().map(normalized_email),
        optional_time(user.email_verified_at)?,
        user.name.as_deref(),
        time(created_at)?,
    )
    .execute(executor)
    .await
    .map_err(|e| store_error(&e))?;
    Ok(())
}
