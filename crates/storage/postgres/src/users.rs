//! `UserStore` on Postgres (ARC-13, STO-19).

use pqauth_core::ports::BoxFuture;
use pqauth_core::store::StoreError;
use pqauth_core::user::{User, UserStore};
use pqauth_store_sql::rules::normalized_email;
use pqauth_types::{Email, Timestamp, UserId};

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
        Box::pin(async move {
            sqlx::query_file!(
                "sql/kernel/user_create.sql",
                uuid(user.id)?,
                user.email.as_ref().map(Email::as_str),
                user.email.as_ref().map(normalized_email),
                optional_time(user.email_verified_at)?,
                user.name.as_deref(),
                time(created_at)?,
            )
            .execute(&self.pool)
            .await
            .map_err(|e| store_error(&e))?;
            Ok(())
        })
    }
}
