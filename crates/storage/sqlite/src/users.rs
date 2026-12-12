//! `UserStore` on SQLite (ARC-13, STO-19, STO-20).

use pqauth_core::ports::BoxFuture;
use pqauth_core::store::StoreError;
use pqauth_core::user::{User, UserStore};
use pqauth_store_sql::rules::normalized_email;
use pqauth_types::{Email, Timestamp, UserId};

use crate::convert::{id, optional_micros, optional_timestamp, text};
use crate::error::store_error;
use crate::store::SqliteStore;

impl UserStore for SqliteStore {
    fn find_user(&self, user: UserId) -> BoxFuture<'_, Result<Option<User>, StoreError>> {
        Box::pin(async move {
            let row = sqlx::query_file!("sql/kernel/user_find.sql", text(user))
                .fetch_optional(&self.pool)
                .await
                .map_err(|e| store_error(&e))?;
            row.map(|row| {
                Ok(User {
                    id: id(&row.id)?,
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
            let created_at = created_at.unix_micros();
            // One batch: the principal row, then the user row (STO-3, STO-20). A constraint
            // violation drops the transaction, and no row stays.
            let mut transaction = self.begin().await.map_err(|e| store_error(&e))?;
            sqlx::query_file!("sql/kernel/principal_create.sql", text(user.id), created_at,)
                .execute(&mut *transaction)
                .await
                .map_err(|e| store_error(&e))?;
            sqlx::query_file!(
                "sql/kernel/user_create.sql",
                text(user.id),
                user.email.as_ref().map(Email::as_str),
                user.email.as_ref().map(normalized_email),
                optional_micros(user.email_verified_at),
                user.name.as_deref(),
                created_at,
                created_at,
            )
            .execute(&mut *transaction)
            .await
            .map_err(|e| store_error(&e))?;
            transaction.commit().await.map_err(|e| store_error(&e))
        })
    }
}
