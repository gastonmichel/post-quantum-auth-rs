//! `SessionStore` on SQLite (SES-1, SES-2, SES-3, STO-11, STO-15).

use pqauth_core::ports::BoxFuture;
use pqauth_core::session::{MethodRecord, Rotation, Session, SessionRows, SessionStore};
use pqauth_core::store::{StoreError, TokenDigest};
use pqauth_core::user::User;
use pqauth_store_sql::rules::{method_from_text, method_text, strength_from_text, strength_text};
use pqauth_types::{Email, SessionId, Timestamp, UserId};

use sqlx::SqliteExecutor;

use crate::convert::{digest, flag, id, ip, ip_text, optional_timestamp, small, text, timestamp};
use crate::error::store_error;
use crate::store::SqliteStore;

/// The columns of a session row, as a statement gives them.
pub(crate) struct SessionColumns {
    pub(crate) id: String,
    pub(crate) user_id: String,
    pub(crate) created_at: i64,
    pub(crate) last_seen_at: i64,
    pub(crate) idle_expires_at: i64,
    pub(crate) absolute_expires_at: i64,
    pub(crate) authenticated_at: i64,
    pub(crate) assurance: i64,
    pub(crate) fresh_assurance: i64,
    pub(crate) classical: i64,
    pub(crate) persistent: i64,
    pub(crate) ip: Option<String>,
    pub(crate) user_agent: Option<String>,
}

impl SessionColumns {
    pub(crate) fn session(self) -> Result<Session, StoreError> {
        Ok(Session {
            id: id(&self.id)?,
            user_id: id(&self.user_id)?,
            created_at: timestamp(self.created_at)?,
            last_seen_at: timestamp(self.last_seen_at)?,
            idle_expires_at: timestamp(self.idle_expires_at)?,
            absolute_expires_at: timestamp(self.absolute_expires_at)?,
            authenticated_at: timestamp(self.authenticated_at)?,
            assurance: small(self.assurance)?,
            fresh_assurance: small(self.fresh_assurance)?,
            classical: flag(self.classical)?,
            persistent: flag(self.persistent)?,
            ip: ip(self.ip)?,
            user_agent: self.user_agent,
        })
    }
}

/// Copies the session columns of a row of the macros into [`SessionColumns`].
macro_rules! session_columns {
    ($row:expr) => {
        $crate::sessions::SessionColumns {
            id: $row.id,
            user_id: $row.user_id,
            created_at: $row.created_at,
            last_seen_at: $row.last_seen_at,
            idle_expires_at: $row.idle_expires_at,
            absolute_expires_at: $row.absolute_expires_at,
            authenticated_at: $row.authenticated_at,
            assurance: $row.assurance,
            fresh_assurance: $row.fresh_assurance,
            classical: $row.classical,
            persistent: $row.persistent,
            ip: $row.ip,
            user_agent: $row.user_agent,
        }
    };
}
#[cfg(feature = "passwordless")]
pub(crate) use session_columns;

fn method(
    method: Option<String>,
    strength: Option<String>,
    at: Option<i64>,
) -> Result<Option<MethodRecord>, StoreError> {
    match (method, strength, at) {
        (Some(method), Some(strength), Some(at)) => Ok(Some(MethodRecord {
            method: method_from_text(&method)?,
            strength: strength_from_text(&strength)?,
            at: timestamp(at)?,
        })),
        (None, None, None) => Ok(None),
        _ => Err(StoreError::InvalidRow),
    }
}

impl SqliteStore {
    async fn create_session_rows(&self, rows: &SessionRows) -> Result<(), StoreError> {
        // One batch: the session row, then one row for each method (STO-2, STO-11). A
        // constraint violation drops the transaction, and no row stays (STO-3).
        let mut transaction = self.begin().await.map_err(|e| store_error(&e))?;
        insert_session(&mut transaction, rows).await?;
        transaction.commit().await.map_err(|e| store_error(&e))
    }

    async fn rotate(
        &self,
        session: SessionId,
        old: &TokenDigest,
        rotation: &Rotation,
    ) -> Result<bool, StoreError> {
        // The transaction holds the write lock from its start.
        let mut transaction = self.begin().await.map_err(|e| store_error(&e))?;
        let rotated = rotate_session_row(&mut transaction, session, old, rotation).await?;
        transaction.commit().await.map_err(|e| store_error(&e))?;
        Ok(rotated)
    }

    async fn list(
        &self,
        user: UserId,
        now: Timestamp,
    ) -> Result<Vec<(Session, Vec<MethodRecord>)>, StoreError> {
        let now = now.unix_micros();
        let rows = sqlx::query_file!("sql/kernel/session_list.sql", text(user), now, now)
            .fetch_all(&self.pool)
            .await
            .map_err(|e| store_error(&e))?;
        let mut sessions: Vec<(Session, Vec<MethodRecord>)> = Vec::new();
        for row in rows {
            let record = method(row.method, row.strength, row.method_at)?;
            let session_id = id::<SessionId>(&row.id)?;
            let same = sessions
                .last()
                .is_some_and(|(last, _)| last.id == session_id);
            if !same {
                let columns = session_columns!(row);
                sessions.push((columns.session()?, Vec::new()));
            }
            if let (Some(record), Some((_, methods))) = (record, sessions.last_mut()) {
                methods.push(record);
            }
        }
        Ok(sessions)
    }
}

impl SessionStore for SqliteStore {
    fn find_session<'a>(
        &'a self,
        digest: &'a TokenDigest,
        now: Timestamp,
    ) -> BoxFuture<'a, Result<Option<(Session, User)>, StoreError>> {
        Box::pin(async move {
            let now = now.unix_micros();
            let row = sqlx::query_file!(
                "sql/kernel/session_find_by_digest.sql",
                digest.as_bytes().as_slice(),
                now,
                now,
            )
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| store_error(&e))?;
            let Some(row) = row else {
                return Ok(None);
            };
            let user = User {
                id: id(&row.user_id)?,
                email: row.email.clone().map(Email::new),
                email_verified_at: optional_timestamp(row.email_verified_at)?,
                name: row.name.clone(),
            };
            let session = session_columns!(row).session()?;
            Ok(Some((session, user)))
        })
    }

    fn find_session_by_id(
        &self,
        session: SessionId,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<Option<(Session, User, TokenDigest)>, StoreError>> {
        Box::pin(async move {
            let now = now.unix_micros();
            let row =
                sqlx::query_file!("sql/kernel/session_find_by_id.sql", text(session), now, now,)
                    .fetch_optional(&self.pool)
                    .await
                    .map_err(|e| store_error(&e))?;
            let Some(row) = row else {
                return Ok(None);
            };
            let user = User {
                id: id(&row.user_id)?,
                email: row.email.clone().map(Email::new),
                email_verified_at: optional_timestamp(row.email_verified_at)?,
                name: row.name.clone(),
            };
            let token = digest(&row.token_digest)?;
            let session = session_columns!(row).session()?;
            Ok(Some((session, user, token)))
        })
    }

    fn create_session<'a>(
        &'a self,
        rows: &'a SessionRows,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        Box::pin(self.create_session_rows(rows))
    }

    fn touch_session(
        &self,
        session: SessionId,
        seen_at: Timestamp,
        idle_expires_at: Timestamp,
        older_than: Timestamp,
    ) -> BoxFuture<'_, Result<bool, StoreError>> {
        Box::pin(async move {
            let result = sqlx::query_file!(
                "sql/kernel/session_touch.sql",
                seen_at.unix_micros(),
                idle_expires_at.unix_micros(),
                text(session),
                older_than.unix_micros(),
            )
            .execute(&self.pool)
            .await
            .map_err(|e| store_error(&e))?;
            Ok(result.rows_affected() > 0)
        })
    }

    fn rotate_session<'a>(
        &'a self,
        session: SessionId,
        old: &'a TokenDigest,
        rotation: &'a Rotation,
    ) -> BoxFuture<'a, Result<bool, StoreError>> {
        Box::pin(self.rotate(session, old, rotation))
    }

    fn list_sessions(
        &self,
        user: UserId,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<Vec<(Session, Vec<MethodRecord>)>, StoreError>> {
        Box::pin(self.list(user, now))
    }

    fn delete_session(
        &self,
        user: UserId,
        session: SessionId,
    ) -> BoxFuture<'_, Result<bool, StoreError>> {
        Box::pin(delete_session(&self.pool, user, session))
    }

    fn delete_sessions(
        &self,
        user: UserId,
        except: Option<SessionId>,
    ) -> BoxFuture<'_, Result<Vec<SessionId>, StoreError>> {
        Box::pin(delete_user_sessions(&self.pool, user, except))
    }
}

/// Deletes one session of `user`, in the executor of the caller (SES-6, OAP-14, STO-14). Gives
/// `false` if the user does not have the session.
pub(crate) async fn delete_session<'e>(
    executor: impl SqliteExecutor<'e>,
    user: UserId,
    session: SessionId,
) -> Result<bool, StoreError> {
    let result = sqlx::query_file!("sql/kernel/session_delete.sql", text(user), text(session))
        .execute(executor)
        .await
        .map_err(|e| store_error(&e))?;
    Ok(result.rows_affected() > 0)
}

/// Deletes each session of `user` but `except`, in the executor of the caller (SES-6,
/// STO-14). Gives the identifier of each deleted session.
pub(crate) async fn delete_user_sessions<'c>(
    executor: impl SqliteExecutor<'c>,
    user: UserId,
    except: Option<SessionId>,
) -> Result<Vec<SessionId>, StoreError> {
    let except = except.map(text);
    let rows = sqlx::query_file!("sql/kernel/sessions_delete.sql", text(user), except, except)
        .fetch_all(executor)
        .await
        .map_err(|e| store_error(&e))?;
    rows.into_iter().map(|row| id(&row.id)).collect()
}

/// Writes a session row and one row for each method, in the transaction of the caller
/// (STO-2, STO-11).
pub(crate) async fn insert_session(
    connection: &mut sqlx::SqliteConnection,
    rows: &SessionRows,
) -> Result<(), StoreError> {
    let session = &rows.session;
    let session_id = text(session.id);
    let written = sqlx::query_file!(
        "sql/kernel/session_create.sql",
        session_id,
        text(session.user_id),
        rows.token_digest.as_bytes().as_slice(),
        session.created_at.unix_micros(),
        session.last_seen_at.unix_micros(),
        session.idle_expires_at.unix_micros(),
        session.absolute_expires_at.unix_micros(),
        session.authenticated_at.unix_micros(),
        i64::from(session.assurance),
        i64::from(session.fresh_assurance),
        session.classical,
        session.persistent,
        ip_text(session.ip),
        session.user_agent.as_deref(),
        text(session.user_id),
    )
    .execute(&mut *connection)
    .await
    .map_err(|e| store_error(&e))?;
    if written.rows_affected() == 0 {
        return Err(StoreError::Deleted);
    }
    for record in &rows.methods {
        sqlx::query_file!(
            "sql/kernel/session_method_create.sql",
            session_id,
            method_text(record.method)?,
            strength_text(record.strength)?,
            record.at.unix_micros(),
        )
        .execute(&mut *connection)
        .await
        .map_err(|e| store_error(&e))?;
    }
    Ok(())
}

/// Replaces the token digest of a session and applies `rotation`, in the transaction of the
/// caller (SES-3, SES-5). Gives `false` if the session has a digest that is not `old`.
pub(crate) async fn rotate_session_row(
    connection: &mut sqlx::SqliteConnection,
    session: SessionId,
    old: &TokenDigest,
    rotation: &Rotation,
) -> Result<bool, StoreError> {
    let session_id = text(session);
    // The conditional update, then the method only if the update found the session
    // (SES-3, ARC-6).
    let result = sqlx::query_file!(
        "sql/kernel/session_rotate.sql",
        rotation.new_digest.as_bytes().as_slice(),
        rotation.authenticated_at.unix_micros(),
        i64::from(rotation.assurance),
        i64::from(rotation.fresh_assurance),
        rotation.classical,
        session_id,
        old.as_bytes().as_slice(),
    )
    .execute(&mut *connection)
    .await
    .map_err(|e| store_error(&e))?;
    let rotated = result.rows_affected() == 1;
    if let (true, Some(record)) = (rotated, rotation.method) {
        sqlx::query_file!(
            "sql/kernel/session_method_upsert.sql",
            session_id,
            method_text(record.method)?,
            strength_text(record.strength)?,
            record.at.unix_micros(),
        )
        .execute(&mut *connection)
        .await
        .map_err(|e| store_error(&e))?;
    }
    Ok(rotated)
}
