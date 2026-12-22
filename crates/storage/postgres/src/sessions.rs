//! `SessionStore` on Postgres (SES-1, SES-2, SES-3, STO-11, STO-15).

use core::net::IpAddr;

use pqauth_core::ports::BoxFuture;
use pqauth_core::session::{MethodRecord, Rotation, Session, SessionRows, SessionStore};
use pqauth_core::store::{StoreError, TokenDigest};
use pqauth_core::user::User;
use pqauth_store_sql::rules::{method_from_text, method_text, strength_from_text, strength_text};
use pqauth_types::{Email, SessionId, Timestamp, UserId};
use sqlx::types::Uuid;
use time::OffsetDateTime;

use crate::convert::{digest, id, ip, optional_timestamp, small, time, timestamp, uuid};
use sqlx::PgExecutor;

use crate::error::store_error;
use crate::store::PgStore;

/// The columns of a session row, as a statement gives them.
pub(crate) struct SessionColumns {
    pub(crate) id: Uuid,
    pub(crate) user_id: Uuid,
    pub(crate) created_at: OffsetDateTime,
    pub(crate) last_seen_at: OffsetDateTime,
    pub(crate) idle_expires_at: OffsetDateTime,
    pub(crate) absolute_expires_at: OffsetDateTime,
    pub(crate) authenticated_at: OffsetDateTime,
    pub(crate) assurance: i16,
    pub(crate) fresh_assurance: i16,
    pub(crate) classical: bool,
    pub(crate) persistent: bool,
    pub(crate) ip: Option<String>,
    pub(crate) user_agent: Option<String>,
}

impl SessionColumns {
    pub(crate) fn session(self) -> Result<Session, StoreError> {
        Ok(Session {
            id: id(self.id)?,
            user_id: id(self.user_id)?,
            created_at: timestamp(self.created_at)?,
            last_seen_at: timestamp(self.last_seen_at)?,
            idle_expires_at: timestamp(self.idle_expires_at)?,
            absolute_expires_at: timestamp(self.absolute_expires_at)?,
            authenticated_at: timestamp(self.authenticated_at)?,
            assurance: small(self.assurance)?,
            fresh_assurance: small(self.fresh_assurance)?,
            classical: self.classical,
            persistent: self.persistent,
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
    at: Option<OffsetDateTime>,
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

fn ip_text(value: Option<IpAddr>) -> Option<String> {
    value.map(|address| address.to_string())
}

impl PgStore {
    async fn create_session_rows(&self, rows: &SessionRows) -> Result<(), StoreError> {
        insert_session(&self.pool, rows).await
    }

    async fn list(
        &self,
        user: UserId,
        now: Timestamp,
    ) -> Result<Vec<(Session, Vec<MethodRecord>)>, StoreError> {
        let rows = sqlx::query_file!("sql/kernel/session_list.sql", uuid(user)?, time(now)?)
            .fetch_all(&self.pool)
            .await
            .map_err(|e| store_error(&e))?;
        let mut sessions: Vec<(Session, Vec<MethodRecord>)> = Vec::new();
        for row in rows {
            let record = method(row.method, row.strength, row.method_at)?;
            let session_id = id::<SessionId>(row.id)?;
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

impl SessionStore for PgStore {
    fn find_session<'a>(
        &'a self,
        digest: &'a TokenDigest,
        now: Timestamp,
    ) -> BoxFuture<'a, Result<Option<(Session, User)>, StoreError>> {
        Box::pin(async move {
            let row = sqlx::query_file!(
                "sql/kernel/session_find_by_digest.sql",
                digest.as_bytes().as_slice(),
                time(now)?,
            )
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| store_error(&e))?;
            let Some(row) = row else {
                return Ok(None);
            };
            let user = User {
                id: id(row.user_id)?,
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
            let row = sqlx::query_file!(
                "sql/kernel/session_find_by_id.sql",
                uuid(session)?,
                time(now)?,
            )
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| store_error(&e))?;
            let Some(row) = row else {
                return Ok(None);
            };
            let user = User {
                id: id(row.user_id)?,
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
                uuid(session)?,
                time(seen_at)?,
                time(idle_expires_at)?,
                time(older_than)?,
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
        Box::pin(rotate_session_row(&self.pool, session, old, rotation))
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
        Box::pin(async move {
            let mut transaction = self.pool.begin().await.map_err(|e| store_error(&e))?;
            lock_user_sessions(&mut *transaction, user).await?;
            let deleted = delete_user_sessions(&mut *transaction, user, except).await?;
            transaction.commit().await.map_err(|e| store_error(&e))?;
            Ok(deleted)
        })
    }
}

/// Locks the user row before a batch that changes the sessions or the challenges of `user`
/// (PWL-7, SES-6, STO-3).
///
/// A batch calls it before it locks a challenge, a pending email change or a session of the
/// user. Thus it waits for an exchange of a handoff code, and then it also deletes the new
/// session. Two batches of one user then run one after the other, and they do not wait for
/// each other in a cycle. Gives `false` for a user that does not exist or is deleted.
pub(crate) async fn lock_user_sessions<'e>(
    executor: impl PgExecutor<'e>,
    user: UserId,
) -> Result<bool, StoreError> {
    let locked = sqlx::query_file!("sql/kernel/user_sessions_lock.sql", uuid(user)?)
        .fetch_optional(executor)
        .await
        .map_err(|e| store_error(&e))?;
    Ok(locked.is_some())
}

/// Deletes one session of `user`, in the executor of the caller (SES-6, OAP-14, STO-14). Gives
/// `false` if the user does not have the session.
pub(crate) async fn delete_session<'e>(
    executor: impl PgExecutor<'e>,
    user: UserId,
    session: SessionId,
) -> Result<bool, StoreError> {
    let result = sqlx::query_file!("sql/kernel/session_delete.sql", uuid(user)?, uuid(session)?)
        .execute(executor)
        .await
        .map_err(|e| store_error(&e))?;
    Ok(result.rows_affected() > 0)
}

/// Deletes each session of `user` but `except`, in the executor of the caller (SES-6,
/// STO-14). Gives the identifier of each deleted session.
pub(crate) async fn delete_user_sessions<'e>(
    executor: impl PgExecutor<'e>,
    user: UserId,
    except: Option<SessionId>,
) -> Result<Vec<SessionId>, StoreError> {
    let except = except.map(uuid).transpose()?;
    let rows = sqlx::query_file!("sql/kernel/sessions_delete.sql", uuid(user)?, except)
        .fetch_all(executor)
        .await
        .map_err(|e| store_error(&e))?;
    rows.into_iter().map(|row| id(row.id)).collect()
}

/// Writes a session and its methods, in the executor of the caller (STO-2, STO-11).
pub(crate) async fn insert_session<'e>(
    executor: impl PgExecutor<'e>,
    rows: &SessionRows,
) -> Result<(), StoreError> {
    let session = &rows.session;
    let mut methods = Vec::with_capacity(rows.methods.len());
    let mut strengths = Vec::with_capacity(rows.methods.len());
    let mut times = Vec::with_capacity(rows.methods.len());
    for record in &rows.methods {
        methods.push(method_text(record.method)?.to_owned());
        strengths.push(strength_text(record.strength)?.to_owned());
        times.push(time(record.at)?);
    }
    let row = sqlx::query_file!(
        "sql/kernel/session_create.sql",
        uuid(session.id)?,
        uuid(session.user_id)?,
        rows.token_digest.as_bytes().as_slice(),
        time(session.created_at)?,
        time(session.last_seen_at)?,
        time(session.idle_expires_at)?,
        time(session.absolute_expires_at)?,
        time(session.authenticated_at)?,
        i16::from(session.assurance),
        i16::from(session.fresh_assurance),
        session.classical,
        session.persistent,
        ip_text(session.ip),
        session.user_agent.as_deref(),
        &methods,
        &strengths,
        &times,
    )
    .fetch_one(executor)
    .await
    .map_err(|e| store_error(&e))?;
    if row.written == 0 {
        return Err(StoreError::Deleted);
    }
    Ok(())
}

/// Replaces the token digest of a session and applies `rotation`, in the executor of the
/// caller (SES-3, SES-5). Gives `false` if the session has a digest that is not `old`.
pub(crate) async fn rotate_session_row<'e>(
    executor: impl PgExecutor<'e>,
    session: SessionId,
    old: &TokenDigest,
    rotation: &Rotation,
) -> Result<bool, StoreError> {
    let (method, strength, at) = match rotation.method {
        Some(record) => (
            Some(method_text(record.method)?),
            Some(strength_text(record.strength)?),
            Some(time(record.at)?),
        ),
        None => (None, None, None),
    };
    let row = sqlx::query_file!(
        "sql/kernel/session_rotate.sql",
        uuid(session)?,
        old.as_bytes().as_slice(),
        rotation.new_digest.as_bytes().as_slice(),
        time(rotation.authenticated_at)?,
        i16::from(rotation.assurance),
        i16::from(rotation.fresh_assurance),
        rotation.classical,
        method,
        strength,
        at,
    )
    .fetch_one(executor)
    .await
    .map_err(|e| store_error(&e))?;
    Ok(row.rotated > 0)
}
