//! The lists of `SessionStore` for SQLite and D1 (SES-1, SES-2, SES-3, STO-3, STO-11, STO-15,
//! STO-18).
//!
//! The macro [`session_store!`](crate::session_store) makes the implementation of the trait for a
//! store that runs lists.

use pqauth_core::session::{
    FoundSession, MethodRecord, Rotation, Session, SessionRows, SessionWithMethods,
};
use pqauth_core::store::{Committed, StoreError, TokenDigest};
use pqauth_core::user::User;
use pqauth_store_sql::rules::{method_from_text, method_text, strength_from_text, strength_text};
use pqauth_types::{Email, SessionId, Timestamp, UserId};

use crate::convert::{digest, flag, id, ip, ip_text, optional_timestamp, small, text, timestamp};
use crate::list::{List, ListStore, Query, Results, Rows, Statement, changes_one, row, statement};

row! { FoundRow {
    id: String,
    user_id: String,
    created_at: i64,
    last_seen_at: i64,
    idle_expires_at: i64,
    absolute_expires_at: i64,
    authenticated_at: i64,
    assurance: i64,
    fresh_assurance: i64,
    classical: i64,
    persistent: i64,
    ip: Option<String>,
    user_agent: Option<String>,
    email: Option<String>,
    email_verified_at: Option<i64>,
    name: Option<String>,
} }
row! { FoundWithDigestRow {
    id: String,
    user_id: String,
    created_at: i64,
    last_seen_at: i64,
    idle_expires_at: i64,
    absolute_expires_at: i64,
    authenticated_at: i64,
    assurance: i64,
    fresh_assurance: i64,
    classical: i64,
    persistent: i64,
    ip: Option<String>,
    user_agent: Option<String>,
    token_digest: Vec<u8>,
    email: Option<String>,
    email_verified_at: Option<i64>,
    name: Option<String>,
} }
row! { ListedRow {
    id: String,
    user_id: String,
    created_at: i64,
    last_seen_at: i64,
    idle_expires_at: i64,
    absolute_expires_at: i64,
    authenticated_at: i64,
    assurance: i64,
    fresh_assurance: i64,
    classical: i64,
    persistent: i64,
    ip: Option<String>,
    user_agent: Option<String>,
    method: Option<String>,
    strength: Option<String>,
    method_at: Option<i64>,
} }
row! { pub(crate) DeletedRow { id: String } }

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

pub async fn find_session(
    store: &impl ListStore,
    digest: &TokenDigest,
    now: Timestamp,
) -> Result<Option<(Session, User)>, StoreError> {
    let now = now.unix_micros();
    let mut list = List::default();
    let rows = list.read(statement!(
        "sql/kernel/session_find_by_digest.sql" => FoundRow,
        digest.as_bytes().as_slice(),
        now,
        now,
    ));
    list.run(store, |mut results| {
        let Some(mut row) = results.first(&rows)? else {
            return Ok(None);
        };
        let user = User {
            id: id(&row.user_id)?,
            email: row.email.take().map(Email::new),
            email_verified_at: optional_timestamp(row.email_verified_at)?,
            name: row.name.take(),
        };
        let session = session_columns!(row).session()?;
        Ok(Some((session, user)))
    })
    .await
}

pub async fn find_session_by_id(
    store: &impl ListStore,
    session: SessionId,
    now: Timestamp,
) -> Result<Option<FoundSession>, StoreError> {
    let now = now.unix_micros();
    let mut list = List::default();
    let rows = list.read(statement!(
        "sql/kernel/session_find_by_id.sql" => FoundWithDigestRow,
        text(session),
        now,
        now,
    ));
    list.run(store, |mut results| {
        let Some(mut row) = results.first(&rows)? else {
            return Ok(None);
        };
        let user = User {
            id: id(&row.user_id)?,
            email: row.email.take().map(Email::new),
            email_verified_at: optional_timestamp(row.email_verified_at)?,
            name: row.name.take(),
        };
        let token = digest(&row.token_digest)?;
        let session = session_columns!(row).session()?;
        Ok(Some((session, user, token)))
    })
    .await
}

pub async fn create_session(store: &impl ListStore, rows: &SessionRows) -> Result<(), StoreError> {
    let mut list = List::default();
    insert_session(&mut list, rows)?;
    list.run(store, |_| Ok(())).await
}

pub async fn touch_session(
    store: &impl ListStore,
    session: SessionId,
    seen_at: Timestamp,
    idle_expires_at: Timestamp,
    older_than: Timestamp,
) -> Result<bool, StoreError> {
    let touch = statement!(
        "sql/kernel/session_touch.sql",
        seen_at.unix_micros(),
        idle_expires_at.unix_micros(),
        text(session),
        older_than.unix_micros(),
    );
    changes_one(store, touch).await
}

pub async fn rotate_session(
    store: &impl ListStore,
    session: SessionId,
    old: &TokenDigest,
    rotation: &Rotation,
) -> Result<bool, StoreError> {
    let mut list = List::default();
    rotate_session_row(&mut list, session, old, rotation, Ok(false))?;
    list.run(store, |_| Ok(true)).await
}

pub async fn list_sessions(
    store: &impl ListStore,
    user: UserId,
    now: Timestamp,
) -> Result<Vec<SessionWithMethods>, StoreError> {
    let now = now.unix_micros();
    let mut list = List::default();
    let rows =
        list.read(statement!("sql/kernel/session_list.sql" => ListedRow, text(user), now, now));
    list.run(store, |mut results| {
        let mut sessions: Vec<SessionWithMethods> = Vec::new();
        for mut row in results.all(&rows)? {
            let record = method(row.method.take(), row.strength.take(), row.method_at)?;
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
    })
    .await
}

pub async fn delete_session(
    store: &impl ListStore,
    user: UserId,
    session: SessionId,
) -> Result<bool, StoreError> {
    changes_one(store, delete_user_session(user, session)).await
}

pub async fn delete_sessions(
    store: &impl ListStore,
    user: UserId,
    except: Option<SessionId>,
) -> Result<Vec<SessionId>, StoreError> {
    let written = delete_sessions_committed(store, user, except);
    written.await?.into_result()
}

pub async fn delete_sessions_committed(
    store: &impl ListStore,
    user: UserId,
    except: Option<SessionId>,
) -> Result<Committed<Vec<SessionId>>, StoreError> {
    let mut list = List::default();
    let deleted = list.read(delete_user_sessions(user, except));
    list.run_committed(store, |results| deleted_ids(results, &deleted))
        .await
}

/// Deletes one session of `user` (SES-6, OAP-14, STO-14).
pub(crate) fn delete_user_session(user: UserId, session: SessionId) -> Statement {
    statement!("sql/kernel/session_delete.sql", text(user), text(session))
}

/// Deletes each session of `user` but `except` (SES-6, STO-14). [`deleted_ids`] reads the
/// identifiers of the deleted sessions.
pub(crate) fn delete_user_sessions(user: UserId, except: Option<SessionId>) -> Query<DeletedRow> {
    statement!(
        "sql/kernel/sessions_delete.sql" => DeletedRow,
        text(user),
        except.map(text),
        except.map(text)
    )
}

/// Reads the identifiers that [`delete_user_sessions`] gives. The results keep the error of an
/// identifier that pqauth cannot read (STO-3).
pub(crate) fn deleted_ids(results: &mut Results, rows: &Rows<DeletedRow>) -> Vec<SessionId> {
    let rows = results.readable(rows).into_iter();
    rows.filter_map(|row| results.keep(id(&row.id))).collect()
}

/// Writes a session row and one row for each method (STO-2, STO-11). The guard is false for a
/// deleted user, and the function then gives [`StoreError::Deleted`] (STO-19).
pub(crate) fn insert_session<T>(list: &mut List<T>, rows: &SessionRows) -> Result<(), StoreError> {
    let session = &rows.session;
    list.write_one(
        statement!(
            "sql/kernel/session_create.sql",
            text(session.id),
            text(session.user_id),
            rows.token_digest.as_bytes().as_slice(),
            session.created_at.unix_micros(),
            session.last_seen_at.unix_micros(),
            session.idle_expires_at.unix_micros(),
            session.absolute_expires_at.unix_micros(),
            session.authenticated_at.unix_micros(),
            i64::from(session.assurance),
            i64::from(session.fresh_assurance),
            i64::from(session.classical),
            i64::from(session.persistent),
            ip_text(session.ip),
            session.user_agent.as_deref(),
            text(session.user_id),
        ),
        Err(StoreError::Deleted),
    );
    for record in &rows.methods {
        list.write(statement!(
            "sql/kernel/session_method_create.sql",
            text(session.id),
            method_text(record.method)?,
            strength_text(record.strength)?,
            record.at.unix_micros(),
        ));
    }
    Ok(())
}

/// Replaces the token digest of a session, then writes the method of `rotation` (SES-3, SES-5,
/// ARC-6). If the session has a digest that is not `old`, the function gives `otherwise`.
pub(crate) fn rotate_session_row<T>(
    list: &mut List<T>,
    session: SessionId,
    old: &TokenDigest,
    rotation: &Rotation,
    otherwise: Result<T, StoreError>,
) -> Result<(), StoreError> {
    list.write_one(
        statement!(
            "sql/kernel/session_rotate.sql",
            rotation.new_digest.as_bytes().as_slice(),
            rotation.authenticated_at.unix_micros(),
            i64::from(rotation.assurance),
            i64::from(rotation.fresh_assurance),
            i64::from(rotation.classical),
            text(session),
            old.as_bytes().as_slice(),
        ),
        otherwise,
    );
    if let Some(record) = rotation.method {
        list.write(statement!(
            "sql/kernel/session_method_upsert.sql",
            text(session),
            method_text(record.method)?,
            strength_text(record.strength)?,
            record.at.unix_micros(),
        ));
    }
    Ok(())
}

/// Implements `SessionStore` for a store that implements
/// [`ListStore`](crate::list::ListStore) (STO-2, STO-18).
#[doc(hidden)]
#[macro_export]
macro_rules! session_store {
    ($store:ty) => {
        const _: () = {
            use $crate::sessions as lists;
            use $crate::sessions::reexport::{
                BoxFuture, Committed, FoundSession, Rotation, Session, SessionId, SessionRows,
                SessionStore, SessionWithMethods, StoreError, Timestamp, TokenDigest, User, UserId,
            };

            impl SessionStore for $store {
                fn find_session<'a>(
                    &'a self,
                    digest: &'a TokenDigest,
                    now: Timestamp,
                ) -> BoxFuture<'a, Result<Option<(Session, User)>, StoreError>> {
                    Box::pin(lists::find_session(self, digest, now))
                }

                fn find_session_by_id(
                    &self,
                    session: SessionId,
                    now: Timestamp,
                ) -> BoxFuture<'_, Result<Option<FoundSession>, StoreError>> {
                    Box::pin(lists::find_session_by_id(self, session, now))
                }

                fn create_session<'a>(
                    &'a self,
                    rows: &'a SessionRows,
                ) -> BoxFuture<'a, Result<(), StoreError>> {
                    Box::pin(lists::create_session(self, rows))
                }

                fn touch_session(
                    &self,
                    session: SessionId,
                    seen_at: Timestamp,
                    idle_expires_at: Timestamp,
                    older_than: Timestamp,
                ) -> BoxFuture<'_, Result<bool, StoreError>> {
                    Box::pin(lists::touch_session(
                        self,
                        session,
                        seen_at,
                        idle_expires_at,
                        older_than,
                    ))
                }

                fn rotate_session<'a>(
                    &'a self,
                    session: SessionId,
                    old: &'a TokenDigest,
                    rotation: &'a Rotation,
                ) -> BoxFuture<'a, Result<bool, StoreError>> {
                    Box::pin(lists::rotate_session(self, session, old, rotation))
                }

                fn list_sessions(
                    &self,
                    user: UserId,
                    now: Timestamp,
                ) -> BoxFuture<'_, Result<Vec<SessionWithMethods>, StoreError>> {
                    Box::pin(lists::list_sessions(self, user, now))
                }

                fn delete_session(
                    &self,
                    user: UserId,
                    session: SessionId,
                ) -> BoxFuture<'_, Result<bool, StoreError>> {
                    Box::pin(lists::delete_session(self, user, session))
                }

                fn delete_sessions(
                    &self,
                    user: UserId,
                    except: Option<SessionId>,
                ) -> BoxFuture<'_, Result<Vec<SessionId>, StoreError>> {
                    Box::pin(lists::delete_sessions(self, user, except))
                }

                fn delete_sessions_committed(
                    &self,
                    user: UserId,
                    except: Option<SessionId>,
                ) -> BoxFuture<'_, Result<Committed<Vec<SessionId>>, StoreError>> {
                    Box::pin(lists::delete_sessions_committed(self, user, except))
                }
            }
        };
    };
}

/// The types of the signatures, for the macro `session_store!`.
#[doc(hidden)]
pub mod reexport {
    pub use pqauth_core::ports::BoxFuture;
    pub use pqauth_core::session::{
        FoundSession, Rotation, Session, SessionRows, SessionStore, SessionWithMethods,
    };
    pub use pqauth_core::store::{Committed, StoreError, TokenDigest};
    pub use pqauth_core::user::User;
    pub use pqauth_types::{SessionId, Timestamp, UserId};
}

#[cfg(not(target_arch = "wasm32"))]
session_store!(crate::SqliteStore);
