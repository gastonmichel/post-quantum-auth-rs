//! The session row, its methods, its clocks and its repository trait (SES-1, SES-2, SES-4).
//!
//! A session is a row in the database (SES-8). A `pqs_` token gives access to
//! the row. The database keeps only the digest of the token (SES-1).

use core::net::IpAddr;
use core::time::Duration;

use pqauth_types::{SessionId, Timestamp, UserId};
use serde::{Deserialize, Serialize};

use crate::contracts::SessionContext;
use crate::describe::{Describe, Schema};
use crate::ports::{BoxFuture, MaybeSend, MaybeSync};
use crate::store::{Committed, StoreError, TokenDigest};
use crate::user::User;

/// The name of the session cookie (API-4).
pub const SESSION_COOKIE: &str = "__Host-pqauth.session";

/// A method that a user used to prove the identity (SES-4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum AuthMethod {
    /// A password.
    Password,
    /// A TOTP code.
    Totp,
    /// A recovery code.
    RecoveryCode,
    /// A one-time code sent by email.
    EmailCode,
    /// A link sent by email.
    EmailLink,
    /// A sign-in through a provider.
    Provider,
    /// A session handoff (PWL-7). It proves no presence of the user.
    Handoff,
    /// An ML-DSA passkey (PKY-10).
    Passkey,
}

impl Describe for AuthMethod {
    fn describe() -> Schema {
        Schema::String
    }
}

/// The strength of a method (SES-4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Strength {
    /// A password, a TOTP code or an email code.
    Symmetric,
    /// An ML-DSA provider, or an ML-DSA passkey.
    PostQuantum,
    /// A provider in the redirect flow, or a method that an interop crate verifies.
    Classical,
}

/// One method of a session, with its strength and its time (SES-4, STO-11).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MethodRecord {
    /// The method.
    pub method: AuthMethod,
    /// The strength of the method.
    pub strength: Strength,
    /// The time when the user used the method.
    pub at: Timestamp,
}

/// The settings of the session clocks (SES-2).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct SessionConfig {
    /// The session ends after this period with no use. The default is 7 days.
    pub idle_timeout: Duration,
    /// The session ends this period after its creation. The default is 30 days.
    pub absolute_timeout: Duration,
    /// The period after a proof of presence in which the session is fresh. The default is 15 minutes.
    pub fresh_for: Duration,
    /// The minimum time between two writes of `last_seen_at`. The default is 5 minutes.
    pub touch_interval: Duration,
    /// The idle timeout of a session without persistence. The default is 24 hours.
    pub not_persistent_idle_timeout: Duration,
    /// The life of a pending sign-in challenge. The default is 15 minutes.
    pub challenge_lifetime: Duration,
    /// The count of wrong answers that cancels a pending challenge (TFA-7). The default is 5.
    pub max_attempts: u32,
    /// The life of a known device after its last use (SES-11). The default is 90 days.
    pub known_device_lifetime: Duration,
    /// The life of "do not ask again on this device" from the time that the user sets it
    /// (TFA-5). The default is 30 days. `None` or zero removes the option, and each skip that
    /// exists has no effect.
    pub second_factor_skip: Option<Duration>,
    /// The life of the reset link of the "this was not me" option (CRD-5). The default is 30 minutes.
    pub password_reset_lifetime: Duration,
    /// The path of the page of the application that opens a confirmation link (API-6).
    /// The default is `/device-confirmation`.
    pub device_confirmation_page: String,
    /// The path of the page of the application that opens a reset link (API-6).
    /// The default is `/reset-password`.
    pub password_reset_page: String,
    /// `true` if an unknown browser must confirm a sign-in through a provider, as it confirms
    /// a password sign-in (SES-12). The default is `false`.
    ///
    /// With `true`, the known-device cookie is `SameSite=Lax`, because the callback of the
    /// provider must read it (API-4). The option "this was not me" of the confirmation message
    /// unlinks the identity at the provider, and the password stays usable.
    pub confirm_provider_sign_in: bool,
}

const MINUTE: u64 = 60;
const HOUR: u64 = 60 * MINUTE;
const DAY: u64 = 24 * HOUR;

impl Default for SessionConfig {
    fn default() -> Self {
        Self {
            idle_timeout: Duration::from_secs(7 * DAY),
            absolute_timeout: Duration::from_secs(30 * DAY),
            fresh_for: Duration::from_secs(15 * MINUTE),
            touch_interval: Duration::from_secs(5 * MINUTE),
            not_persistent_idle_timeout: Duration::from_secs(24 * HOUR),
            challenge_lifetime: Duration::from_secs(15 * MINUTE),
            max_attempts: 5,
            known_device_lifetime: Duration::from_secs(90 * DAY),
            second_factor_skip: Some(Duration::from_secs(30 * DAY)),
            password_reset_lifetime: Duration::from_secs(30 * MINUTE),
            device_confirmation_page: String::from("/device-confirmation"),
            password_reset_page: String::from("/reset-password"),
            confirm_provider_sign_in: false,
        }
    }
}

impl SessionConfig {
    /// Gives the idle timeout for a session with or without persistence.
    #[must_use]
    pub fn idle_timeout_for(&self, persistent: bool) -> Duration {
        if persistent {
            self.idle_timeout
        } else {
            self.not_persistent_idle_timeout
        }
    }
}

/// A session row (STO-2, the table `pqauth_sessions`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Session {
    /// The identifier of the session. It is safe to show it to the user.
    pub id: SessionId,
    /// The user of the session.
    pub user_id: UserId,
    /// The time of creation.
    pub created_at: Timestamp,
    /// The last time that the server wrote a use of the session.
    pub last_seen_at: Timestamp,
    /// The sliding limit (SES-2).
    pub idle_expires_at: Timestamp,
    /// The hard limit (SES-2).
    pub absolute_expires_at: Timestamp,
    /// The last time that the user proved presence. This value controls "fresh" (SES-5).
    pub authenticated_at: Timestamp,
    /// The assurance of the session: 1 for a single factor, 2 for two factors (SES-4).
    pub assurance: u8,
    /// The assurance of the last proof of presence, 1 or 2 (SES-5).
    pub fresh_assurance: u8,
    /// `true` when one method of the session is classical (SES-4).
    pub classical: bool,
    /// `false` for "do not remember me" (SES-2).
    pub persistent: bool,
    /// The client address, if the kernel knows it.
    pub ip: Option<IpAddr>,
    /// The truncated `User-Agent` text, if the request had one.
    pub user_agent: Option<String>,
}

impl Session {
    /// Gives the earlier of the two limits.
    #[must_use]
    pub fn expires_at(&self) -> Timestamp {
        self.idle_expires_at.min(self.absolute_expires_at)
    }
}

/// A session that the kernel found for the credential of a request.
#[derive(Debug, Clone)]
pub struct ResolvedSession {
    /// The session row.
    pub session: Session,
    /// The user of the session.
    pub user: User,
    /// The new expiry of the session cookie, when this request extended a persistent session of a browser (SES-2).
    ///
    /// The binding then sets the session cookie again, with the token of the
    /// request and a `Max-Age` to this time. A session that is not persistent
    /// and a bearer client get `None`. A `SessionEffect` other than `Keep`
    /// has priority.
    pub refresh_cookie_until: Option<Timestamp>,
    /// The context of the features, for example the preferred organization (ARC-5, ORG-2).
    pub context: SessionContext,
    /// The digest of the token of the request. A rotation is conditional on it (SES-3).
    pub(crate) digest: TokenDigest,
}

/// The rows that one batch writes for a new session: the session and its methods (STO-2).
#[derive(Debug, Clone)]
pub struct SessionRows {
    /// The session row.
    pub session: Session,
    /// The digest of the session token (SES-1).
    pub token_digest: TokenDigest,
    /// The methods of the session (STO-11).
    pub methods: Vec<MethodRecord>,
}

/// A session row and its methods.
pub type SessionWithMethods = (Session, Vec<MethodRecord>);

/// The changes of a session when the privilege changes (SES-3).
#[derive(Debug, Clone)]
pub struct Rotation {
    /// The digest of the new token. It replaces the digest of the old token.
    pub new_digest: TokenDigest,
    /// The new time of the last proof of presence.
    pub authenticated_at: Timestamp,
    /// The assurance of the session after the change.
    pub assurance: u8,
    /// The assurance of this proof of presence.
    pub fresh_assurance: u8,
    /// `true` when one method of the session is classical after the change.
    pub classical: bool,
    /// The method that the user used, if the change is a proof of presence.
    /// If the session has the method, the store updates its time.
    pub method: Option<MethodRecord>,
}

/// A session, its user and the digest of its token at the time of the read (SES-5).
pub type FoundSession = (Session, User, TokenDigest);

/// The repository trait of the session tables (STO-2).
///
/// Each method is one SQL statement or one batch (STO-3).
pub trait SessionStore: MaybeSend + MaybeSync {
    /// Finds the session of `digest` and its user. One statement with a join (STO-15).
    ///
    /// Gives `None` if the session is past one of its limits at `now`, or if the user is deleted (STO-19).
    fn find_session<'a>(
        &'a self,
        digest: &'a TokenDigest,
        now: Timestamp,
    ) -> BoxFuture<'a, Result<Option<(Session, User)>, StoreError>>;

    /// Finds the session `id`, its user and the digest of its token at this time (SES-5). One
    /// statement with a join (STO-15).
    ///
    /// A callback of a provider has no session cookie, and it finds the session with this
    /// method. Gives `None` in the same conditions as [`SessionStore::find_session`].
    fn find_session_by_id(
        &self,
        id: SessionId,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<Option<FoundSession>, StoreError>>;

    /// Writes the session and its methods. One batch.
    fn create_session<'a>(&'a self, rows: &'a SessionRows)
    -> BoxFuture<'a, Result<(), StoreError>>;

    /// Writes `seen_at` and `idle_expires_at`, only if `last_seen_at` is before `older_than`.
    /// One conditional statement. Gives `true` if the store wrote the row.
    fn touch_session(
        &self,
        id: SessionId,
        seen_at: Timestamp,
        idle_expires_at: Timestamp,
        older_than: Timestamp,
    ) -> BoxFuture<'_, Result<bool, StoreError>>;

    /// Replaces the token digest `old` of the session `id` and applies `rotation` (SES-3).
    /// One batch. The update of the digest is conditional on `old`.
    /// Gives `false`, and writes nothing, if the session does not have the digest `old`.
    fn rotate_session<'a>(
        &'a self,
        id: SessionId,
        old: &'a TokenDigest,
        rotation: &'a Rotation,
    ) -> BoxFuture<'a, Result<bool, StoreError>>;

    /// Lists the sessions of `user` that are not past a limit at `now`, each with its methods.
    /// One statement with a join (STO-15).
    fn list_sessions(
        &self,
        user: UserId,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<Vec<SessionWithMethods>, StoreError>>;

    /// Deletes the session `id` of `user`. Gives `true` if a row was deleted.
    fn delete_session(
        &self,
        user: UserId,
        id: SessionId,
    ) -> BoxFuture<'_, Result<bool, StoreError>>;

    /// Deletes each session of `user`, but not `except`. Gives the identifiers of the deleted rows.
    fn delete_sessions(
        &self,
        user: UserId,
        except: Option<SessionId>,
    ) -> BoxFuture<'_, Result<Vec<SessionId>, StoreError>>;

    /// Does the batch of [`delete_sessions`](Self::delete_sessions), and gives the result of the commit also if
    /// a row is not readable (STO-3).
    ///
    /// An error means that the store did not confirm a commit. [`Committed`] gives the full rule.
    ///
    /// The default is correct for a store that reads the rows before its commit. A store that
    /// reads the rows after its commit must implement this function.
    fn delete_sessions_committed(
        &self,
        user: UserId,
        except: Option<SessionId>,
    ) -> BoxFuture<'_, Result<Committed<Vec<SessionId>>, StoreError>> {
        Box::pin(async move {
            self.delete_sessions(user, except)
                .await
                .map(Committed::readable)
        })
    }
}
