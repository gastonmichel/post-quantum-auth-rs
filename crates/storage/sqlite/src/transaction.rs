//! The statements of the kernel in the open transaction of a feature (STO-2, STO-3).
//!
//! The functions of some features are not lists at this time (issue 209). They keep a transaction
//! with Rust decisions, and they call the functions of this module. Each function runs the same
//! statements as the lists of the kernel. When the last feature has lists, this module goes away.

use pqauth_core::challenge::{Challenge, ChallengePurpose};
use pqauth_core::session::{Rotation, SessionRows};
use pqauth_core::store::{StoreError, TokenDigest};
use pqauth_core::user::{EmailReplaced, User};
use pqauth_types::{ChallengeId, Email, SessionId, Timestamp, UserId};
use sqlx::SqliteConnection;

use crate::list::List;
use crate::list_run::{execute, run_on};
use crate::{challenges, devices, sessions, users};

/// Writes the challenge row (STO-12).
pub(crate) async fn insert_challenge(
    connection: &mut SqliteConnection,
    challenge: &Challenge,
) -> Result<(), StoreError> {
    execute(connection, challenges::insert_challenge(challenge)).await?;
    Ok(())
}

/// Claims the challenge `challenge` at `now` (ARC-6). Gives `true` if this call won the claim.
pub(crate) async fn claim(
    connection: &mut SqliteConnection,
    challenge: ChallengeId,
    now: Timestamp,
) -> Result<bool, StoreError> {
    Ok(execute(connection, challenges::claim(challenge, now)).await? == 1)
}

/// Writes the deny mark on each sign-in challenge of `user` at `now` (SES-11).
pub(crate) async fn deny_user_sign_ins(
    connection: &mut SqliteConnection,
    user: UserId,
    now: Timestamp,
) -> Result<(), StoreError> {
    execute(connection, challenges::deny_user_sign_ins(user, now)).await?;
    Ok(())
}

/// Ends at `now` each challenge of `user` with the purpose `purpose` (CRD-4, CRD-5, SES-11).
pub(crate) async fn expire_user_challenges(
    connection: &mut SqliteConnection,
    user: UserId,
    purpose: ChallengePurpose,
    now: Timestamp,
) -> Result<(), StoreError> {
    let expire = challenges::expire_user_challenges(user, purpose, now);
    execute(connection, expire).await?;
    Ok(())
}

/// Deletes each known device of `user` (SES-11).
pub(crate) async fn delete_user_devices(
    connection: &mut SqliteConnection,
    user: UserId,
) -> Result<(), StoreError> {
    execute(connection, devices::delete_user_devices(user)).await?;
    Ok(())
}

/// Deletes one session of `user` (SES-6, OAP-14, STO-14). Gives `false` if the user does not have
/// the session.
pub(crate) async fn delete_session(
    connection: &mut SqliteConnection,
    user: UserId,
    session: SessionId,
) -> Result<bool, StoreError> {
    Ok(execute(connection, sessions::delete_user_session(user, session)).await? == 1)
}

/// Deletes each session of `user` but `except` (SES-6, STO-14). Gives the identifier of each
/// deleted session.
pub(crate) async fn delete_user_sessions(
    connection: &mut SqliteConnection,
    user: UserId,
    except: Option<SessionId>,
) -> Result<Vec<SessionId>, StoreError> {
    let mut list = List::default();
    let deleted = list.read(sessions::delete_user_sessions(user, except));
    run_on(connection, list, |mut results| {
        sessions::deleted_ids(&mut results, &deleted)
    })
    .await
}

/// Writes a session row and one row for each method (STO-2, STO-11). For a deleted user, gives
/// [`StoreError::Deleted`] (STO-19).
pub(crate) async fn insert_session(
    connection: &mut SqliteConnection,
    rows: &SessionRows,
) -> Result<(), StoreError> {
    let mut list = List::default();
    sessions::insert_session(&mut list, rows)?;
    run_on(connection, list, |_| Ok(())).await
}

/// Replaces the token digest of a session and applies `rotation` (SES-3, SES-5). Gives `false` if
/// the session has a digest that is not `old`.
pub(crate) async fn rotate_session_row(
    connection: &mut SqliteConnection,
    session: SessionId,
    old: &TokenDigest,
    rotation: &Rotation,
) -> Result<bool, StoreError> {
    let mut list = List::default();
    sessions::rotate_session_row(&mut list, session, old, rotation, Ok(false))?;
    run_on(connection, list, |_| Ok(true)).await
}

/// Writes the principal row and then the user row of `user` (ARC-13, STO-20).
pub(crate) async fn insert_user(
    connection: &mut SqliteConnection,
    user: &User,
    created_at: Timestamp,
) -> Result<(), StoreError> {
    let mut list = List::default();
    users::insert_user(&mut list, user, created_at);
    run_on(connection, list, |_| Ok(())).await
}

/// Writes `email` as the address of `user`, verified at `at` (CRD-6). Gives `false` if no user
/// `user` that is not deleted exists.
pub(crate) async fn write_user_email(
    connection: &mut SqliteConnection,
    user: UserId,
    email: &Email,
    at: Timestamp,
) -> Result<bool, StoreError> {
    Ok(execute(connection, users::write_user_email(user, email, at)).await? == 1)
}

/// Does the statements of `set_user_email` (CRD-5, CRD-6). For `None`, the caller must not commit
/// the transaction.
pub(crate) async fn replace_user_email(
    connection: &mut SqliteConnection,
    user: UserId,
    email: &Email,
    at: Timestamp,
) -> Result<Option<EmailReplaced>, StoreError> {
    let mut list = List::default();
    let rows = users::replace_user_email(&mut list, user, email, at, Ok(None));
    run_on(connection, list, |mut results| {
        rows.replaced(&mut results).map(Some)
    })
    .await
}
