//! The statements of the kernel in the open transaction of a feature (STO-2, STO-3).
//!
//! The functions of some features are not lists at this time (issue 209). They keep a transaction
//! with Rust decisions, and they call the functions of this module. Each function runs the same
//! statements as the lists of the kernel. When the last feature has lists, this module goes away.

use pqauth_core::challenge::Challenge;
use pqauth_core::store::StoreError;
use pqauth_types::{ChallengeId, SessionId, Timestamp, UserId};
use sqlx::SqliteExecutor;

use crate::list_run::execute;
use crate::{challenges, sessions};

/// Writes the challenge row (STO-12).
pub(crate) async fn insert_challenge<'c>(
    executor: impl SqliteExecutor<'c>,
    challenge: &Challenge,
) -> Result<(), StoreError> {
    execute(executor, challenges::insert_challenge(challenge)).await?;
    Ok(())
}

/// Claims the challenge `challenge` at `now` (ARC-6). Gives `true` if this call won the claim.
pub(crate) async fn claim<'c>(
    executor: impl SqliteExecutor<'c>,
    challenge: ChallengeId,
    now: Timestamp,
) -> Result<bool, StoreError> {
    Ok(execute(executor, challenges::claim(challenge, now)).await? == 1)
}

/// Deletes one session of `user` (SES-6, OAP-14, STO-14). Gives `false` if the user does not have
/// the session.
pub(crate) async fn delete_session<'c>(
    executor: impl SqliteExecutor<'c>,
    user: UserId,
    session: SessionId,
) -> Result<bool, StoreError> {
    Ok(execute(executor, sessions::delete_user_session(user, session)).await? == 1)
}
