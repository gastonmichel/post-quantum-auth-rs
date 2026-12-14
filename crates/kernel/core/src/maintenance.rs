//! The explicit maintenance call that removes expired rows (STO-9).
//!
//! The library starts no background threads. The application calls
//! [`Auth::maintenance`], or a runtime crate calls it at an interval. The library
//! always enforces expiry when it reads a row. Thus if maintenance does not run, the
//! cost is disk space, not security.

use pqauth_types::{Timestamp, UserId};

use crate::auth::Auth;
use crate::error::AuthError;
use crate::kernel::now;
use crate::ports::{BoxFuture, MaybeSend, MaybeSync};
use crate::store::StoreError;

/// The maximum count of rows that one delete of the maintenance call removes (STO-9).
pub const MAINTENANCE_BATCH: u32 = 1000;

impl Auth {
    /// Deletes the expired sessions, challenges and counters (STO-9).
    ///
    /// Each delete removes at most [`MAINTENANCE_BATCH`] rows. The call repeats a delete
    /// until it removes fewer rows. Thus no statement holds a lock for a long time.
    ///
    /// # Errors
    ///
    /// Returns an internal error if the store or the clock fails.
    pub async fn maintenance(&self) -> Result<(), AuthError> {
        let now = now(self)?;
        let store = self.store();
        while store
            .delete_expired_sessions(now, MAINTENANCE_BATCH)
            .await?
            >= u64::from(MAINTENANCE_BATCH)
        {}
        while store
            .delete_expired_challenges(now, MAINTENANCE_BATCH)
            .await?
            >= u64::from(MAINTENANCE_BATCH)
        {}
        while store
            .delete_expired_counters(now, MAINTENANCE_BATCH)
            .await?
            >= u64::from(MAINTENANCE_BATCH)
        {}
        Ok(())
    }
}

/// The repository trait of the deletes of expired rows (STO-2, STO-9).
///
/// Each method is one SQL statement. It deletes at most `limit` rows and gives the
/// count of deleted rows.
pub trait MaintenanceStore: MaybeSend + MaybeSync {
    /// Deletes sessions that are past their idle limit or their absolute limit at `now` (SES-2).
    fn delete_expired_sessions(
        &self,
        now: Timestamp,
        limit: u32,
    ) -> BoxFuture<'_, Result<u64, StoreError>>;

    /// Deletes challenges that expire at `now` or before, with their flow rows (ARC-6, STO-12).
    fn delete_expired_challenges(
        &self,
        now: Timestamp,
        limit: u32,
    ) -> BoxFuture<'_, Result<u64, StoreError>>;

    /// Deletes counters whose window ends at `now` or before (STO-8).
    fn delete_expired_counters(
        &self,
        now: Timestamp,
        limit: u32,
    ) -> BoxFuture<'_, Result<u64, StoreError>>;

    /// Gives the users that were deleted before `before`, in the sequence of their
    /// identifiers (STO-19). The list starts after the user `after`, or at the first user
    /// when `after` is `None`. It has at most `limit` users.
    fn list_deleted_users(
        &self,
        before: Timestamp,
        after: Option<UserId>,
        limit: u32,
    ) -> BoxFuture<'_, Result<Vec<UserId>, StoreError>>;
}
