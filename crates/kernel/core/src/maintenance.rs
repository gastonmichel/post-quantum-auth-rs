//! The explicit maintenance call that removes expired rows (STO-9).
//!
//! The library starts no background threads, and it gives no interval task and no
//! scheduler. The application calls [`Auth::maintenance`] in the way that fits its
//! deployment. The library always enforces expiry when it reads a row. Thus if
//! maintenance does not run, the cost is disk space, not security.

use pqauth_types::{Timestamp, UserId};

use crate::auth::Auth;
use crate::context::Cx;
use crate::deletion::PurgeStop;
use crate::error::{AuthError, ErrorCode};
use crate::events::{Event, EventKind, Outcome, record};
use crate::kernel::{before, now};
use crate::ports::{BoxFuture, MaybeSend, MaybeSync};
use crate::store::StoreError;

/// The maximum count of rows that one delete of the maintenance call removes (STO-9).
pub const MAINTENANCE_BATCH: u32 = 1000;

impl Auth {
    /// Deletes the expired sessions, challenges and counters, and purges the users that
    /// were deleted before the retention time (STO-9, STO-19).
    ///
    /// Each delete removes at most [`MAINTENANCE_BATCH`] rows. The call repeats a delete
    /// until it removes fewer rows. Thus no statement holds a lock for a long time.
    ///
    /// # The purge after the retention time
    ///
    /// If the application set a retention time with
    /// [`AuthBuilder::retention_time`](crate::AuthBuilder::retention_time), the call purges
    /// each user that was deleted before the time now minus the retention time. It reads
    /// the users in batches of at most [`MAINTENANCE_BATCH`]. For each user, it makes a
    /// plan and does the purge of [`Users::purge`](crate::deletion::Users::purge). Thus
    /// the `user_purging` hook runs, and the kernel emits `UserPurged`. The delete of the
    /// principal applies only if the user was still deleted before that time.
    ///
    /// The call selects what it does with a user that stays by the cause:
    ///
    /// - A row of the application references the user with `ON DELETE RESTRICT`. The kernel
    ///   emits one alert event [`EventKind::PurgeBlocked`] for that user.
    /// - The `user_purging` hook refuses, fails or does not answer in its time limit. The
    ///   kernel emits one alert event [`EventKind::PurgeRefused`] for that user. A hook that
    ///   fails or does not answer also gives the event `HookFailed` first (ARC-8).
    /// - The application restored the user, or restored and deleted it again, after the
    ///   list. Or a different instance purged the user. The kernel emits no event.
    ///
    /// In these three cases, the call continues with the next user. Thus one user does
    /// not stop the purge of the users after it. The call does not select that user again.
    /// The next maintenance call tries the purge again. Each other error stops the call.
    ///
    /// Each event of this call has the actor `system` (PLT-2).
    ///
    /// # The tasks of the features
    ///
    /// The call then runs the task of each feature. The tokens feature starts a rotation of
    /// the signing key that is due, and it removes the keys that are past their time (TOK-2).
    /// If one task fails, the call runs the other tasks, and it gives the first error.
    ///
    /// # How to call this function
    ///
    /// pqauth gives no interval task and no scheduler. The application calls this function
    /// in the way that fits its deployment. These are three examples. Each example calls
    /// the function one time each hour.
    ///
    /// A timer task on a server with tokio:
    ///
    /// ```ignore
    /// let maintenance = auth.clone();
    /// tokio::spawn(async move {
    ///     let mut timer = tokio::time::interval(std::time::Duration::from_secs(60 * 60));
    ///     loop {
    ///         timer.tick().await;
    ///         if let Err(error) = maintenance.maintenance().await {
    ///             tracing::warn!(%error, "the pqauth maintenance call failed");
    ///         }
    ///     }
    /// });
    /// ```
    ///
    /// A cron job that starts a small command of the application. The command makes the
    /// `Auth` value with the same configuration as the server:
    ///
    /// ```ignore
    /// // The crontab line: 0 * * * * /usr/local/bin/app-maintenance
    /// #[tokio::main]
    /// async fn main() -> Result<(), Box<dyn std::error::Error>> {
    ///     let auth = app::build_auth().await?;
    ///     auth.maintenance().await?;
    ///     Ok(())
    /// }
    /// ```
    ///
    /// A scheduled handler of a serverless deployment on Cloudflare Workers. A cron
    /// trigger in the Wrangler configuration starts the handler:
    ///
    /// ```ignore
    /// // wrangler.toml: [triggers] crons = ["0 * * * *"]
    /// #[worker::event(scheduled)]
    /// async fn scheduled(_event: worker::ScheduledEvent, env: worker::Env, _cx: worker::ScheduleContext) {
    ///     if let Ok(auth) = app::build_auth(&env).await {
    ///         let _ = auth.maintenance().await;
    ///     }
    /// }
    /// ```
    ///
    /// # Errors
    ///
    /// Returns an internal error if the store or the clock fails. Returns the error of a
    /// listener of `UserPurged`. A user that stays for one of the causes above gives no
    /// error.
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
        let purged = match self.retention_time() {
            Some(retention) => self.purge_deleted_users(before(now, retention)?).await,
            None => Ok(()),
        };
        // A task that fails, or a purge that fails, does not stop the other tasks (TOK-2).
        let cx = Cx::system(self);
        let mut result = purged;
        for task in self.contracts().maintenance_tasks() {
            result = result.and(task.run(&cx).await);
        }
        result
    }

    /// Purges each user that was deleted before `deleted_before`, in batches of at most
    /// [`MAINTENANCE_BATCH`] users (STO-9, STO-19).
    async fn purge_deleted_users(&self, deleted_before: Timestamp) -> Result<(), AuthError> {
        let mut after = None;
        loop {
            let batch = self
                .store()
                .list_deleted_users(deleted_before, after, MAINTENANCE_BATCH)
                .await?;
            for user in &batch {
                let plan = match self.users().plan_purge(*user).await {
                    Ok(plan) => plan,
                    // The user was restored or purged after the list. It stays, with no event.
                    Err(error)
                        if matches!(error.code(), ErrorCode::NotFound | ErrorCode::Conflict) =>
                    {
                        continue;
                    }
                    Err(error) => return Err(error),
                };
                match self.users().purge_with(&plan, Some(deleted_before)).await {
                    // The user is no longer deleted before the time. It stays, with no event.
                    Ok(()) | Err(PurgeStop::Gone) => {}
                    // A row of the application holds the user. The user stays (STO-19).
                    Err(PurgeStop::Held) => {
                        let alert =
                            Event::new(EventKind::PurgeBlocked, Outcome::Failure).subject(*user);
                        record(&Cx::system(self), alert).await;
                    }
                    // The user_purging hook refused or failed. The user stays (ARC-8).
                    Err(PurgeStop::Refused(_)) => {
                        let alert =
                            Event::new(EventKind::PurgeRefused, Outcome::Failure).subject(*user);
                        record(&Cx::system(self), alert).await;
                    }
                    Err(PurgeStop::Failed(error)) => return Err(error),
                }
            }
            if batch.len() < usize::try_from(MAINTENANCE_BATCH).unwrap_or(usize::MAX) {
                return Ok(());
            }
            after = batch.last().copied();
        }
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

    /// Deletes the principal of the user `id` if the user was deleted before `before`.
    /// One statement (STO-9, STO-19, STO-20).
    ///
    /// This is the purge of the maintenance call. Thus a user that the application
    /// restored and deleted again after the list stays until its own retention time ends.
    /// The foreign keys delete each row that the user owns, and they set each actor
    /// column to null (STO-14). Gives `false`, and writes nothing, if no user `id` that
    /// was deleted before `before` exists. Gives [`StoreError::Constraint`], and writes
    /// nothing, if a foreign key with `ON DELETE RESTRICT` refuses the delete.
    fn purge_deleted_user(
        &self,
        id: UserId,
        before: Timestamp,
    ) -> BoxFuture<'_, Result<bool, StoreError>>;
}
