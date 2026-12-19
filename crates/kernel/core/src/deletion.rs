//! The soft delete, the restore and the purge of a user (STO-19, CRD-10), and the email
//! change by the application (CRD-6), and the removal of the second factors by the
//! application (TFA-4).
//!
//! These are server-side functions. pqauth has no route that a user can call to
//! delete the account. The application calls a function when all of its own
//! conditions are true (CRD-10).

use core::time::Duration;

use pqauth_types::{Email, MessageId, Timestamp, UserId};

use crate::auth::Auth;
use crate::context::Cx;
use crate::contracts::KernelEvent;
use crate::error::{AuthError, ErrorCode};
use crate::events::{Event, EventKind, Outcome, record};
use crate::hooks::{user_deleting, user_purging};
use crate::kernel::{after, new_id, now};
use crate::mail::{EmailChangeCause, EmailChanged, OutboundEmail};
use crate::sessions::emit;
use crate::sign_in::send_mail;
use crate::store::StoreError;
use crate::user::{EmailReplaced, TableRows};
use crate::users::parse_email;

/// The time in which a purge accepts a plan (STO-19).
pub const PLAN_LIFETIME: Duration = Duration::from_mins(5);

/// The plan of a purge (STO-19). Only [`Users::plan_purge`] makes a plan.
///
/// The plan lists the count of rows in each table that the purge removes. Show it to
/// the operator before the purge. [`Users::purge`] accepts the plan for
/// [`PLAN_LIFETIME`] after its creation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PurgePlan {
    user: UserId,
    made_at: Timestamp,
    rows: Vec<TableRows>,
}

impl PurgePlan {
    /// Gives the user that the purge removes.
    #[must_use]
    pub fn user(&self) -> UserId {
        self.user
    }

    /// Gives the time of the plan.
    #[must_use]
    pub fn made_at(&self) -> Timestamp {
        self.made_at
    }

    /// Gives the count of rows in each table that the purge removes.
    #[must_use]
    pub fn rows(&self) -> &[TableRows] {
        &self.rows
    }
}

/// The server-side functions for the users (CRD-10). [`Auth::users`] gives this value.
pub struct Users<'a> {
    auth: &'a Auth,
}

impl Auth {
    /// Gives the server-side functions for the users (CRD-10).
    #[must_use]
    pub fn users(&self) -> Users<'_> {
        Users { auth: self }
    }
}

impl Users<'_> {
    /// Deletes the user `user`: a soft delete (STO-19, CRD-10).
    ///
    /// The kernel runs the `user_deleting` hook first. Then one batch sets
    /// `deleted_at` and removes the sessions and the known devices of the user.
    /// The other owned data stays, but it does not operate. Then the kernel emits
    /// `UserDeleted`.
    ///
    /// # Errors
    ///
    /// Returns `not_found` for an unknown or a deleted user, the error of a hook that
    /// refuses, `hook_unavailable`, `conflict` if the user is the last owner of an active
    /// organization (ORG-4), or an internal error.
    pub async fn delete(&self, user: UserId) -> Result<(), AuthError> {
        delete_user(&Cx::system(self.auth), user).await
    }

    /// Restores the deleted user `user` (STO-19, CRD-10).
    ///
    /// The kernel clears `deleted_at` and emits `UserRestored`. A restore does not sign
    /// the user in. The user signs in again with the credentials that stayed.
    ///
    /// # Errors
    ///
    /// Returns `not_found` if no deleted user `user` exists, or an internal
    /// error.
    pub async fn restore(&self, user: UserId) -> Result<(), AuthError> {
        restore_user(&Cx::system(self.auth), user).await
    }

    /// Makes the plan of a purge of the deleted user `user` (STO-19).
    ///
    /// Only a deleted user can be purged. Thus an active user cannot be purged in one step.
    ///
    /// # Errors
    ///
    /// Returns `conflict` for a user that is not deleted, `not_found` for an unknown
    /// user, or an internal error.
    pub async fn plan_purge(&self, user: UserId) -> Result<PurgePlan, AuthError> {
        let made_at = now(self.auth)?;
        let store = self.auth.store();
        let Some(rows) = store.count_purge(user).await? else {
            let code = if store.find_user(user).await?.is_some() {
                ErrorCode::Conflict
            } else {
                ErrorCode::NotFound
            };
            return Err(AuthError::new(code));
        };
        Ok(PurgePlan {
            user,
            made_at,
            rows,
        })
    }

    /// Purges the user of `plan`: the user row and all that it owns are gone (STO-19).
    ///
    /// The plan must not be older than [`PLAN_LIFETIME`]. The kernel runs the
    /// `user_purging` hook first. Then it deletes the
    /// principal, and the foreign keys delete the owned data (STO-14). Then the kernel
    /// emits `UserPurged`. No restore is possible.
    ///
    /// # Errors
    ///
    /// Returns `conflict` for a plan that is too old, the error of a hook that refuses,
    /// `hook_unavailable`, `not_found` if no deleted user exists, `conflict` while a row
    /// of the application references the user with `ON DELETE RESTRICT`, or an
    /// internal error.
    pub async fn purge(&self, plan: PurgePlan) -> Result<(), AuthError> {
        self.purge_with(&plan, None).await.map_err(AuthError::from)
    }

    /// Purges the user of `plan`, as [`Users::purge`] does, and gives the cause when the
    /// user stays (STO-9, STO-19).
    ///
    /// With `deleted_before`, the store deletes the principal only if the user was
    /// deleted before that time. The maintenance call uses this. The `user_purging` hook
    /// runs before the delete. The kernel emits `UserPurged` only after the delete.
    pub(crate) async fn purge_with(
        &self,
        plan: &PurgePlan,
        deleted_before: Option<Timestamp>,
    ) -> Result<(), PurgeStop> {
        let cx = Cx::system(self.auth);
        if now(self.auth)? > after(plan.made_at, PLAN_LIFETIME)? {
            return Err(AuthError::new(ErrorCode::Conflict).into());
        }
        purge_deleted(&cx, plan.user, deleted_before).await
    }

    /// Removes the second factors of the user `user` (TFA-4).
    ///
    /// Call this function when the user lost the authenticator and all recovery codes, and
    /// the application verified the user by its own means. The feature of the factors removes
    /// them in one batch. The batch also ends each pending second-factor sign-in of the user
    /// and each "do not ask again on this device" (TFA-5). The current sessions stay. Then
    /// the kernel records the audit event `second_factor_removed`, and the feature sends the
    /// `SecondFactorChanged` notice to the verified address of the user.
    ///
    /// # Errors
    ///
    /// Returns `not_found` for an unknown or a deleted user and for a user with no active
    /// second factor, `unavailable` if no feature with second factors is in the builder, or an
    /// internal error.
    pub async fn remove_factors(&self, user: UserId) -> Result<(), AuthError> {
        remove_factors(&Cx::system(self.auth), user).await
    }

    /// Writes `email` as the verified address of the user `user` (CRD-6).
    ///
    /// Call this function when the user lost the old mailbox and the application verified
    /// the user by its own means. One batch writes the address, ends each open link of an
    /// email change, ends each pending sign-in of the user, and deletes the sessions and the
    /// known devices of the user. Then the kernel records the audit event `email_changed`
    /// and sends the `EmailChanged` notice to the old address and to the new address. An
    /// international domain of `email` gets its ASCII form (CRD-1).
    ///
    /// # Errors
    ///
    /// Returns `validation_failed` for an address that CRD-1 does not permit, `not_found`
    /// for an unknown or a deleted user, `already_exists` when a different user has the
    /// address, `unavailable` with no mailer, or an internal error.
    pub async fn set_email(&self, user: UserId, email: Email) -> Result<(), AuthError> {
        let cx = Cx::system(self.auth);
        let store = self.auth.store();
        let mut rows = Ok(());
        let read = &mut rows;
        let steps = set_email_with(&cx, user, email, |email, at| async move {
            let written = store.set_user_email_committed(user, &email, at).await?;
            let (replaced, invalid) = written.into_parts();
            *read = invalid;
            Ok(replaced)
        })
        .await;
        // STO-3: the error of a corrupt row is the first error. It comes after the steps.
        rows?;
        steps
    }
}

/// Deletes the user `user`, as [`Users::delete`] does. The events have the actor of `cx` (ADM-4).
///
/// # Errors
///
/// The errors of [`Users::delete`].
pub async fn delete_user(cx: &Cx<'_>, user: UserId) -> Result<(), AuthError> {
    let store = cx.auth().store();
    let Some(found) = store.find_user(user).await? else {
        return Err(AuthError::new(ErrorCode::NotFound));
    };
    user_deleting(cx, &found).await?;
    if !store.delete_user(user, now(cx.auth())?).await? {
        return Err(AuthError::new(ErrorCode::NotFound));
    }
    emit(cx, &KernelEvent::UserDeleted(user)).await;
    Ok(())
}

/// Restores the deleted user `user`, as [`Users::restore`] does. The event has the actor of `cx`
/// (ADM-4).
///
/// # Errors
///
/// The errors of [`Users::restore`].
pub async fn restore_user(cx: &Cx<'_>, user: UserId) -> Result<(), AuthError> {
    if !cx.auth().store().restore_user(user).await? {
        return Err(AuthError::new(ErrorCode::NotFound));
    }
    emit(cx, &KernelEvent::UserRestored(user)).await;
    Ok(())
}

/// The time and the numbers of a purge plan, as an administrator gets them and sends them back
/// (ADM-4, STO-19).
///
/// The plan has no signature. Thus a purge with this type always counts the rows again.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CountedPlan {
    /// The time of the plan.
    pub made_at: Timestamp,
    /// The name of each table and the count of rows that the purge removes from it.
    pub rows: Vec<(String, u64)>,
}

impl From<&PurgePlan> for CountedPlan {
    fn from(plan: &PurgePlan) -> Self {
        let rows = plan.rows.iter();
        Self {
            made_at: plan.made_at,
            rows: rows.map(|row| (row.table.to_owned(), row.rows)).collect(),
        }
    }
}

impl CountedPlan {
    /// Compares this plan, which a client sent back, with the plan `current` of this moment
    /// (ADM-4). The sequence of the tables has no effect.
    ///
    /// # Errors
    ///
    /// Returns `conflict` for a plan that is older than [`PLAN_LIFETIME`], for a time in the
    /// future, and for a number that is different.
    pub fn check(&self, current: &Self) -> Result<(), AuthError> {
        let conflict =
            |detail: &'static str| AuthError::new(ErrorCode::Conflict).with_detail(detail);
        if self.made_at > current.made_at {
            return Err(conflict("the time of the plan is in the future"));
        }
        if current.made_at > after(self.made_at, PLAN_LIFETIME)? {
            return Err(conflict("the plan is too old"));
        }
        let sorted = |plan: &Self| {
            let mut rows = plan.rows.clone();
            rows.sort_unstable();
            rows
        };
        if sorted(self) != sorted(current) {
            return Err(conflict("the number of rows changed, make a new plan"));
        }
        Ok(())
    }
}

/// Purges the deleted user `user` with a plan that an administrator sent back (ADM-4, STO-19).
///
/// The kernel counts the rows again and compares them with `plan`. Then it does the work of
/// [`Users::purge`]. The events have the actor of `cx`.
///
/// # Errors
///
/// The errors of [`Users::plan_purge`], [`CountedPlan::check`] and [`Users::purge`].
pub async fn purge_user(cx: &Cx<'_>, user: UserId, plan: &CountedPlan) -> Result<(), AuthError> {
    let current = cx.auth().users().plan_purge(user).await?;
    plan.check(&CountedPlan::from(&current))?;
    let purged = purge_deleted(cx, user, None).await;
    purged.map_err(AuthError::from)
}

/// Runs the hook, deletes the principal of the deleted user `user`, and emits the event
/// (STO-19). [`Users::purge_with`] gives the rules of `deleted_before`.
async fn purge_deleted(
    cx: &Cx<'_>,
    user: UserId,
    deleted_before: Option<Timestamp>,
) -> Result<(), PurgeStop> {
    user_purging(cx, user).await.map_err(PurgeStop::Refused)?;
    let store = cx.auth().store();
    let purged = match deleted_before {
        None => store.purge_user(user).await,
        Some(before) => store.purge_deleted_user(user, before).await,
    };
    match purged {
        Ok(true) => {}
        Ok(false) => return Err(PurgeStop::Gone),
        // A row of the application references the principal with ON DELETE RESTRICT.
        Err(StoreError::Constraint) => return Err(PurgeStop::Held),
        Err(error) => return Err(AuthError::from(error).into()),
    }
    emit(cx, &KernelEvent::UserPurged(user)).await;
    Ok(())
}

/// Removes the second factors of `user`, as [`Users::remove_factors`] does. The event has the
/// actor of `cx` (ADM-4).
///
/// # Errors
///
/// The errors of [`Users::remove_factors`].
pub async fn remove_factors(cx: &Cx<'_>, user: UserId) -> Result<(), AuthError> {
    let Some(found) = cx.auth().store().find_user(user).await? else {
        return Err(AuthError::new(ErrorCode::NotFound));
    };
    let removals = cx.auth().contracts().second_factor_removals();
    if removals.is_empty() {
        // TFA-4: with no feature that removes a factor, the call must not be a success.
        return Err(AuthError::new(ErrorCode::Unavailable)
            .with_detail("No feature with second factors is in the builder."));
    }
    let mut removed = false;
    let mut result = Ok(());
    // ADM-4: the notice to the user must not have the address or the browser of the administrator.
    let system = Cx::system(cx.auth());
    for removal in removals {
        match removal.remove_factors_committed(&system, &found).await {
            Ok(written) => {
                let (done, rows) = written.into_parts();
                removed |= done;
                result = result.and(rows.map_err(AuthError::from));
            }
            // STO-3: after a committed removal, an error does not stop the steps that follow it.
            Err(error) if removed => result = result.and(Err(error)),
            Err(error) => return Err(error),
        }
    }
    if !removed {
        return result.and(Err(AuthError::new(ErrorCode::NotFound)));
    }
    record(
        cx,
        Event::new(EventKind::SecondFactorRemoved, Outcome::Success).subject(user),
    )
    .await;
    result
}

/// Writes `email` as the verified address of `user`, as [`Users::set_email`] does, but `write`
/// writes the batch (CRD-6, STO-3).
///
/// The admin feature uses this function, because its batch also examines the roles of the
/// administrator (ADM-1). `write` gets the address in its stored form and the time. It must do
/// the work of `UserStore::set_user_email`, or give `None` and write nothing. The events have
/// the actor of `cx`.
///
/// If the batch is committed but a row is not readable, `write` gives the readable data. The caller
/// of this function keeps the error of the row, and gives it after this function (STO-3). It is the
/// first error, thus it comes before an error of this function.
///
/// After the write, an error does not stop the steps that follow it, and the function gives the
/// first error. Thus an error can come from a committed write.
///
/// # Errors
///
/// The errors of [`Users::set_email`]. The result `None` of `write` gives `not_found`.
pub async fn set_email_with<W, F>(
    cx: &Cx<'_>,
    user: UserId,
    email: Email,
    write: W,
) -> Result<(), AuthError>
where
    W: FnOnce(Email, Timestamp) -> F,
    F: Future<Output = Result<Option<EmailReplaced>, StoreError>>,
{
    let email = parse_email(email.as_str())?;
    let auth = cx.auth();
    let Some(found) = auth.store().find_user(user).await? else {
        return Err(AuthError::new(ErrorCode::NotFound));
    };
    // ADP-20: the notices go after the write. Thus the mailer must exist before it.
    if auth.mailer().is_none() {
        return Err(AuthError::new(ErrorCode::Unavailable));
    }
    let at = now(auth)?;
    // CRD-6: the notices use the address that the write replaced. A read before the
    // batch can be old when a second call runs at the same time.
    let (replaced, revoked) = match write(email.clone(), at).await {
        Ok(Some(written)) => written,
        Ok(None) => return Err(AuthError::new(ErrorCode::NotFound)),
        Err(StoreError::Constraint) => return Err(AuthError::new(ErrorCode::AlreadyExists)),
        Err(error) => return Err(error.into()),
    };
    for session in revoked {
        emit(cx, &KernelEvent::SessionRevoked(session)).await;
    }
    record(
        cx,
        Event::new(EventKind::EmailChanged, Outcome::Success).subject(user),
    )
    .await;
    // OAP-12: the audit event is above. This event is for the listeners. A call can also write the
    // address that the user has, for example to verify it. Then the address did not change.
    if replaced.as_ref() != Some(&email) {
        emit(cx, &KernelEvent::EmailChanged(user)).await;
    }
    let recipients = replaced.clone().into_iter().chain([email.clone()]);
    // STO-3: a notice that fails does not stop the next one. The first error comes after them.
    let mut result = Ok(());
    for to in recipients {
        let sent = new_id(auth, at, MessageId::new).and_then(|message_id| {
            let message = EmailChanged {
                to,
                locale: cx.caller().locale.clone(),
                message_id,
                display_name: found.name.clone(),
                old_address: replaced.clone().unwrap_or_else(|| email.clone()),
                new_address: email.clone(),
                cause: EmailChangeCause::Administrator,
                occurred_at: at,
            };
            send_mail(cx, OutboundEmail::EmailChanged(message))
        });
        result = result.and(sent);
    }
    result
}

/// The cause when a purge does not remove the user (STO-9, STO-19).
///
/// [`Users::purge`] gives each cause to the application as its [`AuthError`]. The
/// maintenance call uses the cause to select what it does with the user.
pub(crate) enum PurgeStop {
    /// No user exists that the purge can remove: `not_found`. With a time, this is also
    /// a user that was not deleted before that time.
    Gone,
    /// A row of the application references the user with `ON DELETE RESTRICT`: `conflict`.
    Held,
    /// The `user_purging` hook refused, failed or did not answer in its time limit. The
    /// error is the error of the hook, or `hook_unavailable`.
    Refused(AuthError),
    /// A different error, with no change.
    Failed(AuthError),
}

impl From<AuthError> for PurgeStop {
    fn from(error: AuthError) -> Self {
        Self::Failed(error)
    }
}

impl From<PurgeStop> for AuthError {
    fn from(stop: PurgeStop) -> Self {
        match stop {
            PurgeStop::Gone => Self::new(ErrorCode::NotFound),
            PurgeStop::Held => Self::new(ErrorCode::Conflict),
            PurgeStop::Refused(error) | PurgeStop::Failed(error) => error,
        }
    }
}
