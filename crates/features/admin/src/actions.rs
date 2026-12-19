//! The other actions on a user and on an organization: the second factors, the sessions, the
//! deletion, the restore and the purge (ADM-4, STO-19).
//!
//! The batches of these actions belong to the kernel or to other features. Thus the feature
//! examines the roles of the two users immediately before the action, and the batch does not
//! examine them again (ADM-4).

use pqauth_core::contracts::{DeletedOrganizations, KernelEvent};
use pqauth_core::deletion::{CountedPlan, delete_user, purge_user, remove_factors, restore_user};
use pqauth_core::events::{Event, EventKind, Outcome, record};
use pqauth_core::sessions::{SessionList, emit, list_sessions_of};
use pqauth_core::{AuthError, Cx, ErrorCode};
use pqauth_types::UserId;

use crate::access::{By, OwnAccount};
use crate::feature::Service;
use crate::store::StoredUser;
use crate::support::{not_found, now, organization_id, user_id};
use crate::types::{OrganizationInput, PlanOutput, PurgeInput, UserInput};

impl Service {
    /// Finds a user, also a deleted user.
    async fn any(&self, cx: &Cx<'_>, user: UserId) -> Result<StoredUser, AuthError> {
        let found = self.store.find_any_user(user, now(cx.auth())?).await?;
        found.ok_or_else(not_found)
    }

    /// Removes the second factors of a user (ADM-4, TFA-4).
    pub(crate) async fn reset_factors(
        &self,
        cx: &Cx<'_>,
        by: &By,
        input: &UserInput,
    ) -> Result<(), AuthError> {
        let found = self.active(cx, user_id(&input.id)?).await?;
        self.examine(by, &found, &[], OwnAccount::Refused)?;
        remove_factors(&by.cx(cx), found.user.id).await
    }

    /// Lists the sessions of a user (ADM-4, SES-6). A deleted user has no session.
    pub(crate) async fn list_sessions(
        &self,
        cx: &Cx<'_>,
        input: &UserInput,
    ) -> Result<SessionList, AuthError> {
        let found = self.any(cx, user_id(&input.id)?).await?;
        let current = cx.session().map(|resolved| resolved.session.id);
        list_sessions_of(cx, found.user.id, current).await
    }

    /// Ends each open sign-in and revokes each session of a user (ADM-4, SES-11). The known
    /// devices stay. Gives `true` if the administrator revoked the session of the request.
    pub(crate) async fn revoke_sessions(
        &self,
        cx: &Cx<'_>,
        by: &By,
        input: &UserInput,
    ) -> Result<bool, AuthError> {
        let found = self.active(cx, user_id(&input.id)?).await?;
        self.examine(by, &found, &[], OwnAccount::Permitted)?;
        let (store, user) = (cx.auth().store(), found.user.id);
        // The open sign-ins end first. Thus they cannot give a session after the deletion.
        store.deny_sign_ins(user, now(cx.auth())?).await?;
        let action = by.cx(cx);
        let deleted = store.delete_sessions_committed(user, None).await?;
        let (deleted, rows) = deleted.into_parts();
        for session in deleted {
            emit(&action, &KernelEvent::SessionRevoked(session)).await;
        }
        // PLT-2: one event for the action, also for a user with no session.
        let event = Event::new(EventKind::UserSessionsRevoked, Outcome::Success);
        record(&action, event.subject(user)).await;
        // OAP-12: the audit event is above. This event is for the listeners.
        emit(&action, &KernelEvent::UserSessionsRevoked(user)).await;
        // STO-3: the error of a corrupt row comes after the steps.
        rows?;
        Ok(by.id() == Some(user))
    }

    /// Deletes a user: a soft delete (ADM-4, STO-19).
    pub(crate) async fn delete_user(
        &self,
        cx: &Cx<'_>,
        by: &By,
        input: &UserInput,
    ) -> Result<(), AuthError> {
        let found = self.active(cx, user_id(&input.id)?).await?;
        self.examine(by, &found, &[], OwnAccount::Refused)?;
        delete_user(&by.cx(cx), found.user.id).await
    }

    /// Restores a deleted user (ADM-4, STO-19).
    pub(crate) async fn restore_user(
        &self,
        cx: &Cx<'_>,
        by: &By,
        input: &UserInput,
    ) -> Result<(), AuthError> {
        let found = self.any(cx, user_id(&input.id)?).await?;
        // ADM-4: the roles that the deleted user had count.
        self.examine(by, &found, &[], OwnAccount::Refused)?;
        restore_user(&by.cx(cx), found.user.id).await
    }

    /// Makes the plan of a purge of a deleted user (ADM-4, STO-19).
    pub(crate) async fn plan_user_purge(
        &self,
        cx: &Cx<'_>,
        by: &By,
        input: &UserInput,
    ) -> Result<PlanOutput, AuthError> {
        let found = self.any(cx, user_id(&input.id)?).await?;
        self.examine(by, &found, &[], OwnAccount::Refused)?;
        let plan = cx.auth().users().plan_purge(found.user.id).await?;
        Ok(CountedPlan::from(&plan).into())
    }

    /// Purges a deleted user with the plan of the request (ADM-4, STO-19).
    pub(crate) async fn purge_user(
        &self,
        cx: &Cx<'_>,
        by: &By,
        input: PurgeInput,
    ) -> Result<(), AuthError> {
        let found = self.any(cx, user_id(&input.id)?).await?;
        self.examine(by, &found, &[], OwnAccount::Refused)?;
        purge_user(&by.cx(cx), found.user.id, &input.plan()).await
    }

    /// Restores a deleted organization (ADM-4, STO-19).
    pub(crate) async fn restore_organization(
        &self,
        cx: &Cx<'_>,
        by: &By,
        input: &OrganizationInput,
    ) -> Result<(), AuthError> {
        let organization = organization_id(&input.id)?;
        organizations(cx)?.restore(&by.cx(cx), organization).await
    }

    /// Makes the plan of a purge of a deleted organization (ADM-4, STO-19).
    pub(crate) async fn plan_organization_purge(
        &self,
        cx: &Cx<'_>,
        by: &By,
        input: &OrganizationInput,
    ) -> Result<PlanOutput, AuthError> {
        let organization = organization_id(&input.id)?;
        let action = by.cx(cx);
        let plan = organizations(cx)?.plan_purge(&action, organization).await?;
        Ok(plan.into())
    }

    /// Purges a deleted organization with the plan of the request (ADM-4, STO-19).
    pub(crate) async fn purge_organization(
        &self,
        cx: &Cx<'_>,
        by: &By,
        input: PurgeInput,
    ) -> Result<(), AuthError> {
        let organization = organization_id(&input.id)?;
        let (action, plan) = (by.cx(cx), input.plan());
        organizations(cx)?.purge(&action, organization, &plan).await
    }
}

/// Gives the contract of the organizations feature. Without the feature, the answer is
/// `unavailable` (ADM-4).
fn organizations<'a>(cx: &Cx<'a>) -> Result<&'a dyn DeletedOrganizations, AuthError> {
    let contracts = cx.auth().contracts();
    contracts.deleted_organizations().ok_or_else(|| {
        AuthError::new(ErrorCode::Unavailable)
            .with_detail("No feature with organizations is in the builder.")
    })
}
