//! The server-side functions of the feature: `auth.organizations()` (ORG-4, STO-19). No route
//! does this.

use core::fmt;

use pqauth_core::feature::{FeatureId, RawInput};
use pqauth_core::operation::OperationId;
use pqauth_core::{Auth, AuthError, Cx, ErrorCode};
use pqauth_types::{OrganizationId, SessionId, Timestamp};
use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::purge::PlanBody;
use crate::support::internal;

/// The operation behind [`Organizations::delete`].
pub(crate) const DELETE: OperationId = OperationId::new("organizations.delete_for_application");
/// The operation behind [`Organizations::restore`].
pub(crate) const RESTORE: OperationId = OperationId::new("organizations.restore");
/// The operation behind [`Organizations::plan_purge`].
pub(crate) const PLAN_PURGE: OperationId = OperationId::new("organizations.plan_purge");
/// The operation behind [`Organizations::purge`].
pub(crate) const PURGE: OperationId = OperationId::new("organizations.purge");
/// The operation behind [`Organizations::preferred`].
pub(crate) const PREFERRED: OperationId = OperationId::new("organizations.preferred");

/// The count of the rows of one table that a purge removes (STO-19).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlannedRows {
    /// The name of the table.
    pub table: String,
    /// The count of rows.
    pub rows: u64,
}

/// The plan of a purge of an organization (STO-19). Only [`Organizations::plan_purge`] makes a
/// plan.
///
/// Show the plan to the operator before the purge. [`Organizations::purge`] accepts the plan for
/// [`PLAN_LIFETIME`](pqauth_core::deletion::PLAN_LIFETIME) after its creation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrganizationPurgePlan {
    organization: OrganizationId,
    made_at: Timestamp,
    rows: Vec<PlannedRows>,
}

impl OrganizationPurgePlan {
    /// Gives the organization that the purge removes.
    #[must_use]
    pub fn organization(&self) -> OrganizationId {
        self.organization
    }

    /// Gives the time of the plan.
    #[must_use]
    pub fn made_at(&self) -> Timestamp {
        self.made_at
    }

    /// Gives the count of rows in each table that the purge removes.
    #[must_use]
    pub fn rows(&self) -> &[PlannedRows] {
        &self.rows
    }
}

/// Gives the organizations functions of an [`Auth`] value (ORG-4).
pub trait AuthOrganizations {
    /// Gives the server-side functions of the organizations feature.
    fn organizations(&self) -> Organizations<'_>;
}

impl AuthOrganizations for Auth {
    fn organizations(&self) -> Organizations<'_> {
        Organizations { auth: self }
    }
}

/// The server-side functions of the organizations feature.
///
/// The application calls these functions when all of its own conditions are true. They do not
/// examine a member. Each function returns `unavailable` if the builder has no organizations
/// feature.
#[derive(Clone, Copy)]
pub struct Organizations<'a> {
    auth: &'a Auth,
}

impl fmt::Debug for Organizations<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Organizations").finish_non_exhaustive()
    }
}

impl Organizations<'_> {
    /// Deletes the organization: a soft delete (STO-19).
    ///
    /// The members and the API keys stay, but they do not operate.
    ///
    /// # Errors
    ///
    /// Returns `not_found` for an unknown or a deleted organization, or an internal error.
    pub async fn delete(&self, organization: OrganizationId) -> Result<(), AuthError> {
        call(self.auth, DELETE, &organization).await
    }

    /// Restores the deleted organization (STO-19).
    ///
    /// # Errors
    ///
    /// Returns `not_found` if no deleted organization has the identifier, `conflict` if the
    /// organization has no owner who is not deleted (ORG-4), or an internal error.
    pub async fn restore(&self, organization: OrganizationId) -> Result<(), AuthError> {
        call(self.auth, RESTORE, &organization).await
    }

    /// Makes the plan of a purge of the deleted organization (STO-19).
    ///
    /// # Errors
    ///
    /// Returns `conflict` for an organization that is not deleted, `not_found` for an unknown
    /// organization, or an internal error.
    pub async fn plan_purge(
        &self,
        organization: OrganizationId,
    ) -> Result<OrganizationPurgePlan, AuthError> {
        let plan: PlanBody = call(self.auth, PLAN_PURGE, &organization).await?;
        let rows = plan.rows.into_iter();
        Ok(OrganizationPurgePlan {
            organization: plan.organization,
            made_at: plan.made_at,
            rows: rows
                .map(|(table, rows)| PlannedRows { table, rows })
                .collect(),
        })
    }

    /// Purges the organization of `plan`: the organization and all that it owns are gone
    /// (STO-19). No restore is possible. The slug is then free.
    ///
    /// # Errors
    ///
    /// Returns `conflict` for a plan that is too old, `not_found` if no deleted organization
    /// exists, `conflict` while a row of the application references the organization with
    /// `ON DELETE RESTRICT`, or an internal error.
    pub async fn purge(&self, plan: OrganizationPurgePlan) -> Result<(), AuthError> {
        let body = PlanBody {
            organization: plan.organization,
            made_at: plan.made_at,
            rows: Vec::new(),
        };
        call(self.auth, PURGE, &body).await
    }

    /// Gives the preferred organization of the session `session`, while the user is a member
    /// (ORG-2).
    ///
    /// A `ClaimsProvider` of the tokens feature can call this function and add a claim. Do not
    /// use the result for a permission check.
    ///
    /// # Errors
    ///
    /// Returns an internal error if the store fails.
    pub async fn preferred(&self, session: SessionId) -> Result<Option<OrganizationId>, AuthError> {
        call(self.auth, PREFERRED, &session).await
    }
}

/// Calls the operation `op` of the feature as a server-side call (PLT-2).
async fn call<T: DeserializeOwned>(
    auth: &Auth,
    op: OperationId,
    input: &impl Serialize,
) -> Result<T, AuthError> {
    let feature = auth
        .features()
        .find(|feature| feature.id() == FeatureId::Organizations)
        .ok_or_else(|| AuthError::new(ErrorCode::Unavailable))?;
    let body = serde_json::to_vec(input).map_err(|_| internal())?;
    let cx = Cx::system(auth);
    let reply = feature.call(&cx, op, RawInput { body: &body }).await?;
    serde_json::from_slice(&reply.body).map_err(|_| internal())
}
