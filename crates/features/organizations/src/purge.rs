//! The deletion by the application, the restore and the purge of an organization, and the purge
//! by the retention time (ORG-4, STO-9, STO-19).
//!
//! The functions of the kernel for a user are the model: `pqauth_core::deletion`.

use pqauth_core::contracts::{DeletedOrganizations, MaintenanceTask};
use pqauth_core::deletion::{CountedPlan, PLAN_LIFETIME};
use pqauth_core::events::{Event, EventKind, Outcome, record};
use pqauth_core::maintenance::MAINTENANCE_BATCH;
use pqauth_core::ports::BoxFuture;
use pqauth_core::store::StoreError;
use pqauth_core::{AuthError, Cx, ErrorCode};
use pqauth_types::{OrganizationId, SessionId, Timestamp};
use serde::{Deserialize, Serialize};

use crate::organizations::Service;
use crate::store::Written;
use crate::support::{after, before, not_found, now};

/// The plan on its way between `Organizations` and the feature.
#[derive(Serialize, Deserialize)]
pub(crate) struct PlanBody {
    pub(crate) organization: OrganizationId,
    pub(crate) made_at: Timestamp,
    pub(crate) rows: Vec<(String, u64)>,
}

impl Service {
    /// Deletes an organization for the application. It does not examine a member.
    pub(crate) async fn delete_for_application(
        &self,
        cx: &Cx<'_>,
        organization: OrganizationId,
    ) -> Result<(), AuthError> {
        let at = now(cx.auth())?;
        let written = self.store.delete_organization(organization, None, at);
        if written.await? != Written::Done {
            return Err(not_found());
        }
        self.record(cx, EventKind::OrganizationDeleted, organization)
            .await;
        Ok(())
    }

    pub(crate) async fn restore(
        &self,
        cx: &Cx<'_>,
        organization: OrganizationId,
    ) -> Result<(), AuthError> {
        match self.store.restore_organization(organization).await {
            Ok(true) => {}
            Ok(false) => return Err(not_found()),
            Err(StoreError::LastOwner) => {
                return Err(AuthError::new(ErrorCode::Conflict)
                    .with_detail("the organization has no active owner"));
            }
            Err(error) => return Err(error.into()),
        }
        self.record(cx, EventKind::OrganizationRestored, organization)
            .await;
        Ok(())
    }

    pub(crate) async fn plan_purge(
        &self,
        cx: &Cx<'_>,
        organization: OrganizationId,
    ) -> Result<PlanBody, AuthError> {
        let made_at = now(cx.auth())?;
        let Some(rows) = self.store.count_organization_purge(organization).await? else {
            // Only a deleted organization can be purged.
            let code = if self.store.organization_is_active(organization).await? {
                ErrorCode::Conflict
            } else {
                ErrorCode::NotFound
            };
            return Err(AuthError::new(code));
        };
        let rows = rows.into_iter();
        Ok(PlanBody {
            organization,
            made_at,
            rows: rows.map(|row| (row.table.to_owned(), row.rows)).collect(),
        })
    }

    pub(crate) async fn purge(&self, cx: &Cx<'_>, plan: &PlanBody) -> Result<(), AuthError> {
        if now(cx.auth())? > after(plan.made_at, PLAN_LIFETIME)? {
            return Err(AuthError::new(ErrorCode::Conflict).with_detail("the plan is too old"));
        }
        self.purge_now(cx, plan.organization).await
    }

    /// Purges a deleted organization. The caller examined the plan.
    async fn purge_now(
        &self,
        cx: &Cx<'_>,
        organization: OrganizationId,
    ) -> Result<(), AuthError> {
        match self.purge_one(cx, organization, None).await {
            Ok(true) => Ok(()),
            Ok(false) => Err(not_found()),
            // A row of the application references the principal with ON DELETE RESTRICT.
            Err(StoreError::Constraint) => Err(AuthError::new(ErrorCode::Conflict)),
            Err(error) => Err(error.into()),
        }
    }

    /// Purges one deleted organization, and emits the event after the delete.
    async fn purge_one(
        &self,
        cx: &Cx<'_>,
        organization: OrganizationId,
        deleted_before: Option<Timestamp>,
    ) -> Result<bool, StoreError> {
        let purged = self.store.purge_organization(organization, deleted_before);
        let purged = purged.await?;
        if purged {
            self.record(cx, EventKind::OrganizationPurged, organization)
                .await;
        }
        Ok(purged)
    }

    /// Gives the preferred organization of a session for the application (ORG-2).
    pub(crate) async fn preferred(
        &self,
        session: SessionId,
    ) -> Result<Option<OrganizationId>, AuthError> {
        Ok(self.store.find_session_organization(session).await?)
    }
}

/// The actions of an administrator (ADM-4). The admin feature examines the permission.
impl DeletedOrganizations for Service {
    fn restore<'a>(
        &'a self,
        cx: &'a Cx<'a>,
        organization: OrganizationId,
    ) -> BoxFuture<'a, Result<(), AuthError>> {
        Box::pin(Self::restore(self, cx, organization))
    }

    fn plan_purge<'a>(
        &'a self,
        cx: &'a Cx<'a>,
        organization: OrganizationId,
    ) -> BoxFuture<'a, Result<CountedPlan, AuthError>> {
        Box::pin(async move {
            let plan = Self::plan_purge(self, cx, organization).await?;
            Ok(CountedPlan {
                made_at: plan.made_at,
                rows: plan.rows,
            })
        })
    }

    fn purge<'a>(
        &'a self,
        cx: &'a Cx<'a>,
        organization: OrganizationId,
        plan: &'a CountedPlan,
    ) -> BoxFuture<'a, Result<(), AuthError>> {
        Box::pin(async move {
            let current = DeletedOrganizations::plan_purge(self, cx, organization).await?;
            plan.check(&current)?;
            self.purge_now(cx, organization).await
        })
    }
}

impl MaintenanceTask for Service {
    /// Purges each organization that was deleted before the retention time (STO-9, STO-19).
    fn run<'a>(&'a self, cx: &'a Cx<'a>) -> BoxFuture<'a, Result<(), AuthError>> {
        Box::pin(async move {
            let Some(retention) = cx.auth().retention_time() else {
                return Ok(());
            };
            let limit = before(now(cx.auth())?, retention)?;
            let mut last = None;
            loop {
                let batch = self
                    .store
                    .list_deleted_organizations(limit, last, MAINTENANCE_BATCH)
                    .await?;
                for organization in &batch {
                    match self.purge_one(cx, *organization, Some(limit)).await {
                        // `false`: the organization was restored or purged after the list.
                        Ok(_) => {}
                        // A row of the application holds the organization. It stays (STO-19).
                        Err(StoreError::Constraint) => {
                            let alert = Event::new(EventKind::PurgeBlocked, Outcome::Failure);
                            record(cx, alert.subject(*organization)).await;
                        }
                        Err(error) => return Err(error.into()),
                    }
                }
                if u32::try_from(batch.len()).is_ok_and(|len| len < MAINTENANCE_BATCH) {
                    return Ok(());
                }
                last = batch.last().copied();
            }
        })
    }
}
