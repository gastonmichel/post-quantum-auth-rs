//! The preferred organization of a session (ORG-2).
//!
//! It is only a convenience for a user interface. No permission check reads it.

use pqauth_core::contracts::{SessionContext, SessionEnricher};
use pqauth_core::ports::BoxFuture;
use pqauth_core::route::Requirement;
use pqauth_core::{AuthError, Cx};
use pqauth_types::SessionId;

use crate::organizations::{Service, organization_id, session};
use crate::support::not_found;
use crate::types::PreferredOrganizationInput;

impl Service {
    /// Selects the preferred organization of the session. Only a member can select it.
    pub(crate) async fn prefer(
        &self,
        cx: &Cx<'_>,
        input: &PreferredOrganizationInput,
    ) -> Result<(), AuthError> {
        let session = session(cx, Requirement::Session)?.session.id;
        let organization = organization_id(&input.organization_id)?;
        // The statement examines the membership. Thus no read comes before the write.
        let set = self.store.set_session_organization(session, organization);
        if set.await? { Ok(()) } else { Err(not_found()) }
    }

    /// Removes the preferred organization of the session.
    pub(crate) async fn prefer_none(&self, cx: &Cx<'_>) -> Result<(), AuthError> {
        let session = session(cx, Requirement::Session)?.session.id;
        Ok(self.store.clear_session_organization(session).await?)
    }
}

impl SessionEnricher for Service {
    fn enrich<'a>(
        &'a self,
        _cx: &'a Cx<'a>,
        session: SessionId,
        context: &'a mut SessionContext,
    ) -> BoxFuture<'a, Result<(), AuthError>> {
        Box::pin(async move {
            let found = self.store.find_session_organization(session).await?;
            context.preferred_organization = found;
            Ok(())
        })
    }
}
