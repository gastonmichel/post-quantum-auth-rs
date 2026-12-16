//! The consents of a user: the list and the removal (OAP-7).

use pqauth_core::events::{Event, EventKind, OAuthConsentChange, Outcome, record};
use pqauth_core::{AuthError, Cx, ErrorCode};
use pqauth_tokens::SignToken as _;
use pqauth_types::UserId;

use crate::feature::Service;
use crate::interaction::refuse_key;
use crate::page::Page;
use crate::support::{id, not_found};
use crate::types::{ConsentList, ConsentOutput, IdInput, ListInput};

impl Service {
    /// Lists the consents of the user of the session (API-8).
    pub(crate) async fn list_consents(
        &self,
        cx: &Cx<'_>,
        input: &ListInput,
    ) -> Result<ConsentList, AuthError> {
        let user = user(cx)?;
        let page = Page::new(input.limit.as_ref(), input.cursor.as_deref())?;
        let found = self.store.list_consents(user, page.after, page.rows());
        let mut consents = found.await?;
        let next_cursor = page.cut(&mut consents, |row| row.consent.id);
        let issuer = cx.auth().issuer().await?;
        let consents = consents
            .into_iter()
            .map(|row| ConsentOutput::new(row, &issuer));
        Ok(ConsentList {
            consents: consents.collect(),
            next_cursor,
        })
    }

    /// Removes a consent of the user of the session. The same batch removes the open codes of
    /// the user and the client for the resource.
    pub(crate) async fn delete_consent(
        &self,
        cx: &Cx<'_>,
        input: &IdInput,
    ) -> Result<(), AuthError> {
        let user = user(cx)?;
        let removed = self.store.delete_consent(user, id(&input.id)?).await?;
        let consent = removed.ok_or_else(not_found)?;
        let change = OAuthConsentChange {
            client_id: consent.client_id,
            resource_id: consent.resource_id,
            scopes: consent.scopes,
        };
        let event = Event::new(EventKind::ConsentRevoked(change), Outcome::Success);
        record(cx, event.subject(user)).await;
        Ok(())
    }
}

/// Gives the user of the session. An API key cannot use these routes.
fn user(cx: &Cx<'_>) -> Result<UserId, AuthError> {
    refuse_key(cx)?;
    let session = cx.session();
    let session = session.ok_or_else(|| AuthError::new(ErrorCode::Unauthenticated))?;
    Ok(session.session.user_id)
}
