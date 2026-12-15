//! `GET /v1/user/identities` and `DELETE /v1/user/identities/{id}`: the linked providers of a
//! user (OAC-5).

use pqauth_core::contracts::has_first_factor_outside;
use pqauth_core::events::{Event, EventKind, Outcome, record};
use pqauth_core::feature::FeatureId;
use pqauth_core::mail::LinkedProviderChange;
use pqauth_core::operation::{Operation, OperationId, Reply};
use pqauth_core::user::User;
use pqauth_core::{AuthError, Cx, ErrorCode};
use pqauth_types::{IdentityId, Timestamp};
use serde::Serialize;

use crate::config::OAuthClientConfig;
use crate::store::OAuthClientStore;
use crate::support::notify_change;

/// The count of attempts of an unlink when the identities change at the same time.
const MAX_ATTEMPTS: u32 = 3;

/// The list of the linked providers.
#[derive(Debug)]
pub struct ListIdentities;

impl Operation for ListIdentities {
    const ID: OperationId = OperationId::new("oauth_client.list_identities");
    type Input = ();
    type Output = IdentityList;
}

/// The unlink of a provider.
#[derive(Debug)]
pub struct UnlinkIdentity;

impl Operation for UnlinkIdentity {
    const ID: OperationId = OperationId::new("oauth_client.unlink_identity");
    type Input = ();
    type Output = ();
}

pqauth_core::described! {
    /// The linked providers of the user.
    #[derive(Debug, Serialize)]
    pub struct IdentityList {
        /// The identities. The first-linked identity is first.
        pub identities: Vec<IdentityView>,
    }
}

pqauth_core::described! {
    /// An identity in a response. It never has a token or the subject.
    #[derive(Debug, Serialize)]
    pub struct IdentityView {
        /// The identifier.
        pub id: IdentityId,
        /// The identifier of the provider.
        pub provider: String,
        /// The address at the provider, if the provider gave one.
        #[serde(skip_serializing_if = "Option::is_none")]
        pub email: Option<String>,
        /// The time of the link.
        pub linked_at: Timestamp,
    }
}

fn user<'a>(cx: &'a Cx<'_>) -> Result<&'a User, AuthError> {
    cx.session()
        .map(|resolved| &resolved.user)
        .ok_or_else(|| AuthError::new(ErrorCode::Unauthenticated))
}

/// Lists the linked providers of the user.
///
/// # Errors
///
/// Returns `unauthenticated` without a session, or an internal error.
pub async fn list_identities(
    cx: &Cx<'_>,
    store: &dyn OAuthClientStore,
) -> Result<Reply<IdentityList>, AuthError> {
    let rows = store.list_identities(user(cx)?.id).await?;
    let identities = rows
        .into_iter()
        .map(|(row, _)| IdentityView {
            id: row.id,
            provider: row.provider,
            email: row.email.map(|email| email.as_str().to_owned()),
            linked_at: row.created_at,
        })
        .collect();
    Ok(Reply::new(IdentityList { identities }))
}

/// Unlinks the identity `id` of the user, with its stored tokens (OAC-5, OAC-6), and sends
/// the notice of the change (ADP-20).
///
/// The last sign-in method stays. The other methods are the first factors of the other
/// features, and the identities of the providers in the configuration. The store examines
/// the other identity again in the batch that deletes the row. Thus two requests at the same
/// time cannot remove the two last methods.
///
/// # Errors
///
/// Returns `not_found` for an unknown identity or for an identity of a different user,
/// `last_sign_in_method`, or an internal error.
pub async fn unlink_identity(
    cx: &Cx<'_>,
    config: &OAuthClientConfig,
    store: &dyn OAuthClientStore,
    id: IdentityId,
) -> Result<Reply<()>, AuthError> {
    let account = user(cx)?;
    let user = account.id;
    for _ in 0..MAX_ATTEMPTS {
        let rows = store.list_identities(user).await?;
        let Some((unlinked, _)) = rows.iter().find(|(row, _)| row.id == id) else {
            return Err(AuthError::new(ErrorCode::NotFound));
        };
        let other = if has_first_factor_outside(cx, user, FeatureId::OAuthClient).await? {
            None
        } else {
            let other = rows
                .iter()
                .map(|(row, _)| row)
                // A provider that the application removed gives no sign-in.
                .find(|row| row.id != id && config.provider(&row.provider).is_some())
                .ok_or_else(|| AuthError::new(ErrorCode::LastSignInMethod))?;
            Some(other.id)
        };
        if store.delete_identity(user, id, other).await? {
            let event = Event::new(EventKind::IdentityUnlinked, Outcome::Success).subject(user);
            record(cx, event).await;
            // A provider that the application removed has only its identifier.
            let name = config
                .provider(&unlinked.provider)
                .map_or(unlinked.provider.as_str(), |p| &p.definition.name);
            notify_change(cx, account, LinkedProviderChange::Unlinked, name);
            return Ok(Reply::new(()));
        }
        // A different request changed the identities. Read them again.
    }
    Err(AuthError::new(ErrorCode::LastSignInMethod))
}
