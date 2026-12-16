//! `POST /oauth2/revoke` (OAP-13, RFC 7009).

use pqauth_codec::base64url;
use pqauth_core::events::{Event, EventKind, OAuthGrantChange, Outcome, record};
use pqauth_core::{AuthError, Cx, OAuthError};
use pqauth_crypto::token::{self, SecretToken, TokenKind};

use serde::Deserialize;
use serde::de::IgnoredAny;

use crate::authenticate::required;
use crate::feature::Service;
use crate::grants::StoredGrant;
use crate::support::now;
use crate::types::{OAuthRevocationOutput, OAuthTokenReference};

impl Service {
    /// Revokes a token of the client (OAP-13).
    ///
    /// A token that does not exist and a token of a different client change nothing, and they
    /// give the same answer.
    pub(crate) async fn revoke(
        &self,
        cx: &Cx<'_>,
        input: &OAuthTokenReference,
    ) -> Result<OAuthRevocationOutput, AuthError> {
        let client = self.authenticate(cx, &input.into()).await?;
        let text = required(input.token.as_ref())?;
        if let Ok(secret) = SecretToken::parse(TokenKind::OAuthAccess, text) {
            let digest = token::digest(&secret);
            self.store.delete_access_token(&digest, client.id).await?;
        } else if let Ok(secret) = SecretToken::parse(TokenKind::OAuthRefresh, text) {
            let found = self
                .store
                .find_refresh_token(&token::digest(&secret))
                .await?;
            // The state of the token is not important. A used token also stops the grant.
            if let Some((_, grant)) = found.filter(|(_, grant)| grant.client_id == client.id) {
                self.revoke_grant(cx, &grant).await?;
            }
        } else if is_jwt(text) {
            return Err(OAuthError::UnsupportedTokenType.into());
        }
        Ok(OAuthRevocationOutput::default())
    }

    /// Revokes a grant, and emits the event if this call stopped it (PLT-2).
    async fn revoke_grant(&self, cx: &Cx<'_>, grant: &StoredGrant) -> Result<(), AuthError> {
        if self.store.revoke_grant(grant.id, now(cx.auth())?).await? {
            let change = OAuthGrantChange {
                client_id: grant.client_id,
                grant_id: grant.id,
            };
            let event = Event::new(EventKind::OAuthGrantRevoked(change), Outcome::Success);
            record(cx, event.subject(grant.user_id)).await;
        }
        Ok(())
    }
}

/// The member that each header of a JWS has (RFC 7515).
#[derive(Deserialize)]
struct Header {
    #[serde(rename = "alg")]
    _alg: IgnoredAny,
}

/// Gives `true` for a text with the form of a signed JWT: three base64url segments that are not
/// empty (OAP-13). The server does not verify it, because it cannot revoke any JWT (OAP-2).
fn is_jwt(text: &str) -> bool {
    let parts: Vec<&str> = text.split('.').collect();
    let [header, payload, signature] = parts[..] else {
        return false;
    };
    let is_segment = |part: &str| !part.is_empty() && base64url::decode(part).is_ok();
    let header = base64url::decode(header).ok();
    header.is_some_and(|header| serde_json::from_slice::<Header>(&header).is_ok())
        && is_segment(payload)
        && is_segment(signature)
}
