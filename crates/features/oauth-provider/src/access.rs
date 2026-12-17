//! The examination of an opaque access token at userinfo and at introspection (OAP-13).

use pqauth_core::contracts::check_account;
use pqauth_core::{AuthError, Cx, ErrorCode};
use pqauth_crypto::token::{self, SecretToken, TokenKind};
use pqauth_types::Timestamp;

use crate::authorize::has_scope;
use crate::feature::Service;
use crate::grants::LiveAccessToken;
use crate::store::{StoredClient, StoredResource};

/// An opaque access token that operates now, with its client and its resource.
pub(crate) struct Access {
    pub(crate) token: LiveAccessToken,
    pub(crate) client: StoredClient,
    /// `None` is the issuer.
    pub(crate) resource: Option<StoredResource>,
    /// The scopes of the token that the client and the resource have now. There is at least one.
    pub(crate) scopes: Vec<String>,
}

impl Service {
    /// Finds an opaque access token that operates at `now`.
    ///
    /// The store examines the expiry, the grant, the session and the deletion of the user. This
    /// function examines the ban, the resource and the scopes, as the token endpoint does
    /// (OAP-12, ADM-2).
    pub(crate) async fn access(
        &self,
        cx: &Cx<'_>,
        text: &str,
        now: Timestamp,
    ) -> Result<Option<Access>, AuthError> {
        let Ok(secret) = SecretToken::parse(TokenKind::OAuthAccess, text) else {
            return Ok(None);
        };
        let digest = token::digest(&secret);
        let Some(token) = self.store.find_access_token(&digest, now).await? else {
            return Ok(None);
        };
        if let Some(grant) = &token.grant {
            match check_account(cx, grant.user_id).await {
                Err(error) if error.code() == ErrorCode::AccountDisabled => return Ok(None),
                result => result?,
            }
        }
        let Some(client) = self.store.find_client(token.client_id).await? else {
            return Ok(None);
        };
        let resource = match token.resource_id {
            Some(id) if !client.resources.contains(&id) => return Ok(None),
            Some(id) => match self.store.find_resource(id).await? {
                Some(resource) => Some(resource),
                None => return Ok(None),
            },
            None => None,
        };
        let has = |scope: &String| has_scope(&client, resource.as_ref(), scope);
        // A grant with no session operates only with `offline_access`.
        let is_offline = token.grant.is_some_and(|grant| grant.session_id.is_none());
        if is_offline && !has(&String::from("offline_access")) {
            return Ok(None);
        }
        let mut scopes = token.scopes.clone();
        scopes.retain(has);
        Ok((!scopes.is_empty()).then_some(Access {
            token,
            client,
            resource,
            scopes,
        }))
    }
}
