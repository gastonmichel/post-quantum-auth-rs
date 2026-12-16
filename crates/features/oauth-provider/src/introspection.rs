//! `POST /oauth2/introspect` (OAP-13, RFC 7662).

use pqauth_core::{AuthError, Cx, OAuthError};
use pqauth_crypto::token::{self, SecretToken, TokenKind};
use pqauth_tokens::SignToken as _;
use pqauth_types::{OAuthResourceId, Timestamp};

use crate::access::Access;
use crate::authenticate::required;
use crate::feature::Service;
use crate::store::StoredClient;
use crate::support::{internal, now};
use crate::token::Held;
use crate::types::{OAuthIntrospectionOutput, OAuthTokenReference};

impl Service {
    /// Gives the state of a token to a client (OAP-13).
    ///
    /// Each token that the client cannot see and each token that does not operate gives the same
    /// answer.
    pub(crate) async fn introspect(
        &self,
        cx: &Cx<'_>,
        input: &OAuthTokenReference,
    ) -> Result<OAuthIntrospectionOutput, AuthError> {
        let client = self.authenticate(cx, &input.into()).await?;
        // A public client has no authentication (RFC 7662, section 2.1).
        if !client.auth_method.is_confidential() {
            return Err(OAuthError::InvalidClient.into());
        }
        let text = required(input.token.as_ref())?;
        let now = now(cx.auth())?;
        let found = if text.starts_with(TokenKind::OAuthRefresh.prefix()) {
            self.active_refresh_token(cx, &client, text, now).await?
        } else if let Some(access) = self.access(cx, text, now).await? {
            self.opaque(cx, &client, access).await?
        } else {
            None
        };
        Ok(found.unwrap_or_default())
    }

    /// Gives the answer for a refresh token. Only its own client sees it. This function never
    /// revokes a grant.
    async fn active_refresh_token(
        &self,
        cx: &Cx<'_>,
        client: &StoredClient,
        text: &str,
        now: Timestamp,
    ) -> Result<Option<OAuthIntrospectionOutput>, AuthError> {
        let Ok(secret) = SecretToken::parse(TokenKind::OAuthRefresh, text) else {
            return Ok(None);
        };
        let digest = token::digest(&secret);
        let found = self.store.find_refresh_token(&digest).await?;
        let found = found.filter(|(token, grant)| {
            grant.client_id == client.id
                && grant.revoked_at.is_none()
                && token.used_at.is_none()
                && token.expires_at > now
        });
        let Some((token, grant)) = found.filter(|_| client.grants.refresh_token) else {
            return Ok(None);
        };
        let held = Held {
            user: grant.user_id,
            session: grant.session_id,
            resource: grant.resource_id,
            scopes: &grant.scopes,
        };
        let standing = match self.standing(cx, client, &held, now).await {
            Err(error) if error.oauth_error() == Some(OAuthError::InvalidGrant) => return Ok(None),
            result => result?,
        };
        Ok(Some(OAuthIntrospectionOutput {
            active: true,
            scope: Some(standing.scopes.join(" ")),
            client_id: Some(client.id.to_string()),
            sub: Some(self.subject(cx, client, grant.user_id)?),
            iss: Some(cx.auth().issuer().await?),
            iat: Some(unix_seconds(token.created_at)?),
            exp: Some(unix_seconds(token.expires_at)?),
            ..OAuthIntrospectionOutput::default()
        }))
    }

    /// Gives the answer for an opaque access token.
    async fn opaque(
        &self,
        cx: &Cx<'_>,
        client: &StoredClient,
        access: Access,
    ) -> Result<Option<OAuthIntrospectionOutput>, AuthError> {
        let Access {
            token,
            client: owner,
            resource,
            scopes,
        } = access;
        let has = |resource: OAuthResourceId| client.resources.contains(&resource);
        if owner.id != client.id && !token.resource_id.is_some_and(has) {
            return Ok(None);
        }
        let sub = match &token.grant {
            Some(grant) => self.subject(cx, &owner, grant.user_id)?,
            None => owner.id.to_string(),
        };
        let issuer = cx.auth().issuer().await?;
        Ok(Some(OAuthIntrospectionOutput {
            active: true,
            scope: Some(scopes.join(" ")),
            client_id: Some(owner.id.to_string()),
            token_type: Some(String::from("Bearer")),
            sub: Some(sub),
            aud: Some(resource.map_or_else(|| issuer.clone(), |resource| resource.identifier)),
            iss: Some(issuer),
            iat: Some(unix_seconds(token.created_at)?),
            exp: Some(unix_seconds(token.expires_at)?),
        }))
    }
}

fn unix_seconds(at: Timestamp) -> Result<u64, AuthError> {
    u64::try_from(at.unix_micros().div_euclid(1_000_000)).map_err(|_| internal())
}
