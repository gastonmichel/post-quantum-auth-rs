//! `POST /oauth2/introspect` (OAP-13, RFC 7662).

use core::time::Duration;
use std::sync::Arc;

use pqauth_codec::base64url;
use pqauth_core::ports::Clock;
use pqauth_core::{AuthError, Cx, OAuthError};
use pqauth_crypto::token::{self, SecretToken, TokenKind};
use pqauth_tokens::jose::Verifier;
use pqauth_tokens::{ACCESS_TOKEN_TYPE, SignToken as _};
use pqauth_types::{OAuthResourceId, Timestamp};
use serde::Deserialize;
use serde::de::IgnoredAny;

use crate::access::Access;
use crate::authenticate::required;
use crate::feature::Service;
use crate::store::StoredClient;
use crate::support::{internal, now};
use crate::token::Held;
use crate::types::{OAuthIntrospectionOutput, OAuthTokenReference};
use crate::uri::MAX_URI_LEN;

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
            self.jwt(cx, &client, text).await?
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

    /// Gives the answer for a JWT access token of the provider. The token is active until it
    /// expires, because pqauth cannot revoke it (OAP-2).
    async fn jwt(
        &self,
        cx: &Cx<'_>,
        client: &StoredClient,
        text: &str,
    ) -> Result<Option<OAuthIntrospectionOutput>, AuthError> {
        let Some(audience) = audience(text) else {
            return Ok(None);
        };
        let resource = self.store.find_resource_by_identifier(&audience).await?;
        let Some(resource) = resource else {
            return Ok(None);
        };
        let auth = cx.auth();
        let now = auth.clock().now();
        let verifier = Verifier::builder()
            .issuer(auth.issuer().await?)
            .audience(&audience)
            .token_type(ACCESS_TOKEN_TYPE)
            .keys(auth.key_set().await?)
            .clock(Arc::new(At(now)))
            .build()
            .map_err(|_| internal())?;
        let Ok(claims) = verifier.verify::<ProviderClaims>(text) else {
            return Ok(None);
        };
        // The verifier permits a small difference between the clocks of two servers. The answer
        // gives the exact expiry.
        if claims.expires_at <= now.as_secs() {
            return Ok(None);
        }
        let own = claims.custom;
        if !own.are_of_provider(claims.subject.as_deref()) {
            return Ok(None);
        }
        if own.client_id != client.id.to_string() && !is_server_of(client, resource.id) {
            return Ok(None);
        }
        Ok(Some(OAuthIntrospectionOutput {
            active: true,
            scope: Some(own.scope),
            client_id: Some(own.client_id),
            token_type: Some(String::from("Bearer")),
            sub: claims.subject,
            aud: Some(audience),
            iss: Some(claims.issuer),
            iat: claims.issued_at,
            exp: Some(claims.expires_at),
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
        let is_server = |resource| is_server_of(client, resource);
        if owner.id != client.id && !token.resource_id.is_some_and(is_server) {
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

/// Gives `true` if the client is a resource server for `resource`. A resource server has the
/// resource in its list and the client credentials grant (OAP-13).
fn is_server_of(client: &StoredClient, resource: OAuthResourceId) -> bool {
    client.grants.client_credentials && client.resources.contains(&resource)
}

/// The audience of a JWT, before its verification.
#[derive(Deserialize)]
struct Audience {
    aud: String,
}

/// The claims that each JWT access token of the provider has, and that a token of the tokens
/// feature does not have (OAP-12).
#[derive(Deserialize)]
struct ProviderClaims {
    client_id: String,
    scope: String,
    /// The time of the authentication of the user. A token of a client has no value.
    auth_time: Option<u64>,
    // A token of the provider never has these claims. A token for a session always has them, also
    // if the application added the other claims (TOK-1).
    sid: Option<IgnoredAny>,
    amr: Option<IgnoredAny>,
    acr: Option<IgnoredAny>,
}

impl ProviderClaims {
    fn are_of_provider(&self, subject: Option<&str>) -> bool {
        let of_session = self.sid.is_some() || self.amr.is_some() || self.acr.is_some();
        !of_session && (self.auth_time.is_some() || subject == Some(self.client_id.as_str()))
    }
}

/// Reads the audience of a JWT. The value is not verified. It only selects the resource.
fn audience(text: &str) -> Option<String> {
    let payload = text.split('.').nth(1)?;
    let payload = base64url::decode(payload).ok()?;
    let Audience { aud } = serde_json::from_slice(&payload).ok()?;
    // No resource has a different identifier. The database does not accept each text.
    let is_identifier = aud.len() <= MAX_URI_LEN && aud.bytes().all(|byte| byte.is_ascii_graphic());
    is_identifier.then_some(aud)
}

/// A clock with one time, for a verifier that examines one token.
struct At(Duration);

impl Clock for At {
    fn now(&self) -> Duration {
        self.0
    }
}

fn unix_seconds(at: Timestamp) -> Result<u64, AuthError> {
    u64::try_from(at.unix_micros().div_euclid(1_000_000)).map_err(|_| internal())
}
