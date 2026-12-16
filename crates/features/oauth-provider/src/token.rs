//! `POST /oauth2/token`: the three grants (OAP-12).
//!
//! Each grant examines the rows, signs the tokens and then writes all rows in one batch. The batch
//! examines the rows again. Thus a signer that fails does not use a code or a refresh token.

use core::time::Duration;

use pqauth_core::contracts::check_account;
use pqauth_core::events::{Event, EventKind, OAuthGrantChange, Outcome, record};
use pqauth_core::session::SessionWithMethods;
use pqauth_core::store::TokenDigest;
use pqauth_core::{AuthError, Cx, ErrorCode, OAuthError};
use pqauth_crypto::ct_eq;
use pqauth_crypto::digest::pkce_s256;
use pqauth_crypto::mac::{self, MacPurpose, Tag};
use pqauth_crypto::token::{self, SecretToken, TokenKind};
use pqauth_tokens::SignToken as _;
use pqauth_types::{OAuthGrantId, OAuthResourceId, SessionId, Timestamp, UserId};

use crate::authenticate::{required, value};
use crate::authorize::has_scope;
use crate::feature::Service;
use crate::grants::{
    Exchange, GRACE, NewRefreshToken, Parents, Refresh, RefreshStep, StoredGrant,
    StoredRefreshToken,
};
use crate::issue::{AccessToken, First, IdToken, Issued, access_token, id_token};
use crate::resources::PROVIDER_SCOPES;
use crate::store::{ConsentPolicy, StoredClient, StoredResource};
use crate::support::{ATTEMPTS, after, before, internal, new_id, now};
use crate::types::{OAuthTokenInput, OAuthTokenOutput};
use crate::uri::MAX_URI_LEN;

/// The life of a refresh token with `offline_access` from its issue (OAP-2).
const OFFLINE_LIFE: Duration = Duration::from_hours(30 * 24);
/// The time after the creation of a grant at which each of its refresh tokens stops (OAP-2).
const OFFLINE_MAX_LIFE: Duration = Duration::from_hours(90 * 24);

/// A grant that the endpoint knows.
#[derive(Clone, Copy)]
enum GrantKind {
    Code,
    Refresh,
    Client,
}

/// What a code or a grant must still have at each use. Each other state gives `invalid_grant`.
pub(crate) struct Standing {
    resource: Option<StoredResource>,
    session: Option<SessionWithMethods>,
    /// The scopes that the client and the resource have now.
    pub(crate) scopes: Vec<String>,
    /// `true` if the user must have a consent.
    consent: bool,
}

impl Standing {
    fn parents<'a>(&'a self, client: &'a StoredClient) -> Parents<'a> {
        Parents {
            client,
            resource: self.resource.as_ref(),
            session: self.session.as_ref().map(|(session, _)| session.id),
            consent: self.consent,
        }
    }
}

/// The values of a code or of a grant that [`Service::standing`] examines.
pub(crate) struct Held<'a> {
    pub(crate) user: UserId,
    pub(crate) session: Option<SessionId>,
    pub(crate) resource: Option<OAuthResourceId>,
    pub(crate) scopes: &'a [String],
}

impl Service {
    /// Gives the tokens of one request (OAP-12).
    ///
    /// A batch writes nothing if a row changed after the feature read it. Then the full
    /// examination starts again, also the authentication of the client.
    pub(crate) async fn token(
        &self,
        cx: &Cx<'_>,
        input: &OAuthTokenInput,
    ) -> Result<OAuthTokenOutput, AuthError> {
        // This check comes before the authentication and before the use of a code (OAP-12).
        if input.has_repeated() {
            return Err(OAuthError::InvalidRequest.into());
        }
        let kind = match required(input.grant_type.as_ref())? {
            "authorization_code" => GrantKind::Code,
            "refresh_token" => GrantKind::Refresh,
            "client_credentials" => GrantKind::Client,
            _ => return Err(OAuthError::UnsupportedGrantType.into()),
        };
        for _ in 0..ATTEMPTS {
            let client = self.authenticate(cx, input).await?;
            let is_permitted = match kind {
                GrantKind::Code => client.grants.authorization_code,
                GrantKind::Refresh => client.grants.refresh_token,
                GrantKind::Client => {
                    client.grants.client_credentials && client.auth_method.is_confidential()
                }
            };
            if !is_permitted {
                return Err(OAuthError::UnauthorizedClient.into());
            }
            let output = match kind {
                GrantKind::Code => self.exchange(cx, &client, input).await?,
                GrantKind::Refresh => self.refresh(cx, &client, input).await?,
                GrantKind::Client => self.client_token(cx, &client, input).await?,
            };
            if let Some(output) = output {
                return Ok(output);
            }
        }
        Err(AuthError::new(ErrorCode::Unavailable))
    }

    /// Exchanges a code for a grant. Gives `None` if the batch wrote nothing.
    async fn exchange(
        &self,
        cx: &Cx<'_>,
        client: &StoredClient,
        input: &OAuthTokenInput,
    ) -> Result<Option<OAuthTokenOutput>, AuthError> {
        let text = required(input.code.as_ref())?;
        let verifier = required(input.code_verifier.as_ref())?;
        let redirect_uri = value(input.redirect_uri.as_ref())?;
        let resource = value(input.resource.as_ref())?;

        let digest = parse(TokenKind::OneTime, text)?.1;
        let found = self.store.find_authorization_code(&digest).await?;
        let (challenge, code) = found
            .filter(|(_, code)| code.client_id == client.id)
            .ok_or_else(refused)?;
        // A person with only the code must not be able to revoke the grant. Thus the verifier
        // comes before the second use.
        if !is_verifier(verifier) || !ct_eq(&pkce_s256(verifier), &code.code_challenge) {
            return Err(refused());
        }
        let now = now(cx.auth())?;
        if challenge.consumed_at.is_some() {
            self.store.revoke_code_grant(challenge.id, now).await?;
            return Err(refused());
        }
        if challenge.expires_at <= now || redirect_uri.is_some_and(|uri| uri != code.redirect_uri) {
            return Err(refused());
        }
        let user = challenge.user_id.ok_or_else(internal)?;
        let held = Held {
            user,
            session: Some(code.session_id),
            resource: code.resource_id,
            scopes: &code.scopes,
        };
        let standing = self.standing(cx, client, &held, now).await?;
        let issuer = cx.auth().issuer().await?;
        let identifier = identifier(standing.resource.as_ref(), &issuer);
        if resource.is_some_and(|resource| resource != identifier) {
            return Err(OAuthError::InvalidTarget.into());
        }
        let session = standing.session.as_ref().ok_or_else(refused)?;

        let is_offline = has(&standing.scopes, "offline_access");
        let grant = StoredGrant {
            id: new_id(cx.auth(), now, OAuthGrantId::new)?,
            user_id: user,
            client_id: client.id,
            resource_id: code.resource_id,
            session_id: (!is_offline).then_some(code.session_id),
            code_id: challenge.id,
            scopes: standing.scopes.clone(),
            authenticated_at: code.authenticated_at,
            created_at: now,
            revoked_at: None,
        };
        let refresh = if client.grants.refresh_token {
            let secret = token::generate(TokenKind::OAuthRefresh, cx.auth().entropy())
                .map_err(|_| internal())?;
            let row = NewRefreshToken {
                digest: token::digest(&secret),
                created_at: now,
                expires_at: refresh_expiry(&grant, Some(session), now)?,
            };
            Some((secret, row))
        } else {
            None
        };
        let subject = self.subject(cx, client, user)?;
        let access = AccessToken {
            client,
            resource: standing.resource.as_ref(),
            scopes: &grant.scopes,
            subject: &subject,
            authenticated_at: Some(grant.authenticated_at),
        };
        let access = access_token(cx, &access, now).await?;
        let data = IdToken {
            client,
            subject: &subject,
            authenticated_at: grant.authenticated_at,
            session: Some(code.session_id),
            first: Some(First {
                nonce: code.nonce.as_deref(),
                session,
            }),
        };
        let id_token = id_token(cx, &data, &grant.scopes).await?;
        let exchange = Exchange {
            // The session must be valid, also if the grant does not keep it.
            parents: standing.parents(client),
            grant: &grant,
            refresh: refresh.as_ref().map(|(_, row)| row),
            access: access.row.as_ref(),
        };
        if !self.store.exchange_code(exchange).await? {
            return Ok(None);
        }
        let refresh = refresh.map(|(secret, _)| secret);
        Ok(Some(output(
            access,
            &grant.scopes,
            refresh.as_ref(),
            id_token,
        )))
    }

    /// Uses a refresh token. Gives `None` if the batch wrote nothing.
    async fn refresh(
        &self,
        cx: &Cx<'_>,
        client: &StoredClient,
        input: &OAuthTokenInput,
    ) -> Result<Option<OAuthTokenOutput>, AuthError> {
        let text = required(input.refresh_token.as_ref())?;
        let scope = value(input.scope.as_ref())?;
        let resource = value(input.resource.as_ref())?;

        let digest = parse(TokenKind::OAuthRefresh, text)?.1;
        let found = self.store.find_refresh_token(&digest).await?;
        // A different client changes nothing.
        let (stored, grant) = found
            .filter(|(_, grant)| grant.client_id == client.id && grant.revoked_at.is_none())
            .ok_or_else(refused)?;
        let now = now(cx.auth())?;
        let Some((step, successor)) = self.step(cx, text, &stored, now).await? else {
            return Err(self.reused(cx, &grant, now).await?);
        };
        if stored.used_at.is_none() && stored.expires_at <= now {
            return Err(refused());
        }
        let held = Held {
            user: grant.user_id,
            session: grant.session_id,
            resource: grant.resource_id,
            scopes: &grant.scopes,
        };
        let standing = self.standing(cx, client, &held, now).await?;
        let issuer = cx.auth().issuer().await?;
        let (target, permitted) = refresh_target(&standing, resource, &issuer)?;
        let scopes = requested_scopes(scope, permitted)?;

        let subject = self.subject(cx, client, grant.user_id)?;
        let access = AccessToken {
            client,
            resource: target,
            scopes: &scopes,
            subject: &subject,
            authenticated_at: Some(grant.authenticated_at),
        };
        let access = access_token(cx, &access, now).await?;
        let data = IdToken {
            client,
            subject: &subject,
            authenticated_at: grant.authenticated_at,
            session: grant.session_id,
            first: None,
        };
        let id_token = id_token(cx, &data, &scopes).await?;
        let next = NewRefreshToken {
            digest: token::digest(&successor),
            created_at: now,
            expires_at: refresh_expiry(&grant, standing.session.as_ref(), now)?,
        };
        let written = self.store.refresh_grant(Refresh {
            parents: standing.parents(client),
            grant: &grant,
            token: &digest,
            step,
            successor: &next,
            access: access.row.as_ref(),
            now,
        });
        if !written.await? {
            return Ok(None);
        }
        Ok(Some(output(access, &scopes, Some(&successor), id_token)))
    }

    /// Gives what the batch does with the token, and the successor of the token (OAP-2).
    ///
    /// Gives `None` for a use that shows a copy of the token: a second repeated request, a
    /// repeated request after the grace window, or a successor that a client used. A successor that
    /// expired shows no copy. Thus it gives only the error of the request.
    async fn step(
        &self,
        cx: &Cx<'_>,
        text: &str,
        stored: &StoredRefreshToken,
        now: Timestamp,
    ) -> Result<Option<(RefreshStep, SecretToken)>, AuthError> {
        let ring = cx.auth().keyring();
        let purpose = MacPurpose::RefreshSuccessor;
        let Some(used_at) = stored.used_at else {
            let tag = mac::tag(ring, purpose, text.as_bytes()).map_err(|_| internal())?;
            let step = RefreshStep::Use {
                key_version: tag.version(),
            };
            return Ok(Some((step, successor(&tag))));
        };
        let used_after = before(now, GRACE)?;
        if stored.repeated_at.is_some() || used_at <= used_after {
            return Ok(None);
        }
        let version = stored.successor_key_version.ok_or_else(internal)?;
        let tag = mac::tag_at(ring, purpose, version, text.as_bytes());
        let successor = successor(&tag.map_err(|_| internal())?);
        let digest = token::digest(&successor);
        let next = self.store.find_refresh_token(&digest).await?;
        let Some((next, _)) = next.filter(|(next, _)| next.used_at.is_none()) else {
            return Ok(None);
        };
        if next.expires_at <= now {
            return Err(refused());
        }
        Ok(Some((RefreshStep::Repeat { used_after }, successor)))
    }

    /// Revokes the grant of a token that two persons can have, and emits the event one time
    /// (OAP-2, PLT-2). Gives the error of the request.
    async fn reused(
        &self,
        cx: &Cx<'_>,
        grant: &StoredGrant,
        now: Timestamp,
    ) -> Result<AuthError, AuthError> {
        if self.store.revoke_grant(grant.id, now).await? {
            let change = OAuthGrantChange {
                client_id: grant.client_id,
                grant_id: grant.id,
            };
            let event = Event::new(EventKind::RefreshTokenReused(change), Outcome::Failure);
            record(cx, event.subject(grant.user_id)).await;
        }
        Ok(refused())
    }

    /// Makes sure that the user, the session, the resource, the scopes and the consent of a code
    /// or of a grant are still valid (OAP-12).
    pub(crate) async fn standing(
        &self,
        cx: &Cx<'_>,
        client: &StoredClient,
        held: &Held<'_>,
        now: Timestamp,
    ) -> Result<Standing, AuthError> {
        match check_account(cx, held.user).await {
            Err(error) if error.code() == ErrorCode::AccountDisabled => return Err(refused()),
            result => result?,
        }
        let session = match held.session {
            Some(id) => {
                let sessions = cx.auth().store().list_sessions(held.user, now).await?;
                let mut sessions = sessions.into_iter();
                let found = sessions.find(|(session, _)| session.id == id);
                Some(found.ok_or_else(refused)?)
            }
            None => None,
        };
        let resource = match held.resource {
            Some(id) if client.resources.contains(&id) => {
                Some(self.store.find_resource(id).await?.ok_or_else(refused)?)
            }
            Some(_) => return Err(refused()),
            None => None,
        };
        let mut scopes = held.scopes.to_vec();
        scopes.retain(|scope| has_scope(client, resource.as_ref(), scope));
        // A grant with no session operates only with `offline_access`.
        if scopes.is_empty() || (session.is_none() && !has(&scopes, "offline_access")) {
            return Err(refused());
        }
        let consent = client.consent_policy == ConsentPolicy::Required;
        if consent {
            let found = self
                .store
                .find_consent(held.user, client.id, held.resource)
                .await?;
            if !found.is_some_and(|consent| consent.has_scopes(held.scopes)) {
                return Err(refused());
            }
        }
        Ok(Standing {
            resource,
            session,
            scopes,
            consent,
        })
    }

    /// Gives a token to the client for itself. Gives `None` if the batch wrote nothing.
    async fn client_token(
        &self,
        cx: &Cx<'_>,
        client: &StoredClient,
        input: &OAuthTokenInput,
    ) -> Result<Option<OAuthTokenOutput>, AuthError> {
        let resource = self
            .client_resource(client, value(input.resource.as_ref())?)
            .await?
            .ok_or(OAuthError::InvalidTarget)?;
        let mut permitted = resource.scopes.clone();
        permitted.retain(|scope| has_scope(client, Some(&resource), scope));
        let scopes = requested_scopes(value(input.scope.as_ref())?, permitted)?;
        let data = AccessToken {
            client,
            resource: Some(&resource),
            scopes: &scopes,
            subject: &client.id.to_string(),
            authenticated_at: None,
        };
        let access = access_token(cx, &data, now(cx.auth())?).await?;
        let row = access.row.as_ref();
        let written = self.store.create_client_token(client, &resource, row);
        if !written.await? {
            return Ok(None);
        }
        Ok(Some(output(access, &scopes, None, None)))
    }

    /// Finds the resource of a client credentials request. With no parameter, it is the only
    /// resource of the client (OAP-12). The issuer is never such a resource.
    async fn client_resource(
        &self,
        client: &StoredClient,
        requested: Option<&str>,
    ) -> Result<Option<StoredResource>, AuthError> {
        let Some(identifier) = requested else {
            return match *client.resources {
                [id] => Ok(self.store.find_resource(id).await?),
                _ => Ok(None),
            };
        };
        // No resource has such an identifier. The database does not accept each text.
        if identifier.len() > MAX_URI_LEN || !identifier.bytes().all(|byte| byte.is_ascii_graphic())
        {
            return Ok(None);
        }
        let found = self.store.find_resource_by_identifier(identifier).await?;
        Ok(found.filter(|resource| client.resources.contains(&resource.id)))
    }
}

/// The error for each code, token and grant that is not valid for the request.
fn refused() -> AuthError {
    OAuthError::InvalidGrant.into()
}

fn parse(kind: TokenKind, text: &str) -> Result<(SecretToken, TokenDigest), AuthError> {
    let secret = SecretToken::parse(kind, text).map_err(|_| refused())?;
    let digest = token::digest(&secret);
    Ok((secret, digest))
}

/// Makes the refresh token from its MAC. The tag is a secret here (CRY-3).
fn successor(tag: &Tag) -> SecretToken {
    SecretToken::from_bytes(TokenKind::OAuthRefresh, tag.as_bytes())
}

fn has(scopes: &[String], scope: &str) -> bool {
    scopes.iter().any(|item| item == scope)
}

/// Gives `true` for 43 to 128 characters that RFC 7636 permits.
fn is_verifier(text: &str) -> bool {
    (43..=128).contains(&text.len())
        && text
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-._~".contains(&byte))
}

fn identifier<'a>(resource: Option<&'a StoredResource>, issuer: &'a str) -> &'a str {
    resource.map_or(issuer, |resource| &resource.identifier)
}

/// Gives the time at which a refresh token stops (OAP-2).
///
/// With a session, it is the hard limit of the session. The store also examines the sliding
/// limit at each use.
fn refresh_expiry(
    grant: &StoredGrant,
    session: Option<&SessionWithMethods>,
    now: Timestamp,
) -> Result<Timestamp, AuthError> {
    match session.filter(|_| grant.session_id.is_some()) {
        Some((session, _)) => Ok(session.absolute_expires_at),
        None => Ok(after(now, OFFLINE_LIFE)?.min(after(grant.created_at, OFFLINE_MAX_LIFE)?)),
    }
}

/// Gives the resource of a refresh request with the scopes that its token can have.
///
/// The request can name the resource of the grant, or the issuer if the grant has `openid`. A
/// token for the issuer has only the provider scopes (OAP-12).
fn refresh_target<'a>(
    standing: &'a Standing,
    requested: Option<&str>,
    issuer: &str,
) -> Result<(Option<&'a StoredResource>, Vec<String>), AuthError> {
    let resource = standing.resource.as_ref();
    let mut scopes = standing.scopes.clone();
    if requested.is_none_or(|requested| requested == identifier(resource, issuer)) {
        return Ok((resource, scopes));
    }
    if requested != Some(issuer) || !has(&scopes, "openid") {
        return Err(OAuthError::InvalidTarget.into());
    }
    scopes.retain(|scope| PROVIDER_SCOPES.contains(&scope.as_str()));
    Ok((None, scopes))
}

/// Gives the scopes of an access token, sorted and with no duplicate. `permitted` has the same
/// sequence. Without the parameter, the token has each permitted scope.
fn requested_scopes(
    parameter: Option<&str>,
    permitted: Vec<String>,
) -> Result<Vec<String>, AuthError> {
    let scopes = match parameter {
        None => permitted,
        Some(text) => {
            let mut scopes: Vec<String> = text.split(' ').map(str::to_owned).collect();
            if !scopes.iter().all(|scope| permitted.contains(scope)) {
                return Err(OAuthError::InvalidScope.into());
            }
            scopes.sort_unstable();
            scopes.dedup();
            scopes
        }
    };
    if scopes.is_empty() {
        return Err(OAuthError::InvalidScope.into());
    }
    Ok(scopes)
}

fn output(
    access: Issued,
    scopes: &[String],
    refresh: Option<&SecretToken>,
    id_token: Option<String>,
) -> OAuthTokenOutput {
    OAuthTokenOutput {
        access_token: access.text,
        token_type: String::from("Bearer"),
        expires_in: access.lifetime.as_secs(),
        refresh_token: refresh.map(|secret| secret.expose_secret().to_owned()),
        id_token,
        scope: scopes.join(" "),
    }
}
