//! `GET` and `POST /oauth2/authorize` (OAP-7).
//!
//! The endpoint examines the request, stores it and redirects the browser to the authorization
//! page. It reads no session and it decides nothing about the user.

use core::time::Duration;

use pqauth_codec::base64url;
use pqauth_codec::form::encode_form;
use pqauth_codec::origin::{RedirectPolicy, RedirectTarget, TrustedOrigins};
use pqauth_core::challenge::{Challenge, ChallengePurpose};
use pqauth_core::operation::{ClientState, Effects};
use pqauth_core::sign_in::OAUTH_AUTHORIZE_COOKIE;
use pqauth_core::{Auth, AuthError, Cx};
use pqauth_crypto::token::{self, SecretToken, TokenKind};
use pqauth_tokens::SignToken as _;
use pqauth_types::{ChallengeId, OAuthClientId, Timestamp};

use crate::feature::Service;
use crate::hint;
use crate::resources::PROVIDER_SCOPES;
use crate::store::{AuthorizationRequest, RequestPrompt, StoredClient, StoredResource};
use crate::support::{after, internal, new_id, new_token, now};
use crate::types::{AuthorizeInput, Param};
use crate::uri::{MAX_URI_LEN, redirect_matches};

/// The life of a request (OAP-7).
const REQUEST_LIFE: Duration = Duration::from_mins(30);
/// The maximum count of bytes of `state` and of `nonce` (OAP-7).
const MAX_VALUE_LEN: usize = 1_024;

/// The error code of a redirect (RFC 6749, RFC 8707, `OpenID` Connect Core).
pub(crate) type Code = &'static str;

pub(crate) const INVALID_REQUEST: Code = "invalid_request";
const INVALID_TARGET: Code = "invalid_target";
pub(crate) const SERVER_ERROR: Code = "server_error";

/// The client of a request with its redirect URI. The client registered the URI.
struct Target {
    client: StoredClient,
    redirect_uri: String,
    issuer: String,
}

impl Service {
    /// Examines and stores the request. Each answer is a redirect.
    pub(crate) async fn authorize(
        &self,
        cx: &Cx<'_>,
        input: &AuthorizeInput,
    ) -> Result<Effects, AuthError> {
        let mut effects = Effects::default();
        let page = &self.config.authorization_page;
        let redirect = match self.target(cx.auth(), input).await {
            // No redirect goes to a URI that the client did not register.
            Err(code) => Self::page(cx.auth(), page, "error", code)?,
            Ok(target) => match self.store_request(cx, &target, input).await {
                Ok((id, cookie)) => {
                    effects.client_state.push(cookie);
                    Self::page(cx.auth(), page, "request_id", &id.to_string())?
                }
                Err(code) => {
                    let state = state(input).ok().flatten();
                    let fields = [("error", code)];
                    client_redirect(&target.redirect_uri, &fields, state, &target.issuer)?
                }
            },
        };
        effects.redirect = Some(redirect);
        Ok(effects)
    }

    /// Makes the redirect to a page of the application with one parameter.
    pub(crate) fn page(
        auth: &Auth,
        page: &str,
        name: &str,
        value: &str,
    ) -> Result<RedirectTarget, AuthError> {
        let policy = RedirectPolicy::new(auth.base_url().clone(), TrustedOrigins::default());
        let url = format!("{page}?{}", encode_form([(name, value)]));
        policy.validate(&url).map_err(|_| internal())
    }

    /// Finds the client, and makes sure that it registered the redirect URI.
    async fn target(&self, auth: &Auth, input: &AuthorizeInput) -> Result<Target, Code> {
        let issuer = auth.issuer().await.map_err(|_| SERVER_ERROR)?;
        let id = single(input.client_id.as_ref()).ok().flatten();
        let id: OAuthClientId = id.and_then(|id| id.parse().ok()).ok_or("invalid_client")?;
        let client = self.store.find_client(id).await;
        let client = client.map_err(|_| SERVER_ERROR)?.ok_or("invalid_client")?;
        let requested = single(input.redirect_uri.as_ref()).ok().flatten();
        let redirect_uri = requested
            .filter(|uri| has_redirect_uri(&client, uri))
            .ok_or("invalid_redirect_uri")?
            .to_owned();
        Ok(Target {
            client,
            redirect_uri,
            issuer,
        })
    }

    /// Examines each other parameter, and stores the request. Gives its identifier and the
    /// cookie.
    async fn store_request(
        &self,
        cx: &Cx<'_>,
        target: &Target,
        input: &AuthorizeInput,
    ) -> Result<(ChallengeId, ClientState), Code> {
        let client = &target.client;
        if !client.grants.authorization_code {
            return Err("unauthorized_client");
        }
        if single(input.request.as_ref())?.is_some() {
            return Err("request_not_supported");
        }
        if single(input.request_uri.as_ref())?.is_some() {
            return Err("request_uri_not_supported");
        }
        match single(input.response_type.as_ref())? {
            Some("code") => {}
            Some(_) => return Err("unsupported_response_type"),
            None => return Err(INVALID_REQUEST),
        }
        if !matches!(single(input.response_mode.as_ref())?, None | Some("query")) {
            return Err(INVALID_REQUEST);
        }
        let state = state(input)?;
        let nonce = client_value(input.nonce.as_ref())?;
        let code_challenge = code_challenge(input)?;
        let prompt = prompt(single(input.prompt.as_ref())?)?;
        let max_age = max_age(single(input.max_age.as_ref())?)?;
        let hint = match single(input.id_token_hint.as_ref())? {
            Some(token) => Some(hint::verify(cx.auth(), token).await?),
            None => None,
        };
        if hint
            .as_ref()
            .is_some_and(|hint| hint.client_id != client.id)
        {
            return Err(INVALID_REQUEST);
        }
        let scope = single(input.scope.as_ref())?;
        let resource = self
            .requested_resource(target, input.resource.as_ref())
            .await?;
        let scopes = scopes(client, resource.as_ref(), scope)?;

        let auth = cx.auth();
        let binding = binding(cx).map_err(|_| SERVER_ERROR)?;
        let request = AuthorizationRequest {
            client_id: client.id,
            redirect_uri: target.redirect_uri.clone(),
            resource_id: resource.map(|resource| resource.id),
            scopes,
            state: state.map(str::to_owned),
            code_challenge,
            nonce: nonce.map(str::to_owned),
            prompt,
            max_age,
            hint_subject: hint.map(|hint| hint.subject),
            binding_digest: token::digest(&binding),
        };
        let challenge = now(auth).and_then(|now| {
            let purpose = ChallengePurpose::OAuthAuthorizationRequest;
            challenge(auth, purpose, now)
        });
        let challenge = challenge.map_err(|_| SERVER_ERROR)?;
        let written = self
            .store
            .create_authorization_request(&challenge, &request);
        written.await.map_err(|_| SERVER_ERROR)?;
        Ok((challenge.id, browser_cookie(&binding)))
    }

    /// Finds the resource of the request. `None` is the issuer (OAP-11).
    async fn requested_resource(
        &self,
        target: &Target,
        param: Option<&Param>,
    ) -> Result<Option<StoredResource>, Code> {
        let Some(identifier) = single(param).map_err(|_| INVALID_TARGET)? else {
            return Ok(None);
        };
        if identifier == target.issuer {
            return Ok(None);
        }
        // No resource has such an identifier. The database does not accept each text.
        if identifier.len() > MAX_URI_LEN || !identifier.bytes().all(|byte| byte.is_ascii_graphic())
        {
            return Err(INVALID_TARGET);
        }
        let found = self.store.find_resource_by_identifier(identifier).await;
        found
            .map_err(|_| SERVER_ERROR)?
            .filter(|resource| target.client.resources.contains(&resource.id))
            .map(Some)
            .ok_or(INVALID_TARGET)
    }
}

/// Gives `true` if the client registered the redirect URI (OAP-11).
pub(crate) fn has_redirect_uri(client: &StoredClient, uri: &str) -> bool {
    let mut registered = client.redirect_uris.iter();
    registered.any(|registered| redirect_matches(registered, uri))
}

/// Gives `true` if a request of the client for the resource can have the scope (OAP-7). `None`
/// is the issuer.
///
/// The provider scopes do not depend on the resource. Only a client with the refresh grant can
/// have `offline_access`.
pub(crate) fn has_scope(
    client: &StoredClient,
    resource: Option<&StoredResource>,
    scope: &String,
) -> bool {
    let is_defined = PROVIDER_SCOPES.contains(&scope.as_str())
        || resource.is_some_and(|resource| resource.scopes.contains(scope));
    is_defined
        && client.scopes.contains(scope)
        && (scope != "offline_access" || client.grants.refresh_token)
}

/// Makes the redirect to the client: `fields`, then `state` and `iss` (OAP-7, RFC 9207). The
/// query of the URI stays.
pub(crate) fn client_redirect(
    redirect_uri: &str,
    fields: &[(&str, &str)],
    state: Option<&str>,
    issuer: &str,
) -> Result<RedirectTarget, AuthError> {
    let state = state.map(|state| ("state", state));
    let last = state.into_iter().chain([("iss", issuer)]);
    add_query(redirect_uri, fields.iter().copied().chain(last))
}

/// Adds `fields` to the query of a registered URI. Its own query stays.
pub(crate) fn add_query<'a>(
    redirect_uri: &str,
    fields: impl IntoIterator<Item = (&'a str, &'a str)>,
) -> Result<RedirectTarget, AuthError> {
    let added = encode_form(fields);
    let separator = match redirect_uri.split_once('?') {
        _ if added.is_empty() => "",
        None => "?",
        Some((_, query)) if query.is_empty() || query.ends_with('&') => "",
        Some(_) => "&",
    };
    RedirectTarget::registered(format!("{redirect_uri}{separator}{added}")).map_err(|_| internal())
}

/// Gives the value of a parameter. A value with no character is the same as no value (RFC 6749,
/// section 3.1). A parameter that occurs two times is an error.
pub(crate) fn single(param: Option<&Param>) -> Result<Option<&str>, Code> {
    match param {
        None => Ok(None),
        Some(Param::One(value)) => Ok(Some(value.as_str()).filter(|value| !value.is_empty())),
        Some(Param::Many) => Err(INVALID_REQUEST),
    }
}

/// Examines a value that goes back to the client: a maximum of 1,024 bytes of visible ASCII and
/// spaces (RFC 6749, appendix A.5).
pub(crate) fn client_value(param: Option<&Param>) -> Result<Option<&str>, Code> {
    let value = single(param)?;
    let permitted = |value: &str| {
        value.len() <= MAX_VALUE_LEN && value.bytes().all(|byte| matches!(byte, b' '..=b'~'))
    };
    if value.is_some_and(|value| !permitted(value)) {
        return Err(INVALID_REQUEST);
    }
    Ok(value)
}

fn state(input: &AuthorizeInput) -> Result<Option<&str>, Code> {
    client_value(input.state.as_ref())
}

/// Gives the PKCE challenge: the canonical base64url form of a SHA-256 value (RFC 7636).
fn code_challenge(input: &AuthorizeInput) -> Result<[u8; 32], Code> {
    if single(input.code_challenge_method.as_ref())? != Some("S256") {
        return Err(INVALID_REQUEST);
    }
    let text = single(input.code_challenge.as_ref())?.ok_or(INVALID_REQUEST)?;
    let bytes = base64url::decode(text).map_err(|_| INVALID_REQUEST)?;
    bytes.try_into().map_err(|_| INVALID_REQUEST)
}

/// Reads the values of `prompt`. `select_account` has the effect of `login` (OAP-7).
fn prompt(text: Option<&str>) -> Result<Option<RequestPrompt>, Code> {
    let (mut none, mut login, mut consent) = (false, false, false);
    for value in text.unwrap_or_default().split(' ') {
        match value {
            "" => {}
            "none" => none = true,
            "login" | "select_account" => login = true,
            "consent" => consent = true,
            _ => return Err(INVALID_REQUEST),
        }
    }
    Ok(match (none, login, consent) {
        (false, false, false) => None,
        (true, false, false) => Some(RequestPrompt::None),
        (false, true, false) => Some(RequestPrompt::Login),
        (false, false, true) => Some(RequestPrompt::Consent),
        (false, true, true) => Some(RequestPrompt::LoginConsent),
        (true, _, _) => return Err(INVALID_REQUEST),
    })
}

fn max_age(text: Option<&str>) -> Result<Option<u32>, Code> {
    let Some(text) = text else {
        return Ok(None);
    };
    // The parser of the standard library also accepts a plus sign.
    if !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(INVALID_REQUEST);
    }
    text.parse().map(Some).map_err(|_| INVALID_REQUEST)
}

/// Gives the scopes of the request that the client can have, sorted and with no duplicate. With
/// no `scope`, the request has each scope of the resource that the client also has (OAP-7).
fn scopes(
    client: &StoredClient,
    resource: Option<&StoredResource>,
    scope: Option<&str>,
) -> Result<Vec<String>, Code> {
    let requested: Vec<String> = match scope {
        Some(text) => text.split(' ').map(str::to_owned).collect(),
        None => resource.map_or_else(Vec::new, |resource| resource.scopes.clone()),
    };
    let mut scopes = requested;
    scopes.retain(|scope| has_scope(client, resource, scope));
    scopes.sort_unstable();
    scopes.dedup();
    if scopes.is_empty() {
        return Err("invalid_scope");
    }
    Ok(scopes)
}

/// Gives the value of the cookie, or a new value if the browser sent no valid one (OAP-7). Thus
/// two tabs of one browser can each complete a request.
pub(crate) fn binding(cx: &Cx<'_>) -> Result<SecretToken, AuthError> {
    let sent = cx.caller().oauth_authorize.as_ref();
    let sent =
        sent.and_then(|text| SecretToken::parse(TokenKind::OneTime, text.expose_secret()).ok());
    sent.map_or_else(|| new_token(cx.auth()), Ok)
}

/// Makes the cookie that binds a request to the browser (OAP-7).
pub(crate) fn browser_cookie(binding: &SecretToken) -> ClientState {
    ClientState {
        name: OAUTH_AUTHORIZE_COOKIE,
        value: Some(binding.expose_secret().to_owned()),
        max_age: REQUEST_LIFE,
    }
}

/// Makes the challenge of an authorization request or of a logout request.
pub(crate) fn challenge(
    auth: &Auth,
    purpose: ChallengePurpose,
    now: Timestamp,
) -> Result<Challenge, AuthError> {
    Ok(Challenge {
        id: new_id(auth, now, ChallengeId::new)?,
        purpose,
        user_id: None,
        secret_digest: None,
        attempts: 0,
        max_attempts: 1,
        created_at: now,
        expires_at: after(now, REQUEST_LIFE)?,
        consumed_at: None,
        denied_after_sign_in: None,
    })
}
