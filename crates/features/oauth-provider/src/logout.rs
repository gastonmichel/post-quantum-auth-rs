//! The logout that a relying party starts (OAP-14).
//!
//! `/oauth2/end-session` examines the request, stores it and redirects the browser to the logout
//! page. It reads no session and it ends no session. The page shows the request, and the user
//! confirms it.

use pqauth_core::challenge::ChallengePurpose;
use pqauth_core::contracts::KernelEvent;
use pqauth_core::operation::{ClientState, Effects, SessionEffect};
use pqauth_core::session::Session;
use pqauth_core::sessions::emit;
use pqauth_core::{AuthError, Cx};
use pqauth_crypto::token;
use pqauth_types::{ChallengeId, OAuthClientId};

use crate::authorize::{
    Code, INVALID_REQUEST, SERVER_ERROR, add_query, binding, browser_cookie, challenge,
    client_value, single,
};
use crate::feature::Service;
use crate::hint;
use crate::interaction::refuse_key;
use crate::store::{LogoutConfirmed, LogoutRequest, StoredClient};
use crate::support::{digest_matches, id, not_found, now};
use crate::types::{EndSessionInput, LogoutOutput, LogoutRequestOutput, RedirectUrl};
use crate::uri::ParsedUri;

/// A logout request that is valid now, with its client.
struct Open {
    id: ChallengeId,
    request: LogoutRequest,
    client: Option<StoredClient>,
}

impl Service {
    /// Examines and stores the request. Each answer is a redirect to the logout page.
    pub(crate) async fn end_session(
        &self,
        cx: &Cx<'_>,
        input: &EndSessionInput,
    ) -> Result<Effects, AuthError> {
        let mut effects = Effects::default();
        let page = &self.config.logout_page;
        let redirect = match self.store_logout(cx, input).await {
            Ok((id, cookie)) => {
                effects.client_state.push(cookie);
                Self::page(cx.auth(), page, "request_id", &id.to_string())?
            }
            // No redirect goes to a URI of a request that is not valid.
            Err(code) => Self::page(cx.auth(), page, "error", code)?,
        };
        effects.redirect = Some(redirect);
        Ok(effects)
    }

    /// Examines each parameter, and stores the request. Gives its identifier and the cookie.
    async fn store_logout(
        &self,
        cx: &Cx<'_>,
        input: &EndSessionInput,
    ) -> Result<(ChallengeId, ClientState), Code> {
        let auth = cx.auth();
        let state = client_value(input.state.as_ref())?;
        let uri = single(input.post_logout_redirect_uri.as_ref())?;
        let named = single(input.client_id.as_ref())?
            .map(str::parse::<OAuthClientId>)
            .transpose()
            .map_err(|_| INVALID_REQUEST)?;
        let hint = match single(input.id_token_hint.as_ref())? {
            Some(token) => Some(hint::verify(auth, token).await?),
            None => None,
        };
        let hinted = hint.as_ref().map(|hint| hint.client_id);
        if named.is_some() && hinted.is_some() && named != hinted {
            return Err(INVALID_REQUEST);
        }
        let client = match named.or(hinted) {
            Some(id) => {
                let found = self.store.find_client(id).await.map_err(|_| SERVER_ERROR)?;
                Some(found.ok_or(INVALID_REQUEST)?)
            }
            None => None,
        };
        if uri.is_some_and(|uri| !has_logout_uri(client.as_ref(), uri)) {
            return Err(INVALID_REQUEST);
        }

        let binding = binding(cx).map_err(|_| SERVER_ERROR)?;
        let request = LogoutRequest {
            has_hint: hint.is_some(),
            session_id: hint.and_then(|hint| hint.session_id),
            client_id: client.map(|client| client.id),
            post_logout_redirect_uri: uri.map(str::to_owned),
            state: state.map(str::to_owned),
            binding_digest: token::digest(&binding),
        };
        let purpose = ChallengePurpose::OAuthLogoutRequest;
        let challenge = now(auth).and_then(|now| challenge(auth, purpose, now));
        let challenge = challenge.map_err(|_| SERVER_ERROR)?;
        let written = self.store.create_logout_request(&challenge, &request);
        written.await.map_err(|_| SERVER_ERROR)?;
        Ok((challenge.id, browser_cookie(&binding)))
    }

    /// Gives the details of a logout request. The browser must have the cookie, but no session.
    pub(crate) async fn logout_details(
        &self,
        cx: &Cx<'_>,
        request: &str,
    ) -> Result<LogoutRequestOutput, AuthError> {
        refuse_key(cx)?;
        let open = self.open_logout(cx, id(request)?).await?;
        let host = open.redirect_uri().and_then(ParsedUri::parse);
        let host = host.and_then(|uri| uri.host()).map(str::to_owned);
        Ok(LogoutRequestOutput {
            redirect_host: host,
            ends_session: open.session(cx).is_some(),
            client_name: open.client.map(|client| client.name),
        })
    }

    /// Consumes a logout request, and ends the session of the browser if the request permits it.
    ///
    /// The end of the session is a sign-out (SES-6): it has the same event and the same effect.
    pub(crate) async fn confirm_logout(
        &self,
        cx: &Cx<'_>,
        request: &str,
    ) -> Result<(LogoutOutput, Effects), AuthError> {
        refuse_key(cx)?;
        let open = self.open_logout(cx, id(request)?).await?;
        let session = open.session(cx);
        let redirect_to = match open.redirect_uri() {
            Some(uri) => Some(redirect_url(uri, open.request.state.as_deref())?),
            None => None,
        };
        let target = session.map(|session| (session.user_id, session.id));
        let at = now(cx.auth())?;
        let confirmed = self.store.confirm_logout_request(open.id, target, at);
        let LogoutConfirmed::Done { session_ended } = confirmed.await? else {
            return Err(not_found());
        };
        let mut effects = Effects::default();
        if let (true, Some(session)) = (session_ended, session) {
            emit(cx, &KernelEvent::SessionRevoked(session.id)).await;
            effects.session = SessionEffect::Clear;
        }
        let output = LogoutOutput {
            session_ended,
            redirect_to,
        };
        Ok((output, effects))
    }

    /// Finds the logout request of this browser, and makes sure that it is valid now.
    ///
    /// A request that does not exist, that has a different cookie, that a call consumed or that
    /// expired gives the same error.
    async fn open_logout(&self, cx: &Cx<'_>, id: ChallengeId) -> Result<Open, AuthError> {
        let found = self.store.find_logout_request(id).await?;
        let (challenge, request) = found.ok_or_else(not_found)?;
        let cookie = cx.caller().oauth_authorize.as_ref();
        let cookie = cookie.map(|cookie| cookie.expose_secret().as_str());
        let is_open = digest_matches(cookie, &request.binding_digest)
            && challenge.consumed_at.is_none()
            && challenge.expires_at > now(cx.auth())?;
        if !is_open {
            return Err(not_found());
        }
        let client = match request.client_id {
            Some(id) => Some(self.store.find_client(id).await?.ok_or_else(not_found)?),
            None => None,
        };
        Ok(Open {
            id,
            request,
            client,
        })
    }
}

impl Open {
    /// Gives the post-logout URI. An administrator can remove it from the client after the
    /// request. The request then acts as a request with no URI.
    fn redirect_uri(&self) -> Option<&str> {
        let uri = self.request.post_logout_redirect_uri.as_deref();
        uri.filter(|uri| has_logout_uri(self.client.as_ref(), uri))
    }

    /// Gives the session that the confirmation ends: the session of this browser. With a hint, it
    /// must be the session that the hint names.
    fn session<'a>(&self, cx: &'a Cx<'_>) -> Option<&'a Session> {
        let session = cx.session().map(|resolved| &resolved.session);
        session
            .filter(|session| !self.request.has_hint || self.request.session_id == Some(session.id))
    }
}

/// Gives `true` if the client registered the post-logout URI. The two texts must be equal.
fn has_logout_uri(client: Option<&StoredClient>, uri: &str) -> bool {
    client.is_some_and(|client| {
        let mut registered = client.post_logout_redirect_uris.iter();
        registered.any(|registered| registered == uri)
    })
}

/// Gives the URL that returns the browser to the relying party. The query of the URI stays.
fn redirect_url(uri: &str, state: Option<&str>) -> Result<RedirectUrl, AuthError> {
    let state = state.map(|state| ("state", state));
    let target = add_query(uri, state)?;
    Ok(RedirectUrl(target.as_str().to_owned()))
}
