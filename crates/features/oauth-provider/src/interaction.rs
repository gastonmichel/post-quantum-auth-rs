//! The routes of the authorization page: the details of a request, `continue` and `decision`
//! (OAP-7).

use core::time::Duration;

use pqauth_core::challenge::{Challenge, ChallengePurpose};
use pqauth_core::contracts::check_account;
use pqauth_core::events::{Event, EventKind, OAuthConsentChange, Outcome, record};
use pqauth_core::session::Session;
use pqauth_core::{AuthError, Cx, ErrorCode};
use pqauth_crypto::token;
use pqauth_tokens::SignToken as _;
use pqauth_types::{ChallengeId, OAuthConsentId, Timestamp};

use crate::authorize::{client_redirect, has_redirect_uri, has_scope};
use crate::feature::Service;
use crate::store::{
    Approval, Approved, AuthorizationCode, AuthorizationRequest, ConsentPolicy, ConsentStep,
    RequestPrompt, StoredClient, StoredConsent, StoredResource,
};
use crate::support::{
    ATTEMPTS, after, busy, digest_matches, id, new_id, new_token, not_found, now,
};
use crate::types::{InteractionOutput, InteractionStatus, RedirectUrl, RequestOutput};
use crate::uri::ParsedUri;

/// The life of a code (OAP-2, OAP-7).
const CODE_LIFE: Duration = Duration::from_mins(1);

/// A request that is valid now, with the rows that it uses.
struct Open {
    challenge: Challenge,
    request: AuthorizationRequest,
    client: StoredClient,
    resource: Option<StoredResource>,
}

/// The next step of a request.
enum Step {
    /// The user must sign in, or must authenticate again.
    SignIn,
    /// The user must decide.
    Consent,
    /// The client gets this error.
    Refuse(&'static str),
    /// The client gets a code.
    Approve(Grounds),
}

/// Why the client gets a code.
enum Grounds {
    /// The client does not need a consent.
    FirstParty,
    /// The consent has each scope of the request.
    Consent,
    /// The batch must write the consent: the user accepted now, or a first-party client gets
    /// `offline_access`.
    Write,
}

impl Service {
    /// Gives the details of a request. The browser must have the cookie, but no session.
    pub(crate) async fn request_details(
        &self,
        cx: &Cx<'_>,
        request: &str,
    ) -> Result<RequestOutput, AuthError> {
        refuse_key(cx)?;
        let open = self.open(cx, id(request)?).await?;
        details(cx, open).await
    }

    /// Does the next step of a request. `decision` is the decision of the user, if there is one.
    ///
    /// The function examines the session, the hint, `prompt` and `max_age` each time. An answer with a
    /// redirect consumes the request.
    pub(crate) async fn advance(
        &self,
        cx: &Cx<'_>,
        request: &str,
        decision: Option<bool>,
    ) -> Result<InteractionOutput, AuthError> {
        refuse_key(cx)?;
        let id = id(request)?;
        let mut session = session(cx).await?;
        for _ in 0..ATTEMPTS {
            let open = self.open(cx, id).await?;
            let current = self.hinted(cx, &open, session)?;
            let consent = match current {
                Some(session) => self.consent(&open, session).await?,
                None => None,
            };
            let valid = current.filter(|session| is_recent(&open, session));
            let (grounds, valid) = match (
                next(&open, valid.is_some(), consent.as_ref(), decision),
                valid,
            ) {
                (Step::Approve(grounds), Some(session)) => (grounds, session),
                (Step::Refuse(error), _) => return refuse(cx, &open, error).await,
                (Step::Consent, _) => {
                    return ask(cx, open, InteractionStatus::ConsentRequired).await;
                }
                _ => return ask(cx, open, InteractionStatus::SignInRequired).await,
            };
            match self.approve(cx, &open, valid, &grounds).await? {
                (Approved::Done { consent_changed }, code) => {
                    if consent_changed {
                        emit_granted(cx, &open, valid).await;
                    }
                    return redirect(cx, &open, ("code", &code)).await;
                }
                // The session ended, or a different call consumed the request. The next read of
                // the request shows which one.
                (Approved::Gone, _) => session = None,
                (Approved::Stale, _) => {}
            }
        }
        Err(busy())
    }

    /// Finds the request of this browser, and makes sure that it is valid now.
    ///
    /// A request that does not exist, that has a different cookie, that a call consumed, that
    /// expired or that the client cannot make now gives the same error.
    async fn open(&self, cx: &Cx<'_>, id: ChallengeId) -> Result<Open, AuthError> {
        let found = self.store.find_authorization_request(id).await?;
        let (challenge, request) = found.ok_or_else(not_found)?;
        let cookie = cx.caller().oauth_authorize.as_ref();
        let cookie = cookie.map(|cookie| cookie.expose_secret().as_str());
        let is_open = digest_matches(cookie, &request.binding_digest)
            && challenge.consumed_at.is_none()
            && challenge.expires_at > now(cx.auth())?;
        if !is_open {
            return Err(not_found());
        }
        let client = self.store.find_client(request.client_id).await?;
        let client = client.ok_or_else(not_found)?;
        let resource = match request.resource_id {
            Some(id) => Some(self.store.find_resource(id).await?.ok_or_else(not_found)?),
            None => None,
        };
        // An administrator can change the client and the resource after the request.
        let is_valid = client.grants.authorization_code
            && has_redirect_uri(&client, &request.redirect_uri)
            && request
                .resource_id
                .is_none_or(|id| client.resources.contains(&id))
            && request
                .scopes
                .iter()
                .all(|scope| has_scope(&client, resource.as_ref(), scope));
        if !is_valid {
            return Err(not_found());
        }
        Ok(Open {
            challenge,
            request,
            client,
            resource,
        })
    }

    /// Gives the session if its user is the user of the hint. A request with no hint accepts each
    /// user (OAP-14).
    fn hinted<'a>(
        &self,
        cx: &Cx<'_>,
        open: &Open,
        session: Option<&'a Session>,
    ) -> Result<Option<&'a Session>, AuthError> {
        let (Some(subject), Some(session)) = (&open.request.hint_subject, session) else {
            return Ok(session);
        };
        let own = self.subject(cx, &open.client, session.user_id)?;
        Ok((own == *subject).then_some(session))
    }

    async fn consent(
        &self,
        open: &Open,
        session: &Session,
    ) -> Result<Option<StoredConsent>, AuthError> {
        let request = &open.request;
        let found =
            self.store
                .find_consent(session.user_id, request.client_id, request.resource_id);
        Ok(found.await?)
    }

    /// Writes the code. Gives its text with the result of the batch.
    async fn approve(
        &self,
        cx: &Cx<'_>,
        open: &Open,
        session: &Session,
        grounds: &Grounds,
    ) -> Result<(Approved, String), AuthError> {
        let auth = cx.auth();
        let at = now(auth)?;
        let secret = new_token(auth)?;
        let request = &open.request;
        let challenge = Challenge {
            id: new_id(auth, at, ChallengeId::new)?,
            purpose: ChallengePurpose::OAuthAuthorizationCode,
            user_id: Some(session.user_id),
            secret_digest: Some(token::digest(&secret)),
            attempts: 0,
            max_attempts: 1,
            created_at: at,
            expires_at: after(at, CODE_LIFE)?,
            consumed_at: None,
            denied_after_sign_in: None,
        };
        let code = AuthorizationCode {
            client_id: request.client_id,
            session_id: session.id,
            redirect_uri: request.redirect_uri.clone(),
            resource_id: request.resource_id,
            scopes: request.scopes.clone(),
            code_challenge: request.code_challenge,
            nonce: request.nonce.clone(),
            authenticated_at: session.authenticated_at,
        };
        let consent = match grounds {
            Grounds::FirstParty => ConsentStep::Ignore,
            Grounds::Consent => ConsentStep::Examine,
            Grounds::Write => ConsentStep::Write(new_id(auth, at, OAuthConsentId::new)?),
        };
        let written = self.store.approve_request(Approval {
            request: open.challenge.id,
            client: &open.client,
            resource: open.resource.as_ref(),
            consent,
            challenge: &challenge,
            code: &code,
        });
        Ok((written.await?, secret.expose_secret().to_owned()))
    }
}

/// These routes belong to the browser of a user. Thus an API key cannot use them (OAP-7).
pub(crate) fn refuse_key(cx: &Cx<'_>) -> Result<(), AuthError> {
    if cx.bearer().is_some() {
        return Err(AuthError::new(ErrorCode::PermissionDenied));
    }
    Ok(())
}

/// Gives the session of the request. A user with a disabled account has no session here (ADM-2).
async fn session<'a>(cx: &'a Cx<'_>) -> Result<Option<&'a Session>, AuthError> {
    let Some(resolved) = cx.session() else {
        return Ok(None);
    };
    match check_account(cx, resolved.session.user_id).await {
        Ok(()) => Ok(Some(&resolved.session)),
        Err(error) if error.code() == ErrorCode::AccountDisabled => Ok(None),
        Err(error) => Err(error),
    }
}

/// Compares the time of the authentication with `prompt` and `max_age` (OAP-7).
fn is_recent(open: &Open, session: &Session) -> bool {
    let request = &open.request;
    let (stored_at, authenticated_at) = (open.challenge.created_at, session.authenticated_at);
    if request.prompt.is_some_and(RequestPrompt::has_login) && authenticated_at <= stored_at {
        return false;
    }
    request.max_age.is_none_or(|seconds| {
        let oldest = i64::from(seconds).saturating_mul(1_000_000);
        let micros = |time: Timestamp| time.unix_micros();
        micros(authenticated_at) >= micros(stored_at).saturating_sub(oldest)
    })
}

/// Gives the next step. `signed_in` is `true` if the session satisfies `prompt` and `max_age`.
fn next(
    open: &Open,
    signed_in: bool,
    consent: Option<&StoredConsent>,
    decision: Option<bool>,
) -> Step {
    let request = &open.request;
    let shows_nothing = request.prompt == Some(RequestPrompt::None);
    if !signed_in {
        return if shows_nothing {
            Step::Refuse("login_required")
        } else {
            Step::SignIn
        };
    }
    let first_party = open.client.consent_policy == ConsentPolicy::FirstParty;
    let has_consent = consent.is_some_and(|consent| consent.has_scopes(&request.scopes));
    let must_decide =
        request.prompt.is_some_and(RequestPrompt::has_consent) || !(first_party || has_consent);
    match decision {
        _ if must_decide && shows_nothing => Step::Refuse("consent_required"),
        Some(false) => Step::Refuse("access_denied"),
        None if must_decide => Step::Consent,
        _ if first_party && !must_decide => {
            let offline = request.scopes.iter().any(|scope| scope == "offline_access");
            Step::Approve(if offline {
                Grounds::Write
            } else {
                Grounds::FirstParty
            })
        }
        None => Step::Approve(Grounds::Consent),
        Some(true) => Step::Approve(Grounds::Write),
    }
}

/// Gives an answer that does not consume the request.
async fn ask(
    cx: &Cx<'_>,
    open: Open,
    status: InteractionStatus,
) -> Result<InteractionOutput, AuthError> {
    Ok(InteractionOutput {
        status,
        request: Some(details(cx, open).await?),
        redirect_to: None,
    })
}

async fn details(cx: &Cx<'_>, open: Open) -> Result<RequestOutput, AuthError> {
    let (resource, resource_name) = match open.resource {
        Some(resource) => (resource.identifier, Some(resource.name)),
        None => (cx.auth().issuer().await?, None),
    };
    let uri = ParsedUri::parse(&open.request.redirect_uri);
    Ok(RequestOutput {
        request_id: open.challenge.id,
        client_id: open.client.id,
        client_name: open.client.name,
        redirect_host: uri.and_then(|uri| uri.host()).map(str::to_owned),
        resource,
        resource_name,
        scopes: open.request.scopes,
    })
}

/// Consumes the request, and gives the error to the client.
async fn refuse(
    cx: &Cx<'_>,
    open: &Open,
    error: &'static str,
) -> Result<InteractionOutput, AuthError> {
    let store = cx.auth().store();
    if !store
        .claim_challenge(open.challenge.id, now(cx.auth())?)
        .await?
    {
        return Err(not_found());
    }
    redirect(cx, open, ("error", error)).await
}

async fn redirect(
    cx: &Cx<'_>,
    open: &Open,
    field: (&str, &str),
) -> Result<InteractionOutput, AuthError> {
    let (uri, state) = (&open.request.redirect_uri, open.request.state.as_deref());
    let issuer = cx.auth().issuer().await?;
    let target = client_redirect(uri, &[field], state, &issuer)?;
    Ok(InteractionOutput {
        status: InteractionStatus::Redirect,
        request: None,
        redirect_to: Some(RedirectUrl(target.as_str().to_owned())),
    })
}

/// Emits `consent_granted` with the scopes of the decision (PLT-2).
async fn emit_granted(cx: &Cx<'_>, open: &Open, session: &Session) {
    let change = OAuthConsentChange {
        client_id: open.request.client_id,
        resource_id: open.request.resource_id,
        scopes: open.request.scopes.clone(),
    };
    let event = Event::new(EventKind::ConsentGranted(change), Outcome::Success);
    record(cx, event.subject(session.user_id)).await;
}
