//! `POST /v1/sign-in/oauth/{provider}`, `POST /v1/user/identities/{provider}/link` and
//! `POST /v1/reauthenticate/oauth/{provider}`: the start of a flow (OAC-1, OAC-5, SES-5).

use core::time::Duration;

use pqauth_codec::base64url;
use pqauth_codec::form::encode_form;
use pqauth_core::challenge::{Challenge, ChallengePurpose};
use pqauth_core::operation::{ClientState, Operation, OperationId, Reply};
use pqauth_core::sign_in::{OAUTH_FLOW_COOKIE, OAUTH_FLOW_POST_COOKIE};
use pqauth_core::step_up::check_weak_step_up;
use pqauth_core::{AuthError, Cx, ErrorCode, Transport};
use pqauth_crypto::digest::{pkce_s256, sha256};
use pqauth_crypto::seal::{self, SealPurpose};
use pqauth_crypto::token;
use pqauth_types::{ChallengeId, SessionId};
use serde::{Deserialize, Serialize};

use crate::client::{endpoints, unavailable};
use crate::config::{OAuthClientConfig, ProviderConfig};
use crate::provider::{ResponseMode, origin_of};
use crate::store::{LinkStart, OAuthClientStore, OAuthFlow};
use crate::support::{SealedColumn, after, internal, invalid, new_id, new_token, now};

/// The lifetime of a flow (OAC-1). No setting changes it.
pub const FLOW_LIFETIME: Duration = Duration::from_mins(10);

/// The longest redirect target in bytes.
const MAX_TARGET: usize = 2048;

/// The longest login hint in bytes.
const MAX_LOGIN_HINT: usize = 255;

/// The fixed label of the nonce of a flow (OAC-12).
const NONCE_LABEL: &[u8] = b"pqauth oauth-client nonce\0";

/// Gives the nonce of the flow with the PKCE verifier `verifier`: the SHA-256 digest of a
/// fixed label and the verifier, in base64url (OAC-12). Thus the flow table has no column for
/// it, and the nonce does not show the verifier.
pub(crate) fn nonce(verifier: &str) -> String {
    base64url::encode(&sha256(&[NONCE_LABEL, verifier.as_bytes()].concat()))
}

/// The start of a sign-in with a provider (OAC-1).
#[derive(Debug)]
pub struct StartSignIn;

impl Operation for StartSignIn {
    const ID: OperationId = OperationId::new("oauth_client.start_sign_in");
    type Input = StartInput;
    type Output = StartOutput;
}

/// The start of a link of a provider to the signed-in user (OAC-5).
#[derive(Debug)]
pub struct LinkIdentity;

impl Operation for LinkIdentity {
    const ID: OperationId = OperationId::new("oauth_client.link_identity");
    type Input = StartInput;
    type Output = StartOutput;
}

pqauth_core::described! {
    /// The input of the two start routes.
    #[derive(Debug, Deserialize)]
    pub struct StartInput {
        /// The target after a successful flow: a path of the application, or a URL of a
        /// trusted origin (API-5).
        pub redirect_to: String,
        /// The target after a failed flow. The server adds the query `error=`.
        pub error_redirect_to: String,
        /// More scopes. Each one must be on the list of the configuration.
        #[serde(default)]
        pub scopes: Option<Vec<String>>,
        /// The account that the provider shows first, for example an address.
        #[serde(default)]
        pub login_hint: Option<String>,
    }
}

/// The start of a step-up through a provider (SES-5).
#[derive(Debug)]
pub struct StartStepUp;

impl Operation for StartStepUp {
    const ID: OperationId = OperationId::new("oauth_client.start_step_up");
    type Input = StartStepUpInput;
    type Output = StartOutput;
}

pqauth_core::described! {
    /// The input of the start of a step-up.
    #[derive(Debug, Deserialize)]
    pub struct StartStepUpInput {
        /// The target after a successful flow: a path of the application, or a URL of a
        /// trusted origin (API-5).
        pub redirect_to: String,
        /// The target after a failed flow. The server adds the query `error=`.
        pub error_redirect_to: String,
    }
}

pqauth_core::described! {
    /// The output of the start routes.
    #[derive(Serialize)]
    pub struct StartOutput {
        /// The URL of the provider. Send the browser to it.
        pub authorization_url: String,
    }
}

impl core::fmt::Debug for StartOutput {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // POL-8: the query has the state.
        f.debug_struct("StartOutput")
            .field("authorization_url", &"[REDACTED]")
            .finish()
    }
}

/// Gives the name of the flow cookie for the answer of the provider (API-4, OAC-1).
pub(crate) fn flow_cookie(mode: ResponseMode) -> &'static str {
    match mode {
        ResponseMode::Query => OAUTH_FLOW_COOKIE,
        ResponseMode::FormPost => OAUTH_FLOW_POST_COOKIE,
    }
}

/// Starts a flow with the provider `provider` (OAC-1). `link` has the user and the session
/// of an explicit link (OAC-5).
///
/// The function makes a random state, a random PKCE verifier and a random flow secret. The
/// database gets the digests of the state and of the flow secret, and the sealed verifier.
///
/// # Errors
///
/// Returns `not_found` for an unknown provider, `handoff_required` for a client that is not
/// a browser, `validation_failed` for a target that the rules do not permit, for a scope
/// that is not on the list and for a long login hint, `unavailable` when the server cannot
/// get the discovery document of an `OpenID` Connect provider (OAC-12) and when the form of the
/// provider cannot come from the origin of the authorization endpoint (OAC-15), or an internal
/// error.
pub async fn start(
    cx: &Cx<'_>,
    config: &OAuthClientConfig,
    store: &dyn OAuthClientStore,
    provider: &str,
    input: StartInput,
    link: Option<LinkStart>,
) -> Result<Reply<StartOutput>, AuthError> {
    start_flow(cx, config, store, provider, input, link, None).await
}

/// Starts a step-up of the session of the request through the provider `provider` (SES-5).
///
/// The request to the provider has `max_age=0`. The callback examines the account again, and
/// it accepts only an identity that the user linked before.
///
/// # Errors
///
/// Returns `unauthenticated` without a valid session, `reauthentication_required` for an
/// account with a password or a second factor, and the errors of [`start`].
pub async fn start_step_up(
    cx: &Cx<'_>,
    config: &OAuthClientConfig,
    store: &dyn OAuthClientStore,
    provider: &str,
    input: StartStepUpInput,
) -> Result<Reply<StartOutput>, AuthError> {
    let resolved = cx
        .session()
        .ok_or_else(|| AuthError::new(ErrorCode::Unauthenticated))?;
    check_weak_step_up(cx, resolved.user.id).await?;
    let input = StartInput {
        redirect_to: input.redirect_to,
        error_redirect_to: input.error_redirect_to,
        scopes: None,
        login_hint: None,
    };
    let session = Some(resolved.session.id);
    start_flow(cx, config, store, provider, input, None, session).await
}

async fn start_flow(
    cx: &Cx<'_>,
    config: &OAuthClientConfig,
    store: &dyn OAuthClientStore,
    provider: &str,
    input: StartInput,
    link: Option<LinkStart>,
    step_up: Option<SessionId>,
) -> Result<Reply<StartOutput>, AuthError> {
    let auth = cx.auth();
    let Some(provider) = config.provider(provider) else {
        return Err(AuthError::new(ErrorCode::NotFound));
    };
    // OAC-1: the cookie binds the flow to a browser. A different client has no cookie.
    if cx.caller().transport != Transport::Cookie {
        return Err(AuthError::new(ErrorCode::HandoffRequired));
    }
    let policy = config.redirect_policy(auth.base_url());
    let target = |text: &str, field| {
        let validated = policy
            .validate(text)
            .ok()
            .filter(|_| text.len() <= MAX_TARGET);
        validated
            .map(|target| target.as_str().to_owned())
            .ok_or_else(|| invalid(field))
    };
    let redirect_to = target(&input.redirect_to, "redirect_to")?;
    let error_redirect_to = target(&input.error_redirect_to, "error_redirect_to")?;
    let scopes = scopes(provider, input.scopes.as_deref().unwrap_or_default())?;
    if input
        .login_hint
        .as_ref()
        .is_some_and(|hint| hint.len() > MAX_LOGIN_HINT)
    {
        return Err(invalid("login_hint"));
    }

    // OAC-12: the server gets the discovery document before it stores the flow.
    let endpoints = endpoints(auth, config, provider).await?;
    // OAC-15: the form comes only from the origin that the callback accepts.
    let mode = provider.definition.response_mode;
    if mode == ResponseMode::FormPost
        && origin_of(&endpoints.authorization) != provider.definition.form_origin()
    {
        return Err(unavailable());
    }
    let now = now(auth)?;
    let (state, verifier, binding) = (new_token(auth)?, new_token(auth)?, new_token(auth)?);
    let id = new_id(auth, now, ChallengeId::new)?;
    let sealed = seal::seal(
        auth.keyring(),
        SealPurpose::OAuthTokens,
        &SealedColumn::Verifier.of(id),
        verifier.expose_secret().as_bytes(),
        auth.entropy(),
    )
    .map_err(|_| internal())?;
    let challenge = Challenge {
        id,
        purpose: ChallengePurpose::OAuthState,
        user_id: None,
        secret_digest: Some(token::digest(&state)),
        attempts: 0,
        max_attempts: 1,
        created_at: now,
        expires_at: after(now, FLOW_LIFETIME)?,
        consumed_at: None,
        denied_after_sign_in: None,
    };
    let flow = OAuthFlow {
        provider: provider.definition.id.clone().into_owned(),
        verifier: sealed,
        binding_digest: token::digest(&binding),
        redirect_to,
        error_redirect_to,
        link,
        step_up,
        scopes: scopes.iter().map(|scope| (*scope).to_owned()).collect(),
    };
    store.create_flow(&challenge, &flow).await?;

    // OAC-12: an `OpenID` Connect flow always has a nonce.
    let nonce = endpoints
        .document
        .as_ref()
        .map(|_| nonce(verifier.expose_secret()));
    let url = authorization_url(
        provider,
        &endpoints.authorization,
        &config.redirect_uri(auth.base_url(), &provider.definition.id),
        &scopes.join(" "),
        &FlowValues {
            state: state.expose_secret(),
            code_challenge: &base64url::encode(&pkce_s256(verifier.expose_secret())),
            nonce: nonce.as_deref(),
        },
        input.login_hint.as_deref(),
        step_up.is_some(),
    );
    let mut reply = Reply::new(StartOutput {
        authorization_url: url,
    });
    reply.effects.client_state.push(ClientState {
        name: flow_cookie(mode),
        value: Some(binding.expose_secret().to_owned()),
        max_age: FLOW_LIFETIME,
    });
    reply.effects.client_state.extend(earlier_flow(cx, mode));
    Ok(reply)
}

/// Clears the flow cookie of the other answer mode, if the browser sent it (OAC-1).
///
/// The two modes have two cookies (API-4). Without this step, an earlier flow of the other
/// mode can complete after the start of a new flow.
fn earlier_flow(cx: &Cx<'_>, mode: ResponseMode) -> Option<ClientState> {
    let (other, sent) = match mode {
        ResponseMode::Query => (ResponseMode::FormPost, &cx.caller().oauth_flow_post),
        ResponseMode::FormPost => (ResponseMode::Query, &cx.caller().oauth_flow),
    };
    sent.as_ref().map(|_| ClientState {
        name: flow_cookie(other),
        value: None,
        max_age: Duration::ZERO,
    })
}

/// Gives the scopes of the request: the scopes of the configuration and the permitted scopes
/// that the client asks for (OAC-4).
fn scopes<'a>(
    provider: &'a ProviderConfig,
    asked: &'a [String],
) -> Result<Vec<&'a str>, AuthError> {
    let mut scopes = provider.requested_scopes();
    for scope in asked {
        if scopes.contains(&scope.as_str()) {
            continue;
        }
        if !provider.optional_scopes.contains(scope) {
            return Err(invalid("scopes"));
        }
        scopes.push(scope);
    }
    Ok(scopes)
}

/// The values of one flow in the authorization request.
struct FlowValues<'a> {
    state: &'a str,
    code_challenge: &'a str,
    /// The nonce of an `OpenID` Connect flow (OAC-12).
    nonce: Option<&'a str>,
}

/// Makes the URL of the authorization request at `endpoint` with PKCE S256 (OAC-1, RFC 7636).
fn authorization_url(
    provider: &ProviderConfig,
    endpoint: &str,
    redirect_uri: &str,
    scope: &str,
    values: &FlowValues<'_>,
    login_hint: Option<&str>,
    authenticate_again: bool,
) -> String {
    let definition = &provider.definition;
    let mut fields = vec![
        ("response_type", "code"),
        ("client_id", provider.client_id.as_str()),
        ("redirect_uri", redirect_uri),
        ("state", values.state),
        ("code_challenge", values.code_challenge),
        ("code_challenge_method", "S256"),
    ];
    if let Some(nonce) = values.nonce {
        fields.push(("nonce", nonce));
    }
    if !scope.is_empty() {
        fields.push(("scope", scope));
    }
    if definition.response_mode == ResponseMode::FormPost {
        fields.push(("response_mode", "form_post"));
    }
    if let (Some(name), Some(hint)) = (&definition.login_hint_parameter, login_hint) {
        fields.push((name, hint));
    }
    if authenticate_again {
        // SES-5: the provider must ask the person again. Some providers ignore the parameter.
        fields.push(("max_age", "0"));
    }
    // OAC-13: the builder refuses each name that the lines above can send.
    for (name, value) in &provider.authorization_parameters {
        fields.push((name, value));
    }
    let separator = if endpoint.contains('?') { '&' } else { '?' };
    format!("{endpoint}{separator}{}", encode_form(fields))
}
