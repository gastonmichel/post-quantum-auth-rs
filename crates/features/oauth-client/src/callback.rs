//! `GET` and `POST /v1/oauth/callback/{provider}`: the end of a flow (OAC-1, OAC-5, OAC-8,
//! SES-5).
//!
//! The callback always answers with a redirect. An error goes to the error target of the
//! flow only after the server knows that the browser started the flow. Before that, it goes
//! to the error page of the configuration. A text of the provider is never in the redirect.

use core::time::Duration;

use pqauth_codec::origin::{RedirectPolicy, RedirectTarget};
use pqauth_core::challenge::{Challenge, ChallengePurpose};
use pqauth_core::contracts::{Authenticated, KernelEvent, sign_up_source};
use pqauth_core::events::{Actor, Event, EventKind, Outcome, record};
use pqauth_core::mail::LinkedProviderChange;
use pqauth_core::operation::{ClientState, Operation, OperationId, Reply};
use pqauth_core::session::{AuthMethod, Strength};
use pqauth_core::sessions::{emit, find_session, step_up_reply, step_up_session};
use pqauth_core::sign_in::{SignInOutcome, complete_sign_in, sign_in_reply};
use pqauth_core::step_up::check_weak_step_up;
use pqauth_core::store::StoreError;
use pqauth_core::users::{NewUser, SignUpMode, SignUpSource, create_user_with, parse_email};
use pqauth_core::{AuthError, Cx, ErrorCode, Transport};
use pqauth_crypto::seal::{self, SealPurpose};
use pqauth_crypto::token::{self, SecretToken, TokenKind};
use pqauth_types::{Email, IdentityId, Secret, SessionId, Timestamp, UserId};
use serde::Deserialize;
use serde_json::Value;

use crate::client::{
    Endpoints, TokenAnswer, endpoints, exchange_code, fetch_profile, get_json, unavailable,
};
use crate::config::{OAuthClientConfig, ProviderConfig};
use crate::discovery::Discovery;
use crate::id_token::{CLOCK_SKEW, Expected, VerifiedIdToken};
use crate::profile::{Profile, apple_name};
use crate::provider::{
    APPLE_ISSUER, MicrosoftRule, OidcDefinition, ResponseMode, microsoft_tenant,
};
use crate::start::{flow_cookie, nonce};
use crate::store::{Identity, LinkGuard, LinkStart, OAuthClientStore, OAuthFlow};
use crate::support::{
    SealedColumn, SecretText, digest_matches, internal, new_id, notify_change, now,
};
use crate::tokens::seal_tokens;

/// The longest code in bytes.
const MAX_CODE: usize = 4096;

/// The maximum age of an ID token in the redirect flow (OAC-10, OAC-12).
const ID_TOKEN_MAX_AGE: Duration = Duration::from_mins(10);

/// The callback of a provider that answers with a redirect (OAC-1).
#[derive(Debug)]
pub(crate) struct Callback;

impl Operation for Callback {
    const ID: OperationId = OperationId::new("oauth_client.callback");
    type Input = CallbackInput;
    type Output = ();
}

/// The callback of a provider that answers with a form (OAC-1).
#[derive(Debug)]
pub(crate) struct FormCallback;

impl Operation for FormCallback {
    const ID: OperationId = OperationId::new("oauth_client.form_callback");
    type Input = FormCallbackInput;
    type Output = ();
}

pqauth_core::described! {
    /// The answer of the provider (RFC 6749, RFC 9207). The server ignores each other field.
    #[derive(Debug, Deserialize)]
    pub struct CallbackInput {
        /// The state of the start.
        #[serde(default)]
        state: Option<SecretText>,
        /// The authorization code.
        #[serde(default)]
        code: Option<SecretText>,
        /// The issuer of the answer.
        #[serde(default)]
        iss: Option<String>,
        /// The error code of the provider. The server never shows it.
        #[serde(default)]
        error: Option<SecretText>,
    }
}

pqauth_core::described! {
    /// The form of the provider (RFC 6749, RFC 9207, OAC-15). The server ignores each other
    /// field.
    #[derive(Debug, Deserialize)]
    pub struct FormCallbackInput {
        /// The state of the start.
        #[serde(default)]
        state: Option<SecretText>,
        /// The authorization code.
        #[serde(default)]
        code: Option<SecretText>,
        /// The issuer of the answer.
        #[serde(default)]
        iss: Option<String>,
        /// The error code of the provider. The server never shows it.
        #[serde(default)]
        error: Option<SecretText>,
        /// The name of the person, only from Apple and only at the first sign-in (OAC-15). It is
        /// JSON with no signature.
        #[serde(default)]
        user: Option<SecretText>,
    }
}

impl From<CallbackInput> for FormCallbackInput {
    /// The answer in the query has no field `user` (OAC-15).
    fn from(input: CallbackInput) -> Self {
        Self {
            state: input.state,
            code: input.code,
            iss: input.iss,
            error: input.error,
            user: None,
        }
    }
}

/// What the callback knows about the flow when an error occurs.
#[derive(Default)]
struct Progress {
    /// The error target of the flow, after the browser showed the flow cookie.
    error_target: Option<String>,
    /// `true` after the claim of the flow. Then the cookie has no more use.
    claimed: bool,
    /// `true` only after this callback wrote the user (SES-12).
    created: bool,
}

/// Completes a flow with the provider `provider` (OAC-1). `input` is `None` for an answer
/// that does not decode, for example with two states.
///
/// # Errors
///
/// Returns an internal error only if the server cannot make a redirect. Each other error
/// goes in the query `error=` of the redirect.
pub(crate) async fn callback(
    cx: &Cx<'_>,
    config: &OAuthClientConfig,
    store: &dyn OAuthClientStore,
    provider: &str,
    mode: ResponseMode,
    input: Option<FormCallbackInput>,
) -> Result<Reply<()>, AuthError> {
    let policy = config.redirect_policy(cx.auth().base_url());
    let flow = Flow {
        cx,
        config,
        store,
        policy: &policy,
    };
    let mut progress = Progress::default();
    let mut reply = match flow.run(provider, mode, input, &mut progress).await {
        Ok(reply) => reply,
        Err(error) => {
            let code = error.code();
            let wanted = progress.error_target.and_then(|target| {
                policy
                    .validate(&with_query(&target, "error", code.as_str()))
                    .ok()
            });
            let target = match wanted {
                Some(target) => target,
                None => policy
                    .validate(&with_query(&config.error_page, "error", code.as_str()))
                    .map_err(|_| internal())?,
            };
            redirect(target)
        }
    };
    if progress.claimed {
        reply.effects.client_state.push(ClientState {
            name: flow_cookie(mode),
            value: None,
            max_age: Duration::ZERO,
        });
    }
    Ok(reply)
}

fn redirect(target: RedirectTarget) -> Reply<()> {
    let mut reply = Reply::new(());
    reply.effects.redirect = Some(target);
    reply
}

/// Adds `name=value` to the query of `target`, before the fragment.
fn with_query(target: &str, name: &str, value: &str) -> String {
    let (url, fragment) = match target.split_once('#') {
        Some((url, fragment)) => (url, Some(fragment)),
        None => (target, None),
    };
    let separator = if url.contains('?') { '&' } else { '?' };
    let end = fragment.map_or_else(String::new, |text| format!("#{text}"));
    format!("{url}{separator}{name}={value}{end}")
}

/// The answer of the provider for one person, after the profile request.
struct Person {
    subject: String,
    email: Option<Email>,
    /// `true` only with an address that the provider states as verified (OAC-5).
    verified: bool,
    name: Option<String>,
    /// The answer of the token endpoint. `None` for an ID token from the client (OAC-14).
    tokens: Option<TokenAnswer>,
    /// The strength of the method: `post_quantum` only for an ID token with an ML-DSA
    /// signature (SES-4, OAC-12).
    strength: Strength,
    /// The scopes that the provider granted. With no list in the answer, the provider granted
    /// the scopes of the request (OAC-6, RFC 6749, section 5.1).
    scopes: Vec<String>,
    /// `false` if a rule of the provider stops an implicit link of the address (OAC-13).
    implicit_link: bool,
}

struct Flow<'a> {
    cx: &'a Cx<'a>,
    config: &'a OAuthClientConfig,
    store: &'a dyn OAuthClientStore,
    policy: &'a RedirectPolicy,
}

impl Flow<'_> {
    async fn run(
        &self,
        provider: &str,
        mode: ResponseMode,
        input: Option<FormCallbackInput>,
        progress: &mut Progress,
    ) -> Result<Reply<()>, AuthError> {
        let provider = self
            .config
            .provider(provider)
            .filter(|provider| provider.definition.response_mode == mode)
            .ok_or_else(|| AuthError::new(ErrorCode::NotFound))?;
        if self.cx.caller().transport != Transport::Cookie {
            return Err(AuthError::new(ErrorCode::HandoffRequired));
        }
        let input = input.ok_or_else(|| AuthError::new(ErrorCode::ValidationFailed))?;
        let (challenge, flow) = self.claim(mode, input.state.as_ref(), progress).await?;
        // OAC-1: the state of one provider is not valid at the callback of a different
        // provider. The flow is already consumed, thus a second attempt is not possible.
        if flow.provider != provider.definition.id {
            return Err(invalid_token());
        }
        // OAC-12: the endpoints of an `OpenID` Connect provider come from the document.
        let endpoints = endpoints(self.cx.auth(), self.config, provider).await?;
        // RFC 9207: the issuer check comes before each other value of the answer.
        if let Some(issuer) = &provider.definition.issuer
            && input.iss.as_deref() != Some(issuer)
        {
            return Err(invalid_token());
        }
        if let (Some(oidc), Some(document)) = (&provider.definition.oidc, &endpoints.document) {
            // OAC-12: the document says if an answer with no `iss` fails.
            let correct = match input.iss.as_deref() {
                // OAC-13: for a Microsoft group, the `iss` of the answer is a tenant issuer. After
                // the verification, it must be the `iss` of the ID token.
                Some(iss) if oidc.microsoft.is_some_and(MicrosoftRule::is_group) => {
                    microsoft_tenant(iss).is_some()
                }
                Some(iss) => iss == oidc.issuer,
                None => !document.iss_parameter_supported(),
            };
            if !correct {
                return Err(invalid_token());
            }
        }
        if let Some(error) = &input.error {
            // The user can cancel at the provider. The text itself is never shown. OAC-15: Apple
            // gives `user_cancelled_authorize`.
            let text = error.0.expose_secret().as_str();
            let apple_cancel = text == "user_cancelled_authorize" && is_apple(provider);
            return Err(if text == "access_denied" || apple_cancel {
                AuthError::new(ErrorCode::PermissionDenied)
            } else {
                unavailable()
            });
        }
        let code = input
            .code
            .filter(|code| (1..=MAX_CODE).contains(&code.0.expose_secret().len()))
            .ok_or_else(invalid_token)?;
        // OAC-15: only the form of Apple has the name. The query callback ignores the field.
        let form_name = input
            .user
            .filter(|_| mode == ResponseMode::FormPost && is_apple(provider))
            .and_then(|user| apple_name(user.0.expose_secret()));
        // API-5: the rules can be different from the rules at the start.
        let target = self
            .policy
            .validate(&flow.redirect_to)
            .map_err(|_| AuthError::new(ErrorCode::ValidationFailed))?;
        let mut person = self
            .person(
                provider,
                &challenge,
                &flow,
                &code.0,
                &endpoints,
                input.iss.as_deref(),
            )
            .await?;
        // OAC-15: only a new user gets the name, because only the sign-up reads it.
        person.name = person.name.or(form_name);
        if let Some(link) = flow.link {
            self.link(provider, link, &person).await?;
            return Ok(redirect(target));
        }
        if let Some(session) = flow.step_up {
            return self.step_up(provider, session, &person, target).await;
        }
        let account = self.user(provider, &person, progress).await?;
        let created = progress.created;
        self.sign_in(account, person.strength, target, mode, created)
            .await
    }

    /// Finds the flow of `state`, examines the flow cookie, and claims the flow (OAC-1).
    async fn claim(
        &self,
        mode: ResponseMode,
        state: Option<&SecretText>,
        progress: &mut Progress,
    ) -> Result<(Challenge, OAuthFlow), AuthError> {
        let state = state
            .and_then(|state| SecretToken::parse(TokenKind::OneTime, state.0.expose_secret()).ok())
            .ok_or_else(invalid_token)?;
        let (challenge, flow) = self
            .store
            .find_flow(&token::digest(&state))
            .await?
            .filter(|(challenge, _)| challenge.purpose == ChallengePurpose::OAuthState)
            .ok_or_else(invalid_token)?;
        let caller = self.cx.caller();
        let cookie = match mode {
            ResponseMode::Query => caller.oauth_flow.as_ref(),
            ResponseMode::FormPost => caller.oauth_flow_post.as_ref(),
        };
        let cookie = cookie.map(|cookie| cookie.expose_secret().as_str());
        // A state without the cookie of the same flow is a login CSRF. The flow stays open
        // for its own browser.
        if !digest_matches(cookie, &flow.binding_digest) {
            return Err(AuthError::new(ErrorCode::WrongBrowser));
        }
        progress.error_target = Some(flow.error_redirect_to.clone());
        let at = now(self.cx.auth())?;
        let consumed = challenge.consumed_at.is_some();
        if !consumed
            && challenge.expires_at > at
            && self
                .cx
                .auth()
                .store()
                .claim_challenge(challenge.id, at)
                .await?
        {
            progress.claimed = true;
            return Ok((challenge, flow));
        }
        Err(AuthError::new(if !consumed && challenge.expires_at <= at {
            ErrorCode::ChallengeExpired
        } else {
            ErrorCode::ChallengeConsumed
        }))
    }

    /// Exchanges the code and gets the profile (OAC-1, OAC-4). For an `OpenID` Connect
    /// provider, the profile comes from the verified ID token (OAC-12).
    async fn person(
        &self,
        provider: &ProviderConfig,
        challenge: &Challenge,
        flow: &OAuthFlow,
        code: &Secret<String>,
        endpoints: &Endpoints,
        answer_iss: Option<&str>,
    ) -> Result<Person, AuthError> {
        let auth = self.cx.auth();
        let verifier = seal::open(
            auth.keyring(),
            SealPurpose::OAuthTokens,
            &SealedColumn::Verifier.of(challenge.id),
            &flow.verifier,
        )
        .map_err(|_| internal())?;
        let verifier = core::str::from_utf8(verifier.expose_secret()).map_err(|_| internal())?;
        let redirect_uri = self
            .config
            .redirect_uri(auth.base_url(), &provider.definition.id);
        let tokens = exchange_code(
            auth,
            provider,
            endpoints,
            code.expose_secret(),
            verifier,
            &redirect_uri,
        )
        .await?;
        let (profile, strength, implicit_link) = match &provider.definition.oidc {
            None => {
                let profile = fetch_profile(auth, provider, endpoints, &tokens.access).await?;
                (profile, Strength::Classical, true)
            }
            Some(oidc) => {
                let id_token = self
                    .id_token(provider, oidc, &tokens, &nonce(verifier))
                    .await?;
                // OAC-13: a token with no required claim stops the flow before each write.
                if !provider.has_required_claims(id_token.claims()) {
                    return Err(AuthError::new(ErrorCode::PermissionDenied));
                }
                // OAC-13: the `iss` of the answer is the `iss` of the ID token.
                if answer_iss.is_some()
                    && id_token.claims().get("iss").and_then(Value::as_str) != answer_iss
                {
                    return Err(invalid_token());
                }
                // OAC-12, SES-5: the provider authenticated the person after the start.
                if flow.step_up.is_some() {
                    check_auth_time(&id_token, challenge.created_at)?;
                }
                let (mut profile, implicit_link) = self
                    .oidc_profile(provider, endpoints, &tokens, &id_token)
                    .await?;
                profile.subject = identity_subject(oidc, &id_token, profile.subject)?;
                (profile, id_token.strength(), implicit_link)
            }
        };
        let scopes = tokens.scopes.clone().unwrap_or_else(|| flow.scopes.clone());
        Ok(person_of(
            profile,
            Some(tokens),
            scopes,
            strength,
            implicit_link,
        ))
    }

    /// Verifies the ID token of the answer with the rules of OAC-10 and OAC-11 (OAC-12).
    async fn id_token(
        &self,
        provider: &ProviderConfig,
        oidc: &OidcDefinition,
        tokens: &TokenAnswer,
        nonce: &str,
    ) -> Result<VerifiedIdToken, AuthError> {
        let token = tokens.id_token.as_ref().ok_or_else(unavailable)?;
        let token = token.expose_secret();
        verify_id_token(self.cx, self.config, provider, oidc, token, nonce, false).await
    }

    /// Gives the profile of a verified ID token (OAC-12). The subject always comes from the
    /// token. If the token has no address, the profile of the userinfo endpoint gives the
    /// address, its verified state, the name and the picture. The flag is `false` if the rule
    /// of Google stops an implicit link of the address (OAC-13).
    async fn oidc_profile(
        &self,
        provider: &ProviderConfig,
        endpoints: &Endpoints,
        tokens: &TokenAnswer,
        verified: &VerifiedIdToken,
    ) -> Result<(Profile, bool), AuthError> {
        let mapping = provider.definition.profile;
        let microsoft = is_microsoft(provider);
        let google = is_google(provider);
        let (profile, implicit_link) = token_profile(provider, verified)?;
        let Some(userinfo) = endpoints
            .profile
            .as_ref()
            .filter(|_| profile.email.is_none())
        else {
            return Ok((profile, implicit_link));
        };
        let value = get_json(self.cx.auth(), userinfo, &tokens.access).await?;
        // OpenID Connect Core, section 5.3.2: the `sub` of the profile is exactly the subject.
        if value.get("sub").and_then(Value::as_str) != Some(verified.subject()) {
            return Err(invalid_token());
        }
        let mut other = mapping(&value, None).ok_or_else(unavailable)?;
        other.email_verified &= !microsoft || microsoft_verified(&value, &other);
        let implicit_link = !google || google_controls(&value, &other);
        // A field of the ID token comes first. The address and its verified state always come
        // from the same source.
        let profile = Profile {
            email: other.email,
            email_verified: other.email_verified,
            name: profile.name.or(other.name),
            picture: profile.picture.or(other.picture),
            ..profile
        };
        Ok((profile, implicit_link))
    }

    /// Makes the identity row `id` of `user`, with the sealed tokens (OAC-6).
    fn identity(
        &self,
        provider: &ProviderConfig,
        person: &Person,
        id: IdentityId,
        user: UserId,
        at: Timestamp,
    ) -> Result<Identity, AuthError> {
        let tokens = person
            .tokens
            .as_ref()
            .filter(|_| provider.store_tokens)
            .map(|tokens| seal_tokens(self.cx.auth(), id, tokens, None, at))
            .transpose()?;
        Ok(Identity {
            id,
            user_id: user,
            provider: provider.definition.id.clone().into_owned(),
            subject: person.subject.clone(),
            email: person.email.clone(),
            email_verified: person.verified,
            tokens,
            created_at: at,
            updated_at: at,
        })
    }

    /// Finds the identity of the person at the provider. Gives `None` for a deleted user.
    async fn find(
        &self,
        provider: &ProviderConfig,
        person: &Person,
    ) -> Result<Option<Identity>, AuthError> {
        Ok(self
            .store
            .find_identity(&provider.definition.id, &person.subject)
            .await?)
    }

    /// Writes the new address and the new tokens of an identity that exists (OAC-6).
    async fn refresh_identity(
        &self,
        provider: &ProviderConfig,
        person: &Person,
        found: &Identity,
    ) -> Result<(), AuthError> {
        // OAC-14: a person with no answer of the token endpoint does not change the identity.
        // Thus the tokens of an earlier redirect flow stay.
        if person.tokens.is_none() {
            return Ok(());
        }
        let at = now(self.cx.auth())?;
        let row = self.identity(provider, person, found.id, found.user_id, at)?;
        if self.store.update_identity(&row, &person.scopes).await? {
            Ok(())
        } else {
            // A different request unlinked the provider at the same time.
            Err(AuthError::new(ErrorCode::AccountLinkRequired))
        }
    }

    /// Gives the user of the identity of the person and the identity (SES-12), and writes the new
    /// answer of the provider on the identity. Gives `None` if the identity does not exist.
    async fn returning(
        &self,
        provider: &ProviderConfig,
        person: &Person,
    ) -> Result<Option<(UserId, IdentityId)>, AuthError> {
        let Some(found) = self.find(provider, person).await? else {
            return Ok(None);
        };
        self.refresh_identity(provider, person, &found).await?;
        Ok(Some((found.user_id, found.id)))
    }

    /// Gives the user of the person: the user of the identity, a user with the same verified
    /// address, or a new user (OAC-5, OAC-8). Gives also the identity of the person (SES-12).
    async fn user(
        &self,
        provider: &ProviderConfig,
        person: &Person,
        progress: &mut Progress,
    ) -> Result<(UserId, IdentityId), AuthError> {
        if let Some(user) = self.returning(provider, person).await? {
            return Ok(user);
        }
        // OAC-5: the server does not look for an account with an address that the provider does
        // not state as verified. Thus the answer does not show if an account exists.
        if let Some(email) = person.email.as_ref().filter(|_| person.verified) {
            if let Some(user) = self.store.find_user_by_email(email).await? {
                // A callback of the same person at the same time can write this user after the
                // first search. Then this is the second sign-in of the person (OAC-5).
                if let Some(user) = self.returning(provider, person).await? {
                    return Ok(user);
                }
                // OAC-5: the three conditions of an implicit link. Without them, a person
                // with a false address could get the account of a different user.
                // OAC-13: at Google, only an address that Google controls links.
                if !(provider.trusted && user.email_verified_at.is_some() && person.implicit_link) {
                    return Err(self
                        .refuse(ErrorCode::AccountLinkRequired, Some(user.id))
                        .await);
                }
                return self.link_by_address(provider, person, email, user.id).await;
            }
            // CRD-1: a deleted account keeps its address until the purge.
            if let Some(user) = self.store.find_deleted_user_by_email(email).await? {
                if let Some(user) = self.returning(provider, person).await? {
                    return Ok(user);
                }
                let event =
                    Event::new(EventKind::SignUpForDeletedAccount, Outcome::Failure).subject(user);
                record(self.cx, event).await;
                return Err(AuthError::new(ErrorCode::AccountLinkRequired));
            }
        }
        self.sign_up(provider, person, progress).await
    }

    /// Links the identity to the user with the same verified address (OAC-5).
    async fn link_by_address(
        &self,
        provider: &ProviderConfig,
        person: &Person,
        email: &Email,
        user: UserId,
    ) -> Result<(UserId, IdentityId), AuthError> {
        let auth = self.cx.auth();
        let at = now(auth)?;
        let row = self.identity(
            provider,
            person,
            new_id(auth, at, IdentityId::new)?,
            user,
            at,
        )?;
        // The store examines the address again in the statement that writes the row.
        let guard = LinkGuard::VerifiedEmail(email);
        match self.store.link_identity(&row, &person.scopes, guard).await {
            Ok(true) => {
                self.linked(provider, user).await;
                Ok((user, row.id))
            }
            // The user changed the address at the same time, or an identity exists now.
            Ok(false) | Err(StoreError::Constraint) => {
                let code = ErrorCode::AccountLinkRequired;
                self.returning_or(provider, person, code, Some(user)).await
            }
            Err(error) => Err(error.into()),
        }
    }

    /// Creates the user and the identity in one batch (ARC-13, OAC-8). In the invitation-only
    /// mode, an open invitation to the verified address is necessary (ORG-3).
    async fn sign_up(
        &self,
        provider: &ProviderConfig,
        person: &Person,
        progress: &mut Progress,
    ) -> Result<(UserId, IdentityId), AuthError> {
        if provider.require_email && !person.verified {
            let code = if person.email.is_none() {
                ErrorCode::EmailRequired
            } else if self.cx.auth().sign_up_mode() == SignUpMode::InvitationOnly {
                // ARC-13: the provider did not prove that the person has the invited address.
                ErrorCode::SignUpNotPermitted
            } else {
                ErrorCode::EmailNotVerified
            };
            return self.returning_or(provider, person, code, None).await;
        }
        let auth = self.cx.auth();
        let at = now(auth)?;
        let id = new_id(auth, at, IdentityId::new)?;
        let new = NewUser {
            // OAC-5, OAC-8: an address that nobody verified stays only on the identity. Thus
            // no person can reserve the address of a different person.
            email: person.email.clone().filter(|_| person.verified),
            email_verified: person.verified,
            name: person.name.clone(),
        };
        // ARC-13: without a verified address, no invitation has an effect.
        let source = match &new.email {
            Some(email) => sign_up_source(self.cx, email).await?,
            None => SignUpSource::SignUp,
        };
        // The seal of the tokens does not depend on the user. Thus it can fail before the write.
        let row = self.identity(provider, person, id, placeholder_user(at)?, at)?;
        let store = self.store;
        let created = create_user_with(self.cx, new, source, |user, at| async move {
            let row = Identity {
                user_id: user.id,
                ..row
            };
            store
                .create_user_with_identity(&user, &row, &person.scopes, at)
                .await
        })
        .await;
        match created {
            Ok(user) => {
                progress.created = true;
                if user.email_verified_at.is_some() {
                    emit(self.cx, &KernelEvent::EmailVerified(user.id)).await;
                }
                Ok((user.id, id))
            }
            Err(error) if error.code() == ErrorCode::AlreadyExists => {
                let code = ErrorCode::AccountLinkRequired;
                self.returning_or(provider, person, code, None).await
            }
            // OAC-5: a callback of the same person at the same time can create the account. Its
            // invitation can then close before this callback looks for one.
            Err(error) if error.code() == ErrorCode::SignUpNotPermitted => {
                self.returning(provider, person).await?.ok_or(error)
            }
            Err(error) => Err(error),
        }
    }

    /// Looks for the identity again before a refusal with `code` (OAC-5). A callback of the
    /// same person at the same time can write the identity after the first search. Without the
    /// identity, the function records the refused sign-in of `user`.
    async fn returning_or(
        &self,
        provider: &ProviderConfig,
        person: &Person,
        code: ErrorCode,
        user: Option<UserId>,
    ) -> Result<(UserId, IdentityId), AuthError> {
        match self.returning(provider, person).await? {
            Some(found) => Ok(found),
            None => Err(self.refuse(code, user).await),
        }
    }

    /// Links the identity to the user who started the flow, if the session still exists
    /// (OAC-5). The session of the browser at the callback has no effect.
    async fn link(
        &self,
        provider: &ProviderConfig,
        link: LinkStart,
        person: &Person,
    ) -> Result<(), AuthError> {
        let auth = self.cx.auth();
        let at = now(auth)?;
        let sessions = auth.store().list_sessions(link.user_id, at).await?;
        if !sessions
            .iter()
            .any(|(session, _)| session.id == link.session_id)
        {
            return Err(AuthError::new(ErrorCode::Unauthenticated));
        }
        if provider.require_email && person.email.is_none() {
            return Err(AuthError::new(ErrorCode::EmailRequired));
        }
        let mut found = self.find(provider, person).await?;
        if found.is_none() {
            let id = new_id(auth, at, IdentityId::new)?;
            let row = self.identity(provider, person, id, link.user_id, at)?;
            let guard = LinkGuard::Session(link.session_id);
            match self.store.link_identity(&row, &person.scopes, guard).await {
                Ok(true) => {
                    self.linked(provider, link.user_id).await;
                    return Ok(());
                }
                Ok(false) => return Err(AuthError::new(ErrorCode::Unauthenticated)),
                Err(StoreError::Constraint) => found = self.find(provider, person).await?,
                Err(error) => return Err(error.into()),
            }
        }
        match found.filter(|found| found.user_id == link.user_id) {
            Some(found) => self.refresh_identity(provider, person, &found).await,
            None => Err(AuthError::new(ErrorCode::AlreadyExists)),
        }
    }

    /// Proves the presence of the user of `session`, and gives the session a new token (SES-3,
    /// SES-5). The session of the browser at the callback has no effect.
    ///
    /// The function signs in no person and creates no user. It does not write the identity,
    /// its address or its tokens.
    async fn step_up(
        &self,
        provider: &ProviderConfig,
        session: SessionId,
        person: &Person,
        target: RedirectTarget,
    ) -> Result<Reply<()>, AuthError> {
        let resolved = find_session(self.cx, session)
            .await?
            .ok_or_else(|| AuthError::new(ErrorCode::Unauthenticated))?;
        // The user can add a password or a second factor between the start and the end.
        check_weak_step_up(self.cx, resolved.user.id).await?;
        let found = self.find(provider, person).await?;
        if found.is_none_or(|found| found.user_id != resolved.user.id) {
            return Err(AuthError::new(ErrorCode::InvalidCredentials));
        }
        // OAC-12: the strength of the signature of the ID token, as for a sign-in.
        let (method, strength) = (AuthMethod::Provider, person.strength);
        let issued = step_up_session(self.cx, &resolved, method, strength).await?;
        let mut effects = step_up_reply(issued).effects;
        effects.redirect = Some(target);
        Ok(Reply { body: (), effects })
    }

    /// Records the link of `provider` to `user`, and sends the notice (OAC-5, ADP-20). The
    /// callback has no session, thus the actor comes from the flow.
    async fn linked(&self, provider: &ProviderConfig, user: UserId) {
        let event = Event::new(EventKind::IdentityLinked, Outcome::Success)
            .actor(Actor::User(user))
            .subject(user);
        record(self.cx, event).await;
        // The link stays also if the server cannot read the address of the notice.
        if let Ok(Some(user)) = self.cx.auth().store().find_user(user).await {
            let change = LinkedProviderChange::Linked;
            notify_change(self.cx, &user, change, &provider.definition.name);
        }
    }

    /// Records a refused sign-in, and gives its error.
    async fn refuse(&self, code: ErrorCode, user: Option<UserId>) -> AuthError {
        let mut event =
            Event::new(EventKind::SignIn, Outcome::Failure).method(AuthMethod::Provider);
        if let Some(user) = user {
            event = event.subject(user);
        }
        record(self.cx, event).await;
        AuthError::new(code)
    }

    /// Ends the sign-in through the kernel, with the strength `strength` (SES-4, OAC-12). A
    /// challenge gives a redirect to the challenge page with the challenge identifier and the
    /// methods of the challenge (API-7, OAC-1).
    async fn sign_in(
        &self,
        (user, identity): (UserId, IdentityId),
        strength: Strength,
        target: RedirectTarget,
        mode: ResponseMode,
        created: bool,
    ) -> Result<Reply<()>, AuthError> {
        let attempt = Authenticated::new(user)
            .method(AuthMethod::Provider, strength)
            .new_account(created)
            // SES-12: a deny of this sign-in unlinks the identity.
            .identity(identity)
            // SES-12: a cross-site `POST` has no known-device cookie.
            .cross_site(mode == ResponseMode::FormPost);
        let outcome = complete_sign_in(self.cx, attempt).await?;
        let target = match &outcome {
            SignInOutcome::ChallengeRequired {
                challenge, methods, ..
            } => {
                let page = &self.config.challenge_page;
                let page = with_query(page, "challenge", &challenge.to_string());
                let methods: Vec<&str> = methods.iter().map(|method| method.as_str()).collect();
                self.policy
                    .validate(&with_query(&page, "methods", &methods.join(",")))
                    .map_err(|_| internal())?
            }
            _ => target,
        };
        let mut effects = sign_in_reply(self.cx, outcome)?.effects;
        effects.redirect = Some(target);
        Ok(Reply { body: (), effects })
    }
}

fn invalid_token() -> AuthError {
    AuthError::new(ErrorCode::InvalidToken)
}

/// Verifies the ID token `token` of `provider` with the rules of OAC-10 and OAC-11 (OAC-12). The
/// maximum age is 10 minutes, and the token must have the nonce `nonce`.
///
/// For an ID token from the client (`from_client`), `aud` can have a native client identifier in
/// place of the client identifier (OAC-14). The redirect flow accepts only the client identifier.
pub(crate) async fn verify_id_token(
    cx: &Cx<'_>,
    config: &OAuthClientConfig,
    provider: &ProviderConfig,
    oidc: &OidcDefinition,
    token: &str,
    nonce: &str,
    from_client: bool,
) -> Result<VerifiedIdToken, AuthError> {
    let auth = cx.auth();
    // The builder refuses an origin that is not correct.
    let origins = oidc.origins().ok_or_else(internal)?;
    let discovery = Discovery {
        issuer: &oidc.issuer,
        origins: &origins,
    };
    let native: Vec<&str> = provider
        .native_client_ids
        .iter()
        .map(String::as_str)
        .collect();
    let mut expected = Expected::new(
        &oidc.algorithms,
        &oidc.issuer,
        &provider.client_id,
        nonce,
        ID_TOKEN_MAX_AGE,
        now(auth)?,
    )
    .with_microsoft(oidc.microsoft);
    if from_client {
        expected = expected
            .with_permitted_clients(&native)
            .with_any_client_in_aud();
    }
    let classical = config.classical_verifier.as_deref();
    config
        .provider_cache
        .verify(auth, discovery, token, classical, &expected)
        .await
}

/// The user of a sign-in with an ID token from the client (OAC-14).
pub(crate) struct TokenUser {
    /// The user.
    pub(crate) user: UserId,
    /// The identity of the sign-in (SES-12).
    pub(crate) identity: IdentityId,
    /// `true` only if this sign-in created the user (SES-12).
    pub(crate) created: bool,
}

/// Gives the user of the verified ID token `verified` from the client (OAC-14). The rules for a
/// new user, for an implicit link and for the address are those of the redirect flow (OAC-5,
/// OAC-8, OAC-13).
///
/// The profile comes only from the token. The function sends no request to the provider and
/// stores no provider token. It does not change the identity of a person who has one.
pub(crate) async fn id_token_user(
    cx: &Cx<'_>,
    config: &OAuthClientConfig,
    store: &dyn OAuthClientStore,
    provider: &ProviderConfig,
    oidc: &OidcDefinition,
    verified: &VerifiedIdToken,
) -> Result<TokenUser, AuthError> {
    let policy = config.redirect_policy(cx.auth().base_url());
    let flow = Flow {
        cx,
        config,
        store,
        policy: &policy,
    };
    let (mut profile, implicit_link) = token_profile(provider, verified)?;
    profile.subject = identity_subject(oidc, verified, profile.subject)?;
    let person = person_of(
        profile,
        None,
        Vec::new(),
        verified.strength(),
        implicit_link,
    );
    let mut progress = Progress::default();
    let (user, identity) = flow.user(provider, &person, &mut progress).await?;
    Ok(TokenUser {
        user,
        identity,
        created: progress.created,
    })
}

/// Makes the person of `profile` (OAC-8, CRD-1). A text that is not an address is the same as
/// no address.
fn person_of(
    profile: Profile,
    tokens: Option<TokenAnswer>,
    scopes: Vec<String>,
    strength: Strength,
    implicit_link: bool,
) -> Person {
    let email = profile.email.as_deref();
    let email = email.and_then(|text| parse_email(text).ok());
    Person {
        subject: profile.subject,
        verified: profile.email_verified && email.is_some(),
        email,
        name: profile.name,
        tokens,
        strength,
        scopes,
        implicit_link,
    }
}

/// Gives the profile of the claims of a verified ID token (OAC-12). The subject always comes
/// from the token. The rule of Microsoft for the address applies after the mapping. The flag is
/// `false` if the rule of Google stops an implicit link of the address (OAC-13).
fn token_profile(
    provider: &ProviderConfig,
    verified: &VerifiedIdToken,
) -> Result<(Profile, bool), AuthError> {
    let claims = Value::Object(verified.claims().clone());
    let mut profile = (provider.definition.profile)(&claims, None).ok_or_else(unavailable)?;
    profile.email_verified &= !is_microsoft(provider) || microsoft_verified(&claims, &profile);
    verified.subject().clone_into(&mut profile.subject);
    let implicit_link = !is_google(provider) || google_controls(&claims, &profile);
    Ok((profile, implicit_link))
}

/// Gives the subject of the identity (OAC-13). At Microsoft, the same `sub` in two tenants is
/// two persons. Thus the subject is `tid`, a colon and `sub`. The verifier examined `tid`.
fn identity_subject(
    oidc: &OidcDefinition,
    verified: &VerifiedIdToken,
    subject: String,
) -> Result<String, AuthError> {
    if oidc.microsoft.is_none() {
        return Ok(subject);
    }
    let tenant = verified.claims().get("tid").and_then(Value::as_str);
    let tenant = tenant.ok_or_else(invalid_token)?;
    Ok(format!("{tenant}:{subject}"))
}

/// Gives `true` for a definition of Microsoft (OAC-13).
fn is_microsoft(provider: &ProviderConfig) -> bool {
    provider
        .definition
        .oidc
        .as_ref()
        .is_some_and(|oidc| oidc.microsoft.is_some())
}

/// Gives `true` for a definition with the issuer of Apple (OAC-15).
fn is_apple(provider: &ProviderConfig) -> bool {
    provider
        .definition
        .oidc
        .as_ref()
        .is_some_and(|oidc| oidc.issuer == APPLE_ISSUER)
}

/// Gives `true` for a definition with the issuer of Google (OAC-13).
fn is_google(provider: &ProviderConfig) -> bool {
    provider
        .definition
        .oidc
        .as_ref()
        .is_some_and(|oidc| oidc.issuer == GOOGLE_ISSUER)
}

/// Examines the `auth_time` of the ID token of a step-up (OAC-12, SES-5). The time must not be
/// before `started`, the start of the flow, with the clock skew. A token with no `auth_time`
/// is accepted.
fn check_auth_time(verified: &VerifiedIdToken, started: Timestamp) -> Result<(), AuthError> {
    let Some(value) = verified.claims().get("auth_time") else {
        return Ok(());
    };
    let seconds = value.as_u64().ok_or_else(invalid_token)?;
    let micros = i64::try_from(seconds)
        .unwrap_or(i64::MAX)
        .saturating_mul(1_000_000);
    let skew = i64::try_from(CLOCK_SKEW.as_micros()).map_err(|_| internal())?;
    if micros.saturating_add(skew) < started.unix_micros() {
        return Err(invalid_token());
    }
    Ok(())
}

/// The issuer of Google (OAC-13).
const GOOGLE_ISSUER: &str = "https://accounts.google.com";

/// Gives `true` if Google controls the address of `profile` (OAC-13). The address ends with
/// `@gmail.com`, with no difference between uppercase and lowercase letters, or `source` has
/// the claim `hd` as a text that is not empty.
fn google_controls(source: &Value, profile: &Profile) -> bool {
    let gmail = profile
        .email
        .as_deref()
        .is_some_and(|email| email.to_ascii_lowercase().ends_with("@gmail.com"));
    gmail
        || source
            .get("hd")
            .and_then(Value::as_str)
            .is_some_and(|hd| !hd.is_empty())
}

/// Gives `true` if `source` states that the address of `profile` is verified by the rule of
/// Microsoft (OAC-13): `xms_edov` is the JSON value `true`, and the address is exactly the
/// claim `email` of `source`. The rule applies after each mapping of the profile.
fn microsoft_verified(source: &Value, profile: &Profile) -> bool {
    source.get("xms_edov") == Some(&Value::Bool(true))
        && profile.email.is_some()
        && source.get("email").and_then(Value::as_str) == profile.email.as_deref()
}

/// Gives a user identifier for a row before the kernel makes the user. The batch replaces it.
fn placeholder_user(at: Timestamp) -> Result<UserId, AuthError> {
    UserId::new(at, [0; 10]).map_err(|_| internal())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn api_5_the_error_parameter_goes_in_the_query_before_the_fragment() {
        let add = |target| with_query(target, "error", "x");
        assert_eq!(add("/a"), "/a?error=x");
        assert_eq!(add("/a?b=c"), "/a?b=c&error=x");
        assert_eq!(add("/a#top"), "/a?error=x#top");
        assert_eq!(add("/a?b=c#top?d"), "/a?b=c&error=x#top?d");
    }

    #[test]
    fn pol_8_the_debug_form_of_the_callback_input_shows_no_secret() {
        let input: CallbackInput = serde_json::from_str(
            r#"{"state":"secret-1","code":"secret-2","iss":"https://idp.example","error":"secret-3"}"#,
        )
        .unwrap();
        let text = format!("{input:?}");
        assert!(text.contains("https://idp.example"), "{text}");
        assert!(!text.contains("secret"), "{text}");
    }

    #[test]
    fn oac_15_pol_8_the_debug_form_of_the_callback_input_shows_no_field_user() {
        let input: FormCallbackInput =
            serde_json::from_str(r#"{"user":"{\"name\":{\"firstName\":\"secret\"}}"}"#).unwrap();
        let text = format!("{input:?}");
        assert!(text.contains("user"), "{text}");
        assert!(!text.contains("secret"), "{text}");
    }
}
