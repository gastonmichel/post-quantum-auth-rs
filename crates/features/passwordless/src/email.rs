//! `POST /v1/sign-in/email` and `POST /v1/sign-in/email/complete`: sign-in with an
//! email link or an email code (PWL-1, PWL-2, PWL-3).

use pqauth_core::challenge::{Challenge, ChallengePurpose};
use pqauth_core::contracts::{Authenticated, KernelEvent, sign_up_source};
use pqauth_core::describe::{Describe, Schema};
use pqauth_core::events::{Event, EventKind, Outcome, record};
use pqauth_core::limits;
use pqauth_core::mail::{OutboundEmail, RequestData, SignInLink};
use pqauth_core::operation::{ClientState, Operation, OperationId, Reply};
use pqauth_core::session::{AuthMethod, Strength};
use pqauth_core::sessions::emit;
use pqauth_core::sign_in::{
    CHALLENGE_COOKIE, SignInOutput, complete_sign_in, sign_in_reply, undo_sign_in,
};
use pqauth_core::store::StoreError;
use pqauth_core::users::{NewUser, create_user, parse_email};
use pqauth_core::{AuthError, Cx, ErrorCode, Transport};
use pqauth_crypto::mac::{self, MacPurpose};
use pqauth_crypto::token::{self, SecretToken, TokenKind};
use pqauth_types::{ChallengeId, MessageId, Timestamp};
use serde::{Deserialize, Serialize};

use crate::config::PasswordlessConfig;
use crate::store::{PasswordlessStore, PendingEmailSignIn};
use crate::support::{
    SecretText, after, code_message, digest_matches, internal, is_code, new_code, new_id,
    new_token, now, send_mail,
};

/// The number of wrong codes that closes a challenge (PWL-1). No setting changes it.
pub const MAX_CODE_ATTEMPTS: u32 = 5;

/// The request of a sign-in link (PWL-1).
#[derive(Debug)]
pub struct RequestEmailSignIn;

impl Operation for RequestEmailSignIn {
    const ID: OperationId = OperationId::new("passwordless.request_email_sign_in");
    type Input = RequestEmailSignInInput;
    type Output = RequestEmailSignInOutput;
}

const fn remember() -> bool {
    true
}

pqauth_core::described! {
    /// The input of the request: the address and, as an option, the name of a new user.
    #[derive(Debug, Deserialize)]
    pub struct RequestEmailSignInInput {
        /// The email address.
        pub email: String,
        /// The display name of a new user (PWL-3).
        #[serde(default)]
        pub name: Option<String>,
        /// `false` for "do not remember me" (SES-2). The default is `true`.
        #[serde(default = "remember")]
        pub remember_me: bool,
    }
}

pqauth_core::described! {
    /// The output of the request. It is the same for each address (PWL-3).
    #[derive(Serialize)]
    pub struct RequestEmailSignInOutput {
        /// Always `sent`.
        pub status: RequestStatus,
        /// The identifier of the challenge. It is not a secret. The code flow sends it
        /// back with the code (PWL-2).
        pub challenge_id: ChallengeId,
        /// The expiry of the link and of the code.
        pub expires_at: Timestamp,
        /// The binding secret, only for a bearer client (`"token_transport": "body"`).
        #[serde(skip_serializing_if = "Option::is_none")]
        pub binding: Option<String>,
    }
}

impl core::fmt::Debug for RequestEmailSignInOutput {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("RequestEmailSignInOutput")
            .field("status", &self.status)
            .field("challenge_id", &self.challenge_id)
            .field("expires_at", &self.expires_at)
            .field("binding", &self.binding.as_ref().map(|_| "[REDACTED]"))
            .finish()
    }
}

/// The status of the request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RequestStatus {
    /// The server accepted the request. The response does not show if it sent a message.
    Sent,
}

impl Describe for RequestStatus {
    fn describe() -> Schema {
        Schema::String
    }
}

/// Asks for a sign-in link for the address of `input` (PWL-1, PWL-2, PWL-3).
///
/// The request makes a new challenge, and the challenge makes the earlier challenge of
/// the address invalid. Each path does the same store calls and uses the same entropy,
/// and each path gives the same reply (QA-7). The server sends a `SignInLink` message
/// only to a known address, or to an unknown address when the application lets
/// passwordless sign-in create accounts (PWL-3, ARC-13). In the invitation-only mode, an open
/// invitation to the unknown address is also necessary. Over the limit of the recipient,
/// the server writes no challenge, sends no message and sets no cookie (ARC-7, PWL-1).
///
/// # Errors
///
/// Returns `validation_failed` for an address that is not valid, `rate_limited` over the
/// limit of the identifier, `unavailable` without a mailer, and an internal error if a
/// port fails.
pub async fn request_email_sign_in(
    cx: &Cx<'_>,
    config: &PasswordlessConfig,
    store: &dyn PasswordlessStore,
    input: RequestEmailSignInInput,
) -> Result<Reply<RequestEmailSignInOutput>, AuthError> {
    let email = parse_email(&input.email)?;
    // ARC-7: the route has the class `send`, and it counts each request on its identifier.
    limits::limit_identifier(cx, email.as_str()).await?;
    let permitted = limits::limit_recipient(cx, email.as_str()).await;
    let auth = cx.auth();
    let now = now(auth)?;
    let existing = store.find_user_by_email(&email).await?;
    // CRD-1: a deleted account keeps its address until the purge. Each path reads it (QA-7).
    let deleted = store.find_deleted_user_by_email(&email).await?;
    let link_token = new_token(auth)?;
    let binding = new_token(auth)?;
    // QA-7: each path makes a code, also when the message does not show it.
    let code = new_code(auth)?;
    let expires_at = after(now, config.lifetime)?;
    let id = new_id(auth, now, ChallengeId::new)?;
    let tag = mac::tag(auth.keyring(), MacPurpose::Otp, &code_message(id, &code)?)
        .map_err(|_| internal())?;
    let challenge = Challenge {
        id,
        purpose: ChallengePurpose::EmailSignIn,
        user_id: existing.as_ref().map(|user| user.id),
        secret_digest: Some(token::digest(&link_token)),
        attempts: 0,
        max_attempts: MAX_CODE_ATTEMPTS,
        created_at: now,
        expires_at,
        consumed_at: None,
        denied_after_sign_in: None,
    };
    let pending = PendingEmailSignIn {
        email: email.clone(),
        name: input.name,
        persistent: input.remember_me,
        binding_digest: token::digest(&binding),
        // PWL-2: the code is available only when the application relaxes `same_device`.
        code: (!config.same_device).then_some(tag),
    };
    // PWL-3, ARC-13: an unknown address gets a message only when sign-up is possible.
    // QA-7: the server looks for an invitation also for a known address.
    // PWL-1: the search is before the write. If it fails, the earlier link still operates.
    let sign_up = config.allow_sign_up
        && auth
            .sign_up_mode()
            .permits(sign_up_source(cx, &email).await?);
    // PWL-1: the same batch makes the earlier challenge of the address invalid.
    let written = permitted
        && match store.replace_email_sign_in(&challenge, &pending).await {
            Ok(()) => true,
            // A concurrent request for the address wrote first. Its link stays the only
            // valid link, and the reply stays the same.
            Err(StoreError::Constraint) => false,
            Err(error) => return Err(error.into()),
        };
    // CRD-1, PWL-3: the link for the address of a deleted account cannot complete. Thus
    // the server sends no message, and one event tells the application.
    if let Some(user) = deleted.filter(|_| sign_up) {
        let event = Event::new(EventKind::SignUpForDeletedAccount, Outcome::Failure).subject(user);
        record(cx, event).await;
    } else if written && (existing.is_some() || sign_up) {
        let caller = cx.caller();
        let message = OutboundEmail::SignInLink(SignInLink {
            to: email,
            locale: caller.locale.clone(),
            message_id: new_id(auth, now, MessageId::new)?,
            link: format!(
                "{}{}?token={}",
                auth.base_url().as_str(),
                config.sign_in_page,
                link_token.expose_secret()
            ),
            code: if config.same_device {
                String::new()
            } else {
                code
            },
            expires_at,
            request: RequestData {
                client_address: caller.client_address,
                user_agent: caller.user_agent.clone(),
            },
        });
        send_mail(cx, message)?;
    }
    let browser = cx.caller().transport == Transport::Cookie;
    let secret = binding.expose_secret().to_owned();
    let mut reply = Reply::new(RequestEmailSignInOutput {
        status: RequestStatus::Sent,
        challenge_id: id,
        expires_at,
        binding: (!browser).then(|| secret.clone()),
    });
    reply.effects.accepted = true;
    // PWL-2: the cookie binds the link and the code to the browser that asked for them.
    // PWL-1: a request with no written challenge does not change the cookie of the open
    // challenge. A bearer client still gets a binding, thus the body keeps its shape.
    if browser && written {
        reply.effects.client_state.push(ClientState {
            name: CHALLENGE_COOKIE,
            value: Some(secret),
            max_age: config.lifetime,
        });
    }
    Ok(reply)
}

/// The completion of an email sign-in with the link or with the code (PWL-1).
#[derive(Debug)]
pub struct CompleteEmailSignIn;

impl Operation for CompleteEmailSignIn {
    const ID: OperationId = OperationId::new("passwordless.complete_email_sign_in");
    type Input = CompleteEmailSignInInput;
    type Output = SignInOutput;
}

pqauth_core::described! {
    /// The input of the completion: `{token}`, or `{challenge_id, code}` (PWL-1).
    #[derive(Debug, Deserialize)]
    pub struct CompleteEmailSignInInput {
        /// The `pqc_` token of the link.
        #[serde(default)]
        pub token: Option<SecretText>,
        /// The identifier of the challenge, with `code`.
        #[serde(default)]
        pub challenge_id: Option<String>,
        /// The six-digit code of the message, with `challenge_id`.
        #[serde(default)]
        pub code: Option<SecretText>,
    }
}

/// Completes an email sign-in with the link or with the code (PWL-1, PWL-2, PWL-3).
///
/// The link and the code complete the sign-in only in the browser that asked for them.
/// The first correct answer closes the challenge. A wrong code counts one attempt, and
/// the fifth wrong code closes the challenge. A successful answer marks the address as
/// verified. For an unknown address with `allow_sign_up`, it creates the user.
///
/// # Errors
///
/// Returns `invalid_token`, `wrong_browser`, `not_found`, `challenge_consumed`,
/// `challenge_expired`, `invalid_credentials` for a wrong code, `validation_failed`,
/// `rate_limited`, `sign_up_not_permitted`, `already_exists` when a different user took
/// the address after the request, the error of a hook or a gate,
/// or an internal error.
pub async fn complete_email_sign_in(
    cx: &Cx<'_>,
    config: &PasswordlessConfig,
    store: &dyn PasswordlessStore,
    input: CompleteEmailSignInInput,
) -> Result<Reply<SignInOutput>, AuthError> {
    match (input.token, input.challenge_id, input.code) {
        (Some(token), None, None) => complete_with_link(cx, config, store, &token).await,
        (None, Some(id), Some(code)) => complete_with_code(cx, config, store, &id, &code).await,
        _ => Err(AuthError::new(ErrorCode::ValidationFailed)),
    }
}

fn binding_matches(cx: &Cx<'_>, pending: Option<&PendingEmailSignIn>) -> bool {
    let binding = cx.caller().challenge_binding.as_ref();
    digest_matches(
        binding.map(|text| text.expose_secret().as_str()),
        pending.map(|pending| &pending.binding_digest),
    )
}

pub(crate) fn check_open(challenge: &Challenge, now: Timestamp) -> Result<(), AuthError> {
    if challenge.consumed_at.is_some() {
        return Err(AuthError::new(ErrorCode::ChallengeConsumed));
    }
    if challenge.expires_at <= now {
        return Err(AuthError::new(ErrorCode::ChallengeExpired));
    }
    Ok(())
}

async fn complete_with_link(
    cx: &Cx<'_>,
    config: &PasswordlessConfig,
    store: &dyn PasswordlessStore,
    token: &SecretText,
) -> Result<Reply<SignInOutput>, AuthError> {
    let now = now(cx.auth())?;
    let Ok(link_token) = SecretToken::parse(TokenKind::OneTime, token.0.expose_secret()) else {
        return Err(AuthError::new(ErrorCode::InvalidToken));
    };
    let found = store
        .find_email_sign_in_by_token(&token::digest(&link_token))
        .await?;
    let Some((challenge, pending)) = found else {
        return Err(AuthError::new(ErrorCode::InvalidToken));
    };
    // The holder of the token can learn the state of the challenge. Thus a link that a
    // later request made invalid gives `challenge_expired` also in a browser with a new
    // binding.
    check_open(&challenge, now)?;
    // PWL-2: only the browser that asked for the link completes it.
    if !binding_matches(cx, Some(&pending)) {
        // PLT-2: the correct link in the wrong browser is a wrong answer to an open challenge.
        record(cx, failed(&challenge, AuthMethod::EmailLink)).await;
        return Err(AuthError::new(ErrorCode::WrongBrowser));
    }
    let claimed_at = claim(cx, store, &challenge).await?;
    finish(
        cx,
        config,
        store,
        &challenge,
        &pending,
        AuthMethod::EmailLink,
        claimed_at,
    )
    .await
}

async fn complete_with_code(
    cx: &Cx<'_>,
    config: &PasswordlessConfig,
    store: &dyn PasswordlessStore,
    id: &str,
    code: &SecretText,
) -> Result<Reply<SignInOutput>, AuthError> {
    let auth = cx.auth();
    let now = now(auth)?;
    let code = code.0.expose_secret();
    let (Ok(id), true) = (id.parse::<ChallengeId>(), is_code(code)) else {
        return Err(AuthError::new(ErrorCode::ValidationFailed));
    };
    let found = store.find_email_sign_in(id).await?;
    // API-7: a missing or wrong binding gives `not_found`, as for an unknown identifier,
    // and counts no attempt.
    let bound = binding_matches(cx, found.as_ref().map(|(_, pending)| pending));
    let Some((challenge, pending)) = found.filter(|_| bound) else {
        return Err(AuthError::new(ErrorCode::NotFound));
    };
    // PWL-2: without `same_device: false`, the challenge has no code. The configuration at
    // the time of the answer decides, also for a challenge with a code MAC (PWL-1).
    let (false, Some(tag)) = (config.same_device, pending.code) else {
        return Err(AuthError::new(ErrorCode::ValidationFailed));
    };
    check_open(&challenge, now)?;
    // ARC-7: the code counts on the limit of the identifier, as a password does.
    limits::limit_identifier(cx, pending.email.as_str()).await?;
    let message = code_message(challenge.id, code)?;
    if mac::verify(auth.keyring(), MacPurpose::Otp, &message, &tag).is_err() {
        // CRY-7, PWL-1: the fifth wrong code closes the challenge. PLT-2: the server counts
        // the failure first, and records the event also when the count fails.
        let counted = auth.store().count_failure(challenge.id, now).await;
        record(cx, failed(&challenge, AuthMethod::EmailCode)).await;
        counted?;
        return Err(AuthError::new(ErrorCode::InvalidCredentials));
    }
    let claimed_at = claim(cx, store, &challenge).await?;
    finish(
        cx,
        config,
        store,
        &challenge,
        &pending,
        AuthMethod::EmailCode,
        claimed_at,
    )
    .await
}

/// The event of a wrong answer to an open challenge (PLT-2). It has the user of the
/// challenge, or no subject for an address with no account. It has no address, no code and
/// no token.
pub(crate) fn failed(challenge: &Challenge, method: AuthMethod) -> Event {
    let event =
        Event::new(EventKind::ChallengeFailed(challenge.id), Outcome::Failure).method(method);
    match challenge.user_id {
        Some(user) => event.subject(user),
        None => event,
    }
}

/// Claims the challenge with one conditional update (ARC-6), and gives the time of the
/// claim. The link and the code share the challenge, thus the first answer closes it
/// (PWL-1).
///
/// The store reads take time. Thus the claim reads the clock again, and the store
/// examines the expiry with the time of the claim (PWL-1).
async fn claim(
    cx: &Cx<'_>,
    store: &dyn PasswordlessStore,
    challenge: &Challenge,
) -> Result<Timestamp, AuthError> {
    let claimed_at = now(cx.auth())?;
    if cx
        .auth()
        .store()
        .claim_challenge(challenge.id, claimed_at)
        .await?
    {
        return Ok(claimed_at);
    }
    let found = store.find_email_sign_in(challenge.id).await?;
    let expired = found.is_some_and(|(row, _)| row.expires_at <= claimed_at);
    Err(AuthError::new(if expired {
        ErrorCode::ChallengeExpired
    } else {
        ErrorCode::ChallengeConsumed
    }))
}

/// Finds or creates the user of a completed challenge, marks the address as verified,
/// and signs the user in (PWL-3).
async fn finish(
    cx: &Cx<'_>,
    config: &PasswordlessConfig,
    store: &dyn PasswordlessStore,
    challenge: &Challenge,
    pending: &PendingEmailSignIn,
    method: AuthMethod,
    now: Timestamp,
) -> Result<Reply<SignInOutput>, AuthError> {
    let auth = cx.auth();
    let user = if let Some(id) = challenge.user_id {
        let Some(user) = auth.store().find_user(id).await? else {
            return Err(AuthError::new(ErrorCode::InvalidCredentials));
        };
        // PWL-1: the challenge completes only for the address of the challenge. A link for
        // an earlier address is not valid, and it verifies nothing.
        if !store.mark_email_verified(id, &pending.email, now).await? {
            return Err(AuthError::new(ErrorCode::ChallengeExpired));
        }
        if user.email_verified_at.is_none() {
            emit(cx, &KernelEvent::EmailVerified(id)).await;
        }
        user.id
    } else {
        if !config.allow_sign_up {
            return Err(AuthError::new(ErrorCode::SignUpNotPermitted));
        }
        let new = NewUser {
            email: Some(pending.email.clone()),
            email_verified: true,
            name: pending.name.clone(),
        };
        // ARC-13: the invitation can stop between the request and this sign-in.
        let source = sign_up_source(cx, &pending.email).await?;
        let user = create_user(cx, new, source).await?;
        emit(cx, &KernelEvent::EmailVerified(user.id)).await;
        user.id
    };
    let attempt = Authenticated::new(user)
        .method(method, Strength::Symmetric)
        .persistent(pending.persistent);
    let outcome = complete_sign_in(cx, attempt).await?;
    // SES-11: a deny or a password reset can mark the challenge after the claim. The
    // feature reads the mark after the session write, as the kernel does for a pending
    // sign-in. A challenge that the store does not give back has a deleted user (STO-19).
    let found = store.find_email_sign_in(challenge.id).await?;
    if found.is_none_or(|(row, _)| row.denied_after_sign_in.is_some()) {
        undo_sign_in(cx, user, &outcome, now).await?;
    }
    sign_in_reply(cx, outcome)
}
