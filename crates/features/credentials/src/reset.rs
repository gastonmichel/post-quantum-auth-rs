//! The password reset: `POST /v1/password/reset-request`, `POST /v1/password/reset-check`
//! and `POST /v1/password/reset` (CRD-5, SES-6, SES-11).

use std::sync::Arc;

use pqauth_core::challenge::{Challenge, ChallengePurpose};
use pqauth_core::contracts::{KernelEvent, active_key_count, passkey_count};
use pqauth_core::describe::{Describe, Schema};
use pqauth_core::limits;
use pqauth_core::mail::{
    OutboundEmail, PasswordChangeCause, PasswordChanged, PasswordReset, PasswordResetUnavailable,
    RequestData,
};
use pqauth_core::operation::{Operation, OperationId, Reply};
use pqauth_core::sessions::{emit, remember_browser};
use pqauth_core::user::User;
use pqauth_core::users::{keeps_address, parse_email};
use pqauth_core::{Auth, AuthError, Caller, Cx, ErrorCode};
use pqauth_crypto::token::{self, SecretToken, TokenKind};
use pqauth_types::{ChallengeId, MessageId, Timestamp, UserId};
use serde::{Deserialize, Serialize};

use crate::config::CredentialsConfig;
use crate::policy::normalize;
use crate::store::{CredentialStore, StoredPassword};
use crate::support::{SecretText, after, hash_password, new_id, new_token, now, send_mail};
use crate::verify::{check_breach, rejected, violation_code};

/// The reset request operation (CRD-5).
#[derive(Debug)]
pub struct RequestReset;

impl Operation for RequestReset {
    const ID: OperationId = OperationId::new("credentials.request_reset");
    type Input = RequestResetInput;
    type Output = RequestResetOutput;
}

/// The check of a reset token (CRD-5).
#[derive(Debug)]
pub struct CheckReset;

impl Operation for CheckReset {
    const ID: OperationId = OperationId::new("credentials.check_reset");
    type Input = ResetTokenInput;
    type Output = CheckResetOutput;
}

/// The reset operation (CRD-5).
#[derive(Debug)]
pub struct ResetPassword;

impl Operation for ResetPassword {
    const ID: OperationId = OperationId::new("credentials.reset_password");
    type Input = ResetPasswordInput;
    type Output = ();
}

pqauth_core::described! {
    /// The input of the reset request: the address.
    #[derive(Debug, Deserialize)]
    pub struct RequestResetInput {
        /// The email address.
        pub email: String,
    }
}

pqauth_core::described! {
    /// The output of the reset request: an empty object. It is the same for each address.
    #[derive(Debug, Serialize)]
    pub struct RequestResetOutput {}
}

pqauth_core::described! {
    /// The input of the check: the token of the link.
    #[derive(Debug, Deserialize)]
    pub struct ResetTokenInput {
        /// The `pqc_` token of the link.
        pub token: SecretText,
    }
}

pqauth_core::described! {
    /// The output of the check of a valid token.
    #[derive(Debug, Serialize)]
    pub struct CheckResetOutput {
        /// Always `valid`.
        pub status: CheckStatus,
        /// The expiry of the token.
        pub expires_at: Timestamp,
    }
}

/// The status of a valid reset token.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckStatus {
    /// The token is valid.
    Valid,
}

impl Describe for CheckStatus {
    fn describe() -> Schema {
        Schema::String
    }
}

pqauth_core::described! {
    /// The input of the reset: the token of the link and the new password.
    #[derive(Debug, Deserialize)]
    pub struct ResetPasswordInput {
        /// The `pqc_` token of the link.
        pub token: SecretText,
        /// The new password.
        pub password: SecretText,
    }
}

/// Accepts a reset request, and does the work after the response (CRD-5).
///
/// The reply is always the same `202`. After the response, a user with a password gets a
/// `PasswordReset` message, in the limit of the recipient (ARC-7). A user with no password
/// gets a `PasswordResetUnavailable` message in the same limit. An unknown address gets no
/// message.
///
/// # Errors
///
/// Returns `validation_failed` for a text that is not an address.
pub fn request_reset(
    cx: &Cx<'_>,
    config: &CredentialsConfig,
    store: &Arc<dyn CredentialStore>,
    input: &RequestResetInput,
) -> Result<Reply<RequestResetOutput>, AuthError> {
    let email = parse_email(&input.email)?;
    let auth = cx.auth().clone();
    let caller = Caller {
        client_address: cx.caller().client_address,
        user_agent: cx.caller().user_agent.clone(),
        locale: cx.caller().locale.clone(),
        ..Caller::default()
    };
    let store = Arc::clone(store);
    let page = auth.session_config().password_reset_page.clone();
    let sign_in_page = config.sign_in_page.clone();
    cx.auth().spawner().spawn(Box::pin(async move {
        let cx = Cx::new(&auth, caller);
        // ARC-11: the work after the response has no caller that can get an error.
        let _ = send_reset(&cx, store.as_ref(), &email, &page, &sign_in_page).await;
    }));
    let mut reply = Reply::new(RequestResetOutput {});
    reply.effects.accepted = true;
    Ok(reply)
}

/// Writes a `password_reset` challenge and sends its link to the user of `email` (CRD-5).
///
/// A user with no password gets the link to the sign-in page in place of a reset link.
async fn send_reset(
    cx: &Cx<'_>,
    store: &dyn CredentialStore,
    email: &pqauth_types::Email,
    page: &str,
    sign_in_page: &str,
) -> Result<(), AuthError> {
    let Some(user) = store.find_user_by_email(email).await? else {
        return Ok(());
    };
    let has_password = store.find_password(user.id).await?.is_some();
    let Some(to) = user.email.clone() else {
        return Ok(());
    };
    if !limits::limit_recipient(cx, to.as_str()).await {
        return Ok(());
    }
    // CRD-5: an account with no password gets no reset link and no challenge.
    if !has_password {
        return send_unavailable(cx, user, to, sign_in_page).await;
    }
    let auth = cx.auth();
    let now = now(auth)?;
    let reset = new_token(auth)?;
    let expires_at = after(now, auth.session_config().password_reset_lifetime)?;
    let challenge = Challenge {
        id: new_id(auth, now, ChallengeId::new)?,
        purpose: ChallengePurpose::PasswordReset,
        user_id: Some(user.id),
        secret_digest: Some(token::digest(&reset)),
        attempts: 0,
        max_attempts: auth.session_config().max_attempts,
        created_at: now,
        expires_at,
        consumed_at: None,
        denied_after_sign_in: None,
    };
    // CRD-5: the new link ends the earlier reset links of the user.
    store.replace_user_challenge(&challenge).await?;
    // ADM-4: the link must go to the address that the user has now.
    if !keeps_address(cx, &user, &[challenge.id], now).await? {
        return Ok(());
    }
    let message = PasswordReset {
        to,
        locale: cx.caller().locale.clone(),
        message_id: new_id(auth, now, MessageId::new)?,
        display_name: user.name,
        link: format!(
            "{}{page}?token={}",
            auth.base_url().as_str(),
            reset.expose_secret()
        ),
        expires_at,
        request: request_data(cx),
    };
    send_mail(cx, OutboundEmail::PasswordReset(message))
}

/// Sends the `PasswordResetUnavailable` message with the link to the sign-in page (CRD-5).
///
/// A user who has a different address now, or who is deleted, gets no message (ADM-4).
async fn send_unavailable(
    cx: &Cx<'_>,
    user: User,
    to: pqauth_types::Email,
    sign_in_page: &str,
) -> Result<(), AuthError> {
    let auth = cx.auth();
    let now = now(auth)?;
    // ADM-4: the message must go to the address that the user has now.
    if !keeps_address(cx, &user, &[], now).await? {
        return Ok(());
    }
    let message = PasswordResetUnavailable {
        to,
        locale: cx.caller().locale.clone(),
        message_id: new_id(auth, now, MessageId::new)?,
        display_name: user.name,
        link: format!("{}{sign_in_page}", auth.base_url().as_str()),
        request: request_data(cx),
    };
    send_mail(cx, OutboundEmail::PasswordResetUnavailable(message))
}

/// Checks a reset token and does not close it (CRD-5).
///
/// # Errors
///
/// Returns `invalid_token`, `challenge_consumed`, `challenge_expired`, or an internal error.
pub async fn check_reset(
    cx: &Cx<'_>,
    store: &dyn CredentialStore,
    input: &ResetTokenInput,
) -> Result<Reply<CheckResetOutput>, AuthError> {
    let (challenge, _) = open_reset(cx.auth(), store, &input.token).await?;
    Ok(Reply::new(CheckResetOutput {
        status: CheckStatus::Valid,
        expires_at: challenge.expires_at,
    }))
}

/// Sets a new password with a reset token (CRD-5, SES-6, SES-11).
///
/// A password that the policy rejects keeps the token valid. The reset revokes each
/// session and removes each known device of the user. Then the browser of the request
/// becomes the only known device. The reset signs no browser in.
///
/// # Errors
///
/// Returns `invalid_token`, `challenge_consumed`, `challenge_expired`,
/// `validation_failed`, `unavailable`, or an internal error.
pub async fn reset_password(
    cx: &Cx<'_>,
    config: &CredentialsConfig,
    store: &dyn CredentialStore,
    input: ResetPasswordInput,
) -> Result<Reply<()>, AuthError> {
    let auth = cx.auth();
    let (challenge, user) = open_reset(auth, store, &input.token).await?;
    let Some(user) = auth.store().find_user(user).await? else {
        return Err(AuthError::new(ErrorCode::InvalidToken));
    };
    let password = normalize(&input.password.0);
    let policy = match &user.email {
        Some(email) => config.policy.check_for(&password, email),
        None => config.policy.check(&password),
    };
    if let Err(violation) = policy {
        return Err(rejected(violation_code(violation)));
    }
    check_breach(cx, config, &password).await?;
    let hash = hash_password(auth, config.argon2, &password).await?;
    // The breach check and the hash take time. Thus the claim reads the clock again.
    let now = now(auth)?;
    let row = StoredPassword {
        hash,
        pepper_version: None,
        reset_required_at: None,
        updated_at: now,
    };
    // CRD-5, SES-6, SES-11, STO-3: one batch claims the link, writes the password, ends
    // each pending sign-in, and deletes each session and each known device. If a step
    // fails, no row changes and the link stays valid.
    let completed = store
        .complete_password_reset_committed(challenge.id, user.id, &row, now)
        .await?;
    let (Some(completed), rows) = completed.into_parts() else {
        let expired = challenge.expires_at <= now;
        return Err(AuthError::new(if expired {
            ErrorCode::ChallengeExpired
        } else {
            ErrorCode::ChallengeConsumed
        }));
    };
    let mut events: Vec<KernelEvent> = completed
        .revoked
        .into_iter()
        .map(KernelEvent::SessionRevoked)
        .collect();
    events.push(KernelEvent::PasswordChanged(user.id));
    if completed.email_verified {
        // ADM-4: the batch verified the address, because the link went to it. If a different
        // request verified it first, that request emits the event.
        events.push(KernelEvent::EmailVerified(user.id));
    }
    // ARC-8: a listener runs after the write, and its failure does not fail the request.
    for event in &events {
        emit(cx, event).await;
    }
    // STO-3: the reset is committed. Thus a step that fails does not stop the other steps, and
    // the first error comes after them. The error of a corrupt row is the first one.
    // CRD-5: the browser of the reset becomes the only known device.
    let remembered = remember_browser(cx, user.id).await;
    let notified = notify_change(cx, &user, PasswordChangeCause::Reset, now).await;
    rows?;
    let mut reply = Reply::new(());
    reply.effects.client_state.extend(remembered?);
    notified?;
    Ok(reply)
}

/// Finds the open reset challenge of `text`, and gives it with its user.
async fn open_reset(
    auth: &Auth,
    store: &dyn CredentialStore,
    text: &SecretText,
) -> Result<(Challenge, UserId), AuthError> {
    let Ok(token) = SecretToken::parse(TokenKind::OneTime, text.0.expose_secret()) else {
        return Err(AuthError::new(ErrorCode::InvalidToken));
    };
    let found = store
        .find_user_challenge(&token::digest(&token), ChallengePurpose::PasswordReset)
        .await?;
    let Some((challenge, user)) = found.and_then(|c| c.user_id.map(|user| (c, user))) else {
        return Err(AuthError::new(ErrorCode::InvalidToken));
    };
    if challenge.consumed_at.is_some() {
        return Err(AuthError::new(ErrorCode::ChallengeConsumed));
    }
    if challenge.expires_at <= now(auth)? {
        return Err(AuthError::new(ErrorCode::ChallengeExpired));
    }
    Ok((challenge, user))
}

/// Sends the `PasswordChanged` notice to the address of `user` (CRD-5, CRD-6, ADP-20).
///
/// The notice has the count of the active API keys of the user, if the server has API keys
/// and the count does not fail (AKY-1).
pub(crate) async fn notify_change(
    cx: &Cx<'_>,
    user: &User,
    cause: PasswordChangeCause,
    at: Timestamp,
) -> Result<(), AuthError> {
    let Some(to) = user.email.clone() else {
        return Ok(());
    };
    let message = PasswordChanged {
        to,
        locale: cx.caller().locale.clone(),
        message_id: new_id(cx.auth(), at, MessageId::new)?,
        display_name: user.name.clone(),
        cause,
        // AKY-1: the new password keeps the API keys.
        active_api_keys: active_key_count(cx, user.id).await,
        // PKY-11: the new password keeps the passkeys. A failure gives no count.
        passkeys: passkey_count(cx, user.id).await.ok().flatten(),
        occurred_at: at,
        request: request_data(cx),
    };
    send_mail(cx, OutboundEmail::PasswordChanged(message))
}

/// Gives the request data of a message (ADP-20).
pub(crate) fn request_data(cx: &Cx<'_>) -> RequestData {
    RequestData {
        client_address: cx.caller().client_address,
        user_agent: cx.caller().user_agent.clone(),
    }
}
