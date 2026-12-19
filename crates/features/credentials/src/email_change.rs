//! The email change: `POST /v1/email/change`, `DELETE /v1/email/change` and
//! `POST /v1/email/change/confirm` (CRD-6, API-6, SES-6).

use core::time::Duration;

use pqauth_core::challenge::{Challenge, ChallengePurpose};
use pqauth_core::contracts::KernelEvent;
use pqauth_core::describe::{Describe, Schema};
use pqauth_core::events::{Actor, Event, EventKind, Outcome, record};
use pqauth_core::limits;
use pqauth_core::mail::{
    EmailChangeApprove, EmailChangeCause, EmailChangeVerify, EmailChanged, OutboundEmail,
};
use pqauth_core::operation::{Operation, OperationId, Reply};
use pqauth_core::sessions::emit;
use pqauth_core::store::StoreError;
use pqauth_core::user::User;
use pqauth_core::users::{keeps_address, parse_email};
use pqauth_core::{AuthError, Cx, ErrorCode, FieldError};
use pqauth_crypto::token::{self, SecretToken, TokenKind};
use pqauth_types::{ChallengeId, Email, MessageId, Timestamp, UserId};
use serde::{Deserialize, Serialize};

use crate::config::CredentialsConfig;
use crate::reset::request_data;
use crate::store::{CredentialStore, EmailChangeStep, PendingEmailChange};
use crate::support::{SecretText, after, new_id, new_token, now, send_mail};

/// The lifetime of a pending email change: one hour (CRD-6, decided on 2026-12-09).
pub const EMAIL_CHANGE_LIFETIME: Duration = Duration::from_hours(1);

/// The request of an email change (CRD-6).
#[derive(Debug)]
pub struct RequestEmailChange;

impl Operation for RequestEmailChange {
    const ID: OperationId = OperationId::new("credentials.request_email_change");
    type Input = RequestEmailChangeInput;
    type Output = RequestEmailChangeOutput;
}

/// The answer to a link of an email change (CRD-6).
#[derive(Debug)]
pub struct ConfirmEmailChange;

impl Operation for ConfirmEmailChange {
    const ID: OperationId = OperationId::new("credentials.confirm_email_change");
    type Input = ConfirmEmailChangeInput;
    type Output = ConfirmEmailChangeOutput;
}

/// The cancel of a pending email change (CRD-6).
#[derive(Debug)]
pub struct CancelEmailChange;

impl Operation for CancelEmailChange {
    const ID: OperationId = OperationId::new("credentials.cancel_email_change");
    type Input = ();
    type Output = ();
}

pqauth_core::described! {
    /// The input of the request: the new address.
    #[derive(Debug, Deserialize)]
    pub struct RequestEmailChangeInput {
        /// The new email address.
        pub email: String,
    }
}

pqauth_core::described! {
    /// The output of the request: an empty object. It is the same if the new address
    /// belongs to a different account or not.
    #[derive(Debug, Serialize)]
    pub struct RequestEmailChangeOutput {}
}

pqauth_core::described! {
    /// The input of the answer: the token of the link.
    #[derive(Debug, Deserialize)]
    pub struct ConfirmEmailChangeInput {
        /// The `pqc_` token of the link.
        pub token: SecretText,
    }
}

pqauth_core::described! {
    /// The output of the answer.
    #[derive(Debug, Serialize)]
    pub struct ConfirmEmailChangeOutput {
        /// `pending` while the other link waits, `changed` when the change applied.
        pub status: EmailChangeStatus,
    }
}

/// The status of an email change after an answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EmailChangeStatus {
    /// The other link waits for its answer. The old address stays in effect.
    Pending,
    /// The address changed.
    Changed,
}

impl Describe for EmailChangeStatus {
    fn describe() -> Schema {
        Schema::String
    }
}

/// Starts an email change for the user of the session (CRD-6).
///
/// The new address gets an `EmailChangeVerify` link. A verified old address gets an
/// `EmailChangeApprove` link. A new request ends the earlier links. The reply is the same
/// `202` if the new address belongs to a different account or not. Over the limit of the
/// recipient (ARC-7), the request writes no row and sends no message, but it gives the same
/// reply.
///
/// # Errors
///
/// Returns `unauthenticated` with no session, `validation_failed` for a text that is not
/// an address or for the current address, `unavailable` with no mailer, or an internal
/// error.
pub async fn request_email_change(
    cx: &Cx<'_>,
    config: &CredentialsConfig,
    store: &dyn CredentialStore,
    input: &RequestEmailChangeInput,
) -> Result<Reply<RequestEmailChangeOutput>, AuthError> {
    let Some(resolved) = cx.session() else {
        return Err(AuthError::new(ErrorCode::Unauthenticated));
    };
    let user = resolved.user.clone();
    let session = resolved.session.id;
    let email = parse_email(&input.email)?;
    if user
        .email
        .as_ref()
        .is_some_and(|old| old.as_str().to_lowercase() == email.as_str().to_lowercase())
    {
        return Err(AuthError::new(ErrorCode::ValidationFailed)
            .with_field(FieldError::new("email", "unchanged")));
    }
    let mut reply = Reply::new(RequestEmailChangeOutput {});
    reply.effects.accepted = true;
    // ARC-7: the caller gives the address of the message.
    if !limits::limit_recipient(cx, email.as_str()).await {
        return Ok(reply);
    }
    let auth = cx.auth();
    let now = now(auth)?;
    let expires_at = after(now, EMAIL_CHANGE_LIFETIME)?;
    let verify_token = new_token(auth)?;
    let verify = link_challenge(
        cx,
        &user,
        ChallengePurpose::EmailChangeVerify,
        &verify_token,
    )?;
    // CRD-6: an approval from an address that was never verified proves nothing.
    let old = user
        .email
        .clone()
        .filter(|_| user.email_verified_at.is_some());
    let approve = match &old {
        Some(_) => {
            let approve_token = new_token(auth)?;
            let challenge = link_challenge(
                cx,
                &user,
                ChallengePurpose::EmailChangeApprove,
                &approve_token,
            )?;
            Some((challenge, approve_token))
        }
        None => None,
    };
    let pending = PendingEmailChange {
        user_id: user.id,
        email: email.clone(),
        verify: verify.id,
        approve: approve.as_ref().map(|(challenge, _)| challenge.id),
        session: Some(session),
    };
    store
        .create_email_change(&pending, &verify, approve.as_ref().map(|(c, _)| c))
        .await?;
    // ADM-4: the approval must come from the address that the user has now.
    let links: Vec<ChallengeId> = [Some(pending.verify), pending.approve]
        .into_iter()
        .flatten()
        .collect();
    if !keeps_address(cx, &user, &links, now).await? {
        return Ok(reply);
    }
    let link = |token: &SecretToken| {
        format!(
            "{}{}?token={}",
            auth.base_url().as_str(),
            config.email_change_page,
            token.expose_secret()
        )
    };
    let message = EmailChangeVerify {
        to: email.clone(),
        locale: cx.caller().locale.clone(),
        message_id: new_id(auth, now, MessageId::new)?,
        display_name: user.name.clone(),
        link: link(&verify_token),
        expires_at,
    };
    send_mail(cx, OutboundEmail::EmailChangeVerify(message))?;
    if let (Some(to), Some((_, approve_token))) = (old, approve) {
        let message = EmailChangeApprove {
            to,
            locale: cx.caller().locale.clone(),
            message_id: new_id(auth, now, MessageId::new)?,
            display_name: user.name.clone(),
            link: link(&approve_token),
            expires_at,
            new_address: email,
            request: request_data(cx),
        };
        send_mail(cx, OutboundEmail::EmailChangeApprove(message))?;
    }
    Ok(reply)
}

/// Cancels the pending email change of the user of the session (CRD-6).
///
/// The two links of the change then give `invalid_token`. With no pending change, the reply is
/// the same.
///
/// # Errors
///
/// Returns `unauthenticated` with no session, or an internal error.
pub async fn cancel_email_change(
    cx: &Cx<'_>,
    store: &dyn CredentialStore,
) -> Result<Reply<()>, AuthError> {
    let Some(resolved) = cx.session() else {
        return Err(AuthError::new(ErrorCode::Unauthenticated));
    };
    let now = now(cx.auth())?;
    store.cancel_email_change(resolved.user.id, now).await?;
    Ok(Reply::new(()))
}

/// Makes a challenge of `user` with the purpose `purpose` for the link token `token`.
fn link_challenge(
    cx: &Cx<'_>,
    user: &User,
    purpose: ChallengePurpose,
    token: &SecretToken,
) -> Result<Challenge, AuthError> {
    let auth = cx.auth();
    let now = now(auth)?;
    Ok(Challenge {
        id: new_id(auth, now, ChallengeId::new)?,
        purpose,
        user_id: Some(user.id),
        secret_digest: Some(token::digest(token)),
        attempts: 0,
        max_attempts: auth.session_config().max_attempts,
        created_at: now,
        expires_at: after(now, EMAIL_CHANGE_LIFETIME)?,
        consumed_at: None,
        denied_after_sign_in: None,
    })
}

/// Answers one link of an email change, from any browser (CRD-6, API-6).
///
/// The change applies when both links got an answer, or when the change has only the link
/// to the new address. Then the server revokes the other sessions and sends an
/// `EmailChanged` notice to the two addresses.
///
/// # Errors
///
/// Returns `invalid_token` for an unknown token or a link that a new request ended,
/// `challenge_consumed`, `challenge_expired`, `already_exists` when a different account
/// has the new address, `unavailable` with no mailer, or an internal error.
pub async fn confirm_email_change(
    cx: &Cx<'_>,
    store: &dyn CredentialStore,
    input: &ConfirmEmailChangeInput,
) -> Result<Reply<ConfirmEmailChangeOutput>, AuthError> {
    let auth = cx.auth();
    let Ok(link) = SecretToken::parse(TokenKind::OneTime, input.token.0.expose_secret()) else {
        return Err(AuthError::new(ErrorCode::InvalidToken));
    };
    let Some((challenge, pending)) = store.find_email_change(&token::digest(&link)).await? else {
        return Err(AuthError::new(ErrorCode::InvalidToken));
    };
    let now = now(auth)?;
    if challenge.consumed_at.is_some() {
        return Err(AuthError::new(ErrorCode::ChallengeConsumed));
    }
    if challenge.expires_at <= now {
        return Err(AuthError::new(ErrorCode::ChallengeExpired));
    }
    let (step, rows) = match store
        .answer_email_change_committed(pending.user_id, challenge.id, now)
        .await
    {
        Ok(step) => step.into_parts(),
        // CRD-6: a different account has the new address. The link stays open.
        Err(StoreError::Constraint) => return Err(AuthError::new(ErrorCode::AlreadyExists)),
        Err(error) => return Err(error.into()),
    };
    let mut notified = Ok(());
    let status = match step {
        EmailChangeStep::Waiting => EmailChangeStatus::Pending,
        EmailChangeStep::Applied { old, new, revoked } => {
            // ARC-8: a listener runs after the write, and its failure does not fail the request.
            for session in revoked {
                emit(cx, &KernelEvent::SessionRevoked(session)).await;
            }
            let event = Event::new(EventKind::EmailChanged, Outcome::Success)
                .actor(Actor::User(pending.user_id))
                .subject(pending.user_id);
            record(cx, event).await;
            // OAP-12: the audit event is above. This event is for the listeners.
            emit(cx, &KernelEvent::EmailChanged(pending.user_id)).await;
            let cause = EmailChangeCause::User;
            notified = notify_email_changed(cx, pending.user_id, old, new, cause, now).await;
            EmailChangeStatus::Changed
        }
        EmailChangeStep::Replaced => return Err(AuthError::new(ErrorCode::InvalidToken)),
        EmailChangeStep::NotClaimed => {
            let expired = challenge.expires_at <= now;
            return Err(AuthError::new(if expired {
                ErrorCode::ChallengeExpired
            } else {
                ErrorCode::ChallengeConsumed
            }));
        }
    };
    // STO-3: the error of a corrupt row is the first error. It comes after the steps.
    rows?;
    notified?;
    Ok(Reply::new(ConfirmEmailChangeOutput { status }))
}

/// Sends the `EmailChanged` notice to the old address and to the new address (CRD-6,
/// ADP-20). A user with no old address gets the notice only at the new address.
///
/// The change is committed. Thus an error does not stop the notices that follow it, and the
/// function gives the first error (STO-3). If the name is not readable, the notices have no name.
async fn notify_email_changed(
    cx: &Cx<'_>,
    user: UserId,
    old: Option<Email>,
    new: Email,
    cause: EmailChangeCause,
    at: Timestamp,
) -> Result<(), AuthError> {
    let auth = cx.auth();
    let found = auth.store().find_user(user).await;
    let (found, mut result) = match found {
        Ok(found) => (found, Ok(())),
        Err(error) => (None, Err(error.into())),
    };
    let display_name = found.and_then(|user| user.name);
    let recipients = old.clone().into_iter().chain([new.clone()]);
    for to in recipients {
        let sent = new_id(auth, at, MessageId::new).and_then(|message_id| {
            let message = EmailChanged {
                to,
                locale: cx.caller().locale.clone(),
                message_id,
                display_name: display_name.clone(),
                old_address: old.clone().unwrap_or_else(|| new.clone()),
                new_address: new.clone(),
                cause,
                occurred_at: at,
            };
            send_mail(cx, OutboundEmail::EmailChanged(message))
        });
        result = result.and(sent);
    }
    result
}
