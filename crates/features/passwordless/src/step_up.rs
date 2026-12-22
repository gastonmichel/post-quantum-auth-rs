//! `POST /v1/reauthenticate/email` and `POST /v1/reauthenticate/email/complete`: the step-up
//! with an email link (SES-5).
//!
//! The link is only for an account with no password and no second factor. The kernel examines
//! the account at the start and at the end. The link belongs to the session that asked for
//! it, and only a request with that session can complete it.

use pqauth_core::challenge::{Challenge, ChallengePurpose};
use pqauth_core::events::{Event, EventKind, Outcome, record};
use pqauth_core::limits;
use pqauth_core::mail::{OutboundEmail, ReauthenticationLink, RequestData};
use pqauth_core::operation::{Operation, OperationId, Reply};
use pqauth_core::session::{AuthMethod, ResolvedSession, Strength};
use pqauth_core::sessions::{CurrentSession, find_session, prepare_step_up, step_up_reply};
use pqauth_core::step_up::check_weak_step_up;
use pqauth_core::{AuthError, Cx, ErrorCode};
use pqauth_crypto::token::{self, SecretToken, TokenKind};
use pqauth_types::{ChallengeId, MessageId, Timestamp};
use serde::{Deserialize, Serialize};

use crate::config::PasswordlessConfig;
use crate::email::{RequestStatus, check_open, failed};
use crate::store::PasswordlessStore;
use crate::support::{SecretText, after, new_id, new_token, now, send_mail};

/// The request of a step-up link (SES-5).
#[derive(Debug)]
pub struct RequestEmailStepUp;

impl Operation for RequestEmailStepUp {
    const ID: OperationId = OperationId::new("passwordless.request_email_step_up");
    type Input = ();
    type Output = RequestEmailStepUpOutput;
}

pqauth_core::described! {
    /// The output of the request.
    #[derive(Debug, Serialize)]
    pub struct RequestEmailStepUpOutput {
        /// Always `sent`.
        pub status: RequestStatus,
        /// The expiry of the link.
        pub expires_at: Timestamp,
    }
}

fn session<'c>(cx: &'c Cx<'_>) -> Result<&'c ResolvedSession, AuthError> {
    cx.session()
        .ok_or_else(|| AuthError::new(ErrorCode::Unauthenticated))
}

/// Sends a step-up link to the verified address of the user of the session (SES-5).
///
/// A new request ends the earlier link of the session. Over the limit of the recipient, the
/// server writes no challenge and sends no message, and the reply stays the same (ARC-7).
///
/// # Errors
///
/// Returns `unauthenticated` without a valid session, `reauthentication_required` for an
/// account with a password or a second factor, `email_not_verified` without a verified
/// address, `rate_limited` over the limit of the identifier, `unavailable` without a mailer,
/// and an internal error if a port fails.
pub async fn request_email_step_up(
    cx: &Cx<'_>,
    config: &PasswordlessConfig,
    store: &dyn PasswordlessStore,
) -> Result<Reply<RequestEmailStepUpOutput>, AuthError> {
    let resolved = session(cx)?;
    let user = &resolved.user;
    check_weak_step_up(cx, user.id).await?;
    let not_verified = || AuthError::new(ErrorCode::EmailNotVerified);
    let verified = user
        .email
        .as_ref()
        .filter(|_| user.email_verified_at.is_some());
    let email = verified.ok_or_else(not_verified)?;
    // ARC-7: the route has the class `send`, and it counts each request on its identifier.
    limits::limit_identifier(cx, email.as_str()).await?;
    let permitted = limits::limit_recipient(cx, email.as_str()).await;
    let auth = cx.auth();
    let now = now(auth)?;
    let expires_at = after(now, config.lifetime)?;
    if permitted {
        let link_token = new_token(auth)?;
        let challenge = Challenge {
            id: new_id(auth, now, ChallengeId::new)?,
            purpose: ChallengePurpose::StepUp,
            user_id: Some(user.id),
            secret_digest: Some(token::digest(&link_token)),
            attempts: 0,
            max_attempts: 1,
            created_at: now,
            expires_at,
            consumed_at: None,
            denied_after_sign_in: None,
        };
        let id = resolved.session.id;
        if !store.replace_step_up(&challenge, id, email).await? {
            // A revocation or a change of the address came after the binding read the session.
            return Err(match find_session(cx, id).await? {
                Some(_) => not_verified(),
                None => AuthError::new(ErrorCode::Unauthenticated),
            });
        }
        let issued = Event::new(EventKind::ChallengeIssued(challenge.id), Outcome::Success)
            .subject(user.id)
            .method(AuthMethod::EmailLink);
        record(cx, issued).await;
        let caller = cx.caller();
        let message = OutboundEmail::ReauthenticationLink(ReauthenticationLink {
            to: email.clone(),
            locale: caller.locale.clone(),
            message_id: new_id(auth, now, MessageId::new)?,
            display_name: user.name.clone(),
            link: format!(
                "{}{}?token={}",
                auth.base_url().as_str(),
                config.reauthentication_page,
                link_token.expose_secret()
            ),
            expires_at,
            request: RequestData {
                client_address: caller.client_address,
                user_agent: caller.user_agent.clone(),
            },
        });
        send_mail(cx, message)?;
    }
    let mut reply = Reply::new(RequestEmailStepUpOutput {
        status: RequestStatus::Sent,
        expires_at,
    });
    reply.effects.accepted = true;
    Ok(reply)
}

/// The completion of a step-up with the link (SES-5).
#[derive(Debug)]
pub struct CompleteEmailStepUp;

impl Operation for CompleteEmailStepUp {
    const ID: OperationId = OperationId::new("passwordless.complete_email_step_up");
    type Input = CompleteEmailStepUpInput;
    type Output = CurrentSession;
}

pqauth_core::described! {
    /// The input of the completion: the token of the link.
    #[derive(Debug, Deserialize)]
    pub struct CompleteEmailStepUpInput {
        /// The `pqc_` token of the link.
        pub token: SecretText,
    }
}

/// Completes a step-up with the link (SES-3, SES-5).
///
/// The store claims the link and rotates the token of the session in one batch. The step-up
/// has assurance 1, and the browser does not become a known device.
///
/// # Errors
///
/// Returns `unauthenticated` without a valid session and when the token of the session
/// changed during the request, `invalid_token` for an unknown link, `wrong_browser` for the
/// link of a different session, `reauthentication_required` for an account that got a
/// password or a second factor, `challenge_consumed`, `challenge_expired`, and an internal
/// error if a port fails.
pub async fn complete_email_step_up(
    cx: &Cx<'_>,
    store: &dyn PasswordlessStore,
    input: CompleteEmailStepUpInput,
) -> Result<Reply<CurrentSession>, AuthError> {
    let resolved = session(cx)?;
    let invalid = || AuthError::new(ErrorCode::InvalidToken);
    let link_token = SecretToken::parse(TokenKind::OneTime, input.token.0.expose_secret())
        .map_err(|_| invalid())?;
    let digest = token::digest(&link_token);
    let (challenge, asked) = store.find_step_up(&digest).await?.ok_or_else(invalid)?;
    if asked != resolved.session.id {
        // PLT-2: the correct link of an open challenge in a different session is a wrong answer.
        // An error of the clock records no event and does not change the reply.
        if now(cx.auth()).is_ok_and(|at| check_open(&challenge, at).is_ok()) {
            record(cx, failed(&challenge, AuthMethod::EmailLink)).await;
        }
        return Err(AuthError::new(ErrorCode::WrongBrowser));
    }
    // A new password also ends the link. Thus the account check comes before the state of the
    // link, and the user gets the list of the correct methods.
    check_weak_step_up(cx, resolved.user.id).await?;
    let at = now(cx.auth())?;
    check_open(&challenge, at)?;
    let link = (AuthMethod::EmailLink, Strength::Symmetric);
    let step_up = prepare_step_up(cx, resolved, link.0, link.1, at).await?;
    let (old, rotation) = (&step_up.old, &step_up.rotation);
    let completed = store.complete_step_up(challenge.id, &resolved.session, old, rotation, at);
    if !completed.await? {
        // A different request came first. Read the link again to give the correct error.
        let (challenge, _) = store.find_step_up(&digest).await?.ok_or_else(invalid)?;
        check_open(&challenge, at)?;
        // The link is open. Thus the session ended, or its token changed (SES-3).
        return Err(AuthError::new(ErrorCode::Unauthenticated));
    }
    Ok(step_up_reply(step_up.issued()))
}
