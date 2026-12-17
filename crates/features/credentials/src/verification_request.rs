//! `POST /v1/email/verification-request`: a new verification link for an address that waits
//! (CRD-4, CRD-1, ARC-7).

use std::sync::Arc;

use pqauth_core::challenge::{Challenge, ChallengePurpose};
use pqauth_core::contracts::check_account;
use pqauth_core::limits;
use pqauth_core::mail::{OutboundEmail, VerifyEmail};
use pqauth_core::operation::{Operation, OperationId, Reply};
use pqauth_core::users::parse_email;
use pqauth_core::{AuthError, Caller, Cx};
use pqauth_crypto::token;
use pqauth_types::{ChallengeId, Email, MessageId};
use serde::{Deserialize, Serialize};

use crate::config::CredentialsConfig;
use crate::sign_in::send_verification_link;
use crate::sign_up::VERIFICATION_LIFETIME;
use crate::store::CredentialStore;
use crate::support::{after, new_id, new_token, now, send_mail};
use crate::verify::examine_invitation;

/// The request of a new verification link (CRD-4).
#[derive(Debug)]
pub struct RequestVerification;

impl Operation for RequestVerification {
    const ID: OperationId = OperationId::new("credentials.request_verification");
    type Input = RequestVerificationInput;
    type Output = RequestVerificationOutput;
}

pqauth_core::described! {
    /// The input of the request: the address.
    #[derive(Debug, Deserialize)]
    pub struct RequestVerificationInput {
        /// The email address.
        pub email: String,
    }
}

pqauth_core::described! {
    /// The output of the request: an empty object. It is the same for each address (CRD-1).
    #[derive(Debug, Serialize)]
    pub struct RequestVerificationOutput {}
}

/// Asks for a new verification link (CRD-4).
///
/// The reply is the same `202` for each address. The server looks for the address in a task, and
/// the reply does not wait for that task. Thus the reply time does not show if the address waits
/// (QA-7). Two addresses get a message: the address of a sign-up that waits, and the address of a
/// user that is not verified. The new link ends the earlier link. If the sign-up or the address
/// changes after the read, the store writes nothing and the server sends nothing.
///
/// # Errors
///
/// Returns `validation_failed` for a text that is not an address.
pub fn request_verification(
    cx: &Cx<'_>,
    config: &CredentialsConfig,
    store: &Arc<dyn CredentialStore>,
    input: &RequestVerificationInput,
) -> Result<Reply<RequestVerificationOutput>, AuthError> {
    let email = parse_email(&input.email)?;
    let auth = cx.auth().clone();
    let caller = Caller {
        client_address: cx.caller().client_address,
        user_agent: cx.caller().user_agent.clone(),
        locale: cx.caller().locale.clone(),
        ..Caller::default()
    };
    let store = Arc::clone(store);
    let config = config.clone();
    cx.auth().spawner().spawn(Box::pin(async move {
        let cx = Cx::new(&auth, caller);
        // ARC-11: the work after the response has no caller that can get an error.
        let _ = send_again(&cx, &config, store.as_ref(), &email).await;
    }));
    let mut reply = Reply::new(RequestVerificationOutput {});
    reply.effects.accepted = true;
    Ok(reply)
}

/// Sends a new link if `email` waits for its verification (CRD-4).
async fn send_again(
    cx: &Cx<'_>,
    config: &CredentialsConfig,
    store: &dyn CredentialStore,
    email: &Email,
) -> Result<(), AuthError> {
    if let Some(user) = store.find_user_by_email(email).await? {
        let Some(to) = user
            .email
            .clone()
            .filter(|_| user.email_verified_at.is_none())
        else {
            return Ok(());
        };
        // ADM-2: a disabled account gets no link.
        check_account(cx, user.id).await?;
        if !limits::limit_recipient(cx, to.as_str()).await {
            return Ok(());
        }
        return send_verification_link(cx, config, store, &user, to).await;
    }
    // CRD-1: a deleted account keeps its address until the purge.
    if store.find_deleted_user_by_email(email).await?.is_some() {
        return Ok(());
    }
    let Some((earlier, pending)) = store.find_newest_pending_sign_up(email).await? else {
        return Ok(());
    };
    if earlier.consumed_at.is_some() {
        return Ok(());
    }
    // ARC-13, ORG-3: the mode or the invitation can change after the sign-up.
    examine_invitation(cx, &pending).await?;
    let to = pending.email.clone();
    if !limits::limit_recipient(cx, to.as_str()).await {
        return Ok(());
    }
    let auth = cx.auth();
    let now = now(auth)?;
    let link_token = new_token(auth)?;
    let expires_at = after(now, VERIFICATION_LIFETIME)?;
    let challenge = Challenge {
        id: new_id(auth, now, ChallengeId::new)?,
        purpose: ChallengePurpose::EmailVerification,
        user_id: None,
        secret_digest: Some(token::digest(&link_token)),
        attempts: 0,
        max_attempts: auth.session_config().max_attempts,
        created_at: now,
        expires_at,
        consumed_at: None,
        denied_after_sign_in: None,
    };
    // CRD-4: the new row keeps the name, the invitation and the browser of the sign-up. A
    // different person can send this request, and that person must not change them.
    let renewed = store.renew_pending_sign_up(earlier.id, &challenge, &pending);
    if !renewed.await? {
        // After the read, a new sign-up replaced this one, or the address got an account.
        return Ok(());
    }
    let message = VerifyEmail {
        to,
        locale: cx.caller().locale.clone(),
        message_id: new_id(auth, now, MessageId::new)?,
        link: format!(
            "{}{}?token={}",
            auth.base_url().as_str(),
            config.verify_page,
            link_token.expose_secret()
        ),
        expires_at,
    };
    send_mail(cx, OutboundEmail::VerifyEmail(message))
}
