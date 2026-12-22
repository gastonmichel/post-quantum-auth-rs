//! The email code as a second factor (TFA-6): the sign-in gate, the verifier, and the two
//! routes that send a code.
//!
//! - `POST /v1/challenges/{id}/email-code` sends a code for a pending sign-in.
//! - `POST /v1/reauthenticate/email-code` sends a code for a step-up of the session.
//!
//! The feature uses these items only with the setting `second_factor`. A user with a different
//! second factor cannot use the code. Thus each operation examines the contract
//! `SecondFactorStatus` again.

use std::sync::Arc;

use pqauth_core::challenge::{Challenge, ChallengePurpose};
use pqauth_core::contracts::{
    Authenticated, FactorKind, FactorVerifier, GateDecision, SignInGate, has_second_factor,
};
use pqauth_core::events::{Event, EventKind, Outcome, record};
use pqauth_core::feature::RawInput;
use pqauth_core::limits;
use pqauth_core::mail::{OutboundEmail, RequestData, SecondFactorCode};
use pqauth_core::operation::{Operation, OperationId, Reply};
use pqauth_core::ports::BoxFuture;
use pqauth_core::route::Requirement;
use pqauth_core::session::AuthMethod;
use pqauth_core::sessions::{email_code_is_second_factor, find_session};
use pqauth_core::sign_in::skips_second_factor;
use pqauth_core::step_up::step_up_methods;
use pqauth_core::user::User;
use pqauth_core::{AuthError, Cx, ErrorCategory, ErrorCode};
use pqauth_crypto::mac::{self, MacPurpose};
use pqauth_types::{ChallengeId, Email, MessageId, Timestamp, UserId};
use serde::{Deserialize, Serialize};

use crate::config::PasswordlessConfig;
use crate::email::{MAX_CODE_ATTEMPTS, RequestStatus, check_open, failed};
use crate::store::{PasswordlessStore, StoredCode};
use crate::support::{
    CodeUse, SecretText, after, digest_matches, internal, is_code, new_code, new_id, now,
    second_factor_message, send_mail, until,
};

/// Gives the address of `user` if it is verified.
fn verified(user: &User) -> Option<&Email> {
    user.email
        .as_ref()
        .filter(|_| user.email_verified_at.is_some())
}

/// The gate: a user with no different second factor must answer an email code after a password
/// or a provider (TFA-6).
pub(crate) struct EmailCodeGate;

impl SignInGate for EmailCodeGate {
    fn check<'a>(
        &'a self,
        cx: &'a Cx<'a>,
        attempt: &'a Authenticated,
    ) -> BoxFuture<'a, Result<GateDecision, AuthError>> {
        Box::pin(async move {
            let user = attempt.user_id;
            // SES-4: after an email link or an email code, the code proves the same mailbox.
            if !matches!(attempt.method, AuthMethod::Password | AuthMethod::Provider)
                || has_second_factor(cx, user).await?
            {
                return Ok(GateDecision::Permit);
            }
            let found = cx.auth().store().find_user(user).await?;
            if found.as_ref().and_then(verified).is_none() {
                return Ok(GateDecision::Permit);
            }
            if attempt.confirmed_by_link {
                return Ok(GateDecision::ConfirmedByLink);
            }
            // TFA-5: a device with a valid skip signs in with the first factor only.
            if skips_second_factor(cx, user).await? {
                return Ok(GateDecision::Permit);
            }
            Ok(GateDecision::Challenge(vec![FactorKind::EmailCode]))
        })
    }
}

/// The verifier of an email code, for a pending sign-in and for a step-up (TFA-6).
pub(crate) struct CodeVerifier {
    pub(crate) store: Arc<dyn PasswordlessStore>,
}

/// The answer to a challenge or to a step-up: the kernel gives the complete body.
#[derive(Deserialize)]
struct Answer {
    code: SecretText,
}

fn wrong() -> AuthError {
    AuthError::new(ErrorCode::InvalidCredentials)
}

/// Examines `code` of the challenge `id` at `at` (TFA-6, CRY-7). The code is valid only while
/// `address` is the address that got it.
fn matches(
    cx: &Cx<'_>,
    (usage, id): (CodeUse, ChallengeId),
    stored: &StoredCode,
    address: &Email,
    code: &str,
    at: Timestamp,
) -> Result<bool, AuthError> {
    let same_address = stored.email.as_str().to_lowercase() == address.as_str().to_lowercase();
    let message = second_factor_message(usage, id, code)?;
    let correct = mac::verify(cx.auth().keyring(), MacPurpose::Otp, &message, &stored.code).is_ok();
    Ok(correct && same_address && stored.expires_at > at)
}

/// Examines the answer `body` of `user` for the code `stored` of the challenge `id` (TFA-6).
///
/// The caller counts the answer before this call, also an answer that is not six digits
/// (TFA-7).
async fn examine(
    cx: &Cx<'_>,
    user: UserId,
    id: (CodeUse, ChallengeId),
    stored: &StoredCode,
    body: &[u8],
) -> Result<(), AuthError> {
    let answer: Answer = serde_json::from_slice(body).map_err(|_| wrong())?;
    let code = answer.code.0.expose_secret();
    // TFA-6: the user can enable TOTP after the request of the code.
    if !is_code(code) || has_second_factor(cx, user).await? {
        return Err(wrong());
    }
    let found = cx.auth().store().find_user(user).await?;
    let address = found.as_ref().and_then(verified).ok_or_else(wrong)?;
    if matches(cx, id, stored, address, code, now(cx.auth())?)? {
        Ok(())
    } else {
        Err(wrong())
    }
}

impl CodeVerifier {
    /// Examines a code for the session of the request. The code is single-use: the function
    /// claims its challenge. The server examines a maximum of five answers of one code, and the
    /// fifth wrong code closes the challenge (TFA-7, CRY-7).
    async fn verify_step_up(
        &self,
        cx: &Cx<'_>,
        user: UserId,
        body: &[u8],
    ) -> Result<(), AuthError> {
        let session = cx.session().ok_or_else(wrong)?.session.id;
        let found = self.store.find_step_up_code(session).await?;
        let (challenge, stored) = found.ok_or_else(wrong)?;
        let at = now(cx.auth())?;
        if challenge.user_id != Some(user) || check_open(&challenge, at).is_err() {
            return Err(wrong());
        }
        // TFA-7: the count comes before the examination. Thus answers at the same time cannot
        // pass the limit. An answer over the limit does not close the challenge, because the
        // fifth answer can be correct.
        let window = until(at, challenge.expires_at);
        limits::count_challenge_answer(cx, challenge.id, challenge.max_attempts, window)
            .await
            .map_err(|_| wrong())?;
        let store = cx.auth().store();
        let id = (CodeUse::StepUp, challenge.id);
        if let Err(error) = examine(cx, user, id, &stored, body).await {
            // TFA-7: an error of the server is not a wrong answer.
            if error.category() != ErrorCategory::Internal {
                store.count_failure(challenge.id, at).await?;
                record(cx, failed(&challenge, AuthMethod::EmailCode)).await;
            }
            return Err(error);
        }
        if store.claim_challenge(challenge.id, at).await? {
            Ok(())
        } else {
            Err(wrong())
        }
    }
}

impl FactorVerifier for CodeVerifier {
    fn kind(&self) -> FactorKind {
        FactorKind::EmailCode
    }

    fn verify<'a>(
        &'a self,
        cx: &'a Cx<'a>,
        user: UserId,
        challenge: Option<ChallengeId>,
        answer: RawInput<'a>,
    ) -> BoxFuture<'a, Result<(), AuthError>> {
        Box::pin(async move {
            let Some(id) = challenge else {
                return self.verify_step_up(cx, user, answer.body).await;
            };
            // The kernel counts the answer and claims the challenge (TFA-7, ARC-6).
            let stored = self.store.find_sign_in_code(id).await?.ok_or_else(wrong)?;
            examine(cx, user, (CodeUse::SignIn, id), &stored, answer.body).await
        })
    }

    fn available<'a>(
        &'a self,
        cx: &'a Cx<'a>,
        user: UserId,
    ) -> BoxFuture<'a, Result<bool, AuthError>> {
        Box::pin(async move {
            let found = cx.auth().store().find_user(user).await?;
            Ok(found.as_ref().and_then(verified).is_some())
        })
    }
}

pqauth_core::described! {
    /// The output of the request of a code.
    #[derive(Debug, Serialize)]
    pub struct RequestCodeOutput {
        /// Always `sent`.
        pub status: RequestStatus,
        /// The expiry of the code.
        pub expires_at: Timestamp,
    }
}

fn sent(expires_at: Timestamp) -> Reply<RequestCodeOutput> {
    let mut reply = Reply::new(RequestCodeOutput {
        status: RequestStatus::Sent,
        expires_at,
    });
    reply.effects.accepted = true;
    reply
}

/// Gives `unavailable` without a mailer. A request calls this function before it counts or
/// writes (TFA-6).
fn check_mailer(cx: &Cx<'_>) -> Result<(), AuthError> {
    match cx.auth().mailer() {
        Some(_) => Ok(()),
        None => Err(AuthError::new(ErrorCode::Unavailable)),
    }
}

/// Makes a code of the challenge `id` for `email`, with its row (CRY-7).
fn make_code(
    cx: &Cx<'_>,
    usage: CodeUse,
    id: ChallengeId,
    email: &Email,
    expires_at: Timestamp,
) -> Result<(String, StoredCode), AuthError> {
    let code = new_code(cx.auth())?;
    let message = second_factor_message(usage, id, &code)?;
    let tag = mac::tag(cx.auth().keyring(), MacPurpose::Otp, &message).map_err(|_| internal())?;
    let stored = StoredCode {
        email: email.clone(),
        code: tag,
        expires_at,
    };
    Ok((code, stored))
}

/// Sends `code` to `email` (ADP-20).
fn send_code(
    cx: &Cx<'_>,
    user: &User,
    email: &Email,
    code: String,
    (at, expires_at): (Timestamp, Timestamp),
) -> Result<(), AuthError> {
    let caller = cx.caller();
    let message = SecondFactorCode {
        to: email.clone(),
        locale: caller.locale.clone(),
        message_id: new_id(cx.auth(), at, MessageId::new)?,
        display_name: user.name.clone(),
        code,
        expires_at,
        request: RequestData {
            client_address: caller.client_address,
            user_agent: caller.user_agent.clone(),
        },
    };
    send_mail(cx, OutboundEmail::SecondFactorCode(message))
}

/// The request of a code for a pending sign-in (TFA-6).
#[derive(Debug)]
pub struct RequestSignInCode;

impl Operation for RequestSignInCode {
    const ID: OperationId = OperationId::new("passwordless.request_sign_in_code");
    type Input = RequestSignInCodeInput;
    type Output = RequestCodeOutput;
}

pqauth_core::described! {
    /// The input of the request: the identifier of the challenge, from the path.
    #[derive(Debug, Deserialize)]
    pub struct RequestSignInCodeInput {
        /// The identifier of the challenge.
        pub id: String,
    }
}

/// Sends a code for a pending sign-in to the verified address of its user (TFA-6).
///
/// The caller must have the binding secret of the challenge (API-7). A new code replaces the
/// earlier code, and it changes no attempt counter. The code stops with its challenge at the
/// latest. Over the limit of the recipient, the server sends nothing, the earlier code stays
/// valid, and the reply stays the same (ARC-7).
///
/// # Errors
///
/// Returns `not_found` for an unknown challenge and for a missing or wrong binding,
/// `challenge_consumed`, `challenge_expired`, `validation_failed` for a challenge that does not
/// accept an email code and for a user who has a different second factor, `email_not_verified`
/// with no verified address, `unavailable` without a mailer, `rate_limited` over the limit of
/// the identifier, and an internal error if a port fails.
pub async fn request_sign_in_code(
    cx: &Cx<'_>,
    config: &PasswordlessConfig,
    store: &dyn PasswordlessStore,
    input: &RequestSignInCodeInput,
) -> Result<Reply<RequestCodeOutput>, AuthError> {
    let auth = cx.auth();
    let not_found = || AuthError::new(ErrorCode::NotFound);
    let not_accepted = || AuthError::new(ErrorCode::ValidationFailed);
    let id: ChallengeId = input.id.parse().map_err(|_| not_found())?;
    let found = auth.store().find_pending_sign_in(id).await?;
    let binding = cx.caller().challenge_binding.as_ref();
    // API-7: the binding comes before each other check. Thus only its holder learns the state
    // of the challenge.
    let bound = digest_matches(
        binding.map(|text| text.expose_secret().as_str()),
        found.as_ref().map(|(_, pending)| &pending.binding_digest),
    );
    let (challenge, pending) = found.filter(|_| bound).ok_or_else(not_found)?;
    let at = now(auth)?;
    check_open(&challenge, at)?;
    if challenge.purpose != ChallengePurpose::SignInPending
        || !pending.factors.contains(&FactorKind::EmailCode)
    {
        return Err(not_accepted());
    }
    let user_id = challenge.user_id.ok_or_else(not_found)?;
    // TFA-6: the user can enable TOTP after the start of the challenge.
    if has_second_factor(cx, user_id).await? {
        return Err(not_accepted());
    }
    let user = auth.store().find_user(user_id).await?;
    let user = user.ok_or_else(not_found)?;
    let not_verified = || AuthError::new(ErrorCode::EmailNotVerified);
    let email = verified(&user).ok_or_else(not_verified)?;
    check_mailer(cx)?;
    // ARC-7: the route has the class `send`, and it counts each request on its identifier.
    limits::limit_identifier(cx, email.as_str()).await?;
    let expires_at = after(at, config.lifetime)?.min(challenge.expires_at);
    if limits::limit_recipient(cx, email.as_str()).await {
        let (code, stored) = make_code(cx, CodeUse::SignIn, id, email, expires_at)?;
        if !store.replace_sign_in_code(id, user_id, &stored, at).await? {
            // An answer, a deny or a change of the address came first.
            let found = auth.store().find_pending_sign_in(id).await?;
            let (challenge, _) = found.ok_or_else(not_found)?;
            check_open(&challenge, at)?;
            return Err(not_verified());
        }
        send_code(cx, &user, email, code, (at, expires_at))?;
    }
    Ok(sent(expires_at))
}

/// The request of a code for a step-up (TFA-6, SES-5).
#[derive(Debug)]
pub struct RequestStepUpCode;

impl Operation for RequestStepUpCode {
    const ID: OperationId = OperationId::new("passwordless.request_step_up_code");
    type Input = ();
    type Output = RequestCodeOutput;
}

/// Sends a step-up code to the verified address of the user of the session (TFA-6, SES-5).
///
/// The code belongs to the session. A new code ends the earlier code of the session. Over the
/// limit of the recipient, the server sends nothing, the earlier code stays valid, and the
/// reply stays the same (ARC-7).
///
/// # Errors
///
/// Returns `unauthenticated` without a valid session, `reauthentication_required` with the
/// list of the methods for a user who has a different second factor and for a session with no
/// password and no provider, `email_not_verified` with no verified address, `unavailable`
/// without a mailer, `rate_limited` over the limit of the identifier, and an internal error if
/// a port fails.
pub async fn request_step_up_code(
    cx: &Cx<'_>,
    config: &PasswordlessConfig,
    store: &dyn PasswordlessStore,
) -> Result<Reply<RequestCodeOutput>, AuthError> {
    let auth = cx.auth();
    let unauthenticated = || AuthError::new(ErrorCode::Unauthenticated);
    let resolved = cx.session().ok_or_else(unauthenticated)?;
    let user = &resolved.user;
    if has_second_factor(cx, user.id).await? || !email_code_is_second_factor(cx, resolved).await? {
        let methods = step_up_methods(cx, user.id, Requirement::FreshSession).await?;
        let error = AuthError::new(ErrorCode::ReauthenticationRequired);
        return Err(error.with_methods(methods));
    }
    let not_verified = || AuthError::new(ErrorCode::EmailNotVerified);
    let email = verified(user).ok_or_else(not_verified)?;
    check_mailer(cx)?;
    // ARC-7: the route has the class `send`, and it counts each request on its identifier.
    limits::limit_identifier(cx, email.as_str()).await?;
    let permitted = limits::limit_recipient(cx, email.as_str()).await;
    let at = now(auth)?;
    let expires_at = after(at, config.lifetime)?;
    if permitted {
        let challenge = Challenge {
            id: new_id(auth, at, ChallengeId::new)?,
            purpose: ChallengePurpose::StepUp,
            user_id: Some(user.id),
            secret_digest: None,
            attempts: 0,
            max_attempts: MAX_CODE_ATTEMPTS,
            created_at: at,
            expires_at,
            consumed_at: None,
            denied_after_sign_in: None,
        };
        let (code, stored) = make_code(cx, CodeUse::StepUp, challenge.id, email, expires_at)?;
        let session = resolved.session.id;
        if !store
            .replace_step_up_code(&challenge, session, &stored)
            .await?
        {
            // A revocation or a change of the address came after the server read the session.
            return Err(match find_session(cx, session).await? {
                Some(_) => not_verified(),
                None => unauthenticated(),
            });
        }
        let issued = Event::new(EventKind::ChallengeIssued(challenge.id), Outcome::Success)
            .subject(user.id)
            .method(AuthMethod::EmailCode);
        record(cx, issued).await;
        send_code(cx, user, email, code, (at, expires_at))?;
    }
    Ok(sent(expires_at))
}
