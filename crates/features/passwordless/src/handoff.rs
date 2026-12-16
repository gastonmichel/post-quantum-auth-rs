//! `POST /v1/handoff` and `POST /v1/handoff/exchange`: the session handoff between two
//! contexts (PWL-7, SES-12).
//!
//! A context with a session asks for a code. The code is bound to the PKCE challenge of the
//! receiver. The receiver sends the code and its verifier, and gets a session of its own.
//!
//! Ask the user before your page requests a code, and send the code only to your own
//! application. An attacker can open this page with a challenge of the attacker. A page that
//! sends the code to an address from the request then gives the session to the attacker.

use core::time::Duration;

use pqauth_codec::base64url;
use pqauth_core::challenge::{Challenge, ChallengePurpose};
use pqauth_core::contracts::check_account;
use pqauth_core::events::{Actor, Event, EventKind, Outcome, record};
use pqauth_core::operation::{Operation, OperationId, Reply};
use pqauth_core::session::AuthMethod;
use pqauth_core::sessions::copy_session;
use pqauth_core::sign_in::{SignInOutcome, SignInOutput, sign_in_reply};
use pqauth_core::store::StoreError;
use pqauth_core::{AuthError, Cx, ErrorCode};
use pqauth_crypto::ct_eq;
use pqauth_crypto::digest::pkce_s256;
use pqauth_crypto::token::{self, SecretToken, TokenKind};
use pqauth_types::{ChallengeId, Timestamp, UserId};
use serde::{Deserialize, Serialize};

use crate::store::{Handoff, PasswordlessStore};
use crate::support::{SecretText, after, new_id, new_token, now};

/// The life of a handoff code: 60 seconds (PWL-7). No setting changes it.
pub const CODE_LIFETIME: Duration = Duration::from_secs(60);

/// The request of a handoff code (PWL-7).
#[derive(Debug)]
pub struct StartHandoff;

impl Operation for StartHandoff {
    const ID: OperationId = OperationId::new("passwordless.start_handoff");
    type Input = StartHandoffInput;
    type Output = StartHandoffOutput;
}

pqauth_core::described! {
    /// The input of the request: the PKCE challenge of the receiver.
    #[derive(Debug, Deserialize)]
    pub struct StartHandoffInput {
        /// The `S256` challenge of RFC 7636: 43 characters of base64url.
        pub code_challenge: String,
    }
}

pqauth_core::described! {
    /// The output of the request.
    #[derive(Serialize)]
    pub struct StartHandoffOutput {
        /// The code. It works one time, and only with the verifier of the receiver.
        pub code: String,
        /// The expiry of the code.
        pub expires_at: Timestamp,
    }
}

impl core::fmt::Debug for StartHandoffOutput {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("StartHandoffOutput")
            .field("code", &"[REDACTED]")
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

/// Gives a handoff code for the session of the request (PWL-7).
///
/// The store keeps only the digest of the code. The code replaces the earlier code of the
/// session. A session that is not fresh can also ask for a code, because the new session is
/// not fresh.
///
/// # Errors
///
/// Returns `validation_failed` for a challenge that is not the base64url form of 32 bytes,
/// `unauthenticated` without a valid session, and an internal error if a port fails.
pub async fn start_handoff(
    cx: &Cx<'_>,
    store: &dyn PasswordlessStore,
    input: StartHandoffInput,
) -> Result<Reply<StartHandoffOutput>, AuthError> {
    let digest = base64url::decode(&input.code_challenge).ok();
    let Some(code_challenge) = digest.and_then(|digest| <[u8; 32]>::try_from(digest).ok()) else {
        return Err(AuthError::new(ErrorCode::ValidationFailed));
    };
    let Some(source) = cx.session() else {
        return Err(AuthError::new(ErrorCode::Unauthenticated));
    };
    let auth = cx.auth();
    let now = now(auth)?;
    let user = source.session.user_id;
    let code = new_token(auth)?;
    let challenge = Challenge {
        id: new_id(auth, now, ChallengeId::new)?,
        purpose: ChallengePurpose::Handoff,
        user_id: Some(user),
        secret_digest: Some(token::digest(&code)),
        attempts: 0,
        max_attempts: 1,
        created_at: now,
        expires_at: after(now, CODE_LIFETIME)?,
        consumed_at: None,
        denied_after_sign_in: None,
    };
    let handoff = Handoff {
        session_id: source.session.id,
        code_challenge,
    };
    if !store.replace_handoff(&challenge, &handoff).await? {
        // A revocation ended the session after the binding read it.
        return Err(AuthError::new(ErrorCode::Unauthenticated));
    }
    let issued = Event::new(EventKind::ChallengeIssued(challenge.id), Outcome::Success)
        .subject(user)
        .method(AuthMethod::Handoff);
    record(cx, issued).await;
    Ok(Reply::new(StartHandoffOutput {
        code: code.expose_secret().to_owned(),
        expires_at: challenge.expires_at,
    }))
}

/// The exchange of a handoff code for a session (PWL-7).
#[derive(Debug)]
pub struct ExchangeHandoff;

impl Operation for ExchangeHandoff {
    const ID: OperationId = OperationId::new("passwordless.exchange_handoff");
    type Input = ExchangeHandoffInput;
    type Output = SignInOutput;
}

pqauth_core::described! {
    /// The input of the exchange: the code and the PKCE verifier.
    #[derive(Debug, Deserialize)]
    pub struct ExchangeHandoffInput {
        /// The code of `POST /v1/handoff`.
        pub code: SecretText,
        /// The verifier of RFC 7636: 43 to 128 characters.
        pub code_verifier: SecretText,
    }
}

/// Changes a handoff code into a new session (PWL-7).
///
/// The new session copies the methods, the strength and the absolute expiry of the source
/// session, and it is not fresh. The sign-in gates and the `sign_in_completing` hook do not
/// run, because the source session passed them. The `session_creating` hook runs. The
/// receiver does not become a known device. A wrong verifier closes the code.
///
/// # Errors
///
/// Returns `validation_failed` for a verifier with a wrong format, and the code then stays
/// open. Returns `invalid_token` for a code that is unknown, used or expired, for a wrong
/// verifier, and for a source session that is not valid. Returns `permission_denied` if a
/// second factor is necessary and the user has none (TFA-8), and `account_disabled` for an
/// account that an administrator disabled (ADM-2). Returns the error of the hook, and an internal error if a port fails.
pub async fn exchange_handoff(
    cx: &Cx<'_>,
    store: &dyn PasswordlessStore,
    input: ExchangeHandoffInput,
) -> Result<Reply<SignInOutput>, AuthError> {
    let verifier = input.code_verifier.0.expose_secret();
    if !is_verifier(verifier) {
        return Err(AuthError::new(ErrorCode::ValidationFailed));
    }
    let code_challenge = pkce_s256(verifier);
    let invalid = || AuthError::new(ErrorCode::InvalidToken);
    let code = SecretToken::parse(TokenKind::OneTime, input.code.0.expose_secret())
        .map_err(|_| invalid())?;
    let found = store
        .find_handoff(&token::digest(&code), now(cx.auth())?)
        .await?;
    let Some(source) = found else {
        return Err(invalid());
    };
    let (challenge, user) = (source.challenge_id, source.user.id);
    if !ct_eq(&code_challenge, &source.code_challenge) {
        return Err(close(cx, challenge, user, invalid()).await?);
    }
    let new = match copy_session(cx, &source.session, &source.methods).await {
        Ok(new) => new,
        // ARC-8: the hook refused the session or failed. The code does not work again.
        Err(error) => return Err(close(cx, challenge, user, error).await?),
    };
    // The reads and the hook take time. Thus the batch examines the code and the source
    // session at the time of the new session.
    let at = new.rows.session.created_at;
    let written = store
        .exchange_handoff(challenge, source.session.id, &new.rows, at)
        .await;
    match written {
        Ok(true) => {}
        Ok(false) | Err(StoreError::Deleted) => {
            record(cx, failed(challenge, user)).await;
            return Err(invalid());
        }
        Err(error) => return Err(error.into()),
    }
    // ADM-2: a ban during the exchange possibly did not see the new session.
    if let Err(error) = check_account(cx, user).await {
        let session = new.rows.session.id;
        cx.auth().store().delete_session(user, session).await?;
        record(cx, failed(challenge, user)).await;
        return Err(error);
    }
    let created = Event::new(
        EventKind::SessionCreated(new.rows.session.id),
        Outcome::Success,
    )
    .actor(Actor::User(user))
    .subject(user)
    .method(AuthMethod::Handoff);
    record(cx, created).await;
    sign_in_reply(cx, SignInOutcome::Complete(new.issued(source.user)))
}

/// Gives `true` for a PKCE verifier of RFC 7636, section 4.1: 43 to 128 characters of the
/// unreserved set.
fn is_verifier(text: &str) -> bool {
    (43..=128).contains(&text.len())
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~'))
}

/// Closes the code after a failed answer, and gives `error` back (PWL-7).
async fn close(
    cx: &Cx<'_>,
    challenge: ChallengeId,
    user: UserId,
    error: AuthError,
) -> Result<AuthError, AuthError> {
    let at = now(cx.auth())?;
    cx.auth().store().claim_challenge(challenge, at).await?;
    record(cx, failed(challenge, user)).await;
    Ok(error)
}

/// The event of an exchange that failed. It has no code and no verifier (PLT-2).
fn failed(challenge: ChallengeId, user: UserId) -> Event {
    Event::new(EventKind::ChallengeFailed(challenge), Outcome::Failure)
        .subject(user)
        .method(AuthMethod::Handoff)
}
