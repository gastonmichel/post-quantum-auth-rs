//! The one kernel function that ends each sign-in method, the sign-in result,
//! and the answer to a pending challenge (ARC-5, ARC-6, API-7).

use core::fmt;
use core::time::Duration;

use pqauth_crypto::ct_eq;
use pqauth_crypto::token::{self, SecretToken, TokenKind};
use pqauth_types::{ChallengeId, DeviceId, SessionId, Timestamp, UserId};
use serde::{Deserialize, Serialize};

use crate::challenge::{Challenge, ChallengePurpose, PendingSignIn};
use crate::context::{Cx, Transport};
use crate::contracts::{Authenticated, FactorKind, GateDecision};
use crate::describe::{Describe, Schema};
use crate::error::{AuthError, ErrorCode};
use crate::feature::RawInput;
use crate::kernel::{after, new_id, new_token, now, until};
use crate::operation::{ClientState, IssuedSession, Reply, SessionEffect};
use crate::session::{AuthMethod, MethodRecord, Strength};
use crate::sessions::issue_session;
use crate::store::TokenDigest;
use crate::user::User;

/// The name of the cookie that binds a pending challenge to the browser (API-4, API-7).
pub const CHALLENGE_COOKIE: &str = "__Host-pqauth.challenge";

/// The name of the header that carries the binding secret of a bearer client (API-7).
pub const CHALLENGE_HEADER: &str = "X-Pqauth-Challenge";

/// The result of a sign-in (ARC-5).
#[derive(Debug)]
#[non_exhaustive]
pub enum SignInOutcome {
    /// The kernel issued a session.
    Complete(IssuedSession),
    /// The user must answer a challenge with one of `methods`.
    ChallengeRequired {
        /// The identifier of the challenge. It is not a secret.
        challenge: ChallengeId,
        /// The binding secret of the challenge (API-7).
        binding: SecretToken,
        /// The methods that can answer the challenge.
        methods: Vec<FactorKind>,
        /// The expiry of the challenge.
        expires_at: Timestamp,
    },
}

/// The status of a sign-in result (API-7).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SignInStatus {
    /// The kernel issued a session.
    Complete,
    /// The user must answer a challenge.
    ChallengeRequired,
}

impl Describe for SignInStatus {
    fn describe() -> Schema {
        Schema::String
    }
}

crate::described! {
    /// The result shape of each sign-in method and of the verify route (API-7).
    #[derive(Debug, Serialize)]
    pub struct SignInOutput {
        /// The status.
        pub status: SignInStatus,
        /// The user, for a complete sign-in.
        #[serde(skip_serializing_if = "Option::is_none")]
        pub user: Option<UserView>,
        /// The session, for a complete sign-in. The token is never here.
        #[serde(skip_serializing_if = "Option::is_none")]
        pub session: Option<SessionView>,
        /// The challenge, for a sign-in that must have a further factor.
        #[serde(skip_serializing_if = "Option::is_none")]
        pub challenge: Option<ChallengeView>,
    }
}

crate::described! {
    /// The user in a response.
    #[derive(Debug, Serialize)]
    pub struct UserView {
        /// The identifier.
        pub id: UserId,
        /// The email address, if the user has one.
        #[serde(skip_serializing_if = "Option::is_none")]
        pub email: Option<String>,
        /// `true` if the address is verified.
        pub email_verified: bool,
        /// The display name, if the user has one.
        #[serde(skip_serializing_if = "Option::is_none")]
        pub name: Option<String>,
    }
}

impl From<&User> for UserView {
    fn from(user: &User) -> Self {
        Self {
            id: user.id,
            email: user.email.as_ref().map(|email| email.as_str().to_owned()),
            email_verified: user.email_verified_at.is_some(),
            name: user.name.clone(),
        }
    }
}

crate::described! {
    /// The session in a response. It never contains the token.
    #[derive(Debug, Serialize)]
    pub struct SessionView {
        /// The identifier.
        pub id: SessionId,
        /// The expiry if the client does not use the session.
        pub expires_at: Timestamp,
        /// The methods of the session (SES-4), if the response shows them.
        #[serde(skip_serializing_if = "Option::is_none")]
        pub methods: Option<Vec<AuthMethod>>,
        /// The assurance of the session (SES-4).
        pub assurance: u8,
    }
}

crate::described! {
    /// A pending challenge in a response (API-7).
    #[derive(Serialize)]
    pub struct ChallengeView {
        /// The identifier. It is not a secret.
        pub id: ChallengeId,
        /// The methods that can answer the challenge.
        pub methods: Vec<FactorKind>,
        /// The expiry.
        pub expires_at: Timestamp,
        /// The binding secret, only for a bearer client (`"token_transport": "body"`).
        #[serde(skip_serializing_if = "Option::is_none")]
        pub binding: Option<String>,
    }
}

impl fmt::Debug for ChallengeView {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ChallengeView")
            .field("id", &self.id)
            .field("methods", &self.methods)
            .field("expires_at", &self.expires_at)
            .field("binding", &self.binding.as_ref().map(|_| "[REDACTED]"))
            .finish()
    }
}

crate::described! {
    /// The input of `POST /v1/challenges/{id}/verify` (API-7).
    ///
    /// The kernel gives the complete body of the request to the verifier of
    /// `method`. The kernel itself reads `token` for `device_confirmation`.
    #[derive(Deserialize)]
    pub struct VerifyChallengeInput {
        /// The method of the answer.
        pub method: FactorKind,
        /// The link token, for the method `device_confirmation` (SES-10).
        #[serde(default)]
        pub token: Option<String>,
    }
}

impl fmt::Debug for VerifyChallengeInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VerifyChallengeInput")
            .field("method", &self.method)
            .field("token", &self.token.as_ref().map(|_| "[REDACTED]"))
            .finish()
    }
}

/// Ends a sign-in after a successful first factor (ARC-5).
///
/// The function runs the sign-in gates. Then it issues a session or returns a challenge.
///
/// # Errors
///
/// Returns `invalid_credentials` if the user does not exist or is deleted,
/// the error of a gate that refuses, and an internal error if a port fails.
pub async fn complete_sign_in(
    cx: &Cx<'_>,
    attempt: Authenticated,
) -> Result<SignInOutcome, AuthError> {
    let now = now(cx.auth())?;
    let Some(user) = cx.auth().store().find_user(attempt.user_id).await? else {
        return Err(AuthError::new(ErrorCode::InvalidCredentials));
    };
    let first = MethodRecord {
        method: attempt.method,
        strength: attempt.strength,
        at: now,
    };
    after_first_factor(cx, &attempt, user, first, None, now).await
}

/// Runs the gates. Then issues a session, or starts a challenge for a further factor.
async fn after_first_factor(
    cx: &Cx<'_>,
    attempt: &Authenticated,
    user: User,
    first: MethodRecord,
    known_device: Option<DeviceId>,
    now: Timestamp,
) -> Result<SignInOutcome, AuthError> {
    let mut methods = Vec::new();
    for gate in cx.auth().contracts().sign_in_gates() {
        match gate.check(cx, attempt).await? {
            GateDecision::Permit => {}
            GateDecision::Refuse(error) => return Err(error),
            GateDecision::Challenge(kinds) => methods.extend(kinds),
        }
    }
    if methods.is_empty() {
        let issued = issue_session(cx, user, vec![first], attempt.persistent, now).await?;
        return Ok(SignInOutcome::Complete(issued));
    }
    let pending = Pending {
        user_id: user.id,
        first,
        persistent: attempt.persistent,
        known_device,
    };
    start_challenge(
        cx,
        &pending,
        ChallengePurpose::SignInPending,
        methods,
        None,
        now,
    )
    .await
}

/// The data of a pending sign-in, before the kernel writes it.
struct Pending {
    user_id: UserId,
    first: MethodRecord,
    persistent: bool,
    known_device: Option<DeviceId>,
}

/// Writes a pending sign-in challenge with a new binding secret (API-7, STO-12).
async fn start_challenge(
    cx: &Cx<'_>,
    pending: &Pending,
    purpose: ChallengePurpose,
    methods: Vec<FactorKind>,
    secret_digest: Option<TokenDigest>,
    now: Timestamp,
) -> Result<SignInOutcome, AuthError> {
    let auth = cx.auth();
    let config = auth.session_config();
    let binding = new_token(auth, TokenKind::OneTime)?;
    let id = new_id(auth, now, ChallengeId::new)?;
    let expires_at = after(now, config.challenge_lifetime)?;
    let challenge = Challenge {
        id,
        purpose,
        user_id: Some(pending.user_id),
        secret_digest,
        attempts: 0,
        max_attempts: config.max_attempts,
        created_at: now,
        expires_at,
        consumed_at: None,
    };
    let row = PendingSignIn {
        first: pending.first,
        persistent: pending.persistent,
        known_device: pending.known_device,
        binding_digest: token::digest(&binding),
    };
    auth.store()
        .create_pending_sign_in(&challenge, &row)
        .await?;
    Ok(SignInOutcome::ChallengeRequired {
        challenge: id,
        binding,
        methods,
        expires_at,
    })
}

/// Makes the reply of a sign-in: the result shape and the effects (API-7, ARC-2).
///
/// A complete sign-in issues the session and clears the challenge cookie.
/// A challenge sets the challenge cookie for a browser, or puts the binding
/// secret in the body for a bearer client.
///
/// # Errors
///
/// Returns an internal error if the clock fails.
pub fn sign_in_reply(
    cx: &Cx<'_>,
    outcome: SignInOutcome,
) -> Result<Reply<SignInOutput>, AuthError> {
    let browser = cx.caller().transport == Transport::Cookie;
    match outcome {
        SignInOutcome::Complete(issued) => {
            let body = SignInOutput {
                status: SignInStatus::Complete,
                user: Some(UserView::from(&issued.user)),
                session: Some(SessionView {
                    id: issued.id,
                    expires_at: issued.expires_at,
                    methods: Some(issued.methods.clone()),
                    assurance: issued.assurance,
                }),
                challenge: None,
            };
            let mut reply = Reply::new(body);
            if browser {
                reply.effects.client_state.push(ClientState {
                    name: CHALLENGE_COOKIE,
                    value: None,
                    max_age: Duration::ZERO,
                });
            }
            reply.effects.session = SessionEffect::Issue(issued);
            Ok(reply)
        }
        SignInOutcome::ChallengeRequired {
            challenge,
            binding,
            methods,
            expires_at,
        } => {
            let secret = binding.expose_secret().to_owned();
            let body = SignInOutput {
                status: SignInStatus::ChallengeRequired,
                user: None,
                session: None,
                challenge: Some(ChallengeView {
                    id: challenge,
                    methods,
                    expires_at,
                    binding: (!browser).then(|| secret.clone()),
                }),
            };
            let mut reply = Reply::new(body);
            if browser {
                reply.effects.client_state.push(ClientState {
                    name: CHALLENGE_COOKIE,
                    value: Some(secret),
                    max_age: until(now(cx.auth())?, expires_at),
                });
            }
            Ok(reply)
        }
    }
}

/// Answers the pending challenge `id`: `POST /v1/challenges/{id}/verify` (API-7).
///
/// The kernel first examines the binding secret of the caller. A missing or
/// wrong secret gives `404 not_found`, as for an unknown identifier, and does
/// not count an attempt. Then a wrong answer counts one attempt (CRY-7), and
/// a correct answer claims the challenge with one conditional update (ARC-6).
///
/// # Errors
///
/// Returns `not_found`, `challenge_expired`, `challenge_consumed`,
/// `validation_failed` for a method that the challenge does not accept, the
/// error of the verifier, or an internal error.
pub async fn verify_challenge(
    cx: &Cx<'_>,
    id: ChallengeId,
    input: &VerifyChallengeInput,
    answer: RawInput<'_>,
) -> Result<Reply<SignInOutput>, AuthError> {
    let auth = cx.auth();
    let now = now(auth)?;
    let found = auth.store().find_pending_sign_in(id).await?;
    let stored = found.as_ref().map(|(_, pending)| &pending.binding_digest);
    let bound = digest_matches(cx.caller().challenge_binding.as_ref(), stored);
    let Some((challenge, pending)) = found.filter(|_| bound) else {
        return Err(AuthError::new(ErrorCode::NotFound));
    };
    if challenge.consumed_at.is_some() {
        return Err(AuthError::new(ErrorCode::ChallengeConsumed));
    }
    if challenge.expires_at <= now {
        return Err(AuthError::new(ErrorCode::ChallengeExpired));
    }
    let (ChallengePurpose::SignInPending, Some(second)) =
        (challenge.purpose, second_factor(input.method))
    else {
        return Err(AuthError::new(ErrorCode::ValidationFailed));
    };
    let Some(user_id) = challenge.user_id else {
        return Err(AuthError::new(ErrorCode::NotFound));
    };
    let Some(verifier) = auth
        .contracts()
        .factor_verifiers()
        .iter()
        .find(|verifier| verifier.kind() == input.method)
    else {
        return Err(AuthError::new(ErrorCode::ValidationFailed));
    };
    if let Err(error) = verifier.verify(cx, user_id, Some(id), answer).await {
        auth.store().count_failure(id, now).await?;
        return Err(error);
    }
    if !auth.store().claim_challenge(id, now).await? {
        return Err(AuthError::new(ErrorCode::ChallengeConsumed));
    }
    let Some(user) = auth.store().find_user(user_id).await? else {
        return Err(AuthError::new(ErrorCode::NotFound));
    };
    let methods = vec![
        pending.first,
        MethodRecord {
            method: second,
            strength: Strength::Symmetric,
            at: now,
        },
    ];
    let issued = issue_session(cx, user, methods, pending.persistent, now).await?;
    sign_in_reply(cx, SignInOutcome::Complete(issued))
}

/// Gives the session method of a second factor, or `None` for a kind that is not a second factor of milestone 1.
pub(crate) fn second_factor(kind: FactorKind) -> Option<AuthMethod> {
    match kind {
        FactorKind::Totp => Some(AuthMethod::Totp),
        FactorKind::RecoveryCode => Some(AuthMethod::RecoveryCode),
        FactorKind::EmailCode => Some(AuthMethod::EmailCode),
        _ => None,
    }
}

/// The text of a well-formed token that the kernel uses when the caller sends no token.
/// Thus a missing token and a wrong token do the same work.
const PLACEHOLDER: &str = "pqc_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

/// Compares the digest of `presented` with `stored` through `ct_eq` (API-7, QA-7).
///
/// Gives `false` when one of the two is missing, after the same work.
pub(crate) fn digest_matches(
    presented: Option<&pqauth_types::Secret<String>>,
    stored: Option<&TokenDigest>,
) -> bool {
    let parsed = presented
        .and_then(|text| SecretToken::parse(TokenKind::OneTime, text.expose_secret()).ok());
    let present = parsed.is_some();
    let token = parsed.or_else(|| SecretToken::parse(TokenKind::OneTime, PLACEHOLDER).ok());
    let presented = token.map_or([0; 32], |token| *token::digest(&token).as_bytes());
    let expected = stored.map_or([0xff; 32], |digest| *digest.as_bytes());
    let equal = ct_eq(&presented, &expected);
    equal && present && stored.is_some()
}
