//! The one kernel function that ends each sign-in method, the sign-in result,
//! and the answer to a pending challenge (ARC-5, ARC-6, API-7).

use core::fmt;
use core::time::Duration;

use pqauth_crypto::ct_eq;
use pqauth_crypto::token::{self, SecretToken, TokenKind};
use pqauth_types::{ChallengeId, DeviceId, IdentityId, MessageId, SessionId, Timestamp, UserId};
use serde::{Deserialize, Serialize};

use crate::challenge::{Challenge, ChallengePurpose, PendingSignIn};
use crate::context::{Cx, Transport};
use crate::contracts::{
    Authenticated, FactorKind, GateDecision, SecondFactorRule, second_factor_rule,
};
use crate::describe::{Describe, Schema};
use crate::device::{DEVICE_COOKIE, KnownDevice};
use crate::error::{AuthError, ErrorCategory, ErrorCode};
use crate::events::{Event, EventKind, Outcome, record};
use crate::feature::RawInput;
use crate::kernel::{after, new_id, new_token, now, until};
use crate::limits::{
    check_second_factor_lock, count_challenge_answer, count_second_factor_answer,
    count_wrong_second_factor, limit_identifier,
};
use crate::mail::{DeviceConfirmation, OutboundEmail, RequestData};
use crate::operation::{ClientState, IssuedSession, Reply, SessionEffect};
use crate::required_factor::{has_accepted_factor, methods_satisfy};
use crate::session::{AuthMethod, MethodRecord, Strength};
use crate::sessions::issue_session;
use crate::store::TokenDigest;
use crate::user::User;
use crate::users::keeps_address;

/// The name of the cookie that binds a pending challenge to the browser (API-4, API-7).
pub const CHALLENGE_COOKIE: &str = "__Host-pqauth.challenge";

/// The name of the cookie that binds an OAuth flow to the browser (API-4, OAC-1).
///
/// The provider sends the browser back from a different site. Thus the binding makes this
/// cookie `SameSite=Lax`.
pub const OAUTH_FLOW_COOKIE: &str = "__Host-pqauth.oauth";

/// The name of the flow cookie for a provider that answers with `form_post` (API-4, OAC-1).
///
/// Such a provider sends a cross-site `POST`. Thus the binding makes this cookie `SameSite=None`.
pub const OAUTH_FLOW_POST_COOKIE: &str = "__Host-pqauth.oauth-post";

/// The name of the cookie that binds an authorization request of the OAuth provider to the
/// browser (API-4, OAP-7).
///
/// A client sends the browser from a different site. Thus the binding makes this cookie
/// `SameSite=Lax`.
pub const OAUTH_AUTHORIZE_COOKIE: &str = "__Host-pqauth_authorize";

/// The name of the cookie that holds the challenge of a passkey sign-in (API-4, PKY-10).
///
/// It binds the challenge to the browser that asked for the options. It is `SameSite=Strict`.
pub const PASSKEY_COOKIE: &str = "__Host-pqauth.passkey";

/// The name of the cookie that holds the nonce of a sign-in with an ID token from the client
/// (API-4, OAC-14).
///
/// It binds the nonce to the browser that asked for it. It is `SameSite=Strict`. It is not the
/// cookie of the redirect flow, thus a request for a nonce does not end a flow of a different
/// tab.
pub const ID_TOKEN_COOKIE: &str = "__Host-pqauth.id-token";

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
        /// `true` if the answer can ask for "do not ask again on this device" (TFA-5).
        trust_device_available: bool,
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
        /// `true` if the answer can set `trust_device` (TFA-5).
        pub trust_device_available: bool,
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
            .field("trust_device_available", &self.trust_device_available)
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
        /// `true` for "do not ask again on this device" (TFA-5). The kernel ignores the value
        /// when the challenge does not give the option.
        #[serde(default)]
        pub trust_device: bool,
    }
}

impl fmt::Debug for VerifyChallengeInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VerifyChallengeInput")
            .field("method", &self.method)
            .field("token", &self.token.as_ref().map(|_| "[REDACTED]"))
            .field("trust_device", &self.trust_device)
            .finish()
    }
}

/// Ends a sign-in after a successful first factor (ARC-5).
///
/// On a browser with no known-device token for the user, a password gives a
/// `device_confirmation` challenge and a link by email (SES-10). An email
/// link and an email code are exempt (SES-11). A provider is also exempt, but not with the
/// setting `confirm_provider_sign_in` (SES-12). Then
/// the function runs the sign-in gates, and it issues a session or returns a
/// challenge. A user who does not satisfy the rule "a second factor is necessary" gets a
/// challenge with the method `totp_enrollment` (TFA-8).
///
/// With the setting `confirm_provider_sign_in`, a provider that answers with a cross-site form
/// gives a challenge with the method `provider_sign_in`, also on a known browser.
///
/// # Errors
///
/// Returns `invalid_credentials` if the user does not exist or is deleted,
/// `handoff_required` for a bearer client that must confirm its device
/// (SES-12), `email_not_verified` for an account that a link cannot confirm
/// (SES-11), `rate_limited` for a provider sign-in that must have a confirmation over the limit
/// of the account (ARC-7), the error of a gate that refuses, the error of a rule (TFA-8), and an
/// internal error if a port fails.
pub async fn complete_sign_in(
    cx: &Cx<'_>,
    attempt: Authenticated,
) -> Result<SignInOutcome, AuthError> {
    let now = now(cx.auth())?;
    // TFA-6: only the kernel says that a link confirmed the sign-in.
    let attempt = Authenticated {
        confirmed_by_link: false,
        ..attempt
    };
    let Some(user) = cx.auth().store().find_user(attempt.user_id).await? else {
        return Err(AuthError::new(ErrorCode::InvalidCredentials));
    };
    let first = MethodRecord {
        method: attempt.method,
        strength: attempt.strength,
        at: now,
    };
    if attempt.cross_site && confirms_provider(cx, &attempt) {
        // SES-12: a cross-site form has no known-device cookie. Thus a same-site request
        // completes the sign-in, and no gate runs before it.
        let pending = Pending {
            user_id: user.id,
            first,
            persistent: attempt.persistent,
            known_device: None,
            identity: attempt.identity,
            user_verified: false,
        };
        let methods = vec![FactorKind::ProviderSignIn];
        let purpose = ChallengePurpose::SignInPending;
        return start_challenge(cx, &pending, purpose, methods, None, now).await;
    }
    let device = known_device(cx, user.id, now).await?;
    if device.is_none() && needs_confirmation(cx, &attempt) {
        if attempt.method == AuthMethod::Provider {
            // SES-11, ARC-7: the confirmation messages count on the limit of the account. A
            // password sign-in already counts on the limit of its identifier.
            limit_identifier(cx, &user.id.to_string()).await?;
        }
        let pending = Pending {
            user_id: user.id,
            first,
            persistent: attempt.persistent,
            known_device: None,
            identity: attempt.identity,
            user_verified: false,
        };
        return start_device_confirmation(cx, &user, &pending, now).await;
    }
    after_first_factor(cx, &attempt, user, first, device, now).await
}

/// Gives `true` for a passkey sign-in with user verification (PKY-10). Only an ML-DSA passkey
/// has this effect.
fn user_verified(attempt: &Authenticated) -> bool {
    attempt.user_verified
        && attempt.method == AuthMethod::Passkey
        && attempt.strength == Strength::PostQuantum
}

/// Gives `true` for a first factor that an unknown browser must confirm (SES-10, SES-11, SES-12).
///
/// An email code is exempt: the challenge binding keeps it in the browser
/// that asked for it, and a link to the same mailbox proves nothing new.
fn needs_confirmation(cx: &Cx<'_>, attempt: &Authenticated) -> bool {
    match attempt.method {
        AuthMethod::Password => true,
        AuthMethod::Provider => confirms_provider(cx, attempt),
        _ => false,
    }
}

/// Gives `true` if the setting makes a confirmation necessary for this provider sign-in
/// (SES-12). A sign-in that creates the account is exempt.
fn confirms_provider(cx: &Cx<'_>, attempt: &Authenticated) -> bool {
    cx.auth().session_config().confirm_provider_sign_in
        && attempt.method == AuthMethod::Provider
        && !attempt.new_account
}

/// Gives the known device of the browser for `user`, if the cookie holds a valid token (SES-10).
pub(crate) async fn known_device(
    cx: &Cx<'_>,
    user: UserId,
    now: Timestamp,
) -> Result<Option<DeviceId>, AuthError> {
    let device = known_device_row(cx, user, now).await?;
    Ok(device.map(|device| device.id))
}

/// Gives the row of the known device of the browser for `user`, if the cookie holds a valid token.
async fn known_device_row(
    cx: &Cx<'_>,
    user: UserId,
    now: Timestamp,
) -> Result<Option<KnownDevice>, AuthError> {
    let Some(text) = &cx.caller().known_device else {
        return Ok(None);
    };
    let Ok(token) = SecretToken::parse(TokenKind::KnownDevice, text.expose_secret()) else {
        return Ok(None);
    };
    let digest = token::digest(&token);
    Ok(cx.auth().store().find_device(user, &digest, now).await?)
}

/// Gives the life of a new skip of the second factor for `user`, or `None` if the user
/// cannot skip it (TFA-5): the configuration removed the option, or a feature has the rule
/// "this user can never skip" (TFA-8).
///
/// # Errors
///
/// Returns the error of a rule. Thus the kernel never gives a skip when a rule fails.
pub(crate) async fn skip_period(cx: &Cx<'_>, user: UserId) -> Result<Option<Duration>, AuthError> {
    let period = cx.auth().session_config().second_factor_skip;
    let Some(period) = period.filter(|period| !period.is_zero()) else {
        return Ok(None);
    };
    for policy in cx.auth().contracts().second_factor_skip_policies() {
        if policy.never_skips(cx, user).await? {
            return Ok(None);
        }
    }
    Ok(Some(period))
}

/// Gives the life of a skip that this request can set or use. Only a browser has a known
/// device (SES-12), thus a native or a server client gets `None`.
async fn browser_skip_period(cx: &Cx<'_>, user: UserId) -> Result<Option<Duration>, AuthError> {
    if cx.caller().transport != Transport::Cookie {
        return Ok(None);
    }
    skip_period(cx, user).await
}

/// Gives `true` if the known device of this browser skips the second factor of `user` at
/// this time (TFA-5).
///
/// A sign-in gate calls this function before it asks for a second factor. A step-up never
/// calls it, because a skip is not sufficient for a step-up (SES-5). The kernel reads the
/// skip only from a device of `user`.
///
/// # Errors
///
/// Returns the error of a rule "this user can never skip", or an internal error.
pub async fn skips_second_factor(cx: &Cx<'_>, user: UserId) -> Result<bool, AuthError> {
    if browser_skip_period(cx, user).await?.is_none() {
        return Ok(false);
    }
    let now = now(cx.auth())?;
    let device = known_device_row(cx, user, now).await?;
    let until = device.and_then(|device| device.skip_second_factor_until);
    Ok(until.is_some_and(|until| until > now))
}

/// Gives the end of the skip that `input` asks for, or `None` if it asks for no skip or the
/// option is not available (TFA-5).
async fn skip_end(
    cx: &Cx<'_>,
    user: UserId,
    input: &VerifyChallengeInput,
    now: Timestamp,
) -> Result<Option<Timestamp>, AuthError> {
    if !input.trust_device {
        return Ok(None);
    }
    let period = browser_skip_period(cx, user).await?;
    period.map(|period| after(now, period)).transpose()
}

/// Writes the skip of the second factor on the known device that the sign-in of the
/// challenge `sign_in` proved, if the answer asked for it (TFA-5). The store refuses the
/// skip after a password reset or a change of a factor, and the sign-in then completes with
/// no skip.
async fn set_skip(
    cx: &Cx<'_>,
    sign_in: ChallengeId,
    known_device: Option<DeviceId>,
    issued: &IssuedSession,
    until: Option<Timestamp>,
    now: Timestamp,
) -> Result<(), AuthError> {
    let Some(until) = until else {
        return Ok(());
    };
    let store = cx.auth().store();
    let user = issued.user.id;
    let device = match (known_device, &issued.device) {
        (Some(id), _) => Some(id),
        (None, Some(token)) => {
            let digest = token::digest(token);
            let device = store.find_device(user, &digest, now).await?;
            device.map(|device| device.id)
        }
        (None, None) => None,
    };
    if let Some(device) = device {
        store.set_device_skip(user, device, sign_in, until).await?;
    }
    Ok(())
}

/// Starts a `device_confirmation` challenge and sends the link by email (SES-10, ADP-20).
async fn start_device_confirmation(
    cx: &Cx<'_>,
    user: &User,
    pending: &Pending,
    now: Timestamp,
) -> Result<SignInOutcome, AuthError> {
    if cx.caller().transport != Transport::Cookie {
        return Err(AuthError::new(ErrorCode::HandoffRequired));
    }
    let (Some(email), Some(_)) = (&user.email, user.email_verified_at) else {
        return Err(AuthError::new(ErrorCode::EmailNotVerified));
    };
    if cx.auth().mailer().is_none() {
        return Err(AuthError::new(ErrorCode::Unavailable));
    }
    let auth = cx.auth();
    let link_token = new_token(auth, TokenKind::OneTime)?;
    let outcome = start_challenge(
        cx,
        pending,
        ChallengePurpose::DeviceConfirmation,
        vec![FactorKind::DeviceConfirmation],
        Some(token::digest(&link_token)),
        now,
    )
    .await?;
    if let SignInOutcome::ChallengeRequired {
        challenge,
        expires_at,
        ..
    } = &outcome
        // ADM-4: the link must go to the address that the user has now. The answer stays the same.
        && keeps_address(cx, user, &[*challenge], now).await?
    {
        let link = format!(
            "{}{}?challenge={challenge}&token={}",
            auth.base_url().as_str(),
            auth.session_config().device_confirmation_page,
            link_token.expose_secret()
        );
        let message = DeviceConfirmation {
            to: email.clone(),
            locale: cx.caller().locale.clone(),
            message_id: new_id(auth, now, MessageId::new)?,
            display_name: user.name.clone(),
            link,
            expires_at: *expires_at,
            request: RequestData {
                client_address: cx.caller().client_address,
                user_agent: cx.caller().user_agent.clone(),
            },
        };
        send_mail(cx, OutboundEmail::DeviceConfirmation(message))?;
    }
    Ok(outcome)
}

/// Sends `message` after the response, through the spawner (ARC-11).
///
/// # Errors
///
/// Returns `unavailable` if the application configured no mailer.
pub(crate) fn send_mail(cx: &Cx<'_>, message: OutboundEmail) -> Result<(), AuthError> {
    let auth = cx.auth().clone();
    if auth.mailer().is_none() {
        return Err(AuthError::new(ErrorCode::Unavailable));
    }
    cx.auth().spawner().spawn(Box::pin(async move {
        if let Some(mailer) = auth.mailer() {
            // ARC-11: a notification has no delivery guarantee in milestone 1.
            let _ = mailer.send(&message).await;
        }
    }));
    Ok(())
}

/// Runs the gates. Then issues a session, or starts a challenge for a further factor.
///
/// If `known_device` is gone after the write of the session, the function deletes the
/// session and gives `invalid_credentials` (SES-11).
async fn after_first_factor(
    cx: &Cx<'_>,
    attempt: &Authenticated,
    user: User,
    first: MethodRecord,
    known_device: Option<DeviceId>,
    now: Timestamp,
) -> Result<SignInOutcome, AuthError> {
    let mut methods = Vec::new();
    let mut records = vec![first];
    for gate in cx.auth().contracts().sign_in_gates() {
        match gate.check(cx, attempt).await? {
            GateDecision::Permit => {}
            // TFA-6: the link is a second factor only if the kernel examined it.
            GateDecision::ConfirmedByLink if attempt.confirmed_by_link => {
                if records.len() == 1 {
                    records.push(MethodRecord {
                        method: AuthMethod::EmailLink,
                        strength: Strength::Symmetric,
                        at: now,
                    });
                }
            }
            GateDecision::ConfirmedByLink => return Err(AuthError::new(ErrorCode::Internal)),
            GateDecision::Refuse(error) => {
                let failed = Event::new(EventKind::SignIn, Outcome::Failure)
                    .subject(user.id)
                    .method(first.method);
                record(cx, failed).await;
                return Err(error);
            }
            // TFA-1: an empty list is not valid for a pending second factor.
            GateDecision::Challenge(kinds) if kinds.is_empty() => {
                return Err(AuthError::new(ErrorCode::Internal));
            }
            // SES-12, TFA-8: the method of a form provider and the enrollment are not second
            // factors. Only the kernel starts a challenge with them.
            GateDecision::Challenge(kinds)
                if kinds.contains(&FactorKind::ProviderSignIn)
                    || kinds.contains(&FactorKind::TotpEnrollment) =>
            {
                return Err(AuthError::new(ErrorCode::Internal));
            }
            GateDecision::Challenge(kinds) => {
                for kind in kinds {
                    if !methods.contains(&kind) {
                        methods.push(kind);
                    }
                }
            }
        }
    }
    let rule = second_factor_rule(cx, user.id).await?;
    if rule == SecondFactorRule::NecessaryNotMailbox {
        // TFA-8: the strict rule does not accept the mailbox. Thus the server does not offer it.
        methods.retain(|kind| *kind != FactorKind::EmailCode);
    }
    // PKY-10: a passkey with user verification is two factors. Thus no gate asks for a second
    // factor. It does not use the mailbox, thus the strict rule also accepts it (TFA-8).
    let verified = user_verified(attempt);
    if verified {
        methods.clear();
    }
    let pending = Pending {
        user_id: user.id,
        first,
        persistent: attempt.persistent,
        known_device,
        identity: attempt.identity,
        user_verified: verified,
    };
    if methods.is_empty() {
        let user_id = user.id;
        let outcome = end_sign_in(cx, user, records, &pending, rule, now).await?;
        // SES-11: a password reset or a revocation can delete the device during the sign-in.
        // The read comes after the write of the session. Thus no session stays.
        if let SignInOutcome::Complete(issued) = &outcome
            && known_device.is_some()
            && self::known_device(cx, user_id, now).await? != known_device
        {
            cx.auth().store().delete_session(user_id, issued.id).await?;
            return Err(AuthError::new(ErrorCode::InvalidCredentials));
        }
        return Ok(outcome);
    }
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

/// Ends a sign-in whose challenges the user answered: issues a session, or starts the
/// enrollment of a second factor (TFA-8).
///
/// Each sign-in that issues a session goes through this function. Thus the kernel examines the
/// rule in one place, and a gate that does not read the rule cannot give a session. A skip
/// (TFA-5) counts only for a factor that the rule accepts.
pub(crate) async fn end_sign_in(
    cx: &Cx<'_>,
    user: User,
    methods: Vec<MethodRecord>,
    pending: &Pending,
    rule: SecondFactorRule,
    now: Timestamp,
) -> Result<SignInOutcome, AuthError> {
    let satisfied = methods_satisfy(rule, &methods)
        || pending.user_verified
        || (has_accepted_factor(cx, user.id, rule, &methods).await?
            && skips_second_factor(cx, user.id).await?);
    if !satisfied {
        let methods = vec![FactorKind::TotpEnrollment];
        let purpose = ChallengePurpose::SignInPending;
        return start_challenge(cx, pending, purpose, methods, None, now).await;
    }
    let (persistent, device) = (pending.persistent, pending.known_device);
    let verified = pending.user_verified;
    let issued = issue_session(cx, user, methods, persistent, device, verified, now).await?;
    Ok(SignInOutcome::Complete(issued))
}

/// The data of a pending sign-in, before the kernel writes it.
pub(crate) struct Pending {
    user_id: UserId,
    first: MethodRecord,
    persistent: bool,
    known_device: Option<DeviceId>,
    /// The identity at the provider, which each challenge of the sign-in keeps (SES-12).
    identity: Option<IdentityId>,
    /// `true` for a passkey sign-in with user verification (PKY-10). A stored sign-in is never
    /// such a sign-in, because the kernel does not write one for it.
    user_verified: bool,
}

impl Pending {
    /// Gives the data of the stored sign-in `row` of `user_id`.
    pub(crate) fn stored(user_id: UserId, row: &PendingSignIn) -> Self {
        Self {
            user_id,
            first: row.first,
            persistent: row.persistent,
            known_device: row.known_device,
            identity: row.identity,
            user_verified: false,
        }
    }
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
    let trust_device_available = purpose == ChallengePurpose::SignInPending
        && !waits_for_the_browser(&methods)
        // TFA-5: the new factor ends each skip, also the skip of this sign-in.
        && !methods.contains(&FactorKind::TotpEnrollment)
        && browser_skip_period(cx, pending.user_id).await?.is_some();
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
        denied_after_sign_in: None,
    };
    let row = PendingSignIn {
        first: pending.first,
        persistent: pending.persistent,
        known_device: pending.known_device,
        binding_digest: token::digest(&binding),
        factors: methods.clone(),
        identity: pending.identity,
    };
    auth.store()
        .create_pending_sign_in(&challenge, &row)
        .await?;
    let issued = Event::new(EventKind::ChallengeIssued(id), Outcome::Success)
        .subject(pending.user_id)
        .method(pending.first.method);
    record(cx, issued).await;
    Ok(SignInOutcome::ChallengeRequired {
        challenge: id,
        binding,
        methods,
        expires_at,
        trust_device_available,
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
        SignInOutcome::Complete(mut issued) => {
            let device = issued
                .device
                .take()
                .map(|token| token.expose_secret().to_owned());
            let extended = cx
                .caller()
                .known_device
                .as_ref()
                .filter(|_| browser && issued.device_extended)
                .map(|sent| sent.expose_secret().clone());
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
            if let Some(device) = device.or(extended) {
                reply.effects.client_state.push(ClientState {
                    name: DEVICE_COOKIE,
                    value: Some(device),
                    max_age: cx.auth().session_config().known_device_lifetime,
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
            trust_device_available,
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
                    trust_device_available,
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
/// not count an attempt. Then the kernel counts one request on the limit for
/// the user of the challenge (ARC-7). A request over the limit counts no
/// attempt. Then the kernel counts the answer on the two limits of TFA-7, before
/// the verifier examines it. A wrong answer counts one attempt on the row
/// (CRY-7), and a correct answer claims the challenge with one conditional
/// update (ARC-6). The function refuses the method `totp_enrollment` (TFA-8). The method
/// `provider_sign_in` has no verifier, and it does not count on the limits of TFA-7 (SES-12).
///
/// # Errors
///
/// Returns `not_found`, `challenge_expired`, `challenge_consumed`,
/// `rate_limited`, `validation_failed` for a method that the challenge does not accept, the
/// error of the verifier, or an internal error.
#[allow(
    clippy::too_many_lines,
    reason = "the sequence of the checks stays in one place (API-7)"
)]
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
    let binding = cx.caller().challenge_binding.as_ref();
    let bound = digest_matches(binding.map(|text| text.expose_secret().as_str()), stored);
    let link = found
        .as_ref()
        .and_then(|(challenge, _)| link_digest(challenge));
    let link_correct = digest_matches(input.token.as_deref(), link)
        && input.method == FactorKind::DeviceConfirmation;
    // PLT-2: the correct link of an open challenge in the wrong browser is a wrong answer.
    if let Some((challenge, pending)) = found.as_ref().filter(|_| link_correct && !bound)
        && let Some(user_id) = challenge.user_id
        && challenge.consumed_at.is_none()
        && now < challenge.expires_at
    {
        let failed = Event::new(EventKind::ChallengeFailed(challenge.id), Outcome::Failure)
            .subject(user_id)
            .method(pending.first.method);
        record(cx, failed).await;
    }
    let Some((challenge, pending)) = found.filter(|_| bound) else {
        // API-7: only the holder of the link token learns that the browser is wrong.
        let code = if link_correct {
            ErrorCode::WrongBrowser
        } else {
            ErrorCode::NotFound
        };
        return Err(AuthError::new(code));
    };
    if challenge.consumed_at.is_some() {
        return Err(AuthError::new(ErrorCode::ChallengeConsumed));
    }
    if challenge.expires_at <= now {
        return Err(AuthError::new(ErrorCode::ChallengeExpired));
    }
    let Some(user_id) = challenge.user_id else {
        return Err(AuthError::new(ErrorCode::NotFound));
    };
    // TFA-1: the kernel refuses a kind that the gate did not give, thus a feature cannot omit this check.
    if challenge.purpose == ChallengePurpose::SignInPending
        && !pending.factors.contains(&input.method)
    {
        return Err(AuthError::new(ErrorCode::ValidationFailed));
    }
    // ARC-7: the kernel calls the identifier limit, thus a feature cannot omit it.
    limit_identifier(cx, &user_id.to_string()).await?;
    match (challenge.purpose, input.method) {
        (ChallengePurpose::DeviceConfirmation, FactorKind::DeviceConfirmation) => {
            return confirm_device(cx, &challenge, &pending, user_id, link_correct, now).await;
        }
        (ChallengePurpose::SignInPending, FactorKind::ProviderSignIn) => {
            return complete_provider_sign_in(cx, id, &pending, user_id, now).await;
        }
        _ => {}
    }
    let (ChallengePurpose::SignInPending, Some(second)) =
        (challenge.purpose, second_factor(input.method))
    else {
        return Err(AuthError::new(ErrorCode::ValidationFailed));
    };
    let Some(verifier) = auth
        .contracts()
        .factor_verifiers()
        .iter()
        .find(|verifier| verifier.kind() == input.method)
    else {
        return Err(AuthError::new(ErrorCode::ValidationFailed));
    };
    // TFA-5: an error of a rule stops the request before it counts an attempt.
    let skip_until = skip_end(cx, user_id, input, now).await?;
    // TFA-8: the same applies to an error of the rule.
    let rule = second_factor_rule(cx, user_id).await?;
    let window = until(now, challenge.expires_at);
    // PKY-12: nobody can guess a signature. Thus a passkey answer counts only on its challenge,
    // and the lock of the user does not stop it.
    let passkey = input.method == FactorKind::Passkey;
    if passkey {
        count_challenge_answer(cx, id, challenge.max_attempts, window).await?;
    } else {
        // TFA-7: the lock of the user stops the verification. It counts no attempt.
        check_second_factor_lock(cx, user_id).await?;
        // TFA-7: the kernel counts the answer on the challenge and on the user before the
        // verifier examines it. Thus answers at the same time cannot pass the two limits.
        let limit = Some((id, challenge.max_attempts, window));
        count_second_factor_answer(cx, user_id, limit).await?;
    }
    // PKY-12: the verifier gives the strength of the factor.
    let proof = match verifier.verify_answer(cx, user_id, Some(id), answer).await {
        Ok(proof) => proof,
        Err(error) => {
            // TFA-7: an error of the server is not a wrong answer.
            let wrong = if passkey {
                error.category() != ErrorCategory::Internal
            } else {
                count_wrong_second_factor(cx, user_id, &error).await?
            };
            if !wrong {
                return Err(error);
            }
            auth.store().count_failure(id, now).await?;
            let failed = Event::new(EventKind::ChallengeFailed(id), Outcome::Failure)
                .subject(user_id)
                .method(second);
            record(cx, failed).await;
            return Err(error);
        }
    };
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
            strength: proof.strength,
            at: now,
        },
    ];
    // TFA-8: the rule can be stricter than at the start of the challenge.
    let next = Pending::stored(user_id, &pending);
    let outcome = end_sign_in(cx, user, methods, &next, rule, now).await?;
    if let SignInOutcome::Complete(issued) = &outcome {
        set_skip(cx, id, pending.known_device, issued, skip_until, now).await?;
    }
    undo_if_denied(cx, id, user_id, &outcome, now).await?;
    sign_in_reply(cx, outcome)
}

/// Removes the result of a sign-in if a deny marked `challenge` (SES-11).
///
/// The kernel reads the mark after it writes the session and the device. If
/// the deny writes its mark later, the deny deletes them. Thus no sequence of
/// the two calls keeps a session after a deny.
///
/// If the row of `challenge` is gone, the kernel does the same work as for a
/// mark. A deny deletes the known devices, and the cascade of the foreign key
/// deletes the row (SES-10, STO-14). A deleted user has no row (STO-19).
///
/// # Errors
///
/// Returns `challenge_consumed` if a deny marked the challenge or if its row is gone, or an internal error.
pub(crate) async fn undo_if_denied(
    cx: &Cx<'_>,
    challenge: ChallengeId,
    user_id: UserId,
    outcome: &SignInOutcome,
    now: Timestamp,
) -> Result<(), AuthError> {
    if !is_denied(cx, challenge).await? {
        return Ok(());
    }
    undo_sign_in(cx, user_id, outcome, now).await
}

/// Gives `true` if a deny marked `challenge` or if its row is gone (SES-11).
pub(crate) async fn is_denied(cx: &Cx<'_>, challenge: ChallengeId) -> Result<bool, AuthError> {
    let found = cx.auth().store().find_pending_sign_in(challenge).await?;
    Ok(found.is_none_or(|(row, _)| row.denied_after_sign_in.is_some()))
}

/// Removes the result of a sign-in whose challenge a deny or a password reset marked
/// (SES-11). A feature calls it after it reads the mark of its own challenge again.
///
/// The function deletes the session and the known device of a complete sign-in, or it
/// ends the challenge of a further factor.
///
/// # Errors
///
/// Returns `challenge_consumed` after the removal, or an internal error.
pub async fn undo_sign_in(
    cx: &Cx<'_>,
    user_id: UserId,
    outcome: &SignInOutcome,
    now: Timestamp,
) -> Result<(), AuthError> {
    let store = cx.auth().store();
    match outcome {
        SignInOutcome::Complete(issued) => {
            store.delete_session(user_id, issued.id).await?;
            if let Some(token) = &issued.device {
                let digest = token::digest(token);
                if let Some(device) = store.find_device(user_id, &digest, now).await? {
                    store.delete_device(user_id, device.id).await?;
                }
            }
        }
        SignInOutcome::ChallengeRequired { challenge, .. } => {
            store.deny_challenge(*challenge, now).await?;
        }
    }
    Err(AuthError::new(ErrorCode::ChallengeConsumed))
}

/// Gives the digest of the link token of a `device_confirmation` challenge.
pub(crate) fn link_digest(challenge: &Challenge) -> Option<&TokenDigest> {
    (challenge.purpose == ChallengePurpose::DeviceConfirmation)
        .then_some(challenge.secret_digest.as_ref())
        .flatten()
}

/// Completes a `device_confirmation` challenge in the browser that started it (SES-10).
///
/// A wrong link token counts one attempt. A correct token claims the
/// challenge. Then the gates run, and a second factor can follow.
async fn confirm_device(
    cx: &Cx<'_>,
    challenge: &Challenge,
    pending: &PendingSignIn,
    user_id: UserId,
    link_correct: bool,
    now: Timestamp,
) -> Result<Reply<SignInOutput>, AuthError> {
    let store = cx.auth().store();
    if !link_correct {
        store.count_failure(challenge.id, now).await?;
        let failed = Event::new(EventKind::ChallengeFailed(challenge.id), Outcome::Failure)
            .subject(user_id)
            .method(pending.first.method);
        record(cx, failed).await;
        return Err(AuthError::new(ErrorCode::InvalidToken));
    }
    if !store.claim_challenge(challenge.id, now).await? {
        return Err(AuthError::new(ErrorCode::ChallengeConsumed));
    }
    let Some(user) = store.find_user(user_id).await? else {
        return Err(AuthError::new(ErrorCode::NotFound));
    };
    let attempt = Authenticated {
        user_id,
        method: pending.first.method,
        strength: pending.first.strength,
        persistent: pending.persistent,
        new_account: false,
        cross_site: false,
        identity: pending.identity,
        // TFA-6: the link went to the address of the user at the start of the challenge. After
        // a change of the address, it proves nothing about the current mailbox.
        confirmed_by_link: user
            .email_verified_at
            .is_some_and(|verified| verified <= challenge.created_at),
        user_verified: false,
    };
    let outcome = after_first_factor(cx, &attempt, user, pending.first, None, now).await?;
    undo_if_denied(cx, challenge.id, user_id, &outcome, now).await?;
    sign_in_reply(cx, outcome)
}

/// Gives `true` for the methods of a challenge that waits for the same-site request of a
/// provider sign-in (SES-12). Such a challenge has exactly one method.
fn waits_for_the_browser(methods: &[FactorKind]) -> bool {
    methods == [FactorKind::ProviderSignIn]
}

/// Completes the sign-in of a provider that answers with a form, in the browser that did the
/// round trip (SES-12).
///
/// The binding secret of the challenge is the proof. The function claims the challenge. Then
/// it reads the known device, which the callback could not read. An unknown browser gets a
/// `device_confirmation` challenge. On a known browser the gates run, and a second factor can
/// follow.
async fn complete_provider_sign_in(
    cx: &Cx<'_>,
    challenge: ChallengeId,
    pending: &PendingSignIn,
    user_id: UserId,
    now: Timestamp,
) -> Result<Reply<SignInOutput>, AuthError> {
    // TFA-1: a challenge of a gate never accepts this method, also if its list has it.
    if !waits_for_the_browser(&pending.factors) {
        return Err(AuthError::new(ErrorCode::ValidationFailed));
    }
    // Only a browser does the round trip, and only a browser has a known device.
    if cx.caller().transport != Transport::Cookie {
        return Err(AuthError::new(ErrorCode::HandoffRequired));
    }
    let store = cx.auth().store();
    if !store.claim_challenge(challenge, now).await? {
        return Err(AuthError::new(ErrorCode::ChallengeConsumed));
    }
    let Some(user) = store.find_user(user_id).await? else {
        return Err(AuthError::new(ErrorCode::NotFound));
    };
    let device = known_device(cx, user_id, now).await?;
    // The setting was on when the callback started the challenge. Thus an unknown browser must
    // confirm, also if the setting changed after that.
    let outcome = if device.is_none() {
        let next = Pending {
            user_id,
            first: pending.first,
            persistent: pending.persistent,
            known_device: None,
            identity: pending.identity,
            user_verified: false,
        };
        start_device_confirmation(cx, &user, &next, now).await?
    } else {
        let mut attempt = Authenticated::new(user_id)
            .method(pending.first.method, pending.first.strength)
            .persistent(pending.persistent);
        attempt.identity = pending.identity;
        after_first_factor(cx, &attempt, user, pending.first, device, now).await?
    };
    undo_if_denied(cx, challenge, user_id, &outcome, now).await?;
    sign_in_reply(cx, outcome)
}

/// Gives the session method of a second factor, or `None` for a kind that is not a second factor.
pub(crate) fn second_factor(kind: FactorKind) -> Option<AuthMethod> {
    match kind {
        FactorKind::Totp => Some(AuthMethod::Totp),
        FactorKind::RecoveryCode => Some(AuthMethod::RecoveryCode),
        FactorKind::EmailCode => Some(AuthMethod::EmailCode),
        // PKY-12: a passkey answers a challenge after a different first factor.
        FactorKind::Passkey => Some(AuthMethod::Passkey),
        _ => None,
    }
}

/// The text of a well-formed token that the kernel uses when the caller sends no token.
/// Thus a missing token and a wrong token do the same work.
const PLACEHOLDER: &str = "pqc_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

/// Compares the digest of `presented` with `stored` through `ct_eq` (API-7, QA-7).
///
/// Gives `false` when one of the two is missing, after the same work.
pub(crate) fn digest_matches(presented: Option<&str>, stored: Option<&TokenDigest>) -> bool {
    let parsed = presented.and_then(|text| SecretToken::parse(TokenKind::OneTime, text).ok());
    let present = parsed.is_some();
    let token = parsed.or_else(|| SecretToken::parse(TokenKind::OneTime, PLACEHOLDER).ok());
    let presented = token.map_or([0; 32], |token| *token::digest(&token).as_bytes());
    let expected = stored.map_or([0xff; 32], |digest| *digest.as_bytes());
    let equal = ct_eq(&presented, &expected);
    equal && present && stored.is_some()
}
