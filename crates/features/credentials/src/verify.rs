//! `POST /v1/email/verify`: the verification link of a sign-up sets the first password,
//! creates the user, and signs in the same browser (CRD-4, CRD-1, CRD-2, CRD-3, CRD-7).

use pqauth_core::challenge::{Challenge, ChallengePurpose};
use pqauth_core::contracts::{Authenticated, KernelEvent, accept_invitation, invitation_operates};
use pqauth_core::describe::{Describe, Schema};
use pqauth_core::operation::{Operation, OperationId, Reply};
use pqauth_core::session::{AuthMethod, Strength};
use pqauth_core::sessions::{emit, remember_browser};
use pqauth_core::sign_in::{
    ChallengeView, SessionView, SignInStatus, UserView, complete_sign_in, sign_in_reply,
};
use pqauth_core::store::TokenDigest;
use pqauth_core::users::{NewUser, SignUpSource, create_user_with};
use pqauth_core::{AuthError, Cx, ErrorCode, FieldError, Transport};
use pqauth_crypto::token::{self, SecretToken, TokenKind};
use pqauth_types::{OrganizationId, Secret, Timestamp};
use serde::{Deserialize, Serialize};

use crate::config::CredentialsConfig;
use crate::policy::{Violation, normalize};
use crate::store::{CredentialStore, PendingSignUp, StoredPassword};
use crate::support::{SecretText, digest_matches, hash_password, now};

/// The verification operation (CRD-4).
#[derive(Debug)]
pub struct VerifyEmailAddress;

impl Operation for VerifyEmailAddress {
    const ID: OperationId = OperationId::new("credentials.verify_email");
    type Input = VerifyEmailInput;
    type Output = VerifyEmailOutput;
}

pqauth_core::described! {
    /// The input of the verification: the token of the link and the first password.
    #[derive(Debug, Deserialize)]
    pub struct VerifyEmailInput {
        /// The `pqc_` token of the link.
        pub token: SecretText,
        /// The first password of the user (CRD-1). A sign-up must have it. The link of an
        /// existing user does not use it (SES-11).
        #[serde(default)]
        pub password: Option<SecretText>,
    }
}

pqauth_core::described! {
    /// The output of the verification: `verified`, or a sign-in result (API-7).
    #[derive(Debug, Serialize)]
    pub struct VerifyEmailOutput {
        /// The status.
        pub status: VerifyStatus,
        /// The user, for a complete sign-in.
        #[serde(skip_serializing_if = "Option::is_none")]
        pub user: Option<UserView>,
        /// The session, for a complete sign-in. The token is never here.
        #[serde(skip_serializing_if = "Option::is_none")]
        pub session: Option<SessionView>,
        /// The challenge, for a sign-in that must have a further factor.
        #[serde(skip_serializing_if = "Option::is_none")]
        pub challenge: Option<ChallengeView>,
        /// The organization that the user joined with the invitation of the sign-up (ORG-3).
        #[serde(skip_serializing_if = "Option::is_none")]
        pub organization_id: Option<OrganizationId>,
    }
}

/// The status of the verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum VerifyStatus {
    /// The address is verified and the password is set. There is no session.
    Verified,
    /// The address is verified, and the kernel issued a session.
    Complete,
    /// The address is verified, and the user must answer a challenge.
    ChallengeRequired,
}

impl Describe for VerifyStatus {
    fn describe() -> Schema {
        Schema::String
    }
}

/// Verifies the address of a sign-up, sets the first password, and creates the user
/// (CRD-4).
///
/// A password that does not obey the policy keeps the token valid. In the browser that
/// signed up, the user is signed in (CRD-4, TFA-1). In a different browser, there is no
/// session (SES-11).
///
/// With an invitation, the server examines the invitation again before it uses the link, and
/// accepts it for the new user before the sign-in (ORG-3). If the mode does not permit the
/// account, the link stays valid. If the acceptance fails, the account stays, and the output has
/// no `organization_id`.
///
/// # Errors
///
/// Returns `invalid_token`, `challenge_consumed`, `challenge_expired`,
/// `validation_failed` for a password that the policy or the breach checker rejects,
/// `already_exists`, `sign_up_not_permitted`, the error of a hook or a gate,
/// `unavailable`, or an internal error.
pub async fn verify_email(
    cx: &Cx<'_>,
    config: &CredentialsConfig,
    store: &dyn CredentialStore,
    input: VerifyEmailInput,
) -> Result<Reply<VerifyEmailOutput>, AuthError> {
    let auth = cx.auth();
    let now = now(auth)?;
    let Ok(link_token) = SecretToken::parse(TokenKind::OneTime, input.token.0.expose_secret())
    else {
        return Err(AuthError::new(ErrorCode::InvalidToken));
    };
    let Some((challenge, pending)) = open_sign_up(store, &link_token, now).await? else {
        return verify_existing(cx, store, &link_token).await;
    };
    let Some(password) = input.password else {
        return Err(rejected("required"));
    };
    let password = normalize(&password.0);
    // CRD-4: a rejected password keeps the token valid.
    if let Err(violation) = config.policy.check_for(&password, &pending.email) {
        return Err(rejected(violation_code(violation)));
    }
    check_breach(cx, config, &password).await?;
    let hash = hash_password(auth, config.argon2, &password).await?;
    // ORG-3, ARC-13: an error here keeps the link valid.
    let (source, invitation) = examine_invitation(cx, &pending).await?;
    // CRD-4: the breach check and the hash take time. Thus the claim reads the clock again.
    let claimed_at = crate::support::now(auth)?;
    if !auth
        .store()
        .claim_challenge(challenge.id, claimed_at)
        .await?
    {
        let found = store
            .find_pending_sign_up(&token::digest(&link_token))
            .await?;
        let expired = found.is_some_and(|(row, _)| row.expires_at <= claimed_at);
        return Err(AuthError::new(if expired {
            ErrorCode::ChallengeExpired
        } else {
            ErrorCode::ChallengeConsumed
        }));
    }
    let new = NewUser {
        email: Some(pending.email.clone()),
        email_verified: true,
        name: pending.name.clone(),
    };
    // STO-3: the user, its principal and its password are in one batch.
    let user = create_user_with(cx, new, source, |user, at| async move {
        let row = StoredPassword {
            hash,
            pepper_version: None,
            reset_required_at: None,
            updated_at: at,
        };
        store.create_user_with_password(&user, &row, at).await
    })
    .await?;
    emit(cx, &KernelEvent::EmailVerified(user.id)).await;
    // ORG-3: the acceptance comes before the sign-in. The account stays if the acceptance fails.
    let organization_id = match invitation {
        Some(digest) => accept_invitation(cx, &user, digest).await.ok().flatten(),
        None => None,
    };
    if !signs_in(cx, config, &pending) {
        // SES-11: a different browser gets no session.
        return Ok(Reply::new(VerifyEmailOutput {
            status: VerifyStatus::Verified,
            user: None,
            session: None,
            challenge: None,
            organization_id,
        }));
    }
    // CRD-4: the sign-in gates still apply (TFA-1).
    let attempt = Authenticated::new(user.id).method(AuthMethod::EmailLink, Strength::Symmetric);
    let outcome = complete_sign_in(cx, attempt).await?;
    let reply = sign_in_reply(cx, outcome)?;
    let status = match reply.body.status {
        SignInStatus::Complete => VerifyStatus::Complete,
        SignInStatus::ChallengeRequired => VerifyStatus::ChallengeRequired,
    };
    Ok(Reply {
        body: VerifyEmailOutput {
            status,
            user: reply.body.user,
            session: reply.body.session,
            challenge: reply.body.challenge,
            organization_id,
        },
        effects: reply.effects,
    })
}

/// Finds the pending sign-up of the link `link_token`, and makes sure that the link is open
/// (CRD-4). Gives `None` for a token of no pending sign-up, for example the link of an existing
/// user.
pub(crate) async fn open_sign_up(
    store: &dyn CredentialStore,
    link_token: &SecretToken,
    now: Timestamp,
) -> Result<Option<(Challenge, PendingSignUp)>, AuthError> {
    let found = store
        .find_pending_sign_up(&token::digest(link_token))
        .await?;
    let Some((challenge, pending)) =
        found.filter(|(challenge, _)| challenge.purpose == ChallengePurpose::EmailVerification)
    else {
        return Ok(None);
    };
    if challenge.consumed_at.is_some() {
        return Err(AuthError::new(ErrorCode::ChallengeConsumed));
    }
    if challenge.expires_at <= now {
        return Err(AuthError::new(ErrorCode::ChallengeExpired));
    }
    Ok(Some((challenge, pending)))
}

/// Gives `true` if the request can sign the new user of `pending` in: the automatic sign-in is
/// on, and the request comes from the browser that signed up (CRD-4, SES-11).
pub(crate) fn signs_in(cx: &Cx<'_>, config: &CredentialsConfig, pending: &PendingSignUp) -> bool {
    let binding = cx.caller().challenge_binding.as_ref();
    let same_browser = digest_matches(
        binding.map(|text| text.expose_secret().as_str()),
        &pending.binding_digest,
    );
    let browser = cx.caller().transport == Transport::Cookie;
    config.auto_sign_in && same_browser && browser
}

/// Examines the invitation of `pending` again, because it can stop between the sign-up and the
/// verification (ORG-3). Gives the source of the account, and the digest of an invitation that
/// operates. Gives `sign_up_not_permitted` if the mode does not permit the account (ARC-13).
pub(crate) async fn examine_invitation<'a>(
    cx: &Cx<'_>,
    pending: &'a PendingSignUp,
) -> Result<(SignUpSource, Option<&'a TokenDigest>), AuthError> {
    let (source, invitation) = match &pending.invitation_digest {
        Some(digest) if invitation_operates(cx, &pending.email, Some(digest)).await? => {
            (SignUpSource::Invitation, Some(digest))
        }
        _ => (SignUpSource::SignUp, None),
    };
    if !cx.auth().sign_up_mode().permits(source) {
        return Err(AuthError::new(ErrorCode::SignUpNotPermitted));
    }
    Ok((source, invitation))
}

/// Verifies the address of an existing user with the link that sign-in sent again
/// (SES-11, CRD-4).
///
/// The challenge has no flow row (STO-12). The link proves control of the mailbox. Thus
/// the browser becomes a known device, and the server creates no session.
async fn verify_existing(
    cx: &Cx<'_>,
    store: &dyn CredentialStore,
    link_token: &SecretToken,
) -> Result<Reply<VerifyEmailOutput>, AuthError> {
    let auth = cx.auth();
    let now = now(auth)?;
    let found = store
        .find_user_challenge(
            &token::digest(link_token),
            ChallengePurpose::EmailVerification,
        )
        .await?;
    let Some((challenge, user)) = found.and_then(|c| c.user_id.map(|user| (c, user))) else {
        return Err(AuthError::new(ErrorCode::InvalidToken));
    };
    if challenge.consumed_at.is_some() {
        return Err(AuthError::new(ErrorCode::ChallengeConsumed));
    }
    if challenge.expires_at <= now {
        return Err(AuthError::new(ErrorCode::ChallengeExpired));
    }
    if !auth.store().claim_challenge(challenge.id, now).await? {
        return Err(AuthError::new(ErrorCode::ChallengeConsumed));
    }
    // SES-11: a write that changes no row gives no known device. For example, a change of
    // the address verified a different address after the link was sent.
    if !store.mark_email_verified(user, now).await? {
        return Err(AuthError::new(ErrorCode::InvalidToken));
    }
    emit(cx, &KernelEvent::EmailVerified(user)).await;
    let mut reply = Reply::new(VerifyEmailOutput {
        status: VerifyStatus::Verified,
        user: None,
        session: None,
        challenge: None,
        organization_id: None,
    });
    if let Some(device) = remember_browser(cx, user).await? {
        reply.effects.client_state.push(device);
    }
    Ok(reply)
}

/// Calls the breach checker, if the application configured one (CRD-7).
pub(crate) async fn check_breach(
    cx: &Cx<'_>,
    config: &CredentialsConfig,
    password: &Secret<String>,
) -> Result<(), AuthError> {
    let Some(checker) = cx.auth().breach_checker() else {
        return Ok(());
    };
    match checker.is_breached(password).await {
        Ok(true) => Err(rejected("breached")),
        // CRD-7: a failure of the checker never rejects a password, unless configured.
        Err(_) if config.reject_on_breach_check_failure => {
            Err(AuthError::new(ErrorCode::Unavailable))
        }
        Ok(false) | Err(_) => Ok(()),
    }
}

pub(crate) fn violation_code(violation: Violation) -> &'static str {
    match violation {
        Violation::TooShort => "too_short",
        Violation::TooLong => "too_long",
        Violation::SameAsEmail => "same_as_email",
    }
}

pub(crate) fn rejected(code: &'static str) -> AuthError {
    AuthError::new(ErrorCode::ValidationFailed).with_field(FieldError::new("password", code))
}
