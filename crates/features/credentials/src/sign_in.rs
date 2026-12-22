//! `POST /v1/sign-in/password`: password sign-in (SES-10, SES-11, CRY-9, ARC-7, QA-7).

use pqauth_core::challenge::{Challenge, ChallengePurpose};
use pqauth_core::contracts::Authenticated;
use pqauth_core::events::{Event, EventKind, Outcome, record};
use pqauth_core::limits;
use pqauth_core::mail::{OutboundEmail, VerifyEmail};
use pqauth_core::operation::{Operation, OperationId, Reply};
use pqauth_core::route::RateClass;
use pqauth_core::session::AuthMethod;
use pqauth_core::sign_in::{SignInOutput, complete_sign_in, sign_in_reply, undo_sign_in};
use pqauth_core::user::User;
use pqauth_core::users::parse_email;
use pqauth_core::{AuthError, Cx, ErrorCode};
use pqauth_crypto::password::Verdict;
use pqauth_crypto::token;
use pqauth_types::{ChallengeId, Email, MessageId, Secret, UserId};
use serde::Deserialize;

use crate::config::CredentialsConfig;
use crate::policy::normalize;
use crate::sign_up::VERIFICATION_LIFETIME;
use crate::store::{CredentialStore, StoredPassword};
use crate::support::{
    SecretText, after, hash_password, new_id, new_token, now, send_mail, verify_password,
};

/// The fixed dummy password that the server hashes for an unknown user (CRY-9).
pub(crate) const DUMMY: &str = "pqauth dummy password for an unknown user";

/// The password sign-in operation.
#[derive(Debug)]
pub struct SignIn;

impl Operation for SignIn {
    const ID: OperationId = OperationId::new("credentials.sign_in");
    type Input = SignInInput;
    type Output = SignInOutput;
}

pqauth_core::described! {
    /// The input of password sign-in.
    #[derive(Debug, Deserialize)]
    pub struct SignInInput {
        /// The email address.
        pub email: String,
        /// The password.
        pub password: SecretText,
        /// `false` for "do not remember me" (SES-2). The default is `true`.
        #[serde(default = "remember")]
        pub remember_me: bool,
    }
}

const fn remember() -> bool {
    true
}

/// Signs in with an email address and a password (SES-10).
///
/// # Errors
///
/// Returns `invalid_credentials` for a wrong password, the errors of
/// [`complete_sign_in`], or an internal error.
pub async fn sign_in(
    cx: &Cx<'_>,
    config: &CredentialsConfig,
    store: &dyn CredentialStore,
    input: SignInInput,
) -> Result<Reply<SignInOutput>, AuthError> {
    let email = parse_email(&input.email)?;
    // ARC-7: the limit of the identifier comes first. It counts an identifier with no account.
    limits::limit_identifier(cx, email.as_str()).await?;
    let user = store.find_user_by_email(&email).await?;
    let user_id = user.as_ref().map(|user| user.id);
    if let Err(error) = limits::check_password_lock(cx, email.as_str(), user_id).await {
        record_failure(cx, user_id).await;
        return Err(error);
    }
    let stored = match &user {
        Some(user) => store.find_password(user.id).await?,
        None => None,
    };
    let password = normalize(&input.password.0);
    let (Some(user), Some(stored)) = (user, stored) else {
        // CRY-9, QA-7: an unknown user costs one password hash, as a known user does.
        hash_password(cx.auth(), config.argon2, &Secret::new(String::from(DUMMY))).await?;
        // ARC-7, PLT-2: the count comes before the sink. A slow sink does not delay the lock.
        let counted = limits::count_password_failure(cx, email.as_str(), user_id).await;
        record_failure(cx, user_id).await;
        counted?;
        return Err(AuthError::new(ErrorCode::InvalidCredentials));
    };
    let verdict = verify_password(cx.auth(), config.argon2, &stored.hash, &password).await;
    let Verdict::Match { needs_rehash } = verdict else {
        // ARC-7, PLT-2: the count comes before the sink. A slow sink does not delay the lock.
        let counted = limits::count_password_failure(cx, email.as_str(), user_id).await;
        record_failure(cx, user_id).await;
        counted?;
        return Err(AuthError::new(ErrorCode::InvalidCredentials));
    };
    // SES-11: until the reset, a correct password gets the same generic error.
    if stored.reset_required_at.is_some() {
        record_failure(cx, user_id).await;
        return Err(AuthError::new(ErrorCode::InvalidCredentials));
    }
    // The hash that this request verified. A rehash in this request does not change it.
    let mut verified = stored.hash.clone();
    // CRY-9, CRD-2: weaker stored parameters get a new hash in the same request.
    if needs_rehash {
        let row = StoredPassword {
            hash: hash_password(cx.auth(), config.argon2, &password).await?,
            pepper_version: stored.pepper_version,
            reset_required_at: None,
            updated_at: now(cx.auth())?,
        };
        if store.rehash_password(user.id, &stored.hash, &row).await? {
            verified = row.hash;
        }
    }
    let attempt = Authenticated::new(user.id).persistent(input.remember_me);
    match complete_sign_in(cx, attempt).await {
        Ok(outcome) => {
            // CRD-6, SES-11: a password change keeps the known devices. Thus the feature reads
            // the password again after the write of the session. A change before this read
            // removes the sign-in here. A change after it deletes the session itself.
            let current = match store.find_password(user.id).await {
                Ok(current) => current,
                Err(error) => {
                    // Fail closed: the feature does not know the password row.
                    undo_sign_in(cx, user.id, &outcome, now(cx.auth())?)
                        .await
                        .or_else(|undone| match undone.code() {
                            ErrorCode::ChallengeConsumed => Ok(()),
                            _ => Err(undone),
                        })?;
                    return Err(error.into());
                }
            };
            // CRY-9: a concurrent correct sign-in can rehash the row. Thus the feature
            // verifies the password again against a different hash.
            // SES-11: a deny during the sign-in locks the password. A rehash keeps the mark.
            let correct = match current {
                Some(row) if row.reset_required_at.is_some() => false,
                Some(row) if row.hash == verified => true,
                Some(row) => matches!(
                    verify_password(cx.auth(), config.argon2, &row.hash, &password).await,
                    Verdict::Match { .. }
                ),
                None => false,
            };
            if !correct {
                let undone = undo_sign_in(cx, user.id, &outcome, now(cx.auth())?).await;
                // PLT-2: the kernel recorded a successful sign-in. This event shows the refusal.
                let failed = Event::new(EventKind::SignIn, Outcome::Failure)
                    .subject(user.id)
                    .method(AuthMethod::Password);
                record(cx, failed).await;
                return match undone {
                    Err(error) if error.code() != ErrorCode::ChallengeConsumed => Err(error),
                    _ => Err(AuthError::new(ErrorCode::InvalidCredentials)),
                };
            }
            sign_in_reply(cx, outcome)
        }
        Err(error) if error.code() == ErrorCode::EmailNotVerified => {
            // PLT-2: the event comes before the message. An error of the message keeps it.
            record_failure(cx, Some(user.id)).await;
            // SES-11, CRD-4: after a correct password, the link comes again.
            send_verification(cx, config, store, &user).await?;
            Err(error)
        }
        Err(error) => Err(error),
    }
}

/// Records a failed password sign-in about `user`, or with no subject for an address with
/// no account (PLT-2). The event contains no address and no password of the request.
async fn record_failure(cx: &Cx<'_>, user: Option<UserId>) {
    let mut failed = Event::new(EventKind::SignIn, Outcome::Failure).method(AuthMethod::Password);
    if let Some(user) = user {
        failed = failed.subject(user);
    }
    record(cx, failed).await;
}

/// Sends a new verification link for the address of the existing user `user`, in the
/// limits of the send class and of the recipient (SES-11, CRD-4, ARC-7).
///
/// Over a limit, the function sends no message, and the caller gets the same error.
async fn send_verification(
    cx: &Cx<'_>,
    config: &CredentialsConfig,
    store: &dyn CredentialStore,
    user: &User,
) -> Result<(), AuthError> {
    let Some(email) = &user.email else {
        return Ok(());
    };
    if limits::limit_address(cx, RateClass::Send).await.is_err()
        || !limits::limit_recipient(cx, email.as_str()).await
    {
        return Ok(());
    }
    send_verification_link(cx, config, store, user, email.clone()).await
}

/// Writes a new verification link for the address `email` of `user`, and sends it (CRD-4).
///
/// If the address is now verified or is a different address, the function writes nothing and
/// sends nothing.
///
/// The caller examines the limits (ARC-7).
pub(crate) async fn send_verification_link(
    cx: &Cx<'_>,
    config: &CredentialsConfig,
    store: &dyn CredentialStore,
    user: &User,
    email: Email,
) -> Result<(), AuthError> {
    let auth = cx.auth();
    let now = now(auth)?;
    let link_token = new_token(auth)?;
    let expires_at = after(now, VERIFICATION_LIFETIME)?;
    let challenge = Challenge {
        id: new_id(auth, now, ChallengeId::new)?,
        purpose: ChallengePurpose::EmailVerification,
        user_id: Some(user.id),
        secret_digest: Some(token::digest(&link_token)),
        attempts: 0,
        max_attempts: auth.session_config().max_attempts,
        created_at: now,
        expires_at,
        consumed_at: None,
        denied_after_sign_in: None,
    };
    // CRD-4: the new link ends the earlier links of the account.
    if !store.renew_verification_link(&challenge, &email).await? {
        return Ok(());
    }
    let message = VerifyEmail {
        to: email,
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
