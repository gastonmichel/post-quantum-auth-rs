//! `POST /v1/sign-in/password`: password sign-in (SES-10, SES-11, CRY-9, ARC-7, QA-7).

use pqauth_core::contracts::Authenticated;
use pqauth_core::limits;
use pqauth_core::operation::{Operation, OperationId, Reply};
use pqauth_core::sign_in::{SignInOutput, complete_sign_in, sign_in_reply};
use pqauth_core::{AuthError, Cx, ErrorCode};
use pqauth_crypto::password::Verdict;
use pqauth_types::Secret;
use serde::Deserialize;

use crate::config::CredentialsConfig;
use crate::policy::normalize;
use crate::sign_up::parse_email;
use crate::store::{CredentialStore, StoredPassword};
use crate::support::{SecretText, hash_password, now, verify_password};

/// The fixed dummy password that the server hashes for an unknown user (CRY-9).
const DUMMY: &str = "pqauth dummy password for an unknown user";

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
    }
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
    limits::check_password_lock(cx, email.as_str(), user_id).await?;
    let stored = match &user {
        Some(user) => store.find_password(user.id).await?,
        None => None,
    };
    let password = normalize(&input.password.0);
    let (Some(user), Some(stored)) = (user, stored) else {
        // CRY-9, QA-7: an unknown user costs one password hash, as a known user does.
        hash_password(cx.auth(), config.argon2, &Secret::new(String::from(DUMMY))).await?;
        limits::count_password_failure(cx, email.as_str(), user_id).await?;
        return Err(AuthError::new(ErrorCode::InvalidCredentials));
    };
    let verdict = verify_password(cx.auth(), config.argon2, &stored.hash, &password).await;
    let Verdict::Match { needs_rehash } = verdict else {
        limits::count_password_failure(cx, email.as_str(), user_id).await?;
        return Err(AuthError::new(ErrorCode::InvalidCredentials));
    };
    // SES-11: until the reset, a correct password gets the same generic error.
    if stored.reset_required_at.is_some() {
        return Err(AuthError::new(ErrorCode::InvalidCredentials));
    }
    // CRY-9, CRD-2: weaker stored parameters get a new hash in the same request.
    if needs_rehash {
        let row = StoredPassword {
            hash: hash_password(cx.auth(), config.argon2, &password).await?,
            pepper_version: stored.pepper_version,
            reset_required_at: None,
            updated_at: now(cx.auth())?,
        };
        store.rehash_password(user.id, &stored.hash, &row).await?;
    }
    let outcome = complete_sign_in(cx, Authenticated::new(user.id)).await?;
    sign_in_reply(cx, outcome)
}
