//! The check of the password for a step-up: `POST /v1/reauthenticate` (SES-5, ARC-7, CRY-9).

use std::sync::Arc;

use pqauth_core::contracts::PasswordVerifier;
use pqauth_core::limits;
use pqauth_core::ports::BoxFuture;
use pqauth_core::user::User;
use pqauth_core::{AuthError, Cx, ErrorCode};
use pqauth_crypto::password::Verdict;
use pqauth_types::Secret;

use crate::config::CredentialsConfig;
use crate::policy::normalize;
use crate::sign_in::DUMMY;
use crate::store::{CredentialStore, StoredPassword};
use crate::support::{hash_password, now, verify_password};

/// The `PasswordVerifier` contract of the feature (ARC-5, SES-5).
pub(crate) struct StepUpPasswords {
    pub(crate) config: CredentialsConfig,
    pub(crate) store: Arc<dyn CredentialStore>,
}

impl PasswordVerifier for StepUpPasswords {
    fn verify_password<'a>(
        &'a self,
        cx: &'a Cx<'a>,
        user: &'a User,
        password: &'a Secret<String>,
    ) -> BoxFuture<'a, Result<(), AuthError>> {
        Box::pin(verify(
            cx,
            &self.config,
            self.store.as_ref(),
            user,
            password,
        ))
    }
}

/// Verifies `password` with the limits, the lock and the cost of a password sign-in.
async fn verify(
    cx: &Cx<'_>,
    config: &CredentialsConfig,
    store: &dyn CredentialStore,
    user: &User,
    password: &Secret<String>,
) -> Result<(), AuthError> {
    // ARC-7: the keys of the counters have the address, as at a sign-in. Thus the two routes
    // share each count. A user with no address cannot sign in with a password.
    let identifier = user
        .email
        .as_ref()
        .map_or_else(|| user.id.to_string(), |email| email.as_str().to_owned());
    limits::limit_identifier(cx, &identifier).await?;
    limits::check_password_lock(cx, &identifier, Some(user.id)).await?;
    let Some(stored) = store.find_password(user.id).await? else {
        // CRY-9, QA-7: an account with no password costs one password hash too.
        hash_password(cx.auth(), config.argon2, &Secret::new(String::from(DUMMY))).await?;
        limits::count_password_failure(cx, &identifier, Some(user.id)).await?;
        return Err(AuthError::new(ErrorCode::InvalidCredentials));
    };
    let password = normalize(password);
    let verdict = verify_password(cx.auth(), config.argon2, &stored.hash, &password).await;
    let Verdict::Match { needs_rehash } = verdict else {
        limits::count_password_failure(cx, &identifier, Some(user.id)).await?;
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
    Ok(())
}
