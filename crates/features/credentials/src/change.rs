//! The password change and the first password: `POST /v1/password/change` and
//! `POST /v1/password/set` (CRD-6, SES-3, SES-6).

use pqauth_core::contracts::KernelEvent;
use pqauth_core::limits;
use pqauth_core::mail::PasswordChangeCause;
use pqauth_core::operation::{Operation, OperationId, Reply, SessionEffect};
use pqauth_core::sessions::{emit, rotate_token};
use pqauth_core::user::User;
use pqauth_core::{AuthError, Cx, ErrorCode};
use pqauth_crypto::password::Verdict;
use serde::Deserialize;

use crate::config::CredentialsConfig;
use crate::policy::normalize;
use crate::reset::notify_change;
use crate::store::{CredentialStore, StoredPassword};
use crate::support::{SecretText, hash_password, now, verify_password};
use crate::verify::{check_breach, rejected, violation_code};
use pqauth_core::store::StoreError;

/// The password change operation (CRD-6).
#[derive(Debug)]
pub struct ChangePassword;

impl Operation for ChangePassword {
    const ID: OperationId = OperationId::new("credentials.change_password");
    type Input = ChangePasswordInput;
    type Output = ();
}

/// The operation that sets a first password (CRD-6).
#[derive(Debug)]
pub struct SetPassword;

impl Operation for SetPassword {
    const ID: OperationId = OperationId::new("credentials.set_password");
    type Input = SetPasswordInput;
    type Output = ();
}

pqauth_core::described! {
    /// The input of the password change: the current password and the new password.
    #[derive(Debug, Deserialize)]
    pub struct ChangePasswordInput {
        /// The current password.
        pub current_password: SecretText,
        /// The new password.
        pub new_password: SecretText,
    }
}

pqauth_core::described! {
    /// The input of the first password.
    #[derive(Debug, Deserialize)]
    pub struct SetPasswordInput {
        /// The new password.
        pub password: SecretText,
    }
}

/// Changes the password of the user of the session (CRD-6, SES-3, SES-6).
///
/// The change revokes each other session of the user, and gives the session of the
/// request a new token. The known devices stay.
///
/// # Errors
///
/// Returns `unauthenticated` with no session, `invalid_credentials` for a wrong current
/// password and while the lock of the user applies (ARC-7), `validation_failed`,
/// `unavailable`, or an internal error.
pub async fn change_password(
    cx: &Cx<'_>,
    config: &CredentialsConfig,
    store: &dyn CredentialStore,
    input: ChangePasswordInput,
) -> Result<Reply<()>, AuthError> {
    let auth = cx.auth();
    let user = session_user(cx)?;
    // CRD-6, ARC-7: the change counts the wrong passwords of the user, as sign-in does.
    // A known device gives no exemption from the lock here. Only the sign-in has it.
    let identifier = user
        .email
        .as_ref()
        .map_or_else(|| user.id.to_string(), |email| email.as_str().to_owned());
    if limits::check_password_lock(cx, &identifier, None)
        .await
        .is_err()
    {
        return Err(AuthError::new(ErrorCode::InvalidCredentials));
    }
    let Some(stored) = store.find_password(user.id).await? else {
        return Err(AuthError::new(ErrorCode::InvalidCredentials));
    };
    let current = normalize(&input.current_password.0);
    let verdict = verify_password(auth, config.argon2, &stored.hash, &current).await;
    if !matches!(verdict, Verdict::Match { .. }) {
        limits::count_password_failure(cx, &identifier, Some(user.id)).await?;
        return Err(AuthError::new(ErrorCode::InvalidCredentials));
    }
    // ARC-5, SES-11: a password that a deny locked gives the same error as a wrong one.
    if stored.reset_required_at.is_some() {
        return Err(AuthError::new(ErrorCode::InvalidCredentials));
    }
    let row = new_password(cx, config, &user, &input.new_password).await?;
    let current_session = cx.session().map(|resolved| resolved.session.id);
    // CRD-6, STO-3: one batch writes the password, ends each pending sign-in and each open
    // reset link, and deletes the other sessions. A reset or a deny that completed after the
    // read wins (SES-11).
    let changed = store
        .complete_password_change_committed(user.id, &stored.hash, &row, current_session)
        .await?;
    let (Some(revoked), rows) = changed.into_parts() else {
        return Err(AuthError::new(ErrorCode::InvalidCredentials));
    };
    let mut events: Vec<KernelEvent> = revoked
        .into_iter()
        .map(KernelEvent::SessionRevoked)
        .collect();
    events.push(KernelEvent::PasswordChanged(user.id));
    // ARC-8: a listener runs after the write, and its failure does not fail the request.
    for event in &events {
        emit(cx, event).await;
    }
    // STO-3: the change is committed. Thus a step that fails does not stop the other steps, and
    // the first error comes after them. The error of a corrupt row is the first one.
    let rotated = rotate_token(cx).await;
    let notified = notify_change(cx, &user, PasswordChangeCause::Change, row.updated_at).await;
    rows?;
    let mut reply = Reply::new(());
    reply.effects.session = SessionEffect::Issue(rotated?);
    notified?;
    Ok(reply)
}

/// Sets the first password of the user of the session (CRD-6, SES-6).
///
/// The server revokes each other session of the user and sends the `PasswordChanged`
/// notice, as a password change does. The known devices stay.
///
/// # Errors
///
/// Returns `unauthenticated` with no session, `already_exists` when the user has a
/// password, `validation_failed`, `unavailable`, or an internal error.
pub async fn set_password(
    cx: &Cx<'_>,
    config: &CredentialsConfig,
    store: &dyn CredentialStore,
    input: SetPasswordInput,
) -> Result<Reply<()>, AuthError> {
    let user = session_user(cx)?;
    if store.find_password(user.id).await?.is_some() {
        return Err(AuthError::new(ErrorCode::AlreadyExists));
    }
    let row = new_password(cx, config, &user, &input.password).await?;
    let current_session = cx.session().map(|resolved| resolved.session.id);
    // CRD-6, STO-3: a first password is a new sign-in method. Thus one batch writes it and
    // deletes the other sessions.
    let (revoked, rows) = match store
        .complete_first_password_committed(user.id, &row, current_session)
        .await
    {
        Ok(revoked) => revoked.into_parts(),
        // CRD-6: a concurrent request wrote a password first.
        Err(StoreError::Constraint) => return Err(AuthError::new(ErrorCode::AlreadyExists)),
        Err(error) => return Err(error.into()),
    };
    // ARC-8: a listener runs after the write, and its failure does not fail the request.
    for session in revoked {
        emit(cx, &KernelEvent::SessionRevoked(session)).await;
    }
    emit(cx, &KernelEvent::PasswordChanged(user.id)).await;
    // CRD-6: the owner gets a notice, also when a different person has the session.
    let notified = notify_change(cx, &user, PasswordChangeCause::Change, row.updated_at).await;
    // STO-3: the error of a corrupt row is the first error. It comes after the steps.
    rows?;
    notified?;
    Ok(Reply::new(()))
}

/// Gives the user of the session of the request.
fn session_user(cx: &Cx<'_>) -> Result<User, AuthError> {
    cx.session()
        .map(|resolved| resolved.user.clone())
        .ok_or_else(|| AuthError::new(ErrorCode::Unauthenticated))
}

/// Checks a new password with the policy and the breach check, and gives its row (CRD-3,
/// CRD-7).
async fn new_password(
    cx: &Cx<'_>,
    config: &CredentialsConfig,
    user: &User,
    text: &SecretText,
) -> Result<StoredPassword, AuthError> {
    let password = normalize(&text.0);
    let policy = match &user.email {
        Some(email) => config.policy.check_for(&password, email),
        None => config.policy.check(&password),
    };
    if let Err(violation) = policy {
        return Err(rejected(violation_code(violation)));
    }
    check_breach(cx, config, &password).await?;
    let hash = hash_password(cx.auth(), config.argon2, &password).await?;
    Ok(StoredPassword {
        hash,
        pepper_version: None,
        reset_required_at: None,
        updated_at: now(cx.auth())?,
    })
}
