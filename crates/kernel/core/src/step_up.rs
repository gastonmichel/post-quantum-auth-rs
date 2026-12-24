//! The methods that complete a step-up, and the account check of the two weak methods (SES-5).
//!
//! The kernel gets each value from the contracts of the features. Thus it reads no table of
//! a feature (ARC-5).

use pqauth_types::UserId;

use crate::context::Cx;
use crate::contracts::{FactorKind, StepUpMethod, has_second_factor, step_up_offers};
use crate::error::{AuthError, ErrorCode};
use crate::route::Requirement;
use crate::sessions::email_code_is_second_factor;

/// Gives the methods that `user` can use at this time for a step-up to `requirement` (SES-5).
///
/// The email link and the provider show only for an account with no password and no second
/// factor. The passkey shows for each user with a passkey (PKY-12). The email code shows only for an account with no second factor, in a session with a
/// password or a provider (TFA-6). For [`Requirement::FreshSecondFactor`], the list has only
/// second factors.
///
/// # Errors
///
/// Returns the error of a feature, for example an internal error of its store.
pub async fn step_up_methods(
    cx: &Cx<'_>,
    user: UserId,
    requirement: Requirement,
) -> Result<Vec<StepUpMethod>, AuthError> {
    Ok(examine(cx, user, requirement).await?.methods)
}

/// Examines that `user` can do a step-up with an email link or with a provider: the account
/// has no password and no second factor (SES-5).
///
/// A feature calls this function two times: at the start and at the end of the step-up.
///
/// # Errors
///
/// Returns `reauthentication_required` with the correct list for an account with a password
/// or a second factor, and the error of a feature.
pub async fn check_weak_step_up(cx: &Cx<'_>, user: UserId) -> Result<(), AuthError> {
    let account = examine(cx, user, Requirement::FreshSession).await?;
    if account.weak {
        return Ok(());
    }
    Err(AuthError::new(ErrorCode::ReauthenticationRequired).with_methods(account.methods))
}

/// Adds the list of the methods to a `reauthentication_required` error that has no list
/// (SES-5). A different error stays the same.
///
/// `requirement` is the requirement of the route. If the list cannot be read, the error stays
/// with no list. Thus a failed read does not change the answer.
pub async fn with_step_up_methods(
    cx: &Cx<'_>,
    error: AuthError,
    requirement: Requirement,
) -> AuthError {
    if error.code() != ErrorCode::ReauthenticationRequired || error.methods().is_some() {
        return error;
    }
    let Some(resolved) = cx.session() else {
        return error;
    };
    match step_up_methods(cx, resolved.user.id, requirement).await {
        Ok(methods) => error.with_methods(methods),
        Err(_) => error,
    }
}

/// The step-up methods of an account.
struct Account {
    /// The methods that the user can use at this time, in the sequence of the list.
    methods: Vec<StepUpMethod>,
    /// `true` for an account with no password and no second factor.
    weak: bool,
}

/// Gives `true` if the session of the request is a session of `user` in which an email code is a
/// second factor (TFA-6).
async fn after_other_factor(cx: &Cx<'_>, user: UserId) -> Result<bool, AuthError> {
    match cx.session().filter(|resolved| resolved.user.id == user) {
        Some(resolved) => email_code_is_second_factor(cx, resolved).await,
        None => Ok(false),
    }
}

async fn examine(
    cx: &Cx<'_>,
    user: UserId,
    requirement: Requirement,
) -> Result<Account, AuthError> {
    let mut methods = Vec::new();
    let second_factor = has_second_factor(cx, user).await?;
    for verifier in cx.auth().contracts().factor_verifiers() {
        let method = match verifier.kind() {
            FactorKind::Totp if second_factor => StepUpMethod::Totp,
            FactorKind::RecoveryCode if second_factor => StepUpMethod::RecoveryCode,
            // TFA-6: the email code is not for a user with a second factor, and it is a second
            // factor only after a password or a provider.
            FactorKind::EmailCode if !second_factor && after_other_factor(cx, user).await? => {
                StepUpMethod::EmailCode
            }
            // PKY-12: each user with a passkey can use it, also if it is not a second factor.
            FactorKind::Passkey => StepUpMethod::Passkey,
            _ => continue,
        };
        if verifier.available(cx, user).await? {
            methods.push(method);
        }
    }
    let offers = step_up_offers(cx, user).await?;
    let password = offers
        .iter()
        .any(|offer| offer.method == StepUpMethod::Password);
    let weak = !password && !second_factor;
    if requirement != Requirement::FreshSecondFactor {
        let shown = offers
            .iter()
            .filter(|offer| offer.usable && (weak || offer.method == StepUpMethod::Password));
        methods.extend(shown.map(|offer| offer.method));
    }
    methods.sort_unstable();
    Ok(Account { methods, weak })
}
