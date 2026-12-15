//! The examination of the rule "a second factor is necessary" (TFA-8).
//!
//! Each function of the kernel that makes a session for a user asks this module.

use pqauth_types::UserId;

use crate::context::Cx;
use crate::contracts::{FactorKind, SecondFactorRule, has_second_factor};
use crate::error::AuthError;
use crate::session::{AuthMethod, MethodRecord};
use crate::sessions::assurance;

/// Gives `true` if the methods of a sign-in satisfy `rule` (TFA-8, SES-4).
///
/// The email link and the email code are one factor with the same mailbox. Thus two proofs of
/// the mailbox do not satisfy a rule. A handoff is not a factor (PWL-7).
pub(crate) fn methods_satisfy(rule: SecondFactorRule, methods: &[MethodRecord]) -> bool {
    match rule {
        SecondFactorRule::NotNecessary => true,
        SecondFactorRule::Necessary => {
            let factors: Vec<MethodRecord> = methods
                .iter()
                .copied()
                .filter(|record| record.method != AuthMethod::Handoff)
                .collect();
            assurance(&factors) >= 2
        }
        SecondFactorRule::NecessaryNotMailbox => methods
            .iter()
            .any(|record| matches!(record.method, AuthMethod::Totp | AuthMethod::RecoveryCode)),
    }
}

/// Gives `true` if `user` has a second factor that `rule` accepts after the first factor of
/// `methods` (TFA-8).
///
/// The email code is such a factor only if a feature has it, the address of the user is
/// verified, and the first factor is a password or a provider (TFA-6, SES-4).
///
/// # Errors
///
/// Returns the error of a feature.
pub(crate) async fn has_accepted_factor(
    cx: &Cx<'_>,
    user: UserId,
    rule: SecondFactorRule,
    methods: &[MethodRecord],
) -> Result<bool, AuthError> {
    if has_second_factor(cx, user).await? {
        return Ok(true);
    }
    let not_mailbox = methods
        .iter()
        .any(|record| matches!(record.method, AuthMethod::Password | AuthMethod::Provider));
    if rule == SecondFactorRule::NecessaryNotMailbox || !not_mailbox {
        return Ok(false);
    }
    for verifier in cx.auth().contracts().factor_verifiers() {
        if verifier.kind() == FactorKind::EmailCode && verifier.available(cx, user).await? {
            return Ok(true);
        }
    }
    Ok(false)
}
