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
        SecondFactorRule::NecessaryNotMailbox => {
            // PKY-12: a passkey after a different first factor is not the mailbox.
            let factors: Vec<MethodRecord> = methods
                .iter()
                .copied()
                .filter(|record| record.method != AuthMethod::Handoff)
                .collect();
            let passkey = factors.iter().any(|r| r.method == AuthMethod::Passkey);
            methods
                .iter()
                .any(|record| matches!(record.method, AuthMethod::Totp | AuthMethod::RecoveryCode))
                || (passkey && assurance(&factors) >= 2)
        }
    }
}

/// Gives `true` if a session at `assurance` with `methods` has the proof of a passkey that the
/// strict rule accepts (PKY-10, PKY-12, TFA-8).
///
/// Each session with the method `passkey` and assurance 2 has two proofs, and one of them is not
/// the mailbox. A passkey with user verification is two proofs alone. A passkey without it gets
/// assurance 2 only with a method that is not a passkey: a second factor after a different first
/// factor, or a step-up in a session that has such a method. A password step-up and an email code
/// after a passkey do not raise the assurance (SES-5, TFA-6).
pub(crate) fn verified_passkey(assurance: u8, methods: &[MethodRecord]) -> bool {
    let passkey = methods.iter().any(|r| r.method == AuthMethod::Passkey);
    assurance >= 2 && passkey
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
