//! The access to an admin route, and the rule for the roles of the two users (ADM-1).
//!
//! Each operation of the feature calls [`Service::access`] before it decodes the input. Thus a
//! person with no permission learns nothing about a user.

use core::time::Duration;

use pqauth_access::{Permission, PermissionSet};
use pqauth_core::contracts::{StepUpMethod, check_account};
use pqauth_core::route::Requirement;
use pqauth_core::session::{AuthMethod, ResolvedSession};
use pqauth_core::sessions::{require, session_methods};
use pqauth_core::step_up::step_up_methods;
use pqauth_core::{AuthError, Cx, ErrorCode};
use pqauth_types::{Timestamp, UserId};

use crate::feature::Service;
use crate::store::{Authority, StoredUser, Target};
use crate::support::{denied, internal, now};

/// The count of times that a change reads the roles again after a different change (ADM-1).
pub(crate) const ATTEMPTS: usize = 3;

/// What an operation must have (ADM-1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Rule {
    /// The global permission.
    pub(crate) permission: &'static str,
    /// `true` for an operation that changes state. It must have a fresh proof.
    pub(crate) changes: bool,
}

/// Who calls an operation.
#[derive(Debug)]
pub(crate) enum By {
    /// The application, with `auth.admin()`. No permission is necessary.
    System,
    /// An administrator who passed [`Service::access`].
    Administrator {
        id: UserId,
        /// The global roles, in alphabetical sequence.
        roles: Vec<String>,
        /// The rule that the administrator satisfied.
        rule: Rule,
    },
}

impl By {
    /// Gives the administrator.
    pub(crate) fn id(&self) -> Option<UserId> {
        match self {
            Self::System => None,
            Self::Administrator { id, .. } => Some(*id),
        }
    }

    /// Gives the context of the action. Its events have the correct actor (PLT-2).
    pub(crate) fn cx<'a>(&self, request: &Cx<'a>) -> Cx<'a> {
        match self {
            Self::System => Cx::system(request.auth()),
            Self::Administrator { id, .. } => Cx::administrator(request, *id),
        }
    }

    /// Gives the values that the batch compares (ADM-1).
    pub(crate) fn target<'a>(&'a self, found: &'a StoredUser) -> Target<'a> {
        let authority = match self {
            Self::System => None,
            Self::Administrator { id, roles, .. } => Some(Authority { caller: *id, roles }),
        };
        Target {
            user: found.user.id,
            roles: &found.roles,
            authority,
            seen: None,
        }
    }
}

/// The rule for an action of an administrator on the own account (ADM-1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OwnAccount {
    /// The administrator can do the action, for example a change of the own name.
    Permitted,
    /// The action gives `conflict`. Thus the last administrator cannot lock all persons out.
    Refused,
}

/// The error when the roles changed at each attempt (ADM-1).
pub(crate) fn busy() -> AuthError {
    AuthError::new(ErrorCode::Conflict)
        .with_detail("a different change of the user occurred at the same time")
}

impl Service {
    /// Examines the access to an operation, in the sequence of ADM-1: a session, the permission,
    /// no classical method, and the second factor. Each operation uses this function.
    pub(crate) async fn access(&self, cx: &Cx<'_>, rule: Rule) -> Result<By, AuthError> {
        if cx.is_system() {
            return Ok(By::System);
        }
        require(cx, Requirement::Session)?;
        let Some(resolved) = cx.session() else {
            return Err(AuthError::new(ErrorCode::Unauthenticated));
        };
        let id = resolved.user.id;
        let roles = self.store.find_global_roles(id).await?;
        if !holds(&self.held(&roles), rule.permission)? {
            return Err(denied());
        }
        if resolved.session.classical && !self.config.accept_classical {
            return Err(denied().with_detail("the session has a classical method"));
        }
        self.examine_factor(cx, resolved, rule.changes).await?;
        Ok(By::Administrator { id, roles, rule })
    }

    /// Examines the access again after a batch found different roles (ADM-1).
    pub(crate) async fn again(&self, cx: &Cx<'_>, by: By) -> Result<By, AuthError> {
        match by {
            By::System => Ok(By::System),
            By::Administrator { id, rule, .. } => {
                // ADM-2: a ban of the administrator also makes the batch stale.
                check_account(cx, id).await?;
                self.access(cx, rule).await
            }
        }
    }

    /// Examines a permission that only one part of an operation must have.
    pub(crate) fn need(&self, by: &By, permission: &str) -> Result<(), AuthError> {
        match by {
            By::Administrator { roles, .. } if !holds(&self.held(roles), permission)? => {
                Err(denied())
            }
            _ => Ok(()),
        }
    }

    /// Examines an action on the user `found` (ADM-1).
    ///
    /// The administrator must hold each permission of the user. For a role change, the
    /// administrator must also hold each permission of `new_roles`. `own` is the rule for the own
    /// account. Each action on a user uses this function, before its batch.
    pub(crate) fn examine(
        &self,
        by: &By,
        found: &StoredUser,
        new_roles: &[String],
        own: OwnAccount,
    ) -> Result<(), AuthError> {
        let By::Administrator { id, roles, .. } = by else {
            return Ok(());
        };
        if found.user.id == *id && own == OwnAccount::Refused {
            return Err(AuthError::new(ErrorCode::Conflict)
                .with_detail("an administrator cannot do this action on the own account"));
        }
        let held = self.held(roles);
        if self.held(&found.roles).is_subset(&held) && self.held(new_roles).is_subset(&held) {
            Ok(())
        } else {
            Err(denied())
        }
    }

    /// Examines the roles of a new user (ADM-1, ADM-4). The administrator must have
    /// `user:set_role` and each permission of `roles`. With no role, only `user:create` is necessary.
    pub(crate) fn examine_new_roles(&self, by: &By, roles: &[String]) -> Result<(), AuthError> {
        let By::Administrator { roles: own, .. } = by else {
            return Ok(());
        };
        if roles.is_empty() {
            return Ok(());
        }
        self.need(by, "user:set_role")?;
        if self.held(roles).is_subset(&self.held(own)) {
            Ok(())
        } else {
            Err(denied())
        }
    }

    fn held(&self, roles: &[String]) -> PermissionSet {
        self.config.access.held_permissions(roles)
    }

    /// Examines the second factor of the session (ADM-1, TFA-8). For a change, the proof must
    /// also be fresh (SES-5).
    async fn examine_factor(
        &self,
        cx: &Cx<'_>,
        resolved: &ResolvedSession,
        changes: bool,
    ) -> Result<(), AuthError> {
        if !self.config.require_second_factor {
            if !changes || require(cx, Requirement::FreshSession).is_ok() {
                return Ok(());
            }
            return Err(self
                .reauthenticate(cx, resolved, Requirement::FreshSession)
                .await);
        }
        let strong = resolved.session.assurance >= 2
            && (!changes || require(cx, Requirement::FreshSecondFactor).is_ok())
            && (self.config.accept_email_code
                || self.has_strict_proof(cx, resolved, changes).await?);
        if strong {
            return Ok(());
        }
        Err(self
            .reauthenticate(cx, resolved, Requirement::FreshSecondFactor)
            .await)
    }

    /// Gives `true` if the session has a proof of a TOTP code, of a recovery code or of a passkey
    /// with user verification. An email code also gives assurance 2, but it does not satisfy the
    /// strict rule (TFA-8).
    ///
    /// The session does not keep the flag of the user verification (PKY-10). Thus a passkey
    /// proof counts only at assurance 2 and with no email link or email code in the session.
    async fn has_strict_proof(
        &self,
        cx: &Cx<'_>,
        resolved: &ResolvedSession,
        fresh: bool,
    ) -> Result<bool, AuthError> {
        let now = now(cx.auth())?;
        let fresh_for = cx.auth().session_config().fresh_for;
        let methods = session_methods(cx, resolved).await?;
        let mailbox = methods
            .iter()
            .any(|r| matches!(r.method, AuthMethod::EmailLink | AuthMethod::EmailCode));
        let passkey = resolved.session.assurance >= 2 && !mailbox;
        for record in methods {
            let strict = matches!(record.method, AuthMethod::Totp | AuthMethod::RecoveryCode)
                || (passkey && record.method == AuthMethod::Passkey);
            if strict && (!fresh || is_fresh(record.at, fresh_for, now)?) {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Makes the error with only the factors that the rule accepts (SES-5, TFA-8).
    async fn reauthenticate(
        &self,
        cx: &Cx<'_>,
        resolved: &ResolvedSession,
        requirement: Requirement,
    ) -> AuthError {
        // If the list cannot be read, it is empty. Thus the answer does not change, and it never
        // shows a factor that the rule does not accept.
        let methods = step_up_methods(cx, resolved.user.id, requirement).await;
        let mut methods = methods.unwrap_or_default();
        if self.config.require_second_factor && !self.config.accept_email_code {
            methods.retain(|method| *method != StepUpMethod::EmailCode);
        }
        AuthError::new(ErrorCode::ReauthenticationRequired).with_methods(methods)
    }
}

fn holds(held: &PermissionSet, permission: &str) -> Result<bool, AuthError> {
    let permission: Permission = permission.parse().map_err(|_| internal())?;
    Ok(held.contains(&permission))
}

/// Gives `true` if a proof at `at` is fresh at `now` (SES-5).
fn is_fresh(at: Timestamp, fresh_for: Duration, now: Timestamp) -> Result<bool, AuthError> {
    let fresh_for = i64::try_from(fresh_for.as_micros()).map_err(|_| internal())?;
    let until = at
        .unix_micros()
        .checked_add(fresh_for)
        .ok_or_else(internal)?;
    Ok(now.unix_micros() < until)
}
