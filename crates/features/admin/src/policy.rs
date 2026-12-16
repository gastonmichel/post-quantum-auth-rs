//! The rules for a user with a global role (TFA-5, TFA-8), and the first administrator (ADM-4).
//!
//! Each row in the table of the global roles counts, also a role that is not in the
//! configuration.

use pqauth_core::contracts::{
    AddedAdministrator, AdministratorAccess, Administrators, SecondFactorRequirement,
    SecondFactorRule, SecondFactorSkipPolicy,
};
use pqauth_core::events::{Event, EventKind, Outcome, record};
use pqauth_core::mail::OutboundEmail;
use pqauth_core::ports::BoxFuture;
use pqauth_core::users::parse_email;
use pqauth_core::{AuthError, Cx, ErrorCode};
use pqauth_types::{Email, UserId};

use crate::access::{ATTEMPTS, By, Rule, busy};
use crate::creation::Creation;
use crate::feature::Service;
use crate::store::{ADMIN, StoredUser, Target};
use crate::support::{now, send_now};

impl Service {
    async fn is_administrator(&self, user: UserId) -> Result<bool, AuthError> {
        Ok(!self.store.find_global_roles(user).await?.is_empty())
    }
}

impl Service {
    /// Creates a user with the role `admin`, and sends the link to set a password (ADM-4).
    async fn create_administrator(
        &self,
        cx: &Cx<'_>,
        email: &Email,
    ) -> Result<AddedAdministrator, AuthError> {
        let creation = Creation {
            email: parse_email(email.as_str())?,
            name: None,
            roles: vec![ADMIN.to_owned()],
            send_link: true,
        };
        let (_, message) = self.create(cx, By::System, creation).await?;
        // The process of the command can stop after the call. Thus the call waits for the mailer.
        let link_sent = match message {
            Some(message) => send_now(cx.auth(), &message).await,
            None => false,
        };
        Ok(AddedAdministrator::Created { link_sent })
    }

    /// Sends the second link to set a first password, and waits for the mailer (ADM-4). Emits the
    /// event only if the mailer accepted the message.
    async fn send_again(
        &self,
        cx: &Cx<'_>,
        user: UserId,
        message: &OutboundEmail,
    ) -> AddedAdministrator {
        let link_sent = send_now(cx.auth(), message).await;
        if link_sent {
            let event = Event::new(EventKind::PasswordResetSent, Outcome::Success);
            record(&By::System.cx(cx), event.subject(user)).await;
        }
        AddedAdministrator::Invited { link_sent }
    }
}

impl SecondFactorSkipPolicy for Service {
    fn never_skips<'a>(
        &'a self,
        _cx: &'a Cx<'a>,
        user: UserId,
    ) -> BoxFuture<'a, Result<bool, AuthError>> {
        Box::pin(self.is_administrator(user))
    }
}

impl SecondFactorRequirement for Service {
    fn rule<'a>(
        &'a self,
        _cx: &'a Cx<'a>,
        user: UserId,
    ) -> BoxFuture<'a, Result<SecondFactorRule, AuthError>> {
        Box::pin(async move {
            Ok(if !self.is_administrator(user).await? {
                SecondFactorRule::NotNecessary
            } else if self.config.accept_email_code {
                SecondFactorRule::Necessary
            } else {
                SecondFactorRule::NecessaryNotMailbox
            })
        })
    }
}

/// The management routes of a different feature use the rules of the admin routes (OAP-11).
impl AdministratorAccess for Service {
    fn examine<'a>(
        &'a self,
        cx: &'a Cx<'a>,
        permission: &'static str,
        changes: bool,
    ) -> BoxFuture<'a, Result<UserId, AuthError>> {
        Box::pin(async move {
            let rule = Rule {
                permission,
                changes,
            };
            // The kernel does not call the contract for the system, which is no administrator.
            let by = self.access(cx, rule).await?;
            by.id()
                .ok_or_else(|| AuthError::new(ErrorCode::Unauthenticated))
        })
    }
}

impl Administrators for Service {
    fn add<'a>(
        &'a self,
        cx: &'a Cx<'a>,
        email: &'a Email,
    ) -> BoxFuture<'a, Result<AddedAdministrator, AuthError>> {
        Box::pin(async move {
            // CRD-1: an international domain has its ASCII form in the store.
            let parsed = parse_email(email.as_str());
            let email = parsed.as_ref().unwrap_or(email);
            for _ in 0..ATTEMPTS {
                let Some(user) = self.store.find_user_id_by_email(email).await? else {
                    if self.is_address_of_deleted(email).await? {
                        return Ok(AddedAdministrator::Deleted);
                    }
                    match self.create_administrator(cx, email).await {
                        // A different request created the user after the search. The next search
                        // finds this user.
                        Err(error) if error.code() == ErrorCode::AlreadyExists => continue,
                        created => return created,
                    }
                };
                // A different request can change the address after the search. Then the server
                // looks for the address again.
                let found = self.store.find_any_user(user, now(cx.auth())?).await?;
                let Some(found) = found.filter(|found| has_address(found, email)) else {
                    continue;
                };
                // With an address that is not verified, only a user with no method to sign in can get
                // the role. This user gets the link again.
                let mut invitation = None;
                if found.user.email_verified_at.is_none() {
                    let Some(links) = cx.auth().contracts().password_links() else {
                        return Ok(AddedAdministrator::NotVerified);
                    };
                    match links.invite_again(cx, &found.user).await {
                        Ok(Some(message)) => invitation = Some(message),
                        Ok(None) => return Ok(AddedAdministrator::NotVerified),
                        // The user changed after the read. Then the server reads the user again.
                        Err(error)
                            if matches!(
                                error.code(),
                                ErrorCode::Conflict | ErrorCode::NotFound
                            ) =>
                        {
                            continue;
                        }
                        Err(error) => return Err(error),
                    }
                }
                let mut roles = found.roles.clone();
                roles.push(ADMIN.to_owned());
                roles.sort_unstable();
                roles.dedup();
                let target = Target {
                    seen: Some(&found.user),
                    ..By::System.target(&found)
                };
                if self.write_roles(cx, &By::System, target, &roles).await? {
                    // The message goes to the user only after the write of the role.
                    return Ok(match invitation {
                        Some(message) => self.send_again(cx, found.user.id, &message).await,
                        None => AddedAdministrator::Done,
                    });
                }
            }
            Err(busy())
        })
    }
}

/// Gives `true` if the user is not deleted and has the address `email`. The letter case has no
/// effect (CRD-1).
fn has_address(found: &StoredUser, email: &Email) -> bool {
    let address = found.user.email.as_ref();
    found.deleted_at.is_none()
        && address.is_some_and(|a| a.as_str().to_lowercase() == email.as_str().to_lowercase())
}
