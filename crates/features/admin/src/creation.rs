//! The creation of a user by an administrator, and the links to set a password (ADM-4).

use pqauth_core::events::{Event, EventKind, GlobalRolesChange, Outcome, record};
use pqauth_core::limits;
use pqauth_core::mail::OutboundEmail;
use pqauth_core::store::StoreError;
use pqauth_core::user::User;
use pqauth_core::users::{NewUser, SignUpSource, create_user_with, parse_email};
use pqauth_core::{AuthError, Cx, ErrorCode};
use pqauth_types::{Email, Timestamp};

use crate::access::{ATTEMPTS, By, OwnAccount, busy};
use crate::feature::Service;
use crate::store::{Authority, NewAccount, Written};
use crate::support::{send_later, user_id};
use crate::types::{CreateUserInput, CreatedUser, UserInput};
use crate::users::checked_name;

/// A creation that the feature validated.
pub(crate) struct Creation {
    pub(crate) email: Email,
    pub(crate) name: Option<String>,
    /// The global roles, in alphabetical sequence with no duplicate.
    pub(crate) roles: Vec<String>,
    pub(crate) send_link: bool,
}

impl Service {
    /// Creates a user and sends the link to set a first password (ADM-4).
    pub(crate) async fn create_user(
        &self,
        cx: &Cx<'_>,
        by: By,
        input: CreateUserInput,
    ) -> Result<CreatedUser, AuthError> {
        if !input.roles.is_empty() {
            self.need(&by, "user:set_role")?;
        }
        let creation = Creation {
            email: parse_email(&input.email)?,
            name: input.name.map(checked_name).transpose()?,
            roles: self.checked_roles(input.roles)?,
            send_link: input.send_link,
        };
        let (user, message) = self.create(cx, by, creation).await?;
        if let Some(message) = message {
            send_later(cx.auth(), message);
        }
        Ok(CreatedUser { id: user.id })
    }

    /// Gives `true` if a deleted account has the address `email` (ADM-4, STO-19).
    pub(crate) async fn is_address_of_deleted(&self, email: &Email) -> Result<bool, AuthError> {
        let found = self.store.find_deleted_user_id_by_email(email).await?;
        Ok(found.is_some())
    }

    /// Writes the user, the global roles and the link in one batch, and emits the events. The
    /// caller must send the message. It is `None` with no link (ADM-4, STO-3).
    pub(crate) async fn create(
        &self,
        cx: &Cx<'_>,
        mut by: By,
        creation: Creation,
    ) -> Result<(User, Option<OutboundEmail>), AuthError> {
        let Creation {
            email,
            name,
            roles,
            send_link,
        } = creation;
        self.examine_new_roles(&by, &roles)?;
        // The batch also examines the address. This check comes before the mailer, the limit and
        // the hook. A deleted account also has its address (STO-19).
        if self.store.find_user_id_by_email(&email).await?.is_some()
            || self.is_address_of_deleted(&email).await?
        {
            return Err(AuthError::new(ErrorCode::AlreadyExists));
        }
        let links = cx.auth().contracts().password_links();
        let links = links.filter(|_| send_link);
        if links.is_some() {
            if cx.auth().mailer().is_none() {
                return Err(AuthError::new(ErrorCode::Unavailable));
            }
            limits::check_recipient(&by.cx(cx), email.as_str()).await?;
        }
        let action = by.cx(cx);
        let mut message = None;
        // An error of the access, which the batch found. It is not an error of the store.
        let mut stopped = None;
        let new = NewUser {
            email: Some(email),
            email_verified: false,
            name,
        };
        let write = async |user: User, at: Timestamp| {
            let link = match links.map(|links| links.invitation(&action, &user, at)) {
                Some(Ok(invitation)) => {
                    message = Some(invitation.message);
                    Some(invitation.challenge)
                }
                Some(Err(error)) => {
                    stopped = Some(error);
                    return Err(StoreError::Unavailable);
                }
                None => None,
            };
            for _ in 0..ATTEMPTS {
                let authority = match &by {
                    By::System => None,
                    By::Administrator { id, roles, .. } => Some(Authority { caller: *id, roles }),
                };
                let new = NewAccount {
                    user: &user,
                    roles: &roles,
                    link: link.as_ref(),
                    authority,
                };
                if self.store.create_account(new, at).await? == Written::Done(()) {
                    return Ok(());
                }
                let again = self
                    .again(cx, core::mem::replace(&mut by, By::System))
                    .await;
                let examined = again.and_then(|again| {
                    self.examine_new_roles(&again, &roles)?;
                    Ok(again)
                });
                match examined {
                    Ok(again) => by = again,
                    Err(error) => {
                        stopped = Some(error);
                        return Err(StoreError::Unavailable);
                    }
                }
            }
            stopped = Some(busy());
            Err(StoreError::Unavailable)
        };
        let created = create_user_with(&action, new, SignUpSource::ServerApi, write).await;
        if let Some(error) = stopped {
            return Err(error);
        }
        let user = created?;
        if !roles.is_empty() {
            let change = GlobalRolesChange {
                before: Vec::new(),
                after: roles,
            };
            let event = Event::new(EventKind::GlobalRolesChanged(change), Outcome::Success);
            record(&action, event.subject(user.id)).await;
        }
        Ok((user, message))
    }

    /// Sends a link to set a password to a user (ADM-4, CRD-5).
    pub(crate) async fn reset_password(
        &self,
        cx: &Cx<'_>,
        by: &By,
        input: &UserInput,
    ) -> Result<(), AuthError> {
        let found = self.active(cx, user_id(&input.id)?).await?;
        self.examine(by, &found, &[], OwnAccount::Permitted)?;
        let Some(links) = cx.auth().contracts().password_links() else {
            return Err(AuthError::new(ErrorCode::Unavailable)
                .with_detail("No feature with passwords is in the builder."));
        };
        let action = by.cx(cx);
        links.send(&action, &found.user).await?;
        let event = Event::new(EventKind::PasswordResetSent, Outcome::Success);
        record(&action, event.subject(found.user.id)).await;
        Ok(())
    }
}
