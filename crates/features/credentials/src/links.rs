//! The links to set a password that an administrator sends (ADM-4, CRD-5).
//!
//! The module implements a contract of the kernel. Thus the admin feature does not depend on this
//! feature. A link is a usual link of the password reset: it uses the same challenge, the same
//! page and the same routes.

use core::time::Duration;
use std::sync::Arc;

use pqauth_core::challenge::{Challenge, ChallengePurpose};
use pqauth_core::contracts::{PasswordInvitation, PasswordLinks, has_first_factor_outside};
use pqauth_core::feature::FeatureId;
use pqauth_core::limits;
use pqauth_core::mail::{AdminPasswordReset, OutboundEmail, SetPasswordInvitation};
use pqauth_core::ports::BoxFuture;
use pqauth_core::store::StoreError;
use pqauth_core::user::User;
use pqauth_core::{Auth, AuthError, Cx, ErrorCode};
use pqauth_crypto::token;
use pqauth_types::{ChallengeId, Email, MessageId, Timestamp};

use crate::store::CredentialStore;
use crate::support::{after, new_id, new_token, now, send_mail};

/// The life of the link to set a first password (ADM-4).
const INVITATION_LIFETIME: Duration = Duration::from_hours(7 * 24);

/// The contract [`PasswordLinks`] of the feature.
pub(crate) struct AdministratorLinks {
    pub(crate) store: Arc<dyn CredentialStore>,
}

fn conflict(detail: &'static str) -> AuthError {
    AuthError::new(ErrorCode::Conflict).with_detail(detail)
}

/// Gives the address of `user`.
fn address(user: &User) -> Result<Email, AuthError> {
    let email = user.email.clone();
    email.ok_or_else(|| conflict("the user has no address"))
}

/// Makes the challenge and the text of a link for `user` (CRD-5). It writes nothing.
fn make_link(
    auth: &Auth,
    user: &User,
    at: Timestamp,
    life: Duration,
) -> Result<(Challenge, String), AuthError> {
    let secret = new_token(auth)?;
    let challenge = Challenge {
        id: new_id(auth, at, ChallengeId::new)?,
        purpose: ChallengePurpose::PasswordReset,
        user_id: Some(user.id),
        secret_digest: Some(token::digest(&secret)),
        attempts: 0,
        max_attempts: auth.session_config().max_attempts,
        created_at: at,
        expires_at: after(at, life)?,
        consumed_at: None,
        denied_after_sign_in: None,
    };
    let (base, page) = (
        auth.base_url().as_str(),
        &auth.session_config().password_reset_page,
    );
    let link = format!("{base}{page}?token={}", secret.expose_secret());
    Ok((challenge, link))
}

impl AdministratorLinks {
    /// Gives `true` if the user has a password.
    ///
    /// # Errors
    ///
    /// Returns `conflict` for a user with a method to sign in and an address that is not verified.
    /// The owner of the mailbox and the person who uses the account can be two persons (ADM-4).
    async fn has_password(&self, cx: &Cx<'_>, user: &User) -> Result<bool, AuthError> {
        let password = self.store.find_password(user.id).await?.is_some();
        if user.email_verified_at.is_none()
            && (password || has_first_factor_outside(cx, user.id, FeatureId::Credentials).await?)
        {
            return Err(conflict(
                "the address is not verified, and the user has a method to sign in",
            ));
        }
        Ok(password)
    }

    async fn send_link(&self, cx: &Cx<'_>, user: &User) -> Result<(), AuthError> {
        let message = self.write_link(cx, user).await?;
        send_mail(cx, message)
    }

    /// Makes the link to set a first password again. Gives `None` if the user has a method to sign
    /// in (ADM-4). This check comes before the mailer, the limit and the write.
    async fn write_invitation(
        &self,
        cx: &Cx<'_>,
        user: &User,
    ) -> Result<Option<OutboundEmail>, AuthError> {
        if self.store.find_password(user.id).await?.is_some()
            || has_first_factor_outside(cx, user.id, FeatureId::Credentials).await?
        {
            return Ok(None);
        }
        self.write_link(cx, user).await.map(Some)
    }

    /// Writes the challenge of a link for `user`, and gives the message. The caller must send it.
    async fn write_link(&self, cx: &Cx<'_>, user: &User) -> Result<OutboundEmail, AuthError> {
        let auth = cx.auth();
        let to = address(user)?;
        // ADM-4: with no mailer, the server writes nothing.
        if auth.mailer().is_none() {
            return Err(AuthError::new(ErrorCode::Unavailable));
        }
        let password = self.has_password(cx, user).await?;
        limits::check_recipient(cx, to.as_str()).await?;
        let at = now(auth)?;
        let life = if password {
            auth.session_config().password_reset_lifetime
        } else {
            INVITATION_LIFETIME
        };
        let (challenge, link) = make_link(auth, user, at, life)?;
        // CRD-5: the new link ends the earlier links of the user.
        match self.store.replace_user_challenge(&challenge).await {
            Ok(()) => {}
            // A purge removed the user after the read.
            Err(StoreError::Constraint) => return Err(AuthError::new(ErrorCode::NotFound)),
            Err(error) => return Err(error.into()),
        }
        // ADM-4: a completed link verifies the address of the user. A change of the address ends
        // each link, but only a link that is already in the store. Thus the server reads the user
        // again after the write. The link must go to the address that the user has now.
        if let Err(error) = self.examine_again(cx, user).await {
            auth.store().expire_challenge(challenge.id, at).await?;
            return Err(error);
        }
        let expires_at = challenge.expires_at;
        let message_id = new_id(auth, at, MessageId::new)?;
        let locale = cx.caller().locale.clone();
        let display_name = user.name.clone();
        Ok(if password {
            OutboundEmail::AdminPasswordReset(AdminPasswordReset {
                to,
                locale,
                message_id,
                display_name,
                link,
                expires_at,
            })
        } else {
            OutboundEmail::SetPasswordInvitation(SetPasswordInvitation {
                to,
                locale,
                message_id,
                display_name,
                link,
                expires_at,
            })
        })
    }

    /// Makes sure that the address of `user` did not change, and that the rules still hold.
    async fn examine_again(&self, cx: &Cx<'_>, user: &User) -> Result<(), AuthError> {
        let Some(current) = cx.auth().store().find_user(user.id).await? else {
            return Err(AuthError::new(ErrorCode::NotFound));
        };
        if current.email != user.email {
            return Err(conflict("the address changed at the same time"));
        }
        self.has_password(cx, &current).await.map(drop)
    }
}

impl PasswordLinks for AdministratorLinks {
    fn invitation(
        &self,
        cx: &Cx<'_>,
        user: &User,
        at: Timestamp,
    ) -> Result<PasswordInvitation, AuthError> {
        let auth = cx.auth();
        let to = address(user)?;
        let (challenge, link) = make_link(auth, user, at, INVITATION_LIFETIME)?;
        let message = SetPasswordInvitation {
            to,
            locale: cx.caller().locale.clone(),
            message_id: new_id(auth, at, MessageId::new)?,
            display_name: user.name.clone(),
            link,
            expires_at: challenge.expires_at,
        };
        Ok(PasswordInvitation {
            challenge,
            message: OutboundEmail::SetPasswordInvitation(message),
        })
    }

    fn send<'a>(&'a self, cx: &'a Cx<'a>, user: &'a User) -> BoxFuture<'a, Result<(), AuthError>> {
        Box::pin(self.send_link(cx, user))
    }

    fn invite_again<'a>(
        &'a self,
        cx: &'a Cx<'a>,
        user: &'a User,
    ) -> BoxFuture<'a, Result<Option<OutboundEmail>, AuthError>> {
        Box::pin(self.write_invitation(cx, user))
    }
}
