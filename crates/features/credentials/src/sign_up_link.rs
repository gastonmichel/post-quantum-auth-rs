//! The pending sign-up of a link for a different feature, for example the sign-up with a
//! passkey (PKY-13, ARC-5).

use std::sync::Arc;

use pqauth_core::contracts::{SignUpLink, SignUpLinks};
use pqauth_core::ports::BoxFuture;
use pqauth_core::{AuthError, Cx, ErrorCode};
use pqauth_crypto::token::SecretToken;

use crate::config::CredentialsConfig;
use crate::store::CredentialStore;
use crate::support::now;
use crate::verify::{examine_invitation, open_sign_up, signs_in};

/// The contract of the pending sign-ups. It uses the rules of `POST /v1/email/verify`.
pub(crate) struct PendingSignUps {
    pub(crate) config: CredentialsConfig,
    pub(crate) store: Arc<dyn CredentialStore>,
}

impl SignUpLinks for PendingSignUps {
    fn find<'a>(
        &'a self,
        cx: &'a Cx<'a>,
        token: &'a SecretToken,
    ) -> BoxFuture<'a, Result<SignUpLink, AuthError>> {
        Box::pin(async move {
            let now = now(cx.auth())?;
            // PKY-13: the link of an existing user cannot create a user.
            let Some((challenge, pending)) = open_sign_up(self.store.as_ref(), token, now).await?
            else {
                return Err(AuthError::new(ErrorCode::InvalidToken));
            };
            let (source, invitation) = examine_invitation(cx, &pending).await?;
            let invitation = invitation.copied();
            Ok(SignUpLink {
                challenge: challenge.id,
                expires_at: challenge.expires_at,
                signs_in: signs_in(cx, &self.config, &pending),
                email: pending.email,
                name: pending.name,
                source,
                invitation,
            })
        })
    }
}
