//! `POST /v1/sign-up/password`: sign-up that does not show if an address has an
//! account (CRD-1, ARC-13, QA-7).

use core::time::Duration;

use pqauth_core::challenge::{Challenge, ChallengePurpose};
use pqauth_core::contracts::invitation_operates;
use pqauth_core::describe::{Describe, Schema};
use pqauth_core::events::{Event, EventKind, Outcome, record};
use pqauth_core::limits;
use pqauth_core::mail::{AccountExists, OutboundEmail, VerifyEmail};
use pqauth_core::operation::{ClientState, Operation, OperationId, Reply};
use pqauth_core::sign_in::CHALLENGE_COOKIE;
use pqauth_core::store::{StoreError, TokenDigest};
use pqauth_core::users::{SignUpMode, parse_email};
use pqauth_core::{AuthError, Cx, Transport};
use pqauth_crypto::token::{self, SecretToken, TokenKind};
use pqauth_types::{ChallengeId, Email, MessageId};
use serde::{Deserialize, Serialize};

use crate::config::CredentialsConfig;
use crate::store::{CredentialStore, PendingSignUp};
use crate::support::{SecretText, after, new_id, new_token, now, send_mail};

/// The lifetime of a verification token: one hour (CRD-4).
pub const VERIFICATION_LIFETIME: Duration = Duration::from_hours(1);

/// The sign-up operation (CRD-1).
#[derive(Debug)]
pub struct SignUp;

impl Operation for SignUp {
    const ID: OperationId = OperationId::new("credentials.sign_up");
    type Input = SignUpInput;
    type Output = SignUpOutput;
}

pqauth_core::described! {
    /// The input of sign-up: the address and, as an option, the name. It has no
    /// password (CRD-1).
    #[derive(Debug, Deserialize)]
    pub struct SignUpInput {
        /// The email address.
        pub email: String,
        /// The display name.
        #[serde(default)]
        pub name: Option<String>,
        /// The `pqc_` token of an invitation to this address (ORG-3). The answer does not show
        /// if the token is valid.
        #[serde(default)]
        pub invitation: Option<SecretText>,
    }
}

pqauth_core::described! {
    /// The output of sign-up. It is the same for each address (CRD-1).
    #[derive(Debug, Serialize)]
    pub struct SignUpOutput {
        /// Always `verification_required`.
        pub status: SignUpStatus,
    }
}

/// The status of sign-up.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SignUpStatus {
    /// The user must open the link in the message.
    VerificationRequired,
}

impl Describe for SignUpStatus {
    fn describe() -> Schema {
        Schema::String
    }
}

/// Signs up the address of `input` (CRD-1).
///
/// A new address gets a `VerifyEmail` message. An address that has an account gets an
/// `AccountExists` message. Both paths do the same store calls and use the same
/// entropy, and they give the same reply (QA-7). In the closed mode, and in the invitation-only
/// mode without a valid invitation to the address, sign-up sends no message, but it gives the
/// same reply (ARC-13, ORG-3). In the open mode, an invitation that is not valid has no effect.
/// For the address of a deleted account, sign-up sends no message and emits
/// `sign_up_for_deleted_account` (CRD-1). Over the limit of the recipient (ARC-7), sign-up does
/// not write the pending sign-up and sends no message, but it gives the same reply (CRD-1).
///
/// # Errors
///
/// Returns `validation_failed` for an address that is not valid, `unavailable`
/// without a mailer, and an internal error if a port fails.
pub async fn sign_up(
    cx: &Cx<'_>,
    config: &CredentialsConfig,
    store: &dyn CredentialStore,
    input: SignUpInput,
) -> Result<Reply<SignUpOutput>, AuthError> {
    let email = parse_email(&input.email)?;
    let mut reply = Reply::new(SignUpOutput {
        status: SignUpStatus::VerificationRequired,
    });
    reply.effects.accepted = true;
    let auth = cx.auth();
    // ARC-13: in the closed mode, an invitation has no effect.
    if auth.sign_up_mode() == SignUpMode::Closed {
        return Ok(reply);
    }
    let invitation = valid_invitation(cx, &email, input.invitation.as_ref()).await?;
    // ORG-3: the invitation-only mode sends a message only to the address of a valid invitation.
    let can_sign_up = auth.sign_up_mode() == SignUpMode::Open || invitation.is_some();
    // CRD-1, ARC-7: over the limit of the recipient, the server sends no message and
    // keeps the earlier link. The reply and the other work stay the same.
    let permitted = limits::limit_recipient(cx, email.as_str()).await;
    let now = now(auth)?;
    let existing = store.find_user_by_email(&email).await?;
    // CRD-1: a deleted account keeps its address until the purge. The server sends no
    // message, and the application gets an event.
    let deleted = store.find_deleted_user_by_email(&email).await?;
    let link_token = new_token(auth)?;
    let binding = new_token(auth)?;
    let expires_at = after(now, VERIFICATION_LIFETIME)?;
    let challenge = Challenge {
        id: new_id(auth, now, ChallengeId::new)?,
        purpose: ChallengePurpose::EmailVerification,
        user_id: None,
        secret_digest: Some(token::digest(&link_token)),
        attempts: 0,
        max_attempts: auth.session_config().max_attempts,
        created_at: now,
        expires_at,
        consumed_at: None,
        denied_after_sign_in: None,
    };
    let pending = PendingSignUp {
        email: email.clone(),
        name: input.name,
        invitation_digest: invitation,
        binding_digest: token::digest(&binding),
    };
    // QA-7: the path of a registered address also writes a row. Its token never leaves the server.
    // CRD-4: the same batch makes the earlier tokens of the address invalid.
    if permitted {
        let written = if can_sign_up {
            store.replace_pending_sign_up(&challenge, &pending).await
        } else {
            // CRD-1: a person with no invitation cannot end the link of the invited person.
            store.create_pending_sign_up(&challenge, &pending).await
        };
        match written {
            // CRD-1: a concurrent sign-up for the address wrote first, and its link stays the
            // only valid link. The reply and the work stay the same as for the winner.
            Ok(()) | Err(StoreError::Constraint) => {}
            Err(error) => return Err(error.into()),
        }
    }
    let message_id = new_id(auth, now, MessageId::new)?;
    let base = auth.base_url().as_str();
    let locale = cx.caller().locale.clone();
    let message = match existing {
        Some(user) => OutboundEmail::AccountExists(AccountExists {
            to: email,
            locale,
            message_id,
            display_name: user.name,
            link: format!("{base}{}", config.sign_in_page),
        }),
        None => OutboundEmail::VerifyEmail(VerifyEmail {
            to: email,
            locale,
            message_id,
            link: format!(
                "{base}{}?token={}",
                config.verify_page,
                link_token.expose_secret()
            ),
            expires_at,
        }),
    };
    if let Some(user) = deleted.filter(|_| can_sign_up) {
        let event = Event::new(EventKind::SignUpForDeletedAccount, Outcome::Failure).subject(user);
        record(cx, event).await;
    } else if permitted && can_sign_up {
        send_mail(cx, message)?;
    }
    // CRD-4: the cookie proves later that the verification occurs in the same browser.
    if cx.caller().transport == Transport::Cookie {
        reply.effects.client_state.push(ClientState {
            name: CHALLENGE_COOKIE,
            value: Some(binding.expose_secret().to_owned()),
            max_age: VERIFICATION_LIFETIME,
        });
    }
    Ok(reply)
}

/// Gives the digest of the token `invitation`, if an invitation to `email` with this token
/// operates (ORG-3).
///
/// A text that is not a token is the same as a token that is not valid. Thus the answer of the
/// sign-up stays the same (CRD-1).
async fn valid_invitation(
    cx: &Cx<'_>,
    email: &Email,
    invitation: Option<&SecretText>,
) -> Result<Option<TokenDigest>, AuthError> {
    let parse = |text: &SecretText| {
        let token = SecretToken::parse(TokenKind::OneTime, text.0.expose_secret());
        token.ok().map(|token| token::digest(&token))
    };
    let Some(digest) = invitation.and_then(parse) else {
        return Ok(None);
    };
    let operates = invitation_operates(cx, email, Some(&digest)).await?;
    Ok(operates.then_some(digest))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crd_1_parse_email_refuses_a_text_that_is_not_an_address() {
        let long = format!("{}@example.com", "a".repeat(243));
        assert_eq!(long.len(), 255);
        for text in [
            "a@b@c",
            "ada lovelace@example.com",
            "ada@exa mple.com",
            "ada\t@example.com",
            "ada\u{0}@example.com",
            "ada@example.com\u{7f}",
            "ada\u{a0}x@example.com",
            "@example.com",
            "ada@",
            "@",
            "ada",
            "",
            long.as_str(),
        ] {
            assert!(parse_email(text).is_err(), "{text:?}");
        }
    }

    #[test]
    fn crd_1_parse_email_keeps_the_usual_forms_of_an_address() {
        let label = "b".repeat(63);
        let longest = format!("{}@{label}.{label}.{}", "a".repeat(64), "c".repeat(61));
        assert_eq!(longest.len(), 254);
        for text in [
            "ada@example.com",
            "ada+tag@example.com",
            "ada.lovelace@mail.example.com",
            "ada@my-example.com",
            "Ada@Example.COM",
            longest.as_str(),
        ] {
            assert_eq!(
                parse_email(text).ok().map(|email| email.to_string()),
                Some(text.to_owned())
            );
        }
    }
}
