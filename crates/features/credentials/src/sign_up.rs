//! `POST /v1/sign-up/password`: sign-up that does not show if an address has an
//! account (CRD-1, ARC-13, QA-7).

use core::time::Duration;

use pqauth_core::challenge::{Challenge, ChallengePurpose};
use pqauth_core::describe::{Describe, Schema};
use pqauth_core::events::{Event, EventKind, Outcome, record};
use pqauth_core::limits;
use pqauth_core::mail::{AccountExists, OutboundEmail, VerifyEmail};
use pqauth_core::operation::{ClientState, Operation, OperationId, Reply};
use pqauth_core::sign_in::CHALLENGE_COOKIE;
use pqauth_core::store::StoreError;
use pqauth_core::users::SignUpMode;
use pqauth_core::{AuthError, Cx, ErrorCode, FieldError, Transport};
use pqauth_crypto::token;
use pqauth_types::{ChallengeId, Email, MessageId};
use serde::{Deserialize, Serialize};

use crate::config::CredentialsConfig;
use crate::store::{CredentialStore, PendingSignUp};
use crate::support::{after, new_id, new_token, now, send_mail};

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
/// entropy, and they give the same reply (QA-7). In a mode other than `Open`, sign-up
/// sends no message, but it gives the same reply (ARC-13). For the address of a deleted
/// account, sign-up sends no message and emits `sign_up_for_deleted_account` (CRD-1). Over
/// the limit of the recipient (ARC-7), sign-up does not write the pending sign-up and sends
/// no message, but it gives the same reply (CRD-1).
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
    // ARC-13: an invitation is not supported yet. Thus only the open mode sends a message.
    if auth.sign_up_mode() != SignUpMode::Open {
        return Ok(reply);
    }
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
        invitation_digest: None,
        binding_digest: token::digest(&binding),
    };
    // QA-7: the path of a registered address also writes a row. Its token never leaves the server.
    // CRD-4: the same batch makes the earlier tokens of the address invalid.
    if permitted {
        match store.replace_pending_sign_up(&challenge, &pending).await {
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
    if let Some(user) = deleted {
        let event = Event::new(EventKind::SignUpForDeletedAccount, Outcome::Failure).subject(user);
        record(cx, event).await;
    } else if permitted {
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

/// Gives the address of `text`, or `validation_failed` for a text that is not an address.
///
/// This is not a full RFC 5322 parser. It refuses an address with more than 254 bytes,
/// white space, a control character, a second `@`, or an empty local part
/// or domain.
pub(crate) fn parse_email(text: &str) -> Result<Email, AuthError> {
    let text = text.trim();
    let valid = text.len() <= 254
        && !text.chars().any(|c| c.is_whitespace() || c.is_control())
        && text.split_once('@').is_some_and(|(local, domain)| {
            !local.is_empty() && !domain.is_empty() && !domain.contains('@')
        });
    if valid {
        Ok(Email::new(text))
    } else {
        Err(AuthError::new(ErrorCode::ValidationFailed)
            .with_field(FieldError::new("email", "invalid")))
    }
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
        let longest = format!("{}@example.com", "a".repeat(242));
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
