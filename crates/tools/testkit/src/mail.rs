//! The mail outbox in memory.

use std::sync::{Arc, Mutex, PoisonError};

use pqauth_core::mail::{
    AccountExists, AdminPasswordReset, ApiKeyCreated, ApiKeyExpiring, DeliveryError,
    DeviceConfirmation, EmailChangeApprove, EmailChangeCause, EmailChangeVerify, EmailChanged,
    ForcedPasswordReset, LinkedProviderChange, LinkedProviderChanged, Mailer,
    OrganizationInvitation, OutboundEmail, PasskeyAction, PasskeyChanged, PasswordChangeCause,
    PasswordChanged, PasswordReset, PasswordResetUnavailable, ReauthenticationLink,
    RecoveryCodeUsed, RequestData, SecondFactorAttempts, SecondFactorChange, SecondFactorChanged,
    SecondFactorCode, SetPasswordInvitation, SignInLink, SignInLocked, VerifyEmail,
};
use pqauth_core::ports::BoxFuture;
use pqauth_mail::{DefaultRenderer, EmailRenderer, render};
use pqauth_types::{Email, MessageId, Timestamp};

/// A mailer that keeps each message in memory. A test reads the links and the codes from it.
///
/// A clone shares the messages with the original.
#[derive(Debug, Clone, Default)]
pub struct MailOutbox(Arc<Mutex<Vec<OutboundEmail>>>);

impl MailOutbox {
    /// Makes an empty outbox.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Gives a copy of each message, in the sequence of sending.
    #[must_use]
    pub fn messages(&self) -> Vec<OutboundEmail> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

impl Mailer for MailOutbox {
    fn send<'a>(&'a self, message: &'a OutboundEmail) -> BoxFuture<'a, Result<(), DeliveryError>> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(message.clone());
        Box::pin(async { Ok(()) })
    }
}

/// The values of [`one_message_of_each_type`].
pub mod sample {
    /// The display name in each message for an existing account. The default text does not use it.
    pub const DISPLAY_NAME: &str = "Sample Display Name";
    /// The client address in each request data. The default text does not use it (ADP-16).
    pub const CLIENT_ADDRESS: core::net::IpAddr =
        core::net::IpAddr::V4(core::net::Ipv4Addr::new(192, 0, 2, 7));
    /// The raw text of the `User-Agent` header in each request data.
    pub const USER_AGENT: &str = "SampleAgent/1.0";
    /// The code of the `SignInLink` message and of the `SecondFactorCode` message.
    pub const CODE: &str = "482913";
    /// The name of the organization in the invitation.
    pub const ORGANIZATION: &str = "Example Org";
    /// The display name of the provider in the notice of a linked provider.
    pub const PROVIDER: &str = "Example Provider";
    /// The name of the passkey in the notice of a passkey change.
    pub const PASSKEY: &str = "Example Passkey";

    /// The link of the message with the fixture number `n`.
    #[must_use]
    pub fn link(n: u8) -> String {
        format!("https://app.example/link/{n}")
    }
}

/// One message of each of the 24 types of ADP-20, with deterministic values.
///
/// Message number `n` (from 1) has the link [`sample::link`]`(n)`, if its type has a link.
///
/// # Panics
///
/// Does not panic: the fixture times are valid times after the Unix epoch.
#[must_use]
#[allow(clippy::expect_used, clippy::too_many_lines)]
pub fn one_message_of_each_type() -> Vec<OutboundEmail> {
    let at = |micros| Timestamp::from_unix_micros(micros).expect("the fixture time is valid");
    let occurred_at = at(1_796_479_391_000_000);
    let expires_at = at(1_796_480_000_000_000);
    let id = |n| MessageId::new(occurred_at, [n; 10]).expect("the fixture time is valid");
    let to = || Email::new("ada@example.com");
    let new_address = || Email::new("new@example.com");
    let name = || Some(String::from(sample::DISPLAY_NAME));
    let request = || RequestData {
        client_address: Some(sample::CLIENT_ADDRESS),
        user_agent: Some(String::from(sample::USER_AGENT)),
    };
    let link = sample::link;
    vec![
        OutboundEmail::VerifyEmail(VerifyEmail {
            to: to(),
            locale: None,
            message_id: id(1),
            link: link(1),
            expires_at,
        }),
        OutboundEmail::AccountExists(AccountExists {
            to: to(),
            locale: None,
            message_id: id(2),
            display_name: name(),
            link: link(2),
        }),
        OutboundEmail::PasswordReset(PasswordReset {
            to: to(),
            locale: None,
            message_id: id(3),
            display_name: name(),
            link: link(3),
            expires_at,
            request: request(),
        }),
        OutboundEmail::AdminPasswordReset(AdminPasswordReset {
            to: to(),
            locale: None,
            message_id: id(4),
            display_name: name(),
            link: link(4),
            expires_at,
        }),
        OutboundEmail::ForcedPasswordReset(ForcedPasswordReset {
            to: to(),
            locale: None,
            message_id: id(5),
            display_name: name(),
            link: link(5),
            expires_at,
        }),
        OutboundEmail::PasswordChanged(PasswordChanged {
            to: to(),
            locale: None,
            message_id: id(6),
            display_name: name(),
            cause: PasswordChangeCause::Reset,
            active_api_keys: Some(2),
            passkeys: Some(3),
            occurred_at,
            request: request(),
        }),
        OutboundEmail::EmailChangeVerify(EmailChangeVerify {
            to: new_address(),
            locale: None,
            message_id: id(7),
            display_name: name(),
            link: link(7),
            expires_at,
        }),
        OutboundEmail::EmailChangeApprove(EmailChangeApprove {
            to: to(),
            locale: None,
            message_id: id(8),
            display_name: name(),
            link: link(8),
            expires_at,
            new_address: new_address(),
            request: request(),
        }),
        OutboundEmail::EmailChanged(EmailChanged {
            to: to(),
            locale: None,
            message_id: id(9),
            display_name: name(),
            old_address: to(),
            new_address: new_address(),
            cause: EmailChangeCause::User,
            occurred_at,
        }),
        OutboundEmail::DeviceConfirmation(DeviceConfirmation {
            to: to(),
            locale: None,
            message_id: id(10),
            display_name: name(),
            link: link(10),
            expires_at,
            request: request(),
        }),
        OutboundEmail::SignInLink(SignInLink {
            to: to(),
            locale: None,
            message_id: id(11),
            link: link(11),
            code: String::from(sample::CODE),
            expires_at,
            request: request(),
        }),
        OutboundEmail::SecondFactorChanged(SecondFactorChanged {
            to: to(),
            locale: None,
            message_id: id(12),
            display_name: name(),
            change: SecondFactorChange::Added,
            occurred_at,
            request: request(),
        }),
        OutboundEmail::RecoveryCodeUsed(RecoveryCodeUsed {
            to: to(),
            locale: None,
            message_id: id(13),
            display_name: name(),
            remaining: 9,
            occurred_at,
            request: request(),
        }),
        OutboundEmail::SecondFactorAttempts(SecondFactorAttempts {
            to: to(),
            locale: None,
            message_id: id(14),
            display_name: name(),
            occurred_at,
            request: request(),
        }),
        OutboundEmail::SignInLocked(SignInLocked {
            to: to(),
            locale: None,
            message_id: id(15),
            display_name: name(),
            occurred_at,
            locked_until: expires_at,
            request: request(),
        }),
        OutboundEmail::OrganizationInvitation(OrganizationInvitation {
            to: to(),
            locale: None,
            message_id: id(16),
            link: link(16),
            expires_at,
            organization_name: String::from(sample::ORGANIZATION),
            inviter_name: None,
        }),
        OutboundEmail::SetPasswordInvitation(SetPasswordInvitation {
            to: to(),
            locale: None,
            message_id: id(17),
            display_name: name(),
            link: link(17),
            expires_at,
        }),
        OutboundEmail::ApiKeyExpiring(ApiKeyExpiring {
            to: to(),
            locale: None,
            message_id: id(18),
            display_name: name(),
            key_name: String::from("ci"),
            key_prefix: String::from("pqk_ab12"),
            expires_at,
        }),
        OutboundEmail::LinkedProviderChanged(LinkedProviderChanged {
            to: to(),
            locale: None,
            message_id: id(19),
            display_name: name(),
            change: LinkedProviderChange::Linked,
            provider_name: String::from(sample::PROVIDER),
            occurred_at,
            request: request(),
        }),
        OutboundEmail::ReauthenticationLink(ReauthenticationLink {
            to: to(),
            locale: None,
            message_id: id(20),
            display_name: name(),
            link: link(20),
            expires_at,
            request: request(),
        }),
        OutboundEmail::ApiKeyCreated(ApiKeyCreated {
            to: to(),
            locale: None,
            message_id: id(21),
            display_name: name(),
            key_name: String::from("ci"),
            key_prefix: String::from("ab12cd34"),
            expires_at: Some(expires_at),
            occurred_at,
            request: request(),
        }),
        OutboundEmail::SecondFactorCode(SecondFactorCode {
            to: to(),
            locale: None,
            message_id: id(22),
            display_name: name(),
            code: String::from(sample::CODE),
            expires_at,
            request: request(),
        }),
        OutboundEmail::PasswordResetUnavailable(PasswordResetUnavailable {
            to: to(),
            locale: None,
            message_id: id(23),
            display_name: name(),
            link: link(23),
            request: request(),
        }),
        OutboundEmail::PasskeyChanged(PasskeyChanged {
            to: to(),
            locale: None,
            message_id: id(24),
            display_name: name(),
            change: PasskeyAction::Added,
            passkey_name: String::from(sample::PASSKEY),
            occurred_at,
            request: request(),
        }),
    ]
}

/// Lists the message types for which `renderer` still gives the default text (ADP-20).
///
/// The check renders each message of [`one_message_of_each_type`] with
/// `renderer` and with the default renderer. A type is in the list when the
/// two results are equal. Thus an application can find a message that it did
/// not style.
///
/// ```ignore
/// assert_eq!(pqauth_testkit::mail::types_with_default_text(&MyRenderer), ["ApiKeyExpiring"]);
/// ```
#[must_use]
pub fn types_with_default_text<R: EmailRenderer + ?Sized>(renderer: &R) -> Vec<&'static str> {
    one_message_of_each_type()
        .iter()
        .filter(|message| render(renderer, message) == render(&DefaultRenderer, message))
        .map(OutboundEmail::type_name)
        .collect()
}

#[cfg(test)]
mod fixture_tests {
    use super::*;
    use pqauth_mail::RenderedEmail;

    #[test]
    fn adp_20_the_fixture_has_one_message_of_each_of_the_24_types() {
        let mut names: Vec<&str> = one_message_of_each_type()
            .iter()
            .map(OutboundEmail::type_name)
            .collect();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), 24);
    }

    struct OneStyledType;

    impl EmailRenderer for OneStyledType {
        fn sign_in_locked(&self, _m: &SignInLocked) -> RenderedEmail {
            RenderedEmail {
                subject: String::from("Locked"),
                text: String::from("Your account is locked."),
                html: None,
            }
        }
    }

    #[test]
    fn adp_20_the_check_lists_each_message_type_that_still_uses_the_default_text() {
        let unstyled = types_with_default_text(&OneStyledType);
        assert_eq!(unstyled.len(), 23);
        assert!(!unstyled.contains(&"SignInLocked"));
        assert!(unstyled.contains(&"VerifyEmail"));
        assert_eq!(types_with_default_text(&DefaultRenderer).len(), 24);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::now_or_never;
    use pqauth_core::mail::{Mailer, VerifyEmail};
    use pqauth_types::{Email, MessageId, Timestamp};

    fn message(n: u8) -> OutboundEmail {
        let at = Timestamp::from_unix_micros(1_796_479_391_000_000).unwrap();
        OutboundEmail::VerifyEmail(VerifyEmail {
            to: Email::new("ada@example.com"),
            locale: None,
            message_id: MessageId::new(at, [n; 10]).unwrap(),
            link: format!("https://app.example/verify#{n}"),
            expires_at: at,
        })
    }

    #[test]
    fn qa_11_the_mail_outbox_keeps_each_message_in_the_sequence_of_sending() {
        let outbox = MailOutbox::new();
        assert_eq!(outbox.messages(), []);
        now_or_never(outbox.send(&message(1))).unwrap().unwrap();
        now_or_never(outbox.send(&message(2))).unwrap().unwrap();
        assert_eq!(outbox.messages(), [message(1), message(2)]);
    }

    #[test]
    fn qa_11_a_clone_of_the_mail_outbox_shares_the_messages() {
        let outbox = MailOutbox::new();
        let port: std::sync::Arc<dyn Mailer> = std::sync::Arc::new(outbox.clone());
        now_or_never(port.send(&message(3))).unwrap().unwrap();
        assert_eq!(outbox.messages(), [message(3)]);
    }
}
