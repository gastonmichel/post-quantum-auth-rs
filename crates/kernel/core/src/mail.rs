//! The typed email messages and the `Mailer` port (ARC-3, ARC-8, ADP-20).
//!
//! The kernel owns the typed message. The kernel never renders a message. The
//! application renders it, or `pqauth-mail` uses its default text, and a
//! connector sends it (ADP-15).
//!
//! Each type has the recipient address, the locale (optional) and the message
//! identifier. Each type for an existing account also has the display name of
//! the user (optional). The display name and other display data come from
//! users. Thus an HTML renderer must escape them (ADP-16).
//!
//! A link is the complete link that pqauth makes from the page URL that the
//! application configured (API-6). The link and the code give access to an
//! account. Do not write a message to a log.

use core::fmt;
use core::net::IpAddr;

pub use pqauth_types::{Email, MessageId, Timestamp};

use crate::ports::{BoxFuture, MaybeSend, MaybeSync};

/// The port that sends a typed email message (ARC-3).
pub trait Mailer: MaybeSend + MaybeSync {
    /// Sends `message`.
    fn send<'a>(&'a self, message: &'a OutboundEmail) -> BoxFuture<'a, Result<(), DeliveryError>>;
}

/// The mailer did not send a message (ADP-18).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum DeliveryError {
    /// A retry can help, for example after a rate limit or a server error.
    Temporary,
    /// A retry cannot help, for example for a rejected address or a domain that is not verified.
    Permanent,
}

impl DeliveryError {
    /// Returns `true` if a retry can help.
    #[must_use]
    pub fn can_retry(self) -> bool {
        matches!(self, Self::Temporary)
    }
}

impl fmt::Display for DeliveryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Temporary => "the message was not sent, and a retry can help",
            Self::Permanent => "the message was not sent, and a retry cannot help",
        })
    }
}

impl std::error::Error for DeliveryError {}

/// The data of the request that caused a message (ADP-20).
///
/// pqauth does not calculate a location. The renderer of the application can
/// map the address to a place with its own data.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RequestData {
    /// The address of the client, if the kernel knows it.
    pub client_address: Option<IpAddr>,
    /// The raw text of the `User-Agent` header, if the request had one.
    pub user_agent: Option<String>,
}

/// The cause of a password change.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum PasswordChangeCause {
    /// The user set a new password through a reset link.
    Reset,
    /// The user changed the password in a session.
    Change,
}

/// The cause of an email change.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum EmailChangeCause {
    /// The user changed the address.
    User,
    /// An administrator changed the address.
    Administrator,
}

/// The change to the second factors of a user.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SecondFactorChange {
    /// The user added a second factor.
    Added,
    /// A second factor was removed.
    Removed,
    /// The user made a new set of recovery codes.
    RecoveryCodesReplaced,
}

/// The change to the linked providers of a user (OAC-5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum LinkedProviderChange {
    /// A provider was linked to the account.
    Linked,
    /// A provider was unlinked from the account.
    Unlinked,
}

/// The change to the passkeys of a user (PKY-9).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum PasskeyAction {
    /// A passkey was added to the account.
    Added,
    /// A passkey was deleted from the account.
    Deleted,
}

/// The text that a `Debug` form shows in place of a secret.
const REDACTED: &str = "[REDACTED]";

/// Gives `true` for a field of a message that gives access to an account: a link or a code.
fn is_secret(field: &str) -> bool {
    matches!(field, "link" | "code")
}

macro_rules! messages {
    ($(
        $(#[$doc:meta])*
        $name:ident {
            $($(#[$field_doc:meta])* $field:ident: $type:ty,)*
        }
    )+) => {
        $(
            $(#[$doc])*
            ///
            /// The `Debug` form does not show a link or a code (PWL-1).
            #[derive(Clone, PartialEq, Eq)]
            pub struct $name {
                /// The address of the recipient.
                pub to: Email,
                /// The locale of the user, if pqauth knows it (PLT-5).
                pub locale: Option<String>,
                /// The identifier of the message. It does not change on a retry.
                pub message_id: MessageId,
                $($(#[$field_doc])* pub $field: $type,)*
            }

            impl fmt::Debug for $name {
                fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                    let mut debug = f.debug_struct(stringify!($name));
                    debug
                        .field("to", &self.to)
                        .field("locale", &self.locale)
                        .field("message_id", &self.message_id);
                    $(
                        if is_secret(stringify!($field)) {
                            debug.field(stringify!($field), &REDACTED);
                        } else {
                            debug.field(stringify!($field), &self.$field);
                        }
                    )*
                    debug.finish()
                }
            }
        )+

        /// A typed email message: one variant for each message type of ADP-20.
        #[derive(Debug, Clone, PartialEq, Eq)]
        #[non_exhaustive]
        pub enum OutboundEmail {
            $(
                #[doc = concat!("A [`", stringify!($name), "`] message.")]
                $name($name),
            )+
        }

        impl OutboundEmail {
            /// Gives the name of the message type, for example `"VerifyEmail"`.
            #[must_use]
            pub fn type_name(&self) -> &'static str {
                match self {
                    $(Self::$name(_) => stringify!($name),)+
                }
            }
        }
    };
}

messages! {
    /// The link that verifies a new address at sign-up (CRD-1, CRD-4).
    VerifyEmail {
        /// The verification link.
        link: String,
        /// The expiry time of the link.
        expires_at: Timestamp,
    }
    /// The notice that the address already has an account (CRD-1).
    AccountExists {
        /// The display name of the user, if the user has one.
        display_name: Option<String>,
        /// The link to the sign-in page.
        link: String,
    }
    /// The password reset link that the user asked for (CRD-5).
    PasswordReset {
        /// The display name of the user, if the user has one.
        display_name: Option<String>,
        /// The reset link.
        link: String,
        /// The expiry time of the link.
        expires_at: Timestamp,
        /// The data of the request.
        request: RequestData,
    }
    /// The notice that the account has no password, in place of a reset link (CRD-5).
    PasswordResetUnavailable {
        /// The display name of the user, if the user has one.
        display_name: Option<String>,
        /// The link to the sign-in page.
        link: String,
        /// The data of the request.
        request: RequestData,
    }
    /// The password reset link that an administrator sent (ADM-4).
    AdminPasswordReset {
        /// The display name of the user, if the user has one.
        display_name: Option<String>,
        /// The reset link.
        link: String,
        /// The expiry time of the link.
        expires_at: Timestamp,
    }
    /// The password reset link after the "this was not me" option (SES-11). A deny of a sign-in
    /// through a provider does not send it (SES-12).
    ForcedPasswordReset {
        /// The display name of the user, if the user has one.
        display_name: Option<String>,
        /// The reset link.
        link: String,
        /// The expiry time of the link.
        expires_at: Timestamp,
    }
    /// The notice that the password changed (CRD-5, CRD-6).
    PasswordChanged {
        /// The display name of the user, if the user has one.
        display_name: Option<String>,
        /// The cause of the change.
        cause: PasswordChangeCause,
        /// The count of the active API keys of the user, if the server knows it (AKY-1). The
        /// change of the password keeps these keys.
        active_api_keys: Option<u64>,
        /// The count of the passkeys of the user that can sign in, if the server knows it
        /// (PKY-11). The change of the password keeps these passkeys.
        passkeys: Option<u64>,
        /// The time of the change.
        occurred_at: Timestamp,
        /// The data of the request.
        request: RequestData,
    }
    /// The link that verifies the new address of an email change (CRD-6).
    EmailChangeVerify {
        /// The display name of the user, if the user has one.
        display_name: Option<String>,
        /// The verification link.
        link: String,
        /// The expiry time of the link.
        expires_at: Timestamp,
    }
    /// The link that approves an email change, sent to the old address (CRD-6).
    EmailChangeApprove {
        /// The display name of the user, if the user has one.
        display_name: Option<String>,
        /// The approval link.
        link: String,
        /// The expiry time of the link.
        expires_at: Timestamp,
        /// The new address.
        new_address: Email,
        /// The data of the request.
        request: RequestData,
    }
    /// The notice that the address changed, sent to each of the two addresses (CRD-6).
    EmailChanged {
        /// The display name of the user, if the user has one.
        display_name: Option<String>,
        /// The old address.
        old_address: Email,
        /// The new address.
        new_address: Email,
        /// The cause of the change.
        cause: EmailChangeCause,
        /// The time of the change.
        occurred_at: Timestamp,
    }
    /// The link that confirms a sign-in on an unknown browser (SES-10, SES-11).
    DeviceConfirmation {
        /// The display name of the user, if the user has one.
        display_name: Option<String>,
        /// The confirmation link.
        link: String,
        /// The expiry time of the link.
        expires_at: Timestamp,
        /// The data of the request.
        request: RequestData,
    }
    /// The sign-in link and code (PWL-1).
    SignInLink {
        /// The sign-in link.
        link: String,
        /// The sign-in code. It is empty when the message has no code (PWL-2).
        code: String,
        /// The expiry time of the link and of the code.
        expires_at: Timestamp,
        /// The data of the request.
        request: RequestData,
    }
    /// The link that proves presence again in a session (SES-5).
    ReauthenticationLink {
        /// The display name of the user, if the user has one.
        display_name: Option<String>,
        /// The link.
        link: String,
        /// The expiry time of the link.
        expires_at: Timestamp,
        /// The data of the request.
        request: RequestData,
    }
    /// The code that is a second factor of a sign-in or of a step-up (TFA-6). It has no link.
    SecondFactorCode {
        /// The display name of the user, if the user has one.
        display_name: Option<String>,
        /// The six-digit code.
        code: String,
        /// The expiry time of the code.
        expires_at: Timestamp,
        /// The data of the request.
        request: RequestData,
    }
    /// The notice that the second factors changed (TFA-4, TFA-8).
    SecondFactorChanged {
        /// The display name of the user, if the user has one.
        display_name: Option<String>,
        /// The change.
        change: SecondFactorChange,
        /// The time of the change.
        occurred_at: Timestamp,
        /// The data of the request.
        request: RequestData,
    }
    /// The notice that the user used a recovery code (TFA-4).
    RecoveryCodeUsed {
        /// The display name of the user, if the user has one.
        display_name: Option<String>,
        /// The count of recovery codes that remain.
        remaining: u32,
        /// The time when the user used the code.
        occurred_at: Timestamp,
        /// The data of the request.
        request: RequestData,
    }
    /// The notice of failed second-factor attempts (TFA-7).
    SecondFactorAttempts {
        /// The display name of the user, if the user has one.
        display_name: Option<String>,
        /// The time of the attempts.
        occurred_at: Timestamp,
        /// The data of the request.
        request: RequestData,
    }
    /// The notice that the kernel locked password sign-in on unknown browsers (ARC-7).
    ///
    /// A known browser, the email link and the password reset continue to
    /// operate. The renderer tells this to the user.
    SignInLocked {
        /// The display name of the user, if the user has one.
        display_name: Option<String>,
        /// The time of the lock.
        occurred_at: Timestamp,
        /// The end of the lock.
        locked_until: Timestamp,
        /// The data of the request.
        request: RequestData,
    }
    /// The invitation to an organization (ORG-3).
    OrganizationInvitation {
        /// The invitation link.
        link: String,
        /// The expiry time of the link.
        expires_at: Timestamp,
        /// The name of the organization.
        organization_name: String,
        /// The name of the person who sent the invitation, if pqauth knows it.
        inviter_name: Option<String>,
    }
    /// The link that lets a user set a first password, sent by an administrator (ADM-4).
    SetPasswordInvitation {
        /// The display name of the user, if the user has one.
        display_name: Option<String>,
        /// The link.
        link: String,
        /// The expiry time of the link.
        expires_at: Timestamp,
    }
    /// The notice that an API key expires soon (AKY-1).
    ApiKeyExpiring {
        /// The display name of the user, if the user has one.
        display_name: Option<String>,
        /// The name of the key.
        key_name: String,
        /// The display prefix of the key.
        key_prefix: String,
        /// The expiry time of the key.
        expires_at: Timestamp,
    }
    /// The notice that a person created an API key (AKY-1). The message never has the secret.
    ApiKeyCreated {
        /// The display name of the user, if the user has one.
        display_name: Option<String>,
        /// The name of the key.
        key_name: String,
        /// The display prefix of the key.
        key_prefix: String,
        /// The expiry time of the key, or `None` for a key with no expiry.
        expires_at: Option<Timestamp>,
        /// The time of the creation.
        occurred_at: Timestamp,
        /// The data of the request.
        request: RequestData,
    }
    /// The notice that a provider was linked or unlinked (OAC-5).
    LinkedProviderChanged {
        /// The display name of the user, if the user has one.
        display_name: Option<String>,
        /// The change.
        change: LinkedProviderChange,
        /// The display name of the provider, for example `GitHub`.
        provider_name: String,
        /// The time of the change.
        occurred_at: Timestamp,
        /// The data of the request.
        request: RequestData,
    }
    /// The notice that a passkey was added or deleted (PKY-9).
    PasskeyChanged {
        /// The display name of the user, if the user has one.
        display_name: Option<String>,
        /// The change.
        change: PasskeyAction,
        /// The name of the passkey.
        passkey_name: String,
        /// The time of the change.
        occurred_at: Timestamp,
        /// The data of the request.
        request: RequestData,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::task::{Context, Poll, Waker};
    use std::sync::{Arc, Mutex};

    fn at(micros: i64) -> Timestamp {
        Timestamp::from_unix_micros(micros).unwrap()
    }

    fn id(n: u8) -> MessageId {
        MessageId::new(at(1_796_479_391_000_000), [n; 10]).unwrap()
    }

    fn to() -> Email {
        Email::new("ada@example.com")
    }

    fn request() -> RequestData {
        RequestData {
            client_address: Some(core::net::IpAddr::from([192, 0, 2, 7])),
            user_agent: Some(String::from("Mozilla/5.0")),
        }
    }

    fn link() -> String {
        String::from("https://app.example/verify#token")
    }

    /// One message of each of the 24 types of ADP-20, with the fields of its row.
    #[allow(clippy::too_many_lines)]
    fn one_of_each() -> Vec<OutboundEmail> {
        let expires_at = at(1_796_480_000_000_000);
        let occurred_at = at(1_796_479_391_000_000);
        let name = Some(String::from("Ada"));
        vec![
            OutboundEmail::VerifyEmail(VerifyEmail {
                to: to(),
                locale: None,
                message_id: id(1),
                link: link(),
                expires_at,
            }),
            OutboundEmail::AccountExists(AccountExists {
                to: to(),
                locale: None,
                message_id: id(2),
                display_name: name.clone(),
                link: link(),
            }),
            OutboundEmail::PasswordReset(PasswordReset {
                to: to(),
                locale: None,
                message_id: id(3),
                display_name: name.clone(),
                link: link(),
                expires_at,
                request: request(),
            }),
            OutboundEmail::AdminPasswordReset(AdminPasswordReset {
                to: to(),
                locale: None,
                message_id: id(4),
                display_name: name.clone(),
                link: link(),
                expires_at,
            }),
            OutboundEmail::ForcedPasswordReset(ForcedPasswordReset {
                to: to(),
                locale: None,
                message_id: id(5),
                display_name: name.clone(),
                link: link(),
                expires_at,
            }),
            OutboundEmail::PasswordChanged(PasswordChanged {
                to: to(),
                locale: Some(String::from("es-AR")),
                message_id: id(6),
                display_name: name.clone(),
                cause: PasswordChangeCause::Reset,
                active_api_keys: Some(2),
                passkeys: Some(3),
                occurred_at,
                request: request(),
            }),
            OutboundEmail::EmailChangeVerify(EmailChangeVerify {
                to: Email::new("new@example.com"),
                locale: None,
                message_id: id(7),
                display_name: name.clone(),
                link: link(),
                expires_at,
            }),
            OutboundEmail::EmailChangeApprove(EmailChangeApprove {
                to: to(),
                locale: None,
                message_id: id(8),
                display_name: name.clone(),
                link: link(),
                expires_at,
                new_address: Email::new("new@example.com"),
                request: request(),
            }),
            OutboundEmail::EmailChanged(EmailChanged {
                to: to(),
                locale: None,
                message_id: id(9),
                display_name: name.clone(),
                old_address: to(),
                new_address: Email::new("new@example.com"),
                cause: EmailChangeCause::Administrator,
                occurred_at,
            }),
            OutboundEmail::DeviceConfirmation(DeviceConfirmation {
                to: to(),
                locale: None,
                message_id: id(10),
                display_name: name.clone(),
                link: link(),
                expires_at,
                request: request(),
            }),
            OutboundEmail::SignInLink(SignInLink {
                to: to(),
                locale: None,
                message_id: id(11),
                link: link(),
                code: String::from("482913"),
                expires_at,
                request: request(),
            }),
            OutboundEmail::SecondFactorChanged(SecondFactorChanged {
                to: to(),
                locale: None,
                message_id: id(12),
                display_name: name.clone(),
                change: SecondFactorChange::Added,
                occurred_at,
                request: request(),
            }),
            OutboundEmail::RecoveryCodeUsed(RecoveryCodeUsed {
                to: to(),
                locale: None,
                message_id: id(13),
                display_name: name.clone(),
                remaining: 9,
                occurred_at,
                request: request(),
            }),
            OutboundEmail::SecondFactorAttempts(SecondFactorAttempts {
                to: to(),
                locale: None,
                message_id: id(14),
                display_name: name.clone(),
                occurred_at,
                request: request(),
            }),
            OutboundEmail::SignInLocked(SignInLocked {
                to: to(),
                locale: None,
                message_id: id(18),
                display_name: name.clone(),
                occurred_at,
                locked_until: expires_at,
                request: request(),
            }),
            OutboundEmail::OrganizationInvitation(OrganizationInvitation {
                to: to(),
                locale: None,
                message_id: id(15),
                link: link(),
                expires_at,
                organization_name: String::from("Example Org"),
                inviter_name: None,
            }),
            OutboundEmail::SetPasswordInvitation(SetPasswordInvitation {
                to: to(),
                locale: None,
                message_id: id(16),
                display_name: name.clone(),
                link: link(),
                expires_at,
            }),
            OutboundEmail::ApiKeyExpiring(ApiKeyExpiring {
                to: to(),
                locale: None,
                message_id: id(17),
                display_name: name.clone(),
                key_name: String::from("ci"),
                key_prefix: String::from("pqk_ab12"),
                expires_at,
            }),
            OutboundEmail::ApiKeyCreated(ApiKeyCreated {
                to: to(),
                locale: None,
                message_id: id(21),
                display_name: name.clone(),
                key_name: String::from("ci"),
                key_prefix: String::from("ab12cd34"),
                expires_at: Some(expires_at),
                occurred_at,
                request: request(),
            }),
            OutboundEmail::LinkedProviderChanged(LinkedProviderChanged {
                to: to(),
                locale: None,
                message_id: id(19),
                display_name: name.clone(),
                change: LinkedProviderChange::Linked,
                provider_name: String::from("GitHub"),
                occurred_at,
                request: request(),
            }),
            OutboundEmail::ReauthenticationLink(ReauthenticationLink {
                to: to(),
                locale: None,
                message_id: id(20),
                display_name: name.clone(),
                link: link(),
                expires_at,
                request: request(),
            }),
            OutboundEmail::SecondFactorCode(SecondFactorCode {
                to: to(),
                locale: None,
                message_id: id(22),
                display_name: name.clone(),
                code: String::from("482913"),
                expires_at,
                request: request(),
            }),
            OutboundEmail::PasswordResetUnavailable(PasswordResetUnavailable {
                to: to(),
                locale: None,
                message_id: id(23),
                display_name: name.clone(),
                link: link(),
                request: request(),
            }),
            OutboundEmail::PasskeyChanged(PasskeyChanged {
                to: to(),
                locale: None,
                message_id: id(24),
                display_name: name,
                change: PasskeyAction::Added,
                passkey_name: String::from("Laptop"),
                occurred_at,
                request: request(),
            }),
        ]
    }

    #[test]
    fn adp_20_the_list_has_24_message_types_with_different_names() {
        let mut names: Vec<&str> = one_of_each().iter().map(OutboundEmail::type_name).collect();
        assert_eq!(names.len(), 24);
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), 24);
        assert!(names.contains(&"PasskeyChanged"));
        assert!(names.contains(&"PasswordResetUnavailable"));
        assert!(names.contains(&"SignInLocked"));
        assert!(names.contains(&"VerifyEmail"));
        assert!(names.contains(&"ApiKeyExpiring"));
        assert!(names.contains(&"ApiKeyCreated"));
        assert!(names.contains(&"LinkedProviderChanged"));
        assert!(names.contains(&"SecondFactorCode"));
    }

    fn ready<T>(mut future: BoxFuture<'_, T>) -> T {
        let mut cx = Context::from_waker(Waker::noop());
        match future.as_mut().poll(&mut cx) {
            Poll::Ready(value) => value,
            Poll::Pending => panic!("the future of the test port is not ready"),
        }
    }

    #[derive(Default)]
    struct RecordingMailer(Mutex<Vec<OutboundEmail>>);

    impl Mailer for RecordingMailer {
        fn send<'a>(
            &'a self,
            message: &'a OutboundEmail,
        ) -> BoxFuture<'a, Result<(), DeliveryError>> {
            Box::pin(async move {
                if let OutboundEmail::SignInLink(_) = message {
                    return Err(DeliveryError::Permanent);
                }
                self.0.lock().unwrap().push(message.clone());
                Ok(())
            })
        }
    }

    #[test]
    fn arc_3_the_mailer_port_receives_a_typed_message() {
        let mailer = Arc::new(RecordingMailer::default());
        let port: Arc<dyn Mailer> = mailer.clone();
        let messages = one_of_each();
        let reset = &messages[2];
        assert_eq!(ready(port.send(reset)), Ok(()));
        assert_eq!(
            mailer.0.lock().unwrap().as_slice(),
            core::slice::from_ref(reset)
        );
        assert_eq!(
            ready(port.send(&messages[10])),
            Err(DeliveryError::Permanent)
        );
    }

    #[test]
    fn adp_20_a_delivery_error_says_if_a_retry_can_help() {
        assert!(DeliveryError::Temporary.can_retry());
        assert!(!DeliveryError::Permanent.can_retry());
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn arc_3_the_mailer_port_is_send_and_sync_on_native_targets() {
        fn is_send_and_sync<T: Send + Sync + ?Sized>() {}
        is_send_and_sync::<dyn Mailer>();
    }
}
