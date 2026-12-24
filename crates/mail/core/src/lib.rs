//! The email renderer, the email transport and the default text of pqauth (ADP-15, ADP-16, ADP-20).
#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )
)]

pub mod connector;
pub mod default_text;

use pqauth_core::mail::{
    AccountExists, AdminPasswordReset, ApiKeyCreated, ApiKeyExpiring, DeliveryError,
    DeviceConfirmation, Email, EmailChangeApprove, EmailChangeVerify, EmailChanged,
    ForcedPasswordReset, LinkedProviderChanged, Mailer, MessageId, OrganizationInvitation,
    OutboundEmail, PasskeyChanged, PasswordChanged, PasswordReset, PasswordResetUnavailable,
    ReauthenticationLink, RecoveryCodeUsed, SecondFactorAttempts, SecondFactorChanged,
    SecondFactorCode, SetPasswordInvitation, SignInLink, SignInLocked, VerifyEmail,
};
use pqauth_core::ports::{BoxFuture, MaybeSend, MaybeSync};

/// The content of one email (ADP-15).
///
/// Plain text is mandatory, and HTML is optional. A message with only text is
/// always valid.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenderedEmail {
    /// The subject line.
    pub subject: String,
    /// The plain text body.
    pub text: String,
    /// The HTML body, if the renderer makes one.
    pub html: Option<String>,
}

/// Makes the content of each message type (ADP-16, ADP-20).
///
/// The trait has one function for each message type. Each function has a
/// default that gives the plain text in English of [`default_text`]. Write only
/// the functions that you change.
///
/// A renderer is a pure function. It does no input and output operations.
///
/// # HTML and templates
///
/// pqauth has no template engine. To make HTML, implement this trait in your
/// crate with a template engine, for example askama or minijinja.
///
/// Keep the automatic HTML escaping of your template engine on. Some fields
/// contain data from users, for example a display name or the name of an
/// organization. Such data can contain markup.
///
/// The two examples below are not compiled in this crate, because
/// `pqauth-mail` does not depend on askama or minijinja. Each example replaces
/// only [`EmailRenderer::verify_email`]. Each other message type uses the
/// default text. If the template fails, the email has only plain text.
///
/// ## askama
///
/// This example uses askama 0.14. askama escapes HTML automatically for a
/// template with the `html` extension.
///
/// ```ignore
/// use askama::Template;
/// use pqauth_core::mail::VerifyEmail;
/// use pqauth_mail::{EmailRenderer, RenderedEmail, default_text};
///
/// #[derive(Template)]
/// #[template(
///     ext = "html",
///     source = r#"<p>Use this link to verify your email address:</p>
/// <p><a href="{{ link }}">Verify your email address</a></p>
/// <p>The link expires at {{ expires_at }} (UTC).</p>"#
/// )]
/// struct VerifyEmailHtml<'a> {
///     link: &'a str,
///     expires_at: String,
/// }
///
/// struct AppRenderer;
///
/// impl EmailRenderer for AppRenderer {
///     fn verify_email(&self, m: &VerifyEmail) -> RenderedEmail {
///         let page = VerifyEmailHtml {
///             link: &m.link,
///             expires_at: m.expires_at.to_string(),
///         };
///         RenderedEmail {
///             html: page.render().ok(),
///             ..default_text::verify_email(m)
///         }
///     }
/// }
/// ```
///
/// ## minijinja
///
/// This example uses minijinja 2. minijinja escapes HTML automatically for a
/// template with a name that ends in `.html`.
///
/// ```ignore
/// use minijinja::{Environment, context};
/// use pqauth_core::mail::VerifyEmail;
/// use pqauth_mail::{EmailRenderer, RenderedEmail, default_text};
///
/// const VERIFY_EMAIL: &str = r#"<p>Use this link to verify your email address:</p>
/// <p><a href="{{ link }}">Verify your email address</a></p>
/// <p>The link expires at {{ expires_at }} (UTC).</p>"#;
///
/// struct AppRenderer {
///     templates: Environment<'static>,
/// }
///
/// impl AppRenderer {
///     fn new() -> Result<Self, minijinja::Error> {
///         let mut templates = Environment::new();
///         templates.add_template("verify_email.html", VERIFY_EMAIL)?;
///         Ok(Self { templates })
///     }
/// }
///
/// impl EmailRenderer for AppRenderer {
///     fn verify_email(&self, m: &VerifyEmail) -> RenderedEmail {
///         let html = self
///             .templates
///             .get_template("verify_email.html")
///             .and_then(|template| {
///                 template.render(context! {
///                     link => &m.link,
///                     expires_at => m.expires_at.to_string(),
///                 })
///             })
///             .ok();
///         RenderedEmail {
///             html,
///             ..default_text::verify_email(m)
///         }
///     }
/// }
/// ```
pub trait EmailRenderer: MaybeSend + MaybeSync {
    /// Renders a [`VerifyEmail`] message.
    fn verify_email(&self, m: &VerifyEmail) -> RenderedEmail {
        default_text::verify_email(m)
    }
    /// Renders an [`AccountExists`] message.
    fn account_exists(&self, m: &AccountExists) -> RenderedEmail {
        default_text::account_exists(m)
    }
    /// Renders a [`PasswordReset`] message.
    fn password_reset(&self, m: &PasswordReset) -> RenderedEmail {
        default_text::password_reset(m)
    }
    /// Renders a [`PasswordResetUnavailable`] message.
    fn password_reset_unavailable(&self, m: &PasswordResetUnavailable) -> RenderedEmail {
        default_text::password_reset_unavailable(m)
    }
    /// Renders an [`AdminPasswordReset`] message.
    fn admin_password_reset(&self, m: &AdminPasswordReset) -> RenderedEmail {
        default_text::admin_password_reset(m)
    }
    /// Renders a [`ForcedPasswordReset`] message.
    fn forced_password_reset(&self, m: &ForcedPasswordReset) -> RenderedEmail {
        default_text::forced_password_reset(m)
    }
    /// Renders a [`PasswordChanged`] message.
    fn password_changed(&self, m: &PasswordChanged) -> RenderedEmail {
        default_text::password_changed(m)
    }
    /// Renders an [`EmailChangeVerify`] message.
    fn email_change_verify(&self, m: &EmailChangeVerify) -> RenderedEmail {
        default_text::email_change_verify(m)
    }
    /// Renders an [`EmailChangeApprove`] message.
    fn email_change_approve(&self, m: &EmailChangeApprove) -> RenderedEmail {
        default_text::email_change_approve(m)
    }
    /// Renders an [`EmailChanged`] message.
    fn email_changed(&self, m: &EmailChanged) -> RenderedEmail {
        default_text::email_changed(m)
    }
    /// Renders a [`DeviceConfirmation`] message.
    fn device_confirmation(&self, m: &DeviceConfirmation) -> RenderedEmail {
        default_text::device_confirmation(m)
    }
    /// Renders a [`SignInLink`] message.
    fn sign_in_link(&self, m: &SignInLink) -> RenderedEmail {
        default_text::sign_in_link(m)
    }
    /// Renders a [`ReauthenticationLink`] message.
    fn reauthentication_link(&self, m: &ReauthenticationLink) -> RenderedEmail {
        default_text::reauthentication_link(m)
    }
    /// Renders a [`SecondFactorCode`] message.
    fn second_factor_code(&self, m: &SecondFactorCode) -> RenderedEmail {
        default_text::second_factor_code(m)
    }
    /// Renders a [`SecondFactorChanged`] message.
    fn second_factor_changed(&self, m: &SecondFactorChanged) -> RenderedEmail {
        default_text::second_factor_changed(m)
    }
    /// Renders a [`RecoveryCodeUsed`] message.
    fn recovery_code_used(&self, m: &RecoveryCodeUsed) -> RenderedEmail {
        default_text::recovery_code_used(m)
    }
    /// Renders a [`SecondFactorAttempts`] message.
    fn second_factor_attempts(&self, m: &SecondFactorAttempts) -> RenderedEmail {
        default_text::second_factor_attempts(m)
    }
    /// Renders a [`SignInLocked`] message.
    fn sign_in_locked(&self, m: &SignInLocked) -> RenderedEmail {
        default_text::sign_in_locked(m)
    }
    /// Renders an [`OrganizationInvitation`] message.
    fn organization_invitation(&self, m: &OrganizationInvitation) -> RenderedEmail {
        default_text::organization_invitation(m)
    }
    /// Renders a [`SetPasswordInvitation`] message.
    fn set_password_invitation(&self, m: &SetPasswordInvitation) -> RenderedEmail {
        default_text::set_password_invitation(m)
    }
    /// Renders an [`ApiKeyExpiring`] message.
    fn api_key_expiring(&self, m: &ApiKeyExpiring) -> RenderedEmail {
        default_text::api_key_expiring(m)
    }
    /// Renders an [`ApiKeyCreated`] message.
    fn api_key_created(&self, m: &ApiKeyCreated) -> RenderedEmail {
        default_text::api_key_created(m)
    }
    /// Renders a [`LinkedProviderChanged`] message.
    fn linked_provider_changed(&self, m: &LinkedProviderChanged) -> RenderedEmail {
        default_text::linked_provider_changed(m)
    }
    /// Renders a [`PasskeyChanged`] message.
    fn passkey_changed(&self, m: &PasskeyChanged) -> RenderedEmail {
        default_text::passkey_changed(m)
    }
}

/// Renders `message` with the function of its type.
///
/// Returns `None` for a message type that this version of `pqauth-mail` does
/// not know.
pub fn render<R: EmailRenderer + ?Sized>(
    renderer: &R,
    message: &OutboundEmail,
) -> Option<RenderedEmail> {
    Some(match message {
        OutboundEmail::VerifyEmail(m) => renderer.verify_email(m),
        OutboundEmail::AccountExists(m) => renderer.account_exists(m),
        OutboundEmail::PasswordReset(m) => renderer.password_reset(m),
        OutboundEmail::PasswordResetUnavailable(m) => renderer.password_reset_unavailable(m),
        OutboundEmail::AdminPasswordReset(m) => renderer.admin_password_reset(m),
        OutboundEmail::ForcedPasswordReset(m) => renderer.forced_password_reset(m),
        OutboundEmail::PasswordChanged(m) => renderer.password_changed(m),
        OutboundEmail::EmailChangeVerify(m) => renderer.email_change_verify(m),
        OutboundEmail::EmailChangeApprove(m) => renderer.email_change_approve(m),
        OutboundEmail::EmailChanged(m) => renderer.email_changed(m),
        OutboundEmail::DeviceConfirmation(m) => renderer.device_confirmation(m),
        OutboundEmail::SignInLink(m) => renderer.sign_in_link(m),
        OutboundEmail::ReauthenticationLink(m) => renderer.reauthentication_link(m),
        OutboundEmail::SecondFactorCode(m) => renderer.second_factor_code(m),
        OutboundEmail::SecondFactorChanged(m) => renderer.second_factor_changed(m),
        OutboundEmail::RecoveryCodeUsed(m) => renderer.recovery_code_used(m),
        OutboundEmail::SecondFactorAttempts(m) => renderer.second_factor_attempts(m),
        OutboundEmail::SignInLocked(m) => renderer.sign_in_locked(m),
        OutboundEmail::OrganizationInvitation(m) => renderer.organization_invitation(m),
        OutboundEmail::SetPasswordInvitation(m) => renderer.set_password_invitation(m),
        OutboundEmail::ApiKeyExpiring(m) => renderer.api_key_expiring(m),
        OutboundEmail::ApiKeyCreated(m) => renderer.api_key_created(m),
        OutboundEmail::LinkedProviderChanged(m) => renderer.linked_provider_changed(m),
        OutboundEmail::PasskeyChanged(m) => renderer.passkey_changed(m),
        _ => return None,
    })
}

/// The data that a transport must have to send an email, other than its content (ADP-15).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Envelope {
    /// The address of the recipient.
    pub to: Email,
    /// The identifier of the message. It does not change on a retry. A
    /// connector can use it as the idempotency key (ADP-18).
    pub message_id: MessageId,
}

impl Envelope {
    /// Gives the envelope of `message`.
    ///
    /// Returns `None` for a message type that this version of `pqauth-mail`
    /// does not know.
    #[must_use]
    pub fn of(message: &OutboundEmail) -> Option<Self> {
        macro_rules! fields {
            ($($name:ident),+) => {
                match message {
                    $(OutboundEmail::$name(m) => (&m.to, m.message_id),)+
                    _ => return None,
                }
            };
        }
        let (to, message_id) = fields!(
            VerifyEmail,
            AccountExists,
            PasswordReset,
            PasswordResetUnavailable,
            AdminPasswordReset,
            ForcedPasswordReset,
            PasswordChanged,
            EmailChangeVerify,
            EmailChangeApprove,
            EmailChanged,
            DeviceConfirmation,
            SignInLink,
            ReauthenticationLink,
            SecondFactorCode,
            SecondFactorChanged,
            RecoveryCodeUsed,
            SecondFactorAttempts,
            SignInLocked,
            OrganizationInvitation,
            SetPasswordInvitation,
            ApiKeyExpiring,
            ApiKeyCreated,
            LinkedProviderChanged,
            PasskeyChanged
        );
        Some(Self {
            to: to.clone(),
            message_id,
        })
    }
}

/// Sends a [`RenderedEmail`] (ADP-15).
///
/// Each connector is a crate that implements this trait. The configuration of
/// the connector holds the sender address. Do not write the content of an
/// email to a log. It contains a link or a code that gives access to an
/// account.
pub trait EmailTransport: MaybeSend + MaybeSync {
    /// Sends `email` to the recipient of `envelope`.
    fn send<'a>(
        &'a self,
        envelope: &'a Envelope,
        email: &'a RenderedEmail,
    ) -> BoxFuture<'a, Result<(), DeliveryError>>;
}

/// The [`Mailer`] that joins one renderer and one transport (ADP-15).
///
/// Give it to the `mailer` function of the builder. To replace only the
/// content, give your own renderer. To replace only the delivery, give your
/// own transport. To replace both, implement [`Mailer`] yourself.
#[derive(Debug, Clone)]
pub struct EmailMailer<R, T> {
    renderer: R,
    transport: T,
}

impl<R: EmailRenderer, T: EmailTransport> EmailMailer<R, T> {
    /// Joins `renderer` and `transport`.
    pub fn new(renderer: R, transport: T) -> Self {
        Self {
            renderer,
            transport,
        }
    }
}

impl<R: EmailRenderer, T: EmailTransport> Mailer for EmailMailer<R, T> {
    /// Renders `message` and sends it through the transport.
    ///
    /// A message type that this version does not know gives
    /// [`DeliveryError::Permanent`].
    fn send<'a>(&'a self, message: &'a OutboundEmail) -> BoxFuture<'a, Result<(), DeliveryError>> {
        Box::pin(async move {
            let (Some(envelope), Some(email)) =
                (Envelope::of(message), render(&self.renderer, message))
            else {
                return Err(DeliveryError::Permanent);
            };
            self.transport.send(&envelope, &email).await
        })
    }
}

/// The renderer that uses the default text for each message type (ADP-16).
#[derive(Debug, Clone, Copy, Default)]
pub struct DefaultRenderer;

impl EmailRenderer for DefaultRenderer {}

#[cfg(test)]
mod tests {
    use super::*;
    use pqauth_core::mail::{Email, MessageId, OutboundEmail, Timestamp, VerifyEmail};
    use pqauth_testkit::mail::{one_message_of_each_type, sample};

    fn at(micros: i64) -> Timestamp {
        Timestamp::from_unix_micros(micros).unwrap()
    }

    fn verify_email() -> VerifyEmail {
        VerifyEmail {
            to: Email::new("ada@example.com"),
            locale: None,
            message_id: MessageId::new(at(1_796_479_391_000_000), [1; 10]).unwrap(),
            link: String::from("https://app.example/verify#token"),
            expires_at: at(1_796_480_000_000_000),
        }
    }

    #[test]
    fn adp_16_the_default_renderer_makes_plain_text_with_the_link_and_no_html() {
        let email = DefaultRenderer.verify_email(&verify_email());
        assert_eq!(email.subject, "Verify your email address");
        assert!(email.text.contains("https://app.example/verify#token"));
        assert!(email.text.contains("2026-12-05T"));
        assert_eq!(email.html, None);
    }

    #[test]
    fn adp_20_the_renderer_has_one_function_for_each_message_type() {
        let messages = one_message_of_each_type();
        let mut subjects = Vec::new();
        for message in &messages {
            let email = render(&DefaultRenderer, message).unwrap();
            assert!(!email.text.is_empty(), "{}", message.type_name());
            assert_eq!(email.html, None);
            subjects.push(email.subject);
        }
        subjects.sort_unstable();
        subjects.dedup();
        assert_eq!(subjects.len(), 24);
    }

    #[test]
    fn adp_20_the_default_text_has_the_link_and_the_code_of_the_message() {
        for (n, message) in (1..).zip(one_message_of_each_type()) {
            let text = render(&DefaultRenderer, &message).unwrap().text;
            let has_link = !matches!(
                message,
                OutboundEmail::PasswordChanged(_)
                    | OutboundEmail::EmailChanged(_)
                    | OutboundEmail::SecondFactorChanged(_)
                    | OutboundEmail::RecoveryCodeUsed(_)
                    | OutboundEmail::SecondFactorAttempts(_)
                    | OutboundEmail::SignInLocked(_)
                    | OutboundEmail::ApiKeyExpiring(_)
                    | OutboundEmail::ApiKeyCreated(_)
                    | OutboundEmail::LinkedProviderChanged(_)
                    | OutboundEmail::PasskeyChanged(_)
                    | OutboundEmail::SecondFactorCode(_)
            );
            assert_eq!(
                text.contains(&sample::link(n)),
                has_link,
                "{}",
                message.type_name()
            );
            let has_code = matches!(
                message,
                OutboundEmail::SignInLink(_) | OutboundEmail::SecondFactorCode(_)
            );
            assert_eq!(
                text.contains(sample::CODE),
                has_code,
                "{}",
                message.type_name()
            );
        }
    }

    #[test]
    fn aky_1_the_text_of_a_new_password_gives_the_count_of_the_active_keys() {
        let mut message = one_message_of_each_type()
            .into_iter()
            .find_map(|message| match message {
                OutboundEmail::PasswordChanged(m) => Some(m),
                _ => None,
            })
            .unwrap();
        let text = |m: &PasswordChanged| DefaultRenderer.password_changed(m).text;
        assert!(text(&message).contains("2 active API keys"));
        message.active_api_keys = Some(1);
        assert!(text(&message).contains("1 active API key."));
        for none in [None, Some(0)] {
            message.active_api_keys = none;
            assert!(!text(&message).contains("API key"));
        }
    }

    #[test]
    fn pky_11_the_text_of_a_new_password_gives_the_count_of_the_passkeys() {
        let mut message = one_message_of_each_type()
            .into_iter()
            .find_map(|message| match message {
                OutboundEmail::PasswordChanged(m) => Some(m),
                _ => None,
            })
            .unwrap();
        let text = |m: &PasswordChanged| DefaultRenderer.password_changed(m).text;
        assert!(text(&message).contains("3 passkeys"), "{}", text(&message));
        message.passkeys = Some(1);
        assert!(text(&message).contains("1 passkey."), "{}", text(&message));
        for none in [None, Some(0)] {
            message.passkeys = none;
            assert!(!text(&message).contains("passkey"));
        }
    }

    #[test]
    fn aky_1_the_text_of_a_new_key_gives_its_name_its_prefix_and_its_expiry() {
        let mut message = one_message_of_each_type()
            .into_iter()
            .find_map(|message| match message {
                OutboundEmail::ApiKeyCreated(m) => Some(m),
                _ => None,
            })
            .unwrap();
        let text = DefaultRenderer.api_key_created(&message).text;
        assert!(text.contains("ci (ab12cd34)"), "{text}");
        assert!(text.contains("The key expires at 2026-12-"), "{text}");
        message.expires_at = None;
        let text = DefaultRenderer.api_key_created(&message).text;
        assert!(text.contains("The key does not expire."), "{text}");
    }

    #[test]
    fn adp_16_the_default_text_does_not_use_the_display_name_or_the_user_agent() {
        for message in one_message_of_each_type() {
            let email = render(&DefaultRenderer, &message).unwrap();
            for part in [&email.subject, &email.text] {
                assert!(
                    !part.contains(sample::DISPLAY_NAME),
                    "{}",
                    message.type_name()
                );
                assert!(
                    !part.contains(sample::USER_AGENT),
                    "{}",
                    message.type_name()
                );
            }
        }
    }

    #[test]
    fn adp_16_the_default_text_does_not_show_the_client_address() {
        let address = sample::CLIENT_ADDRESS.to_string();
        for message in one_message_of_each_type() {
            let email = render(&DefaultRenderer, &message).unwrap();
            for part in [&email.subject, &email.text] {
                assert!(!part.contains(&address), "{}", message.type_name());
            }
        }
    }

    #[test]
    fn arc_7_the_sign_in_locked_text_says_what_continues_to_operate() {
        let locked = one_message_of_each_type()
            .into_iter()
            .find(|message| matches!(message, OutboundEmail::SignInLocked(_)))
            .unwrap();
        let text = render(&DefaultRenderer, &locked).unwrap().text;
        assert!(text.contains("a browser that you used before"));
        assert!(text.contains("email link"));
        assert!(text.contains("Password reset"));
        assert!(text.contains("2026-12-05T14:13:20Z"));
    }

    #[test]
    fn oac_5_the_text_of_a_linked_provider_says_what_to_do_about_a_false_change() {
        use pqauth_core::mail::LinkedProviderChange::{Linked, Unlinked};
        let changed = one_message_of_each_type()
            .into_iter()
            .find_map(|message| match message {
                OutboundEmail::LinkedProviderChanged(message) => Some(message),
                _ => None,
            })
            .unwrap();
        for (change, what) in [
            (Linked, "linked to your account"),
            (Unlinked, "unlinked from your account"),
        ] {
            let message = LinkedProviderChanged {
                change,
                ..changed.clone()
            };
            let text = DefaultRenderer.linked_provider_changed(&message).text;
            assert!(text.contains(sample::PROVIDER), "{text}");
            assert!(text.contains(what), "{text}");
            assert!(text.contains(&changed.occurred_at.to_string()), "{text}");
            let advice = text
                .split("If you did not make this change")
                .nth(1)
                .unwrap();
            assert!(advice.contains("unlink"), "{text}");
            assert!(advice.contains("reset your password"), "{text}");
        }
    }

    #[test]
    fn pky_9_the_text_of_a_passkey_change_names_the_passkey_and_the_change() {
        use pqauth_core::mail::PasskeyAction::{Added, Deleted};
        let changed = one_message_of_each_type()
            .into_iter()
            .find_map(|message| match message {
                OutboundEmail::PasskeyChanged(message) => Some(message),
                _ => None,
            })
            .unwrap();
        for (change, what) in [
            (Added, "was added to your account"),
            (Deleted, "was deleted from your account"),
        ] {
            let message = PasskeyChanged {
                change,
                ..changed.clone()
            };
            let text = DefaultRenderer.passkey_changed(&message).text;
            assert!(text.contains(sample::PASSKEY), "{text}");
            assert!(text.contains(what), "{text}");
            assert!(text.contains(&changed.occurred_at.to_string()), "{text}");
            assert!(text.contains("If you did not make this change"), "{text}");
        }
    }

    #[test]
    fn crd_6_the_approval_text_says_that_the_account_stays_the_same() {
        let approve = one_message_of_each_type()
            .into_iter()
            .find(|message| matches!(message, OutboundEmail::EmailChangeApprove(_)))
            .unwrap();
        let text = render(&DefaultRenderer, &approve).unwrap().text;
        assert!(text.contains("If you do not answer this message, your account stays the same."));
    }

    #[test]
    fn crd_5_the_text_of_an_account_with_no_password_gives_the_sign_in_link() {
        let (n, unavailable) = (1..)
            .zip(one_message_of_each_type())
            .find(|(_, message)| matches!(message, OutboundEmail::PasswordResetUnavailable(_)))
            .unwrap();
        let email = render(&DefaultRenderer, &unavailable).unwrap();
        assert!(email.text.contains("has no password"), "{}", email.text);
        assert!(email.text.contains("different method"), "{}", email.text);
        assert!(email.text.contains(&sample::link(n)), "{}", email.text);
        assert_eq!(email.html, None);
    }
}
