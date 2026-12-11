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

pub mod default_text;

use pqauth_core::mail::VerifyEmail;
use pqauth_core::ports::{MaybeSend, MaybeSync};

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
pub trait EmailRenderer: MaybeSend + MaybeSync {
    /// Renders a [`VerifyEmail`] message.
    fn verify_email(&self, m: &VerifyEmail) -> RenderedEmail {
        default_text::verify_email(m)
    }
}

/// The renderer that uses the default text for each message type (ADP-16).
#[derive(Debug, Clone, Copy, Default)]
pub struct DefaultRenderer;

impl EmailRenderer for DefaultRenderer {}

#[cfg(test)]
mod tests {
    use super::*;
    use pqauth_core::mail::{Email, MessageId, Timestamp, VerifyEmail};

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
        assert!(!email.subject.is_empty());
        assert!(email.text.contains("https://app.example/verify#token"));
        assert!(email.text.contains("2026-12-05T"));
        assert_eq!(email.html, None);
    }
}
