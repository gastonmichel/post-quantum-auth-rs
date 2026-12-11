//! The default plain text in English for each message type (ADP-16).
//!
//! The text does not use the display name of the user. A message contains no
//! secret other than the link or the code of its type.

use pqauth_core::mail::VerifyEmail;

use crate::RenderedEmail;

/// Makes a [`RenderedEmail`] with only plain text.
fn plain(subject: &str, text: String) -> RenderedEmail {
    RenderedEmail {
        subject: subject.to_owned(),
        text,
        html: None,
    }
}

/// The default text of a [`VerifyEmail`] message.
#[must_use]
pub fn verify_email(m: &VerifyEmail) -> RenderedEmail {
    plain(
        "Verify your email address",
        format!(
            "Use this link to verify your email address:\n\n{}\n\n\
             The link expires at {} (UTC).\n\n\
             If you did not sign up, you can ignore this message.\n",
            m.link, m.expires_at
        ),
    )
}
