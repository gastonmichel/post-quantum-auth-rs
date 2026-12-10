//! The email address type of pqauth.
//!
//! This type is a placeholder. The rules that validate an address come with
//! the sign-up work (issue 27). At this time, `Email::new` keeps the text and
//! does not examine it. Thus only code of pqauth makes an `Email`, and never
//! from the input of a request.

use core::fmt;

/// An email address.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Email(String);

impl Email {
    /// Keeps `text` as an email address. This function does not validate the text.
    pub fn new(text: impl Into<String>) -> Self {
        Self(text.into())
    }

    /// Gives the text of the address.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Email {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adp_20_the_recipient_address_keeps_its_text() {
        let email = Email::new("ada@example.com");
        assert_eq!(email.as_str(), "ada@example.com");
        assert_eq!(email.to_string(), "ada@example.com");
        assert_eq!(email, Email::new(String::from("ada@example.com")));
    }
}
