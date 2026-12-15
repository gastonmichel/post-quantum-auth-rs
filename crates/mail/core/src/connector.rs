//! The rules that each email connector uses (ADP-18).
//!
//! A connector crate uses this module. An application uses only [`Sender`] and
//! [`ConnectorConfigError`], to configure a connector.
//!
//! A provider can parse the text `Name <address>` as a name and an address, and
//! it can parse a comma as the end of a recipient. Thus this module sends only an
//! address with characters that have no such meaning.

use core::fmt;

use pqauth_core::mail::DeliveryError;
use pqauth_core::ports::HttpClientError;

use crate::Envelope;

/// A value in the configuration of a connector is not valid.
///
/// The error does not contain the value, because the value can be a secret.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ConnectorConfigError {
    /// The sender address is not one plain address.
    SenderAddress,
    /// The sender name is empty, or has a character that the connector cannot send.
    SenderName,
    /// The API key is empty, or has a character that a header cannot have.
    ApiKey,
    /// The account identifier is empty, or has a character that is not permitted.
    AccountId,
    /// The region is empty, or has a character that is not permitted.
    Region,
}

impl fmt::Display for ConnectorConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::SenderAddress => "the sender address is not valid",
            Self::SenderName => "the sender name is not valid",
            Self::ApiKey => "the API key is not valid",
            Self::AccountId => "the account identifier is not valid",
            Self::Region => "the region is not valid",
        })
    }
}

impl std::error::Error for ConnectorConfigError {}

/// The sender of each email of a connector. The operator configures it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sender {
    address: String,
    name: Option<String>,
}

impl Sender {
    /// Makes a sender with an address and no name.
    ///
    /// # Errors
    ///
    /// Returns [`ConnectorConfigError::SenderAddress`] if `address` is not one plain
    /// ASCII address. Write a domain with other characters in its Punycode form.
    pub fn new(address: &str) -> Result<Self, ConnectorConfigError> {
        if !is_one_address(address) {
            return Err(ConnectorConfigError::SenderAddress);
        }
        Ok(Self {
            address: address.to_owned(),
            name: None,
        })
    }

    /// Adds the name that the recipient sees.
    ///
    /// # Errors
    ///
    /// Returns [`ConnectorConfigError::SenderName`] if `name` has no visible character,
    /// or has a control character, a line break or a direction control. Arabic and Hebrew
    /// letters are permitted.
    pub fn with_name(mut self, name: &str) -> Result<Self, ConnectorConfigError> {
        if name.trim().is_empty() || name.chars().any(is_unsafe) {
            return Err(ConnectorConfigError::SenderName);
        }
        self.name = Some(name.to_owned());
        Ok(self)
    }

    /// Gives the address.
    #[must_use]
    pub fn address(&self) -> &str {
        &self.address
    }

    /// Gives the name, if the sender has one.
    #[must_use]
    pub fn name(&self) -> Option<&str> {
        self.name.as_deref()
    }

    /// Gives the text `Name <address>`, or only the address if the sender has no name.
    ///
    /// A name with a character that RFC 5322 does not permit in an atom becomes a
    /// quoted string. Thus a name cannot add a second address.
    #[must_use]
    pub fn mailbox(&self) -> String {
        let Some(name) = &self.name else {
            return self.address.clone();
        };
        if name.bytes().all(|byte| byte == b' ' || is_atom_byte(byte)) {
            return format!("{name} <{}>", self.address);
        }
        let name = name.replace('\\', r"\\").replace('"', r#"\""#);
        format!("\"{name}\" <{}>", self.address)
    }
}

/// Gives the address of the recipient, for the field `to` of a provider.
///
/// # Errors
///
/// Returns [`DeliveryError::Permanent`] if the text is not exactly one plain ASCII
/// address. The type `Email` does not examine its text.
pub fn recipient(envelope: &Envelope) -> Result<&str, DeliveryError> {
    let address = envelope.to.as_str();
    if is_one_address(address) {
        Ok(address)
    } else {
        Err(DeliveryError::Permanent)
    }
}

/// Gives `text` with a space in place of each control character, each line break and each
/// direction control.
///
/// A connector uses it for the subject, because a subject can contain a name from a
/// user. The connector does not refuse the email. If it did, a user could stop the
/// security notices of an account with a name that has a line break. A direction control
/// can show the characters of a subject in a false sequence.
#[must_use]
pub fn single_line(text: &str) -> String {
    text.chars()
        .map(|c| if is_unsafe(c) { ' ' } else { c })
        .collect()
}

/// Gives `true` if `text` is not empty and has only visible ASCII characters. Thus a
/// header can contain it, and it cannot add a second header.
#[must_use]
pub fn is_header_token(text: &str) -> bool {
    !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_graphic())
}

/// Examines the status code of a provider.
///
/// # Errors
///
/// Returns [`DeliveryError::Temporary`] for 408, 429 and each 5xx code. Returns
/// [`DeliveryError::Permanent`] for each other code that is not 2xx.
pub fn check_status(status: u16) -> Result<(), DeliveryError> {
    match status {
        200..=299 => Ok(()),
        408 | 429 | 500..=599 => Err(DeliveryError::Temporary),
        _ => Err(DeliveryError::Permanent),
    }
}

/// Gives the delivery error for an error of the HTTP client.
///
/// A retry can help only after a timeout or a transport error.
#[must_use]
pub fn http_error(error: HttpClientError) -> DeliveryError {
    match error {
        HttpClientError::Timeout | HttpClientError::Transport => DeliveryError::Temporary,
        _ => DeliveryError::Permanent,
    }
}

/// Gives `true` for a character that a subject and a sender name cannot have.
fn is_unsafe(c: char) -> bool {
    breaks_line(c) || is_direction_control(c)
}

/// Gives `true` for the bidirectional control characters of Unicode. The letters of a
/// right-to-left script are not in this set.
fn is_direction_control(c: char) -> bool {
    matches!(
        c,
        '\u{61c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'
    )
}

/// Gives `true` for a control character and for each character that ends a line.
fn breaks_line(c: char) -> bool {
    c.is_control() || matches!(c, '\u{2028}' | '\u{2029}')
}

/// Gives `true` for a character that RFC 5322 permits in an atom.
fn is_atom_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_`{|}~".contains(&byte)
}

/// Gives `true` if `text` is one address of a maximum of 254 bytes. The local part has
/// only atom characters and dots. The domain has only letters, digits, hyphens and dots.
fn is_one_address(text: &str) -> bool {
    text.len() <= 254
        && text.split_once('@').is_some_and(|(local, domain)| {
            !local.is_empty()
                && !domain.is_empty()
                && local.bytes().all(|byte| byte == b'.' || is_atom_byte(byte))
                && domain
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-'))
        })
}
