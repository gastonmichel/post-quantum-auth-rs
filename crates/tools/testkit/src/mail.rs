//! The mail outbox in memory.

use std::sync::{Arc, Mutex, PoisonError};

use pqauth_core::mail::{DeliveryError, Mailer, OutboundEmail};
use pqauth_core::ports::BoxFuture;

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
