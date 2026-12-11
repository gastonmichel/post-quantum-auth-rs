//! An application can replace only the renderer, only the transport, or the full `Mailer` (ADP-15).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::sync::{Arc, Mutex};

use pqauth_core::mail::{DeliveryError, Mailer, OutboundEmail, VerifyEmail};
use pqauth_core::ports::BoxFuture;
use pqauth_mail::{
    DefaultRenderer, EmailMailer, EmailRenderer, EmailTransport, Envelope, RenderedEmail, render,
};
use pqauth_testkit::mail::one_message_of_each_type;
use pqauth_testkit::{MailOutbox, now_or_never};

/// A transport that keeps each email in memory.
#[derive(Clone, Default)]
struct MemoryTransport(Arc<Mutex<Vec<(Envelope, RenderedEmail)>>>);

impl EmailTransport for MemoryTransport {
    fn send<'a>(
        &'a self,
        envelope: &'a Envelope,
        email: &'a RenderedEmail,
    ) -> BoxFuture<'a, Result<(), DeliveryError>> {
        self.0
            .lock()
            .unwrap()
            .push((envelope.clone(), email.clone()));
        Box::pin(async { Ok(()) })
    }
}

/// A renderer of the application that changes only one message type.
struct BrandRenderer;

impl EmailRenderer for BrandRenderer {
    fn verify_email(&self, m: &VerifyEmail) -> RenderedEmail {
        RenderedEmail {
            subject: String::from("Welcome to Example"),
            text: format!("Click {}", m.link),
            html: Some(format!("<a href=\"{}\">Verify</a>", m.link)),
        }
    }
}

#[test]
fn adp_15_an_application_can_replace_only_the_renderer() {
    let transport = MemoryTransport::default();
    let mailer = EmailMailer::new(BrandRenderer, transport.clone());
    let messages = one_message_of_each_type();
    for message in &messages {
        now_or_never(mailer.send(message)).unwrap().unwrap();
    }
    let sent = transport.0.lock().unwrap();
    assert_eq!(sent.len(), 18);
    assert_eq!(sent[0].1.subject, "Welcome to Example");
    assert!(sent[0].1.html.is_some());
    for ((_, email), message) in sent.iter().zip(&messages).skip(1) {
        assert_eq!(Some(email), render(&DefaultRenderer, message).as_ref());
    }
}

#[test]
fn adp_15_an_application_can_replace_only_the_transport() {
    let transport = MemoryTransport::default();
    let mailer = EmailMailer::new(DefaultRenderer, transport.clone());
    let messages = one_message_of_each_type();
    let OutboundEmail::SignInLink(sign_in) = &messages[10] else {
        panic!("message 11 of the fixture is a SignInLink");
    };
    now_or_never(mailer.send(&messages[10])).unwrap().unwrap();
    let sent = transport.0.lock().unwrap();
    let [(envelope, email)] = sent.as_slice() else {
        panic!("the transport got {} emails", sent.len());
    };
    assert_eq!(envelope.to, sign_in.to);
    assert_eq!(envelope.message_id, sign_in.message_id);
    assert_eq!(email, &pqauth_mail::default_text::sign_in_link(sign_in));
}

/// A transport that refuses each email.
struct RefusingTransport;

impl EmailTransport for RefusingTransport {
    fn send<'a>(
        &'a self,
        _envelope: &'a Envelope,
        _email: &'a RenderedEmail,
    ) -> BoxFuture<'a, Result<(), DeliveryError>> {
        Box::pin(async { Err(DeliveryError::Temporary) })
    }
}

#[test]
fn adp_15_the_mailer_gives_the_error_of_the_transport() {
    let mailer = EmailMailer::new(DefaultRenderer, RefusingTransport);
    let message = &one_message_of_each_type()[0];
    assert_eq!(
        now_or_never(mailer.send(message)).unwrap(),
        Err(DeliveryError::Temporary)
    );
}

#[test]
fn adp_15_an_application_can_replace_the_full_mailer() {
    // The application implements the Mailer port itself, with no renderer and no transport.
    let own = MailOutbox::new();
    let joined = MemoryTransport::default();
    let ports: [Arc<dyn Mailer>; 2] = [
        Arc::new(own.clone()),
        Arc::new(EmailMailer::new(DefaultRenderer, joined.clone())),
    ];
    let message = &one_message_of_each_type()[2];
    for port in &ports {
        now_or_never(port.send(message)).unwrap().unwrap();
    }
    assert_eq!(own.messages(), core::slice::from_ref(message));
    assert_eq!(joined.0.lock().unwrap().len(), 1);
}
