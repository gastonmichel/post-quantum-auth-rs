//! The default text of the `SignInLink` message shows the code only when the message has
//! one (PWL-1, PWL-2, ADP-20).
#![allow(clippy::panic)]

use pqauth_core::mail::{OutboundEmail, SignInLink};
use pqauth_mail::default_text;
use pqauth_testkit::mail::one_message_of_each_type;

fn sign_in_link(code: &str) -> SignInLink {
    let found = one_message_of_each_type()
        .into_iter()
        .find_map(|message| match message {
            OutboundEmail::SignInLink(message) => Some(message),
            _ => None,
        });
    let Some(mut message) = found else {
        panic!("the fixture has a SignInLink message");
    };
    code.clone_into(&mut message.code);
    message
}

#[test]
fn pwl_1_the_default_text_shows_the_link_and_the_code() {
    let email = default_text::sign_in_link(&sign_in_link("482913"));
    assert!(email.text.contains("482913"));
    assert!(email.text.contains("Or enter this code"));
    assert_eq!(email.subject, "Your sign-in link and code");
}

#[test]
fn pwl_2_the_default_text_of_a_message_with_no_code_has_no_code_paragraph() {
    let message = sign_in_link("");
    let email = default_text::sign_in_link(&message);
    assert!(email.text.contains(&message.link));
    assert!(!email.text.contains("code"), "{}", email.text);
    assert_eq!(email.subject, "Your sign-in link");
}
