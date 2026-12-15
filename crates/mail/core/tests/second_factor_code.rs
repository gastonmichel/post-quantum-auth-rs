//! The default text of the `SecondFactorCode` message: a code, its expiry and no link
//! (TFA-6, ADP-20).
#![allow(clippy::panic)]

use pqauth_core::mail::OutboundEmail;
use pqauth_mail::default_text;
use pqauth_testkit::mail::{one_message_of_each_type, sample};

#[test]
fn tfa_6_adp_20_the_default_text_shows_the_code_and_its_expiry_and_no_link() {
    let found = one_message_of_each_type()
        .into_iter()
        .find_map(|message| match message {
            OutboundEmail::SecondFactorCode(message) => Some(message),
            _ => None,
        });
    let Some(message) = found else {
        panic!("the fixture has a SecondFactorCode message");
    };
    let email = default_text::second_factor_code(&message);
    assert!(email.text.contains(sample::CODE), "{}", email.text);
    assert!(
        email.text.contains(&message.expires_at.to_string()),
        "{}",
        email.text
    );
    assert!(!email.text.contains("http"), "{}", email.text);
    // A lock screen can show the subject. Thus the subject has no code.
    assert!(!email.subject.contains(sample::CODE), "{}", email.subject);
}
