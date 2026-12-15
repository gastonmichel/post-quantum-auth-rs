//! The `Debug` form of a message and of the raw input and reply of an operation shows no
//! secret (PWL-1, ADP-20). A log line can contain a `Debug` form.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use pqauth_core::feature::{RawInput, RawReply};
use pqauth_core::mail::{
    DeviceConfirmation, Email, ForcedPasswordReset, MessageId, OutboundEmail, PasswordReset,
    RequestData, SecondFactorCode, SignInLink, Timestamp, VerifyEmail,
};
use pqauth_core::operation::Effects;

const LINK: &str = "https://app.example/page?token=pqc_SECRETSECRETSECRETSECRETSECRETSECRETSECRET1";
const CODE: &str = "482913";

fn at() -> Timestamp {
    Timestamp::from_unix_micros(1_796_460_191_000_000).unwrap()
}

fn id() -> MessageId {
    MessageId::new(at(), [1; 10]).unwrap()
}

fn assert_hidden(text: &str) {
    assert!(!text.contains("SECRET"), "{text}");
    assert!(!text.contains(CODE), "{text}");
    assert!(text.contains("[REDACTED]"), "{text}");
}

#[test]
fn pwl_1_the_debug_form_of_a_sign_in_link_shows_no_link_and_no_code() {
    let message = SignInLink {
        to: Email::new("ada@example.com"),
        locale: None,
        message_id: id(),
        link: String::from(LINK),
        code: String::from(CODE),
        expires_at: at(),
        request: RequestData::default(),
    };
    assert_hidden(&format!("{message:?}"));
    // The other fields stay visible.
    assert!(format!("{message:?}").contains("ada@example.com"));
    assert_hidden(&format!("{:?}", OutboundEmail::SignInLink(message)));
}

#[test]
fn tfa_6_the_debug_form_of_a_second_factor_code_shows_no_code() {
    let message = SecondFactorCode {
        to: Email::new("ada@example.com"),
        locale: None,
        message_id: id(),
        display_name: None,
        code: String::from(CODE),
        expires_at: at(),
        request: RequestData::default(),
    };
    assert_hidden(&format!("{message:?}"));
    assert_hidden(&format!("{:?}", OutboundEmail::SecondFactorCode(message)));
}

#[test]
fn pwl_1_the_debug_form_of_each_message_with_a_link_shows_no_link() {
    let messages = [
        OutboundEmail::VerifyEmail(VerifyEmail {
            to: Email::new("ada@example.com"),
            locale: None,
            message_id: id(),
            link: String::from(LINK),
            expires_at: at(),
        }),
        OutboundEmail::PasswordReset(PasswordReset {
            to: Email::new("ada@example.com"),
            locale: None,
            message_id: id(),
            display_name: None,
            link: String::from(LINK),
            expires_at: at(),
            request: RequestData::default(),
        }),
        OutboundEmail::ForcedPasswordReset(ForcedPasswordReset {
            to: Email::new("ada@example.com"),
            locale: None,
            message_id: id(),
            display_name: None,
            link: String::from(LINK),
            expires_at: at(),
        }),
        OutboundEmail::DeviceConfirmation(DeviceConfirmation {
            to: Email::new("ada@example.com"),
            locale: None,
            message_id: id(),
            display_name: None,
            link: String::from(LINK),
            expires_at: at(),
            request: RequestData::default(),
        }),
    ];
    for message in messages {
        assert_hidden(&format!("{message:?}"));
    }
}

#[test]
fn pwl_1_the_debug_form_of_a_raw_input_and_a_raw_reply_shows_no_bytes() {
    let body = br#"{"token":"pqc_SECRETSECRETSECRETSECRETSECRETSECRETSECRET1"}"#;
    // The bytes of "pqc_" in the form of a list of numbers.
    let bytes = "112, 113, 99, 95";
    let input = RawInput { body };
    assert_hidden(&format!("{input:?}"));
    assert!(!format!("{input:?}").contains(bytes));
    let reply = RawReply {
        body: body.to_vec(),
        effects: Effects::default(),
    };
    assert_hidden(&format!("{reply:?}"));
    assert!(!format!("{reply:?}").contains(bytes));
}
