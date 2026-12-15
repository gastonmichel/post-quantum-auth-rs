//! The rules that each email connector uses: the sender, the recipient, the subject and
//! the errors (ADP-18).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use pqauth_core::mail::{DeliveryError, Email, OutboundEmail};
use pqauth_core::ports::HttpClientError;
use pqauth_mail::Envelope;
use pqauth_mail::connector::{
    ConnectorConfigError, Sender, check_status, http_error, is_header_token, recipient, single_line,
};
use pqauth_testkit::mail::one_message_of_each_type;

fn envelope_to(address: &str) -> Envelope {
    let Some(OutboundEmail::VerifyEmail(mut message)) =
        one_message_of_each_type().into_iter().next()
    else {
        panic!("message 1 of the fixture is a VerifyEmail");
    };
    message.to = Email::new(address);
    let message = OutboundEmail::VerifyEmail(message);
    Envelope::of(&message).unwrap()
}

/// Texts that are not exactly one plain address. A provider can parse some of them as a
/// name, as two recipients or as a header.
const NOT_ONE_ADDRESS: [&str; 16] = [
    "",
    "ada",
    "@example.com",
    "ada@",
    "ada@example.com,eve@example.com",
    "eve,ada@example.com",
    "ada;eve@example.com",
    "Ada <ada@example.com>",
    "<ada@example.com>",
    "\"ada\"@example.com",
    "ada(note)@example.com",
    "ada@example.com\r\nBcc: eve@example.com",
    "ada\n@example.com",
    "ada @example.com",
    "ada@exa\u{ff0c}mple.com",
    "\u{e9}va@example.com",
];

#[test]
fn adp_18_the_recipient_is_the_address_of_the_envelope() {
    for address in [
        "ada@example.com",
        "ada.l+tag_1'x@mail-1.example.com",
        "ada@xn--bcher-kva.example",
    ] {
        assert_eq!(recipient(&envelope_to(address)), Ok(address));
    }
}

#[test]
fn adp_18_a_recipient_that_is_not_exactly_one_plain_address_is_a_permanent_error() {
    for address in NOT_ONE_ADDRESS {
        assert_eq!(
            recipient(&envelope_to(address)),
            Err(DeliveryError::Permanent),
            "{address:?}"
        );
    }
    let long = format!("{}@example.com", "a".repeat(243));
    assert_eq!(long.len(), 255);
    assert_eq!(
        recipient(&envelope_to(&long)),
        Err(DeliveryError::Permanent)
    );
    let longest = long.replacen('a', "", 1);
    assert_eq!(recipient(&envelope_to(&longest)), Ok(longest.as_str()));
}

#[test]
fn adp_18_the_sender_address_obeys_the_rules_of_the_recipient() {
    for address in NOT_ONE_ADDRESS {
        assert_eq!(
            Sender::new(address),
            Err(ConnectorConfigError::SenderAddress),
            "{address:?}"
        );
    }
    let sender = Sender::new("auth@example.com").unwrap();
    assert_eq!(sender.address(), "auth@example.com");
    assert_eq!(sender.name(), None);
    assert_eq!(sender.mailbox(), "auth@example.com");
}

#[test]
fn adp_18_a_simple_sender_name_comes_before_the_address() {
    let sender = Sender::new("auth@example.com")
        .and_then(|sender| sender.with_name("Example App"))
        .unwrap();
    assert_eq!(sender.name(), Some("Example App"));
    assert_eq!(sender.mailbox(), "Example App <auth@example.com>");
}

#[test]
fn adp_18_a_sender_name_with_special_characters_is_a_quoted_string() {
    for (name, mailbox) in [
        ("Example, Inc.", r#""Example, Inc." <auth@example.com>"#),
        (
            r#"A" <eve@example.com>, "B\"#,
            r#""A\" <eve@example.com>, \"B\\" <auth@example.com>"#,
        ),
        ("Caf\u{e9}", "\"Caf\u{e9}\" <auth@example.com>"),
    ] {
        let sender = Sender::new("auth@example.com")
            .and_then(|sender| sender.with_name(name))
            .unwrap();
        assert_eq!(sender.mailbox(), mailbox);
    }
}

#[test]
fn adp_18_a_sender_name_that_is_empty_or_has_a_line_break_is_refused() {
    for name in [
        "",
        " ",
        "App\r\nBcc: eve@example.com",
        "App\n",
        "App\u{0}",
        "App\u{85}",
        "App\u{2028}",
        "App\u{2029}",
    ] {
        assert_eq!(
            Sender::new("auth@example.com").and_then(|sender| sender.with_name(name)),
            Err(ConnectorConfigError::SenderName),
            "{name:?}"
        );
    }
}

#[test]
fn adp_18_a_subject_stays_on_one_line() {
    assert_eq!(single_line("Join Caf\u{e9}"), "Join Caf\u{e9}");
    assert_eq!(
        single_line("Join A\r\nBcc: eve@example.com\u{0}\u{85}\u{2028}\u{2029}B"),
        "Join A  Bcc: eve@example.com    B"
    );
}

/// The bidirectional control characters of Unicode. They can change the sequence of the
/// characters that a person sees.
const BIDI_CONTROLS: [char; 12] = [
    '\u{61c}', '\u{200e}', '\u{200f}', '\u{202a}', '\u{202b}', '\u{202c}', '\u{202d}', '\u{202e}',
    '\u{2066}', '\u{2067}', '\u{2068}', '\u{2069}',
];

/// An Arabic text and a Hebrew text with only usual letters and a space.
const RIGHT_TO_LEFT_TEXTS: [&str; 2] = [
    "\u{645}\u{631}\u{62d}\u{628}\u{627} \u{628}\u{643}",
    "\u{5e9}\u{5dc}\u{5d5}\u{5dd} \u{5e2}\u{5d5}\u{5dc}\u{5dd}",
];

#[test]
fn adp_18_a_direction_control_in_a_subject_becomes_a_space() {
    for control in BIDI_CONTROLS {
        assert_eq!(
            single_line(&format!("Join {control}moc.elpmaxe")),
            "Join  moc.elpmaxe",
            "{control:?}"
        );
    }
}

#[test]
fn adp_18_a_sender_name_with_a_direction_control_is_refused() {
    for control in BIDI_CONTROLS {
        assert_eq!(
            Sender::new("auth@example.com")
                .and_then(|sender| sender.with_name(&format!("Example{control} App"))),
            Err(ConnectorConfigError::SenderName),
            "{control:?}"
        );
    }
}

#[test]
fn adp_18_usual_arabic_and_hebrew_letters_do_not_change() {
    for text in RIGHT_TO_LEFT_TEXTS {
        assert_eq!(single_line(text), text);
        let sender = Sender::new("auth@example.com")
            .and_then(|sender| sender.with_name(text))
            .unwrap();
        assert_eq!(sender.name(), Some(text));
    }
}

#[test]
fn adp_18_the_characters_adjacent_to_the_direction_controls_do_not_change() {
    for c in [
        '\u{61b}', '\u{61d}', '\u{200d}', '\u{2010}', '\u{202f}', '\u{2065}', '\u{206a}',
    ] {
        let text = format!("a{c}b");
        assert_eq!(single_line(&text), text, "{c:?}");
    }
}

#[test]
fn adp_18_a_header_token_has_only_visible_ascii() {
    assert!(is_header_token("re_123-A.b/c=~!"));
    for token in [
        "",
        "a b",
        "a\n",
        "a\r\nX-Other: 1",
        "a\t",
        "a\u{7f}",
        "\u{e9}",
    ] {
        assert!(!is_header_token(token), "{token:?}");
    }
}

#[test]
fn adp_18_the_status_tells_if_a_retry_can_help() {
    for status in [200, 202, 299] {
        assert_eq!(check_status(status), Ok(()), "{status}");
    }
    for status in [408, 429, 500, 502, 503, 504, 599] {
        assert_eq!(
            check_status(status),
            Err(DeliveryError::Temporary),
            "{status}"
        );
    }
    for status in [
        100, 199, 300, 302, 400, 401, 403, 404, 407, 409, 422, 428, 430, 499, 600,
    ] {
        assert_eq!(
            check_status(status),
            Err(DeliveryError::Permanent),
            "{status}"
        );
    }
}

#[test]
fn adp_18_a_retry_can_help_only_after_a_timeout_or_a_transport_error() {
    for error in [HttpClientError::Timeout, HttpClientError::Transport] {
        assert_eq!(http_error(error), DeliveryError::Temporary, "{error:?}");
    }
    for error in [
        HttpClientError::NotHttps,
        HttpClientError::ForbiddenAddress,
        HttpClientError::ResponseTooLarge,
    ] {
        assert_eq!(http_error(error), DeliveryError::Permanent, "{error:?}");
    }
}

#[test]
fn adp_18_each_configuration_error_names_its_value_and_not_the_input() {
    for (error, text) in [
        (
            ConnectorConfigError::SenderAddress,
            "the sender address is not valid",
        ),
        (
            ConnectorConfigError::SenderName,
            "the sender name is not valid",
        ),
        (ConnectorConfigError::ApiKey, "the API key is not valid"),
        (
            ConnectorConfigError::AccountId,
            "the account identifier is not valid",
        ),
        (ConnectorConfigError::Region, "the region is not valid"),
    ] {
        assert_eq!(error.to_string(), text);
    }
}
