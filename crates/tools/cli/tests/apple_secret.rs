//! The command `auth oauth apple-secret`: the end time of the client secret of Apple, with the
//! fake clock (PLT-3, OAC-15).
//!
//! Each client secret of this file is a test JWT that the file makes. Its signature is not a
//! real signature.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use core::time::Duration;

use pqauth_cli::{CliError, Command, ParseError};
use pqauth_codec::base64url;
use pqauth_testkit::FakeClock;

/// The time of the fake clock: 2027-01-15T08:00:00Z.
const NOW: u64 = 1_799_985_600;

const DAY: u64 = 86_400;

/// The test signature: 64 bytes of test data.
fn signature() -> String {
    base64url::encode(&[0x5a; 64])
}

/// A test client secret of Apple that ends at `exp`.
fn secret(exp: u64) -> String {
    let header = r#"{"alg":"ES256","kid":"TESTKEY123"}"#;
    let claims = format!(
        r#"{{"iss":"TEAMID1234","iat":{},"exp":{exp},"aud":"https://appleid.apple.com","sub":"com.example.web"}}"#,
        exp - 150 * DAY
    );
    format!(
        "{}.{}.{}",
        base64url::encode(header.as_bytes()),
        base64url::encode(claims.as_bytes()),
        signature()
    )
}

/// Runs the command with `input` on the standard input, and gives the result and the output.
fn check(input: &str) -> (Result<(), CliError>, String) {
    let clock = FakeClock::new(Duration::from_secs(NOW));
    let mut out = Vec::new();
    let result = pqauth_cli::check_apple_secret(&clock, &mut input.as_bytes(), &mut out);
    (result, String::from_utf8(out).unwrap())
}

/// Makes sure that `text` does not show the secret `secret`.
fn assert_hidden(text: &str, secret: &str) {
    assert!(!text.contains(secret), "{text}");
    assert!(!text.contains(&signature()), "{text}");
}

#[test]
fn plt_3_oac_15_auth_oauth_apple_secret_parses() {
    let parse = |args: &[&str]| Command::parse(args.iter().copied());
    assert_eq!(
        parse(&["auth", "oauth", "apple-secret"]),
        Ok(Some(Command::CheckAppleSecret))
    );
    // The command never gets the JWT from an argument.
    assert_eq!(
        parse(&["auth", "oauth", "apple-secret", "eyJ.eyJ.x"]),
        Err(ParseError::UnknownArgument {
            command: "oauth apple-secret",
            position: 4
        })
    );
    assert_eq!(parse(&["auth", "oauth"]), Err(ParseError::MissingCommand));
    assert_eq!(
        parse(&["auth", "oauth", "other"]),
        Err(ParseError::UnknownCommand { position: 3 })
    );
}

#[test]
fn oac_15_a_client_secret_with_31_or_30_days_passes() {
    for days in [31, 30] {
        let text = secret(NOW + days * DAY);
        let (result, out) = check(&format!("{text}\n"));
        result.unwrap();
        assert_eq!(
            out,
            format!(
                "the client secret of Apple ends at {} ({days} days)\n",
                end(NOW + days * DAY)
            )
        );
        assert_hidden(&out, &text);
    }
}

#[test]
fn oac_15_a_client_secret_with_fewer_than_30_days_fails() {
    let exp = NOW + 30 * DAY - 1;
    let text = secret(exp);
    let (result, out) = check(&text);
    let error = result.unwrap_err();
    assert!(
        matches!(error, CliError::ClientSecretEndsSoon { days: 29 }),
        "{error:?}"
    );
    assert_eq!(
        out,
        format!(
            "the client secret of Apple ends at {} (29 days)\n",
            end(exp)
        )
    );
    assert_hidden(&format!("{out} {error} {error:?}"), &text);
}

#[test]
fn oac_15_an_expired_client_secret_fails() {
    for exp in [NOW, NOW - 1, NOW - 200 * DAY] {
        let text = secret(exp);
        let (result, out) = check(&text);
        let error = result.unwrap_err();
        assert!(matches!(error, CliError::ClientSecretExpired), "{error:?}");
        assert_eq!(
            out,
            format!("the client secret of Apple ended at {}\n", end(exp))
        );
        assert_hidden(&format!("{out} {error} {error:?}"), &text);
    }
}

#[test]
fn oac_15_a_text_that_is_not_a_client_secret_of_apple_fails() {
    let good = secret(NOW + 100 * DAY);
    let header = base64url::encode(br#"{"alg":"RS256"}"#);
    let (_, rest) = good.split_once('.').unwrap();
    for text in [
        String::new(),
        String::from("not a jwt"),
        format!("{header}.{rest}"),
        format!("{good}.x"),
        "A".repeat(10_000),
    ] {
        let (result, out) = check(&text);
        let error = result.unwrap_err();
        assert!(matches!(error, CliError::NotAClientSecret), "{error:?}");
        assert_eq!(out, "");
        assert_hidden(&format!("{error} {error:?}"), &good);
    }
    // A text that is not UTF-8.
    let clock = FakeClock::new(Duration::from_secs(NOW));
    let mut out = Vec::new();
    let result = pqauth_cli::check_apple_secret(&clock, &mut &[0xff, 0xfe][..], &mut out);
    assert!(matches!(result, Err(CliError::NotAClientSecret)));
}

/// Gives the text of the end time `exp`.
fn end(exp: u64) -> String {
    let micros = i64::try_from(exp).unwrap() * 1_000_000;
    pqauth_types::Timestamp::from_unix_micros(micros)
        .unwrap()
        .to_string()
}

#[test]
fn oac_15_an_input_longer_than_4096_bytes_fails_before_the_trim() {
    let good = secret(NOW + 100 * DAY);
    let padded = format!("{good}{}", " ".repeat(4096 - good.len()));
    assert_eq!(padded.len(), 4096);
    check(&padded).0.unwrap();
    for more in [
        format!("{padded} "),
        format!("{padded}x"),
        format!("{padded}{good}"),
    ] {
        let (result, out) = check(&more);
        assert!(
            matches!(result, Err(CliError::NotAClientSecret)),
            "{result:?}"
        );
        assert_eq!(out, "");
    }
}
