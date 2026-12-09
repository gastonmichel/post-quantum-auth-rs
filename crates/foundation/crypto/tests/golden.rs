//! Golden tests of the stored and issued formats (QA-1, CRY-5, CRY-6).
//!
//! Each file in `tests/golden/` holds the output of fixed inputs. The tests
//! compare the output of the crate with the file, byte for byte. A change to
//! a format must be an intentional version increase. Do not make a file
//! again to make a test pass.
//!
//! A script that does not use this crate made the files: Python 3 with
//! `hashlib`, `hmac` and `base64`, and `PyNaCl` for XChaCha20-Poly1305.
//!
//! The fixed inputs:
//!
//! - The "random" bytes of the fake entropy port are 0x00, 0x01, 0x02 and
//!   so on, from the start of each request.
//! - The root key of version 7 is the 32 bytes 0x80 to 0x9f.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use pqauth_crypto::Keyring;
use pqauth_crypto::seal::{self, SealPurpose, Sealed};
use pqauth_crypto::token::{self, SecretToken, TokenKind};
use pqauth_rt::{Entropy, EntropyError};
use pqauth_types::Secret;

/// An entropy port that gives the bytes 0x00, 0x01, 0x02 and so on.
struct CountingEntropy;

impl Entropy for CountingEntropy {
    fn fill(&self, dest: &mut [u8]) -> Result<(), EntropyError> {
        for (byte, value) in dest.iter_mut().zip(0_u8..) {
            *byte = value;
        }
        Ok(())
    }
}

/// Each token form and its golden file: the wire form on line 1, and the
/// hex SHA-256 digest that the database stores on line 2.
const TOKEN_FILES: [(TokenKind, &str); 7] = [
    (TokenKind::Session, include_str!("golden/token-session.txt")),
    (
        TokenKind::OneTime,
        include_str!("golden/token-one-time.txt"),
    ),
    (
        TokenKind::UserApiKey,
        include_str!("golden/token-user-api-key.txt"),
    ),
    (
        TokenKind::OrganizationApiKey,
        include_str!("golden/token-organization-api-key.txt"),
    ),
    (
        TokenKind::KnownDevice,
        include_str!("golden/token-known-device.txt"),
    ),
    (
        TokenKind::OAuthAccess,
        include_str!("golden/token-oauth-access.txt"),
    ),
    (
        TokenKind::OAuthRefresh,
        include_str!("golden/token-oauth-refresh.txt"),
    ),
];

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    bytes.iter().fold(String::new(), |mut text, byte| {
        let _ = write!(text, "{byte:02x}");
        text
    })
}

#[test]
fn cry_5_each_token_form_agrees_with_its_golden_file() {
    for (kind, file) in TOKEN_FILES {
        let token = token::generate(kind, &CountingEntropy).unwrap();
        let text = format!(
            "{}\n{}\n",
            token.expose_secret(),
            hex(token::digest(&token).as_bytes())
        );
        assert_eq!(text, file, "{kind:?}");
    }
}

#[test]
fn cry_5_each_golden_token_parses_and_gives_its_golden_digest() {
    for (kind, file) in TOKEN_FILES {
        let mut lines = file.lines();
        let (wire, digest) = (lines.next().unwrap(), lines.next().unwrap());
        let token = SecretToken::parse(kind, wire).unwrap();
        assert_eq!(hex(token::digest(&token).as_bytes()), digest, "{kind:?}");
    }
}

/// The envelope of version 1: purpose `OAuthTokens`, row `row-42`, root key
/// version 7, and the plaintext below.
const ENVELOPE_FILE: &[u8] = include_bytes!("golden/envelope-v1.bin");
const ENVELOPE_ROW: &[u8] = b"row-42";
const ENVELOPE_TEXT: &[u8] = b"a refresh token of the provider";

fn golden_ring() -> Keyring {
    Keyring::new([(7, Secret::new((0x80..0xa0).collect()))]).unwrap()
}

#[test]
fn cry_6_the_envelope_agrees_with_its_golden_file() {
    let sealed = seal::seal(
        &golden_ring(),
        SealPurpose::OAuthTokens,
        ENVELOPE_ROW,
        ENVELOPE_TEXT,
        &CountingEntropy,
    )
    .unwrap();
    assert_eq!(sealed.as_bytes(), ENVELOPE_FILE);
}

#[test]
fn cry_6_the_golden_envelope_opens() {
    let opened = seal::open(
        &golden_ring(),
        SealPurpose::OAuthTokens,
        ENVELOPE_ROW,
        &Sealed::from_bytes(ENVELOPE_FILE),
    )
    .unwrap();
    assert_eq!(opened.expose_secret(), ENVELOPE_TEXT);
}
