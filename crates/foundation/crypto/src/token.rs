//! High-entropy bearer secrets (CRY-5).
//!
//! A token is a typed prefix and 32 random bytes from the entropy port. The
//! wire form is the prefix and the 32 bytes in base64url (RFC 4648, section
//! 5) with no padding: 43 characters. The decoder accepts only the canonical
//! form. Thus one token has one text.
//!
//! The database stores the SHA-256 digest of the 32 decoded bytes, not of
//! the text with the prefix. The digest does not depend on the root key ring.

use base64ct::{Base64UrlUnpadded, Encoding};
use pqauth_rt::{Entropy, EntropyError};
use pqauth_types::Secret;
use zeroize::Zeroizing;

use crate::Invalid;
use crate::backend::{Active, Backend};

/// The number of random bytes in a token.
const RANDOM_LEN: usize = 32;

/// The number of base64url characters of the random part.
const TEXT_LEN: usize = 43;

/// The kind of a bearer secret. Each kind has its prefix (CRY-5).
///
/// This enum is closed. To add a kind, add a variant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TokenKind {
    /// A session cookie value and bearer token: `pqs_`.
    Session,
    /// A one-time link or code token (email verification, password reset,
    /// magic link): `pqc_`.
    OneTime,
    /// An API key. Each kind of owner has this kind (AKY-1, AKY-3): `pqk_`.
    ApiKey,
    /// A known-device token (SES-10): `pqd_`.
    KnownDevice,
    /// An opaque OAuth access token: `pqa_`.
    OAuthAccess,
    /// An opaque OAuth refresh token: `pqr_`.
    OAuthRefresh,
    /// The secret of a confidential client of the OAuth provider (OAP-11): `pqo_`.
    OAuthClientSecret,
}

impl TokenKind {
    /// All kinds, in the sequence of the table of CRY-5.
    pub const ALL: [Self; 7] = [
        Self::Session,
        Self::OneTime,
        Self::ApiKey,
        Self::KnownDevice,
        Self::OAuthAccess,
        Self::OAuthRefresh,
        Self::OAuthClientSecret,
    ];

    /// Gives the prefix of the wire form.
    #[must_use]
    pub const fn prefix(self) -> &'static str {
        match self {
            Self::Session => "pqs_",
            Self::OneTime => "pqc_",
            Self::ApiKey => "pqk_",
            Self::KnownDevice => "pqd_",
            Self::OAuthAccess => "pqa_",
            Self::OAuthRefresh => "pqr_",
            Self::OAuthClientSecret => "pqo_",
        }
    }
}

/// A bearer secret: its kind, its 32 random bytes and its wire form.
///
/// The bytes and the text are in a `Secret`. Thus they are zeroized on
/// drop, and the `Debug` form does not show them (POL-8).
#[derive(Debug)]
pub struct SecretToken {
    kind: TokenKind,
    random: Secret<[u8; RANDOM_LEN]>,
    text: Secret<String>,
}

impl SecretToken {
    /// Reads the wire form of a token of `kind`.
    ///
    /// # Errors
    ///
    /// Returns `Invalid` if the prefix is not the prefix of `kind`, or if the
    /// rest is not 43 characters of canonical base64url.
    pub fn parse(kind: TokenKind, text: &str) -> Result<Self, Invalid> {
        let body = text.strip_prefix(kind.prefix()).ok_or(Invalid)?;
        if body.len() != TEXT_LEN {
            return Err(Invalid);
        }
        let mut random = Zeroizing::new([0; RANDOM_LEN]);
        let decoded = Base64UrlUnpadded::decode(body, random.as_mut()).map_err(|_| Invalid)?;
        if decoded.len() != RANDOM_LEN {
            return Err(Invalid);
        }
        Ok(Self::from_random(kind, &random))
    }

    /// Makes the wire form of `random`.
    fn from_random(kind: TokenKind, random: &[u8; RANDOM_LEN]) -> Self {
        let mut buffer = Zeroizing::new([0; TEXT_LEN]);
        let mut text = String::with_capacity(kind.prefix().len() + TEXT_LEN);
        text.push_str(kind.prefix());
        // The 43 characters of 32 bytes always fit in the buffer. Thus the
        // encoder does not fail.
        if let Ok(encoded) = Base64UrlUnpadded::encode(random, buffer.as_mut()) {
            text.push_str(encoded);
        }
        Self {
            kind,
            random: Secret::new(*random),
            text: Secret::new(text),
        }
    }

    /// Makes the token of `kind` with these 32 secret bytes.
    ///
    /// Only the successor of a refresh token uses this function: its bytes are a tag of
    /// [`MacPurpose::RefreshSuccessor`](crate::mac::MacPurpose::RefreshSuccessor) (OAP-2). For each
    /// other token, use [`generate`].
    #[must_use]
    pub fn from_bytes(kind: TokenKind, bytes: &[u8; RANDOM_LEN]) -> Self {
        Self::from_random(kind, bytes)
    }

    /// Gives the kind of the token.
    #[must_use]
    pub fn kind(&self) -> TokenKind {
        self.kind
    }

    /// Gives the wire form. Show it to the client one time, and do not
    /// store it.
    #[must_use]
    pub fn expose_secret(&self) -> &str {
        self.text.expose_secret()
    }
}

/// The SHA-256 digest of the 32 random bytes of a token. The database
/// stores this value in a unique indexed column (CRY-5).
#[derive(Debug, Clone, Copy)]
pub struct TokenDigest([u8; 32]);

impl TokenDigest {
    /// Keeps a digest that the database gave.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Gives the 32 bytes of the digest.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// Makes a new token of `kind` from 32 bytes of the entropy port.
///
/// # Errors
///
/// Returns `EntropyError` if the entropy source fails. Then no token is
/// made.
pub fn generate(kind: TokenKind, entropy: &dyn Entropy) -> Result<SecretToken, EntropyError> {
    let mut random = Zeroizing::new([0; RANDOM_LEN]);
    entropy.fill(random.as_mut())?;
    Ok(SecretToken::from_random(kind, &random))
}

/// Calculates the digest that the database stores.
#[must_use]
pub fn digest(token: &SecretToken) -> TokenDigest {
    TokenDigest(Active::sha256(token.random.expose_secret()))
}

#[cfg(test)]
mod tests {
    use pqauth_rt::{Entropy, EntropyError};

    use super::{SecretToken, TokenKind, digest, generate};
    use crate::Invalid;
    use crate::test_vectors::hex;

    struct Fixed(u8);

    impl Entropy for Fixed {
        fn fill(&self, dest: &mut [u8]) -> Result<(), EntropyError> {
            dest.fill(self.0);
            Ok(())
        }
    }

    struct Failed;

    impl Entropy for Failed {
        fn fill(&self, _dest: &mut [u8]) -> Result<(), EntropyError> {
            Err(EntropyError)
        }
    }

    #[test]
    fn cry_5_each_kind_has_the_prefix_of_the_table() {
        let prefixes: Vec<_> = TokenKind::ALL.iter().map(|kind| kind.prefix()).collect();
        let table = ["pqs_", "pqc_", "pqk_", "pqd_", "pqa_", "pqr_", "pqo_"];
        assert_eq!(prefixes, table);
    }

    #[test]
    fn cry_5_a_token_is_the_prefix_and_43_base64url_characters() {
        let token = generate(TokenKind::Session, &Fixed(0xfb)).unwrap();
        assert_eq!(
            token.expose_secret(),
            "pqs_-_v7-_v7-_v7-_v7-_v7-_v7-_v7-_v7-_v7-_v7-_s"
        );
        assert_eq!(token.kind(), TokenKind::Session);
        for kind in TokenKind::ALL {
            let text = generate(kind, &Fixed(1))
                .unwrap()
                .expose_secret()
                .to_owned();
            assert_eq!(text.len(), 4 + 43, "{text}");
            assert!(text.starts_with(kind.prefix()), "{text}");
        }
    }

    #[test]
    fn cry_5_generate_returns_the_error_of_the_entropy_port() {
        assert!(matches!(
            generate(TokenKind::Session, &Failed),
            Err(EntropyError)
        ));
    }

    /// The expected value is `sha256sum` of 32 bytes of 0xfb, not of the
    /// text.
    #[test]
    fn cry_5_the_digest_is_sha_256_of_the_32_decoded_bytes() {
        let token = generate(TokenKind::ApiKey, &Fixed(0xfb)).unwrap();
        assert_eq!(
            digest(&token).as_bytes().to_vec(),
            hex("456a04986c2572de19b058ef2ef20b0077017bcdb15819af052eb9d5d9b8e504")
        );
    }

    #[test]
    fn cry_5_the_digest_does_not_depend_on_the_kind() {
        let a = generate(TokenKind::Session, &Fixed(9)).unwrap();
        let b = generate(TokenKind::OAuthRefresh, &Fixed(9)).unwrap();
        assert_eq!(digest(&a).as_bytes(), digest(&b).as_bytes());
    }

    /// The successor of a refresh token is a tag, not random bytes (OAP-2).
    #[test]
    fn oap_2_a_token_from_32_bytes_has_the_wire_form_and_the_digest_of_the_bytes() {
        let token = SecretToken::from_bytes(TokenKind::OAuthRefresh, &[0x5a; 32]);
        let random = generate(TokenKind::OAuthRefresh, &Fixed(0x5a)).unwrap();
        assert_eq!(token.expose_secret(), random.expose_secret());
        assert_eq!(token.kind(), TokenKind::OAuthRefresh);
        assert_eq!(digest(&token).as_bytes(), digest(&random).as_bytes());
    }

    #[test]
    fn cry_5_parse_gives_the_same_token_again() {
        for kind in TokenKind::ALL {
            let token = generate(kind, &Fixed(0x5a)).unwrap();
            let parsed = SecretToken::parse(kind, token.expose_secret()).unwrap();
            assert_eq!(parsed.expose_secret(), token.expose_secret());
            assert_eq!(parsed.kind(), kind);
            assert_eq!(digest(&parsed).as_bytes(), digest(&token).as_bytes());
        }
    }

    #[test]
    fn cry_5_a_token_with_an_incorrect_prefix_fails() {
        let token = generate(TokenKind::Session, &Fixed(3)).unwrap();
        let body = &token.expose_secret()[4..];
        for kind in TokenKind::ALL
            .into_iter()
            .filter(|k| *k != TokenKind::Session)
        {
            assert_eq!(
                SecretToken::parse(kind, token.expose_secret()).unwrap_err(),
                Invalid
            );
        }
        for prefix in ["", "pqs", "pqs-", "PQS_", "pqx_", "xpqs_", "pqs__"] {
            let text = format!("{prefix}{body}");
            assert!(
                SecretToken::parse(TokenKind::Session, &text).is_err(),
                "{text}"
            );
        }
    }

    #[test]
    fn cry_5_a_token_with_an_incorrect_body_fails() {
        let good = generate(TokenKind::Session, &Fixed(0)).unwrap();
        let good = good.expose_secret();
        assert!(SecretToken::parse(TokenKind::Session, good).is_ok());
        let bad = [
            // One character too few, and one too many.
            good[..good.len() - 1].to_owned(),
            format!("{good}A"),
            // Characters that are not in the base64url alphabet.
            format!("{}+", &good[..good.len() - 1]),
            format!("{}/", &good[..good.len() - 1]),
            format!("{}=", &good[..good.len() - 1]),
            format!("{} ", &good[..good.len() - 1]),
            // The last character has bits that the 32 bytes do not use.
            format!("{}B", &good[..good.len() - 1]),
            // Padding.
            format!("{good}="),
        ];
        for text in bad {
            assert!(
                SecretToken::parse(TokenKind::Session, &text).is_err(),
                "{text}"
            );
        }
    }

    #[test]
    fn cry_5_the_debug_form_does_not_show_the_token() {
        let token = generate(TokenKind::Session, &Fixed(0)).unwrap();
        let text = format!("{token:?}");
        assert!(!text.contains("pqs_"), "{text}");
        assert!(!text.contains("AAAA"), "{text}");
    }
}
