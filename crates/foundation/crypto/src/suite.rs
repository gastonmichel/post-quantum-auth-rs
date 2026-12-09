//! The sealed suite (CRY-2).

/// The cryptographic suite.
///
/// The suite is a closed enum, not a configuration. Applications cannot mix
/// parameters. Each stored format has the one-byte tag of its suite. Thus a
/// later suite can identify the data that this suite wrote (CRY-2).
///
/// | Purpose | `Level3` |
/// |---|---|
/// | Signature | ML-DSA-65 (FIPS 204, pure, hedged) |
/// | Digest, MAC, KDF | SHA-256, HMAC-SHA-256, HKDF-SHA-256 |
/// | Sealing | XChaCha20-Poly1305 with a 192-bit random nonce |
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Suite {
    /// The only suite (CRY-2).
    Level3,
}

impl Suite {
    /// Gives the one-byte tag of the suite in a stored format.
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::Level3 => 1,
        }
    }

    /// Gives the suite of a tag. Returns `None` for an unknown tag.
    #[must_use]
    pub const fn from_tag(tag: u8) -> Option<Self> {
        match tag {
            1 => Some(Self::Level3),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Suite;

    #[test]
    fn cry_2_level3_has_the_tag_1() {
        assert_eq!(Suite::Level3.tag(), 1);
    }

    #[test]
    fn cry_2_the_tag_of_level3_gives_level3_again() {
        assert_eq!(Suite::from_tag(Suite::Level3.tag()), Some(Suite::Level3));
    }

    #[test]
    fn cry_2_an_unknown_tag_gives_no_suite() {
        for tag in (0..=u8::MAX).filter(|tag| *tag != 1) {
            assert_eq!(Suite::from_tag(tag), None, "tag {tag}");
        }
    }
}
