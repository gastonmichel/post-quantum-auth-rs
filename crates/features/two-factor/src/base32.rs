//! Base32 of RFC 4648 for the TOTP secret, and Crockford base32 for the recovery codes
//! (TFA-3, TFA-4).
//!
//! This code is first-party. The workspace has no base32 crate.

/// The alphabet of RFC 4648, section 6.
const RFC4648: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/// Encodes `bytes` with the alphabet of RFC 4648, with no padding (TFA-3).
///
/// The `otpauth://` URI holds the secret in this form.
#[must_use]
pub fn encode(bytes: &[u8]) -> String {
    encode_with(bytes, RFC4648)
}

/// Encodes `bytes` with `alphabet`, five bits for each character, with no padding.
fn encode_with(bytes: &[u8], alphabet: &[u8; 32]) -> String {
    let mut text = String::with_capacity(bytes.len().div_ceil(5) * 8);
    let mut buffer: u16 = 0;
    let mut bits = 0_u32;
    for &byte in bytes {
        buffer = (buffer << 8) | u16::from(byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            text.push(symbol(alphabet, buffer >> bits));
        }
        buffer &= (1 << bits) - 1;
    }
    if bits > 0 {
        text.push(symbol(alphabet, buffer << (5 - bits)));
    }
    text
}

/// Gives the character of the five low bits of `value`.
fn symbol(alphabet: &[u8; 32], value: u16) -> char {
    alphabet
        .get(usize::from(value & 0x1f))
        .map_or('?', |&byte| char::from(byte))
}

/// Decodes `text` with the alphabet of RFC 4648. The text has no padding. Lowercase letters
/// are permitted.
///
/// Gives `None` for a character that is not in the alphabet, or for a length that no
/// sequence of bytes gives.
#[must_use]
pub fn decode(text: &str) -> Option<Vec<u8>> {
    // A remainder of 1, 3 or 6 characters is not the end of a sequence of bytes.
    if matches!(text.len() % 8, 1 | 3 | 6) {
        return None;
    }
    let mut bytes = Vec::with_capacity(text.len() * 5 / 8);
    let mut buffer: u16 = 0;
    let mut bits = 0_u32;
    for character in text.bytes() {
        let upper = character.to_ascii_uppercase();
        let value = RFC4648.iter().position(|&symbol| symbol == upper)?;
        buffer = (buffer << 5) | u16::try_from(value).ok()?;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            bytes.push(u8::try_from(buffer >> bits).ok()?);
            buffer &= (1 << bits) - 1;
        }
    }
    Some(bytes)
}

#[cfg(test)]
mod tests {
    use super::{decode, encode};

    /// The test vectors of RFC 4648, section 10, with no padding.
    const VECTORS: [(&str, &str); 7] = [
        ("", ""),
        ("f", "MY"),
        ("fo", "MZXQ"),
        ("foo", "MZXW6"),
        ("foob", "MZXW6YQ"),
        ("fooba", "MZXW6YTB"),
        ("foobar", "MZXW6YTBOI"),
    ];

    #[test]
    fn tfa_3_base32_encodes_the_vectors_of_rfc_4648() {
        for (bytes, text) in VECTORS {
            assert_eq!(encode(bytes.as_bytes()), text, "{bytes}");
        }
    }

    #[test]
    fn tfa_3_base32_decodes_the_vectors_of_rfc_4648() {
        for (bytes, text) in VECTORS {
            assert_eq!(decode(text), Some(bytes.as_bytes().to_vec()), "{text}");
            let lower = text.to_lowercase();
            assert_eq!(decode(&lower), Some(bytes.as_bytes().to_vec()), "{lower}");
        }
    }

    #[test]
    fn tfa_3_base32_refuses_a_bad_character_and_a_bad_length() {
        assert_eq!(decode("MZXW1"), None);
        assert_eq!(decode("MZXW6="), None);
        assert_eq!(decode("M"), None);
        assert_eq!(decode("MZX"), None);
    }

    #[test]
    fn tfa_3_a_secret_of_32_bytes_has_52_characters() {
        let secret = [0xA5_u8; 32];
        let text = encode(&secret);
        assert_eq!(text.len(), 52);
        assert_eq!(decode(&text), Some(secret.to_vec()));
    }
}
