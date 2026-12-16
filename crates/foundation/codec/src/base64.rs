//! Standard base64 with padding (RFC 4648, section 4), as the two KMS services use it (CRY-13).
//!
//! The decoder is strict. It refuses text with no padding, white space, characters that are
//! not in the standard alphabet, and a last character with bits that are not zero. Thus each
//! byte string has exactly one encoding. The crate `base64ct` does the work in constant time
//! (DEP-2).

use base64ct::{Base64, Encoding};

use crate::CodecError;

/// Encodes `bytes` as standard base64 with padding.
#[must_use]
pub fn encode(bytes: &[u8]) -> String {
    Base64::encode_string(bytes)
}

/// Decodes standard base64 text with padding.
///
/// # Errors
///
/// Returns `CodecError::InvalidBase64` if `text` is not the canonical base64 encoding of a
/// byte string.
pub fn decode(text: &str) -> Result<Vec<u8>, CodecError> {
    Base64::decode_vec(text).map_err(|_| CodecError::InvalidBase64)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The test vectors of RFC 4648, section 10.
    const VECTORS: [(&str, &str); 7] = [
        ("", ""),
        ("f", "Zg=="),
        ("fo", "Zm8="),
        ("foo", "Zm9v"),
        ("foob", "Zm9vYg=="),
        ("fooba", "Zm9vYmE="),
        ("foobar", "Zm9vYmFy"),
    ];

    #[test]
    fn cry_13_base64_encodes_the_vectors_of_rfc_4648() {
        for (bytes, text) in VECTORS {
            assert_eq!(encode(bytes.as_bytes()), text);
        }
        // The values 62 and 63 are different from base64url.
        assert_eq!(encode(&[0xfb, 0xff]), "+/8=");
    }

    #[test]
    fn cry_13_base64_decodes_the_vectors_of_rfc_4648() {
        for (bytes, text) in VECTORS {
            assert_eq!(decode(text).unwrap(), bytes.as_bytes());
        }
        assert_eq!(decode("+/8=").unwrap(), [0xfb, 0xff]);
    }

    #[test]
    fn cry_13_base64_refuses_each_text_that_is_not_canonical() {
        for text in [
            "Zg", "Zg=", "Zg===", "Z", "====", "-_8=", "Zm9v\n", " Zm9v", "Zm\n9v", "Zh==", "Zm9=",
            "Zg==Zg==", "Zm.v",
        ] {
            assert_eq!(decode(text), Err(CodecError::InvalidBase64), "{text:?}");
        }
    }

    #[test]
    fn cry_13_base64_round_trips_each_byte_value() {
        let bytes: Vec<u8> = (0..=255).collect();
        for end in 0..bytes.len() {
            let slice = &bytes[..end];
            assert_eq!(decode(&encode(slice)).unwrap(), slice);
        }
    }
}
