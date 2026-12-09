//! Base64url without padding (RFC 4648, section 5), as JOSE uses it (RFC 7515, section 2).
//!
//! The decoder is strict. It refuses padding, white space, characters that are
//! not in the base64url alphabet, and a last character with bits that are not
//! zero. Thus each byte string has exactly one encoding. The crate `base64ct`
//! does the work in constant time (DEP-2).

use base64ct::{Base64UrlUnpadded, Encoding};

use crate::CodecError;

/// Encodes `bytes` as base64url without padding.
#[must_use]
pub fn encode(bytes: &[u8]) -> String {
    Base64UrlUnpadded::encode_string(bytes)
}

/// Decodes base64url text without padding.
///
/// # Errors
///
/// Returns `CodecError::InvalidBase64url` if `text` is not the canonical
/// base64url encoding of a byte string.
pub fn decode(text: &str) -> Result<Vec<u8>, CodecError> {
    Base64UrlUnpadded::decode_vec(text).map_err(|_| CodecError::InvalidBase64url)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cry_8_base64url_encodes_without_padding() {
        assert_eq!(encode(b""), "");
        assert_eq!(encode(b"f"), "Zg");
        assert_eq!(encode(b"fo"), "Zm8");
        assert_eq!(encode(b"foo"), "Zm9v");
        assert_eq!(encode(&[0xfb, 0xff]), "-_8");
    }

    #[test]
    fn cry_8_base64url_decodes_the_canonical_text() {
        assert_eq!(decode("").unwrap(), b"");
        assert_eq!(decode("Zg").unwrap(), b"f");
        assert_eq!(decode("Zm9v").unwrap(), b"foo");
        assert_eq!(decode("-_8").unwrap(), [0xfb, 0xff]);
    }

    #[test]
    fn cry_8_base64url_refuses_padding() {
        assert_eq!(decode("Zg=="), Err(CodecError::InvalidBase64url));
        assert_eq!(decode("Zm8="), Err(CodecError::InvalidBase64url));
    }

    #[test]
    fn cry_8_base64url_refuses_the_standard_alphabet_and_white_space() {
        for text in ["+/8", "-_8 ", " -_8", "Zm\n9v", "Zm9v\r", "Zm.v"] {
            assert_eq!(decode(text), Err(CodecError::InvalidBase64url), "{text:?}");
        }
    }

    #[test]
    fn cry_8_base64url_refuses_a_length_that_no_encoding_has() {
        assert_eq!(decode("Z"), Err(CodecError::InvalidBase64url));
        assert_eq!(decode("Zm9vY"), Err(CodecError::InvalidBase64url));
    }

    #[test]
    fn cry_8_base64url_refuses_non_zero_trailing_bits() {
        // "Zh" and "Zg" differ only in the four bits after the byte "f".
        assert_eq!(decode("Zh"), Err(CodecError::InvalidBase64url));
        assert_eq!(decode("Zm9"), Err(CodecError::InvalidBase64url));
    }

    #[test]
    fn cry_8_base64url_round_trips_each_byte_value() {
        let bytes: Vec<u8> = (0..=255).collect();
        for end in 0..bytes.len() {
            let slice = &bytes[..end];
            assert_eq!(decode(&encode(slice)).unwrap(), slice);
        }
    }
}
