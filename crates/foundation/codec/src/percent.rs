//! Strict percent-decoding (RFC 3986, section 2.1).

use crate::CodecError;

/// Decodes the percent-encoded text `input` into UTF-8 text.
///
/// Each `%` must have two hexadecimal digits after it. The decoded bytes must be valid UTF-8.
/// A `+` stays a `+`. The form parser changes `+` to a space before it calls this function.
///
/// # Errors
///
/// [`CodecError::InvalidPercentEncoding`] for a `%` without two hexadecimal digits.
/// [`CodecError::InvalidUtf8`] if the decoded bytes are not UTF-8.
pub fn percent_decode(input: &str) -> Result<String, CodecError> {
    check_escapes(input)?;
    percent_encoding::percent_decode_str(input)
        .decode_utf8()
        .map(std::borrow::Cow::into_owned)
        .map_err(|_| CodecError::InvalidUtf8)
}

/// Makes sure that each `%` in `input` has two hexadecimal digits after it.
///
/// The `percent-encoding` crate keeps a malformed escape as text. This check refuses it.
fn check_escapes(input: &str) -> Result<(), CodecError> {
    let mut bytes = input.bytes();
    while let Some(byte) = bytes.next() {
        if byte == b'%' {
            let high = bytes.next().filter(u8::is_ascii_hexdigit);
            let low = bytes.next().filter(u8::is_ascii_hexdigit);
            if high.is_none() || low.is_none() {
                return Err(CodecError::InvalidPercentEncoding);
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dep_2_percent_decode_decodes_escapes_and_keeps_plain_text() {
        assert_eq!(percent_decode("a%20b%2Fc").unwrap(), "a b/c");
        assert_eq!(percent_decode("plain+text").unwrap(), "plain+text");
        assert_eq!(percent_decode("").unwrap(), "");
        assert_eq!(percent_decode("%C3%A9").unwrap(), "\u{e9}");
    }

    #[test]
    fn dep_2_percent_decode_refuses_a_percent_without_two_hex_digits() {
        for input in ["%", "%2", "a%zz", "%g0", "100%", "%%41", "%2%41"] {
            assert_eq!(
                percent_decode(input),
                Err(CodecError::InvalidPercentEncoding),
                "{input}"
            );
        }
    }

    #[test]
    fn dep_2_percent_decode_refuses_bytes_that_are_not_utf8() {
        for input in ["%FF", "%C3", "a%C3%28"] {
            assert_eq!(
                percent_decode(input),
                Err(CodecError::InvalidUtf8),
                "{input}"
            );
        }
    }
}
