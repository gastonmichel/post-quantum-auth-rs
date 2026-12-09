//! The error type of the codec.

use core::fmt;

/// The reason why the codec refused an input.
///
/// The variants do not contain the input. Thus an error never shows a secret.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum CodecError {
    /// A `%` is not followed by two hexadecimal digits.
    InvalidPercentEncoding,
    /// The decoded bytes are not valid UTF-8.
    InvalidUtf8,
}

impl fmt::Display for CodecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = match self {
            Self::InvalidPercentEncoding => "invalid percent-encoding",
            Self::InvalidUtf8 => "decoded bytes are not valid UTF-8",
        };
        f.write_str(text)
    }
}

impl std::error::Error for CodecError {}
