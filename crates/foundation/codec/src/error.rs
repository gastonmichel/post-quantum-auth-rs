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
    /// A form body has an empty field, a field without `=`, or an empty name.
    MalformedForm,
    /// A form body has the same name two times.
    DuplicateFormField,
    /// A `Cookie` header does not obey the grammar of RFC 6265.
    MalformedCookieHeader,
    /// A `Cookie` header has the same name two times.
    DuplicateCookie,
    /// A `Set-Cookie` header does not obey the grammar, or it has an unknown or a duplicate attribute.
    MalformedSetCookie,
    /// The attributes of a cookie do not obey the rules of its name prefix or of `SameSite=None`.
    InvalidCookieAttributes,
    /// A text is not an `http` or `https` origin in its canonical form.
    MalformedOrigin,
    /// A redirect target is not a relative path or an absolute URL in the strict form of API-5.
    MalformedRedirectTarget,
    /// The origin of a redirect target is not the base origin and is not trusted.
    UntrustedRedirectTarget,
    /// A text is not the canonical base64url encoding without padding.
    InvalidBase64url,
    /// A text is not the canonical base64 encoding with padding (RFC 4648, section 4).
    InvalidBase64,
    /// A text is not an email address that pqauth accepts (CRD-1).
    MalformedEmail,
}

impl fmt::Display for CodecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = match self {
            Self::InvalidPercentEncoding => "invalid percent-encoding",
            Self::InvalidUtf8 => "decoded bytes are not valid UTF-8",
            Self::MalformedForm => "malformed form body",
            Self::DuplicateFormField => "duplicate form field",
            Self::MalformedCookieHeader => "malformed Cookie header",
            Self::DuplicateCookie => "duplicate cookie name",
            Self::MalformedSetCookie => "malformed Set-Cookie header",
            Self::InvalidCookieAttributes => "cookie attributes do not obey the prefix rules",
            Self::MalformedOrigin => "malformed origin",
            Self::MalformedRedirectTarget => "malformed redirect target",
            Self::UntrustedRedirectTarget => "redirect target origin is not trusted",
            Self::InvalidBase64url => "invalid base64url text",
            Self::InvalidBase64 => "invalid base64 text",
            Self::MalformedEmail => "malformed email address",
        };
        f.write_str(text)
    }
}

impl std::error::Error for CodecError {}
