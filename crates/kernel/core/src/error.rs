//! The one error type of pqauth, with stable codes (ARC-9).

use core::time::Duration;
use std::borrow::Cow;
use std::fmt;

use crate::contracts::StepUpMethod;

use pqauth_types::Timestamp;
pub use pqauth_types::{ErrorCategory, ErrorCode};

/// A boxed error that the kernel keeps as the source of an [`AuthError`].
pub type BoxError = Box<dyn std::error::Error + Send + Sync + 'static>;

/// The error of each operation (ARC-9).
///
/// The code is the contract with clients. The kernel logs the source and
/// never serializes it. The `Display` form shows only the code.
#[derive(Debug)]
pub struct AuthError {
    code: ErrorCode,
    detail: Option<Cow<'static, str>>,
    fields: Vec<FieldError>,
    source: Option<BoxError>,
    retry_after: Option<Duration>,
    methods: Option<Vec<StepUpMethod>>,
    /// The box keeps the error small, because each result has its size.
    disabled_until: Option<Box<Timestamp>>,
    oauth: Option<OAuthError>,
}

impl AuthError {
    /// Makes an error with `code`, no detail, no field errors and no source.
    #[must_use]
    pub fn new(code: ErrorCode) -> Self {
        Self {
            code,
            detail: None,
            fields: Vec::new(),
            source: None,
            retry_after: None,
            methods: None,
            disabled_until: None,
            oauth: None,
        }
    }

    /// Sets the text for persons. The text is in English.
    #[must_use]
    pub fn with_detail(mut self, detail: impl Into<Cow<'static, str>>) -> Self {
        self.detail = Some(detail.into());
        self
    }

    /// Adds the error of one field of the input.
    #[must_use]
    pub fn with_field(mut self, field: FieldError) -> Self {
        self.fields.push(field);
        self
    }

    /// Sets the source of the error. The kernel logs it and never serializes it.
    #[must_use]
    pub fn with_source(mut self, source: impl Into<BoxError>) -> Self {
        self.source = Some(source.into());
        self
    }

    /// Sets the time after which the client can try again (ARC-7).
    ///
    /// The binding sends this time in the `Retry-After` header.
    #[must_use]
    pub fn with_retry_after(mut self, after: Duration) -> Self {
        self.retry_after = Some(after);
        self
    }

    /// Gives the time after which the client can try again, if the error has one (ARC-7).
    #[must_use]
    pub fn retry_after(&self) -> Option<Duration> {
        self.retry_after
    }

    /// Sets the methods that complete the step-up of a `reauthentication_required` error (SES-5).
    ///
    /// An empty list says that the account has no such method at this time.
    #[must_use]
    pub fn with_methods(mut self, methods: Vec<StepUpMethod>) -> Self {
        self.methods = Some(methods);
        self
    }

    /// Gives the methods that complete the step-up, if the kernel read them (SES-5).
    #[must_use]
    pub fn methods(&self) -> Option<&[StepUpMethod]> {
        self.methods.as_deref()
    }

    /// Sets the end time of the ban of an `account_disabled` error (ADM-2).
    #[must_use]
    pub fn with_disabled_until(mut self, until: Timestamp) -> Self {
        self.disabled_until = Some(Box::new(until));
        self
    }

    /// Gives the end time of the ban, if the error has one (ADM-2).
    #[must_use]
    pub fn disabled_until(&self) -> Option<Timestamp> {
        self.disabled_until.as_deref().copied()
    }

    /// Gives the code of the OAuth form, if an OAuth endpoint made the error (OAP-12).
    #[must_use]
    pub fn oauth_error(&self) -> Option<OAuthError> {
        self.oauth
    }

    /// Gives the stable code.
    #[must_use]
    pub fn code(&self) -> ErrorCode {
        self.code
    }

    /// Gives the fixed category of the code.
    #[must_use]
    pub fn category(&self) -> ErrorCategory {
        self.code.category()
    }

    /// Gives the text for persons, if the error has one.
    #[must_use]
    pub fn detail(&self) -> Option<&str> {
        self.detail.as_deref()
    }

    /// Gives the errors of the fields of the input.
    #[must_use]
    pub fn fields(&self) -> &[FieldError] {
        &self.fields
    }
}

impl From<ErrorCode> for AuthError {
    fn from(code: ErrorCode) -> Self {
        Self::new(code)
    }
}

/// The error of an OAuth endpoint, as a client sees it (RFC 6749, RFC 8707, OAP-12).
///
/// Make an [`AuthError`] from it. The binding writes the code for an operation that declares
/// [`oauth_errors`](crate::route::OperationDoc::oauth_errors).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum OAuthError {
    /// A parameter is missing, occurs two times or is not well formed.
    InvalidRequest,
    /// The authentication of the client failed.
    InvalidClient,
    /// The code or the refresh token is not valid for this request.
    InvalidGrant,
    /// The client cannot use this grant type.
    UnauthorizedClient,
    /// The server does not know this grant type.
    UnsupportedGrantType,
    /// A scope is not permitted.
    InvalidScope,
    /// A resource is not permitted (RFC 8707).
    InvalidTarget,
    /// The access token does not operate (RFC 6750).
    InvalidToken,
    /// The access token does not have the necessary scope (RFC 6750).
    InsufficientScope,
    /// The server cannot revoke a token of this type (RFC 7009).
    UnsupportedTokenType,
}

impl OAuthError {
    /// Gives the code of the OAuth form.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidRequest => "invalid_request",
            Self::InvalidClient => "invalid_client",
            Self::InvalidGrant => "invalid_grant",
            Self::UnauthorizedClient => "unauthorized_client",
            Self::UnsupportedGrantType => "unsupported_grant_type",
            Self::InvalidScope => "invalid_scope",
            Self::InvalidTarget => "invalid_target",
            Self::InvalidToken => "invalid_token",
            Self::InsufficientScope => "insufficient_scope",
            Self::UnsupportedTokenType => "unsupported_token_type",
        }
    }
}

impl From<OAuthError> for AuthError {
    fn from(error: OAuthError) -> Self {
        let code = match error {
            OAuthError::InvalidClient | OAuthError::InvalidToken => ErrorCode::Unauthenticated,
            OAuthError::InsufficientScope => ErrorCode::PermissionDenied,
            _ => ErrorCode::MalformedRequest,
        };
        Self {
            oauth: Some(error),
            ..Self::new(code)
        }
    }
}

impl fmt::Display for AuthError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code.as_str())
    }
}

impl std::error::Error for AuthError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.source
            .as_deref()
            .map(|source| source as &(dyn std::error::Error + 'static))
    }
}

/// The error of one field of the input (API-3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FieldError {
    field: Cow<'static, str>,
    code: Cow<'static, str>,
}

impl FieldError {
    /// Makes the error `code` for the field `field`, for example `("password", "too_short")`.
    #[must_use]
    pub fn new(field: impl Into<Cow<'static, str>>, code: impl Into<Cow<'static, str>>) -> Self {
        Self {
            field: field.into(),
            code: code.into(),
        }
    }

    /// Gives the name of the field.
    #[must_use]
    pub fn field(&self) -> &str {
        &self.field
    }

    /// Gives the lower-snake code of the field error.
    #[must_use]
    pub fn code(&self) -> &str {
        &self.code
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::error::Error as _;

    #[derive(Debug)]
    struct DatabaseDown;

    impl fmt::Display for DatabaseDown {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("connection to db.internal:5432 refused")
        }
    }

    impl std::error::Error for DatabaseDown {}

    #[test]
    fn arc_9_an_error_gives_its_code_and_the_category_of_the_code() {
        let error = AuthError::new(ErrorCode::RateLimited);
        assert_eq!(error.code(), ErrorCode::RateLimited);
        assert_eq!(error.category(), ErrorCategory::RateLimited);
        assert_eq!(error.detail(), None);
        assert_eq!(error.fields(), []);
    }

    #[test]
    fn arc_9_the_display_form_shows_the_code_and_never_the_source() {
        let error = AuthError::new(ErrorCode::Internal).with_source(DatabaseDown);
        let text = format!("{error}");
        assert_eq!(text, "internal");
        assert!(!text.contains("db.internal"));
    }

    #[test]
    fn arc_9_the_source_stays_available_for_the_log() {
        let error = AuthError::new(ErrorCode::Internal).with_source(DatabaseDown);
        let source = error.source().unwrap();
        assert_eq!(source.to_string(), "connection to db.internal:5432 refused");
    }

    #[test]
    fn arc_7_a_rate_limited_error_keeps_the_time_for_the_retry_after_header() {
        let error = AuthError::new(ErrorCode::RateLimited)
            .with_retry_after(core::time::Duration::from_secs(60));
        assert_eq!(
            error.retry_after(),
            Some(core::time::Duration::from_secs(60))
        );
        assert_eq!(AuthError::new(ErrorCode::RateLimited).retry_after(), None);
    }

    #[test]
    fn arc_9_an_error_keeps_its_detail_and_its_field_errors() {
        let error = AuthError::new(ErrorCode::ValidationFailed)
            .with_detail("The request is not valid.")
            .with_field(FieldError::new("password", "too_short"));
        assert_eq!(error.detail(), Some("The request is not valid."));
        assert_eq!(error.fields(), [FieldError::new("password", "too_short")]);
        assert_eq!(error.fields()[0].field(), "password");
        assert_eq!(error.fields()[0].code(), "too_short");
    }
}
