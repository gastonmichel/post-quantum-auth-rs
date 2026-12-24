//! The stable error codes of pqauth (ARC-9) and their categories (API-3).
//!
//! An error code is the contract with clients. On the wire, it is a lower-snake
//! string. We never change the name of a code. To add a code, add one line to
//! the `codes!` call in this file.

use core::fmt;

/// The fixed category of an error code (ARC-9).
///
/// A binding maps the category to an HTTP status or to a gRPC code.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ErrorCategory {
    /// The input is not valid.
    InvalidInput,
    /// The caller is not authenticated.
    Unauthenticated,
    /// The caller cannot do the operation.
    Forbidden,
    /// The item does not exist.
    NotFound,
    /// The operation conflicts with the state of the item.
    Conflict,
    /// The item does not exist anymore.
    Gone,
    /// The caller sent too many requests.
    RateLimited,
    /// The server cannot do the operation.
    Internal,
}

macro_rules! codes {
    ($($(#[$doc:meta])* $name:ident = $wire:literal, $category:ident;)+) => {
        /// A stable error code (ARC-9).
        ///
        /// The `Display` form and the serde form are the lower-snake wire name.
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        #[non_exhaustive]
        pub enum ErrorCode {
            $($(#[$doc])* $name,)+
        }

        impl ErrorCode {
            /// Each error code, in the sequence of the declaration.
            pub const ALL: &'static [Self] = &[$(Self::$name,)+];

            /// Gives the wire name of the code.
            #[must_use]
            pub const fn as_str(self) -> &'static str {
                match self {
                    $(Self::$name => $wire,)+
                }
            }

            /// Gives the fixed category of the code.
            #[must_use]
            pub const fn category(self) -> ErrorCategory {
                match self {
                    $(Self::$name => ErrorCategory::$category,)+
                }
            }
        }
    };
}

codes! {
    /// The request is not well formed.
    MalformedRequest = "malformed_request", InvalidInput;
    /// One or more fields of the request are not valid.
    ValidationFailed = "validation_failed", InvalidInput;
    /// The request has no valid credential.
    Unauthenticated = "unauthenticated", Unauthenticated;
    /// The identifier or the password is not correct.
    InvalidCredentials = "invalid_credentials", Unauthenticated;
    /// The token is not valid.
    InvalidToken = "invalid_token", Unauthenticated;
    /// The operation must have a fresh session.
    ReauthenticationRequired = "reauthentication_required", Forbidden;
    /// The email address of the user is not verified.
    EmailNotVerified = "email_not_verified", Forbidden;
    /// The origin of the request is not trusted.
    OriginNotAllowed = "origin_not_allowed", Forbidden;
    /// The caller does not have the permission.
    PermissionDenied = "permission_denied", Forbidden;
    /// The sign-up mode does not let this person create an account (ARC-13).
    SignUpNotPermitted = "sign_up_not_permitted", Forbidden;
    /// The provider gave no email address, and the application asks for one (OAC-8).
    EmailRequired = "email_required", Forbidden;
    /// The link token is correct, but the browser is not the browser that started the sign-in (API-7).
    WrongBrowser = "wrong_browser", Forbidden;
    /// A client with bearer transport must sign in through the system browser and session handoff (SES-12).
    HandoffRequired = "handoff_required", Forbidden;
    /// An administrator disabled the account (ADM-2).
    AccountDisabled = "account_disabled", Forbidden;
    /// The passkey is correct, but it is only a second factor. The user must sign in with a
    /// different method first (PKY-14).
    SecondFactorOnly = "second_factor_only", Forbidden;
    /// The item does not exist.
    NotFound = "not_found", NotFound;
    /// The item exists already.
    AlreadyExists = "already_exists", Conflict;
    /// The address of the provider belongs to an account that exists. The user must sign in
    /// and then link the provider (OAC-5).
    AccountLinkRequired = "account_link_required", Conflict;
    /// The operation removes the last sign-in method of the user.
    LastSignInMethod = "last_sign_in_method", Conflict;
    /// The operation conflicts with the state of the item (STO-19).
    Conflict = "conflict", Conflict;
    /// The challenge expired.
    ChallengeExpired = "challenge_expired", Gone;
    /// A caller consumed the challenge already.
    ChallengeConsumed = "challenge_consumed", Gone;
    /// The caller sent too many requests.
    RateLimited = "rate_limited", RateLimited;
    /// An internal error occurred.
    Internal = "internal", Internal;
    /// The server cannot do the operation at this time.
    Unavailable = "unavailable", Internal;
    /// A hook failed or did not answer in its time limit (ARC-8).
    HookUnavailable = "hook_unavailable", Internal;
}

impl fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl serde::Serialize for ErrorCode {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arc_9_each_code_has_a_lower_snake_wire_name_that_does_not_change() {
        assert_eq!(
            ErrorCode::InvalidCredentials.as_str(),
            "invalid_credentials"
        );
        assert_eq!(ErrorCode::EmailNotVerified.as_str(), "email_not_verified");
        assert_eq!(
            ErrorCode::ReauthenticationRequired.as_str(),
            "reauthentication_required"
        );
        assert_eq!(ErrorCode::RateLimited.as_str(), "rate_limited");
        assert_eq!(ErrorCode::HookUnavailable.as_str(), "hook_unavailable");
        for code in ErrorCode::ALL {
            let name = code.as_str();
            assert_ne!(name, "");
            assert!(
                name.bytes().all(|b| b.is_ascii_lowercase() || b == b'_'),
                "{name}"
            );
            assert_eq!(code.to_string(), name);
        }
    }

    #[test]
    fn arc_9_no_two_codes_have_the_same_wire_name() {
        let mut names: Vec<&str> = ErrorCode::ALL.iter().map(|code| code.as_str()).collect();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), ErrorCode::ALL.len());
    }

    #[test]
    fn arc_9_each_code_has_the_category_of_the_api_3_table() {
        let table = [
            (ErrorCode::MalformedRequest, ErrorCategory::InvalidInput),
            (ErrorCode::ValidationFailed, ErrorCategory::InvalidInput),
            (ErrorCode::Unauthenticated, ErrorCategory::Unauthenticated),
            (
                ErrorCode::InvalidCredentials,
                ErrorCategory::Unauthenticated,
            ),
            (ErrorCode::InvalidToken, ErrorCategory::Unauthenticated),
            (
                ErrorCode::ReauthenticationRequired,
                ErrorCategory::Forbidden,
            ),
            (ErrorCode::EmailNotVerified, ErrorCategory::Forbidden),
            (ErrorCode::OriginNotAllowed, ErrorCategory::Forbidden),
            (ErrorCode::PermissionDenied, ErrorCategory::Forbidden),
            (ErrorCode::SignUpNotPermitted, ErrorCategory::Forbidden),
            (ErrorCode::EmailRequired, ErrorCategory::Forbidden),
            (ErrorCode::WrongBrowser, ErrorCategory::Forbidden),
            (ErrorCode::HandoffRequired, ErrorCategory::Forbidden),
            (ErrorCode::AccountDisabled, ErrorCategory::Forbidden),
            (ErrorCode::SecondFactorOnly, ErrorCategory::Forbidden),
            (ErrorCode::NotFound, ErrorCategory::NotFound),
            (ErrorCode::AlreadyExists, ErrorCategory::Conflict),
            (ErrorCode::AccountLinkRequired, ErrorCategory::Conflict),
            (ErrorCode::LastSignInMethod, ErrorCategory::Conflict),
            (ErrorCode::Conflict, ErrorCategory::Conflict),
            (ErrorCode::ChallengeExpired, ErrorCategory::Gone),
            (ErrorCode::ChallengeConsumed, ErrorCategory::Gone),
            (ErrorCode::RateLimited, ErrorCategory::RateLimited),
            (ErrorCode::Internal, ErrorCategory::Internal),
            (ErrorCode::Unavailable, ErrorCategory::Internal),
            (ErrorCode::HookUnavailable, ErrorCategory::Internal),
        ];
        assert_eq!(table.len(), ErrorCode::ALL.len());
        for (code, category) in table {
            assert_eq!(code.category(), category, "{code}");
        }
    }

    #[test]
    fn arc_9_the_code_is_a_lower_snake_string_in_json() {
        let json = serde_json::to_string(&ErrorCode::InvalidCredentials).unwrap();
        assert_eq!(json, "\"invalid_credentials\"");
    }
}
