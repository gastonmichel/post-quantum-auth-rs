//! Errors as RFC 9457 problem documents with a stable code (API-3).

use http::header::{CACHE_CONTROL, CONTENT_TYPE, RETRY_AFTER};
use http::{HeaderValue, Response, StatusCode};
use pqauth_core::{AuthError, ErrorCategory, ErrorCode};
use pqauth_types::Timestamp;
use serde::Serialize;

use crate::body::Buffered;
use crate::headers::REQUEST_ID;

/// The media type of a problem document.
pub const PROBLEM_JSON: &str = "application/problem+json";

/// Gives the HTTP status of `code` (API-3).
#[must_use]
pub fn status(code: ErrorCode) -> StatusCode {
    match (code, code.category()) {
        (ErrorCode::ValidationFailed, _) => StatusCode::UNPROCESSABLE_ENTITY,
        (ErrorCode::Unavailable | ErrorCode::HookUnavailable, _) => StatusCode::SERVICE_UNAVAILABLE,
        (_, ErrorCategory::InvalidInput) => StatusCode::BAD_REQUEST,
        (_, ErrorCategory::Unauthenticated) => StatusCode::UNAUTHORIZED,
        (_, ErrorCategory::Forbidden) => StatusCode::FORBIDDEN,
        (_, ErrorCategory::NotFound) => StatusCode::NOT_FOUND,
        (_, ErrorCategory::Conflict) => StatusCode::CONFLICT,
        (_, ErrorCategory::Gone) => StatusCode::GONE,
        (_, ErrorCategory::RateLimited) => StatusCode::TOO_MANY_REQUESTS,
        _ => StatusCode::INTERNAL_SERVER_ERROR,
    }
}

/// Gives the English title of `code`. A client makes decisions from the code, never from the title.
pub(crate) fn title(code: ErrorCode) -> &'static str {
    match code {
        ErrorCode::MalformedRequest => "The request is not well formed.",
        ErrorCode::ValidationFailed => "The request is not valid.",
        ErrorCode::Unauthenticated => "The request has no valid credential.",
        ErrorCode::InvalidCredentials => "The identifier or the password is not correct.",
        ErrorCode::InvalidToken => "The token is not valid.",
        ErrorCode::ReauthenticationRequired => "The operation must have a fresh session.",
        ErrorCode::EmailNotVerified => "The email address is not verified.",
        ErrorCode::OriginNotAllowed => "The origin of the request is not trusted.",
        ErrorCode::PermissionDenied => "The caller does not have the permission.",
        ErrorCode::SignUpNotPermitted => "The sign-up mode does not permit this account.",
        ErrorCode::EmailRequired => "The provider gave no email address.",
        ErrorCode::WrongBrowser => "This browser did not start the sign-in.",
        ErrorCode::HandoffRequired => "Sign in through the system browser.",
        ErrorCode::AccountDisabled => "The account is disabled.",
        ErrorCode::SecondFactorOnly => "The passkey is only a second factor.",
        ErrorCode::NotFound => "The item does not exist.",
        ErrorCode::AlreadyExists => "The item exists already.",
        ErrorCode::AccountLinkRequired => "Sign in, and then link the provider to the account.",
        ErrorCode::LastSignInMethod => "The operation removes the last sign-in method.",
        ErrorCode::Conflict => "The operation conflicts with the state of the item.",
        ErrorCode::ChallengeExpired => "The challenge expired.",
        ErrorCode::ChallengeConsumed => "The challenge was used already.",
        ErrorCode::RateLimited => "Too many requests.",
        ErrorCode::Unavailable | ErrorCode::HookUnavailable => {
            "The server cannot do the operation at this time."
        }
        _ => "An internal error occurred.",
    }
}

#[derive(Serialize)]
struct FieldProblem<'a> {
    field: &'a str,
    code: &'a str,
}

#[derive(Serialize)]
struct Problem<'a> {
    #[serde(rename = "type")]
    kind: String,
    title: &'static str,
    status: u16,
    code: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    detail: Option<&'a str>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    errors: Vec<FieldProblem<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    methods: Option<Vec<&'static str>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    disabled_until: Option<Timestamp>,
    request_id: &'a str,
}

/// Makes the problem response of `error` (API-3, API-2, ARC-7).
///
/// The `type` is `base` followed by the code. A `rate_limited` error with a
/// time gives the `Retry-After` header in whole seconds.
#[must_use]
pub fn response(error: &AuthError, base: &str, request_id: &str) -> Response<Buffered> {
    with_status(error, status(error.code()), base, request_id)
}

/// Makes the problem response of `error` with the status `status`, for a code that has two statuses (API-3).
pub(crate) fn with_status(
    error: &AuthError,
    status: StatusCode,
    base: &str,
    request_id: &str,
) -> Response<Buffered> {
    let code = error.code();
    let problem = Problem {
        kind: format!("{base}{}", code.as_str()),
        title: title(code),
        status: status.as_u16(),
        code: code.as_str(),
        detail: error.detail(),
        errors: error
            .fields()
            .iter()
            .map(|field| FieldProblem {
                field: field.field(),
                code: field.code(),
            })
            .collect(),
        // SES-5: the methods that complete the step-up.
        methods: error
            .methods()
            .map(|methods| methods.iter().map(|method| method.as_str()).collect()),
        // ADM-2: the end time of the ban, and never its reason.
        disabled_until: error.disabled_until(),
        request_id,
    };
    let body = serde_json::to_vec(&problem).unwrap_or_default();
    let mut response = Response::new(Buffered::from(body));
    *response.status_mut() = status;
    let headers = response.headers_mut();
    headers.insert(CONTENT_TYPE, HeaderValue::from_static(PROBLEM_JSON));
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    if let Ok(value) = HeaderValue::from_str(request_id) {
        headers.insert(REQUEST_ID, value);
    }
    if let Some(after) = error.retry_after() {
        let seconds = after.as_secs() + u64::from(after.subsec_nanos() > 0);
        headers.insert(RETRY_AFTER, HeaderValue::from(seconds));
    }
    response
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::time::Duration;
    use pqauth_core::FieldError;

    fn json(response: &Response<Buffered>) -> serde_json::Value {
        serde_json::from_slice(response.body().bytes()).unwrap()
    }

    #[test]
    fn api_3_each_code_has_the_status_of_its_category() {
        let table = [
            (ErrorCode::MalformedRequest, 400),
            (ErrorCode::ValidationFailed, 422),
            (ErrorCode::Unauthenticated, 401),
            (ErrorCode::InvalidToken, 401),
            (ErrorCode::ReauthenticationRequired, 403),
            (ErrorCode::OriginNotAllowed, 403),
            (ErrorCode::NotFound, 404),
            (ErrorCode::AlreadyExists, 409),
            (ErrorCode::ChallengeExpired, 410),
            (ErrorCode::ChallengeConsumed, 410),
            (ErrorCode::RateLimited, 429),
            (ErrorCode::Internal, 500),
            (ErrorCode::Unavailable, 503),
        ];
        for (code, expected) in table {
            assert_eq!(status(code).as_u16(), expected, "{code}");
        }
        for code in ErrorCode::ALL {
            assert!(status(*code).as_u16() >= 400, "{code}");
        }
    }

    #[test]
    fn arc_8_each_refusal_of_a_hook_gives_the_problem_document_of_its_code() {
        use pqauth_core::hooks::Refusal;
        let cases = [
            (
                Refusal::PermissionDenied("Rule.".into()),
                "permission_denied",
                403,
            ),
            (
                Refusal::ValidationFailed("Data.".into()),
                "validation_failed",
                422,
            ),
            (
                Refusal::SignUpNotPermitted("Person.".into()),
                "sign_up_not_permitted",
                403,
            ),
            (
                Refusal::AccountDisabled("Account.".into()),
                "account_disabled",
                403,
            ),
        ];
        for (refusal, code, status) in cases {
            let detail = refusal.detail().to_owned();
            let response = response(&refusal.into(), "https://app.example/problems/", "req_1");
            assert_eq!(response.status().as_u16(), status, "{code}");
            let body = json(&response);
            assert_eq!(body["code"], code);
            assert_eq!(body["status"], status);
            assert_eq!(body["detail"], detail.as_str());
        }
    }

    #[test]
    fn api_3_a_problem_document_has_the_type_the_code_the_fields_and_the_request_id() {
        let error = AuthError::new(ErrorCode::ValidationFailed)
            .with_field(FieldError::new("password", "too_short"));
        let response = response(&error, "https://app.example/problems/", "req_1");
        assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(response.headers()[CONTENT_TYPE], PROBLEM_JSON);
        assert_eq!(response.headers()[CACHE_CONTROL], "no-store");
        assert_eq!(response.headers()[REQUEST_ID], "req_1");
        assert_eq!(
            json(&response),
            serde_json::json!({
                "type": "https://app.example/problems/validation_failed",
                "title": "The request is not valid.",
                "status": 422,
                "code": "validation_failed",
                "errors": [{ "field": "password", "code": "too_short" }],
                "request_id": "req_1",
            })
        );
    }

    #[test]
    fn adm_2_the_problem_of_a_disabled_account_has_the_end_time_if_there_is_one() {
        let until = Timestamp::from_unix_micros(1_796_479_391_000_001).unwrap();
        let error = AuthError::new(ErrorCode::AccountDisabled);
        let base = "https://app.example/problems/";
        let with_no_end = response(&error, base, "req_1");
        assert_eq!(with_no_end.status(), StatusCode::FORBIDDEN);
        let expected = serde_json::json!({
            "type": "https://app.example/problems/account_disabled",
            "title": "The account is disabled.",
            "status": 403,
            "code": "account_disabled",
            "request_id": "req_1",
        });
        assert_eq!(json(&with_no_end), expected);
        let with_end = response(&error.with_disabled_until(until), base, "req_1");
        assert_eq!(
            json(&with_end)["disabled_until"],
            serde_json::to_value(until).unwrap()
        );
    }

    #[test]
    fn api_3_a_rate_limited_problem_has_retry_after_in_whole_seconds() {
        let error =
            AuthError::new(ErrorCode::RateLimited).with_retry_after(Duration::from_millis(59_500));
        let response = response(&error, "https://app.example/problems/", "req_1");
        assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(response.headers()[RETRY_AFTER], "60");
    }
}
