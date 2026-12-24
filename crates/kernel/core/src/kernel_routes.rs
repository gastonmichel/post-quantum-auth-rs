//! The operations and the route table of the kernel (API-10, the kernel routes of the HTTP API page).
//!
//! The HTTP binding maps each route to the typed function of its operation:
//! [`sessions`](crate::sessions), [`devices`](crate::devices), [`profile`](crate::profile) and
//! [`sign_in`](crate::sign_in). Each function also examines the requirement
//! of its route itself.

use crate::deployment::{Capabilities, Health, OpenApiDocument};
use crate::describe::{Schema, SchemaField};
use crate::devices::{DenySignInInput, DeviceList};
use crate::error::ErrorCode;
use crate::operation::{Operation, OperationId};
use crate::profile::{ChangeUserInput, SignInMethods, UserOutput};
use crate::route::{InputSource, Method, OperationDoc, RateClass, Requirement, Route};
use crate::sessions::{CurrentSession, RevokeSessionsInput, SessionList, StepUpInput};
use crate::sign_in::{SignInOutput, VerifyChallengeInput};

macro_rules! operations {
    ($($(#[$doc:meta])* $name:ident = $id:literal, $input:ty => $output:ty;)+) => {$(
        $(#[$doc])*
        #[derive(Debug)]
        pub struct $name;

        impl Operation for $name {
            const ID: OperationId = OperationId::new($id);
            type Input = $input;
            type Output = $output;
        }
    )+};
}

operations! {
    /// `GET /v1/session` (API-13).
    GetSession = "kernel.get_session", () => CurrentSession;
    /// `DELETE /v1/session` (SES-6).
    SignOut = "kernel.sign_out", () => ();
    /// `GET /v1/sessions` (SES-6).
    ListSessions = "kernel.list_sessions", () => SessionList;
    /// `DELETE /v1/sessions/{id}` (SES-6).
    RevokeSession = "kernel.revoke_session", () => ();
    /// `POST /v1/sessions/revoke` (SES-6).
    RevokeSessions = "kernel.revoke_sessions", RevokeSessionsInput => ();
    /// `GET /v1/devices` (SES-11).
    ListDevices = "kernel.list_devices", () => DeviceList;
    /// `DELETE /v1/devices/{id}` (SES-11).
    RevokeDevice = "kernel.revoke_device", () => ();
    /// `POST /v1/reauthenticate` (SES-5).
    Reauthenticate = "kernel.reauthenticate", StepUpInput => CurrentSession;
    /// `POST /v1/challenges/{id}/verify` (API-7).
    VerifyChallenge = "kernel.verify_challenge", VerifyChallengeInput => SignInOutput;
    /// `POST /v1/challenges/{id}/deny`: the "this was not me" option (SES-11).
    DenySignIn = "kernel.deny_sign_in", DenySignInInput => ();
    /// `GET /v1/user` (API-9).
    GetUser = "kernel.get_user", () => UserOutput;
    /// `PATCH /v1/user` (API-9).
    ChangeUser = "kernel.change_user", ChangeUserInput => UserOutput;
    /// `GET /v1/user/sign-in-methods` (OAC-5).
    GetSignInMethods = "kernel.get_sign_in_methods", () => SignInMethods;
    /// `GET /v1/health` (API-9).
    GetHealth = "kernel.get_health", () => Health;
    /// `GET /v1/openapi.json` (API-10).
    GetOpenApi = "kernel.get_openapi", () => OpenApiDocument;
    /// `GET /v1/config` (API-9).
    GetCapabilities = "kernel.get_capabilities", () => Capabilities;
}

const fn route<O: Operation>(
    method: Method,
    path: &'static str,
    input: InputSource,
    requires: Requirement,
    rate_class: RateClass,
    describe: fn() -> OperationDoc,
) -> Route {
    Route {
        method,
        path,
        operation: O::ID,
        input,
        requires,
        rate_class,
        browser_only: false,
        describe,
    }
}

const SESSION_ERRORS: &[ErrorCode] = &[ErrorCode::Unauthenticated];
const FRESH_ERRORS: &[ErrorCode] = &[
    ErrorCode::Unauthenticated,
    ErrorCode::ReauthenticationRequired,
    ErrorCode::NotFound,
];
/// Gives the description of the member `credential` of the answer of a passkey (PKY-12): the
/// assertion of the browser in the JSON form of WebAuthn.
///
/// The passkeys feature describes the same type with the same name. The kernel does not depend
/// on that feature (ARC-5). Thus the description is here again, and the document has one
/// component for the two. A difference between the two makes the document fail (API-10).
fn assertion_credential() -> Schema {
    let field = |name, schema| SchemaField { name, schema };
    let response = Schema::Object {
        name: "AssertionResponse",
        fields: vec![
            field("clientDataJSON", Schema::String),
            field("authenticatorData", Schema::String),
            field("signature", Schema::String),
            field("userHandle", Schema::Defaulted(Box::new(Schema::String))),
        ],
    };
    Schema::Object {
        name: "AssertionCredential",
        fields: vec![
            field("id", Schema::String),
            field("rawId", Schema::String),
            field("type", Schema::String),
            field("response", response),
        ],
    }
}

const VERIFY_ERRORS: &[ErrorCode] = &[
    ErrorCode::NotFound,
    ErrorCode::WrongBrowser,
    ErrorCode::ChallengeExpired,
    ErrorCode::ChallengeConsumed,
    ErrorCode::InvalidToken,
    ErrorCode::ValidationFailed,
    ErrorCode::HandoffRequired,
    ErrorCode::InvalidCredentials,
    ErrorCode::AccountDisabled,
    ErrorCode::RateLimited,
    // ARC-8: a hook of the new session can fail.
    ErrorCode::HookUnavailable,
];

/// The kernel routes (the HTTP API page). The verify route checks the binding secret itself (API-7).
pub static KERNEL_ROUTES: [Route; 16] = [
    route::<GetSession>(
        Method::Get,
        "/v1/session",
        InputSource::None,
        Requirement::Anonymous,
        RateClass::Default,
        || OperationDoc::of::<GetSession>("Gives the current session and user.", &[]),
    ),
    route::<SignOut>(
        Method::Delete,
        "/v1/session",
        InputSource::None,
        Requirement::Session,
        RateClass::Default,
        || OperationDoc::of::<SignOut>("Signs out.", SESSION_ERRORS),
    ),
    route::<ListSessions>(
        Method::Get,
        "/v1/sessions",
        InputSource::None,
        Requirement::FreshSession,
        RateClass::Default,
        || OperationDoc::of::<ListSessions>("Lists the sessions of the user.", FRESH_ERRORS),
    ),
    route::<RevokeSession>(
        Method::Delete,
        "/v1/sessions/{id}",
        InputSource::Path,
        Requirement::FreshSession,
        RateClass::Default,
        || OperationDoc::of::<RevokeSession>("Revokes one session by identifier.", FRESH_ERRORS),
    ),
    route::<RevokeSessions>(
        Method::Post,
        "/v1/sessions/revoke",
        InputSource::Json,
        Requirement::FreshSession,
        RateClass::Default,
        || {
            OperationDoc::of::<RevokeSessions>(
                "Revokes all sessions, or all sessions except the current one.",
                FRESH_ERRORS,
            )
        },
    ),
    route::<ListDevices>(
        Method::Get,
        "/v1/devices",
        InputSource::None,
        Requirement::Session,
        RateClass::Default,
        || OperationDoc::of::<ListDevices>("Lists the known devices of the user.", SESSION_ERRORS),
    ),
    route::<RevokeDevice>(
        Method::Delete,
        "/v1/devices/{id}",
        InputSource::Path,
        Requirement::FreshSession,
        RateClass::Default,
        || OperationDoc::of::<RevokeDevice>("Revokes one known device.", FRESH_ERRORS),
    ),
    route::<Reauthenticate>(
        Method::Post,
        "/v1/reauthenticate",
        InputSource::Json,
        Requirement::Session,
        RateClass::Credential,
        || {
            OperationDoc::of::<Reauthenticate>(
                "Proves presence again to make the session fresh.",
                &[
                    ErrorCode::Unauthenticated,
                    ErrorCode::ValidationFailed,
                    ErrorCode::InvalidCredentials,
                    ErrorCode::AccountDisabled,
                    ErrorCode::RateLimited,
                ],
            )
            // SES-5, API-7: the verifier of the factor reads the code from the complete body.
            .optional_input_field("code", Schema::String)
            // PKY-12: the verifier of a passkey reads the assertion from the complete body.
            .optional_input_field("credential", assertion_credential())
            .issues_session()
        },
    ),
    route::<VerifyChallenge>(
        Method::Post,
        "/v1/challenges/{id}/verify",
        InputSource::Json,
        Requirement::Anonymous,
        RateClass::Credential,
        || {
            OperationDoc::of::<VerifyChallenge>(
                "Answers a pending challenge with a factor.",
                VERIFY_ERRORS,
            )
            .runs_hooks()
            // SES-5, API-7: the verifier of the factor reads the code from the complete body.
            .optional_input_field("code", Schema::String)
            // PKY-12: the verifier of a passkey reads the assertion from the complete body.
            .optional_input_field("credential", assertion_credential())
            .issues_session()
        },
    ),
    route::<DenySignIn>(
        Method::Post,
        "/v1/challenges/{id}/deny",
        InputSource::Json,
        Requirement::Anonymous,
        RateClass::Credential,
        || {
            OperationDoc::of::<DenySignIn>(
                "Cancels a sign-in that the user did not start, and stops the first factor of this sign-in.",
                &[ErrorCode::NotFound, ErrorCode::ChallengeExpired],
            )
        },
    ),
    route::<GetUser>(
        Method::Get,
        "/v1/user",
        InputSource::None,
        Requirement::Session,
        RateClass::Default,
        || OperationDoc::of::<GetUser>("Gives the current user.", SESSION_ERRORS),
    ),
    route::<ChangeUser>(
        Method::Patch,
        "/v1/user",
        InputSource::Json,
        Requirement::Session,
        RateClass::Default,
        || {
            OperationDoc::of::<ChangeUser>(
                "Changes the name and the image of the current user. Null removes a value.",
                &[ErrorCode::Unauthenticated, ErrorCode::ValidationFailed],
            )
        },
    ),
    route::<GetSignInMethods>(
        Method::Get,
        "/v1/user/sign-in-methods",
        InputSource::None,
        Requirement::Session,
        RateClass::Default,
        || {
            OperationDoc::of::<GetSignInMethods>(
                "Shows the password, the linked providers and the second factors of the current user.",
                SESSION_ERRORS,
            )
        },
    ),
    route::<GetHealth>(
        Method::Get,
        "/v1/health",
        InputSource::None,
        Requirement::Anonymous,
        RateClass::Default,
        || {
            OperationDoc::of::<GetHealth>(
                "Shows that the server is in operation. It reads no database.",
                &[],
            )
        },
    ),
    route::<GetOpenApi>(
        Method::Get,
        "/v1/openapi.json",
        InputSource::None,
        Requirement::Anonymous,
        RateClass::Default,
        || {
            OperationDoc::of::<GetOpenApi>(
                "Gives the OpenAPI 3.1 document of the enabled features.",
                &[],
            )
        },
    ),
    route::<GetCapabilities>(
        Method::Get,
        "/v1/config",
        InputSource::None,
        Requirement::Anonymous,
        RateClass::Default,
        || {
            OperationDoc::of::<GetCapabilities>(
                "Gives the capabilities document, if the application enabled it.",
                &[],
            )
        },
    ),
];

#[cfg(test)]
mod tests {
    use super::*;
    use crate::route::check_routes;

    fn find(method: Method, path: &str) -> &'static Route {
        KERNEL_ROUTES
            .iter()
            .find(|route| route.method == method && route.path == path)
            .unwrap()
    }

    #[test]
    fn tfa_7_the_routes_that_call_a_verifier_declare_the_lock_and_a_wrong_answer() {
        for path in ["/v1/challenges/{id}/verify", "/v1/reauthenticate"] {
            let doc = (find(Method::Post, path).describe)();
            assert!(doc.errors.contains(&ErrorCode::RateLimited), "{path}");
            assert!(
                doc.errors.contains(&ErrorCode::InvalidCredentials),
                "{path}"
            );
        }
    }

    #[test]
    fn api_7_the_kernel_routes_have_the_verify_route_of_each_challenge() {
        let verify = find(Method::Post, "/v1/challenges/{id}/verify");
        assert_eq!(verify.operation, VerifyChallenge::ID);
        assert_eq!(verify.requires, Requirement::Anonymous);
        let doc = (verify.describe)();
        assert!(doc.errors.contains(&ErrorCode::NotFound));
        assert!(doc.errors.contains(&ErrorCode::WrongBrowser));
        assert_eq!(check_routes(&KERNEL_ROUTES), []);
    }

    #[test]
    fn ses_6_the_session_routes_have_the_access_of_the_kernel_route_table() {
        let table = [
            (Method::Get, "/v1/session", Requirement::Anonymous),
            (Method::Delete, "/v1/session", Requirement::Session),
            (Method::Get, "/v1/sessions", Requirement::FreshSession),
            (
                Method::Delete,
                "/v1/sessions/{id}",
                Requirement::FreshSession,
            ),
            (
                Method::Post,
                "/v1/sessions/revoke",
                Requirement::FreshSession,
            ),
            (Method::Post, "/v1/reauthenticate", Requirement::Session),
        ];
        for (method, path, requires) in table {
            assert_eq!(find(method, path).requires, requires, "{path}");
        }
    }

    #[test]
    fn ses_11_the_device_routes_need_a_session_to_list_and_a_fresh_session_to_revoke() {
        assert_eq!(
            find(Method::Get, "/v1/devices").requires,
            Requirement::Session
        );
        assert_eq!(
            find(Method::Delete, "/v1/devices/{id}").requires,
            Requirement::FreshSession
        );
    }

    #[test]
    fn ses_11_the_deny_route_documents_not_found_and_challenge_expired() {
        let deny = find(Method::Post, "/v1/challenges/{id}/deny");
        assert_eq!(
            (deny.describe)().errors,
            [ErrorCode::NotFound, ErrorCode::ChallengeExpired]
        );
    }
}
