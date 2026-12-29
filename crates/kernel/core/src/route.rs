//! The route type and the route table (API-10).
//!
//! The route table is data. The `OpenAPI` document comes from it. This crate
//! has no HTTP types. Thus a route uses its own [`Method`] enum.

use std::collections::BTreeSet;

use crate::describe::{Describe, Schema, SchemaField};
use crate::error::ErrorCode;
use crate::operation::{Operation, OperationId};

/// One route of the route table (API-10).
#[derive(Debug, Clone, Copy)]
pub struct Route {
    /// The HTTP method.
    pub method: Method,
    /// The path, for example `"/v1/sign-in/password"`.
    pub path: &'static str,
    /// The operation that the route calls.
    pub operation: OperationId,
    /// The part of the request that holds the input.
    pub input: InputSource,
    /// The authorization requirement of the route.
    pub requires: Requirement,
    /// The class of the rate limit by client address (ARC-7).
    pub rate_class: RateClass,
    /// `true` for a redirect flow that makes no sense over gRPC.
    pub browser_only: bool,
    /// Gives the description of the operation.
    pub describe: fn() -> OperationDoc,
}

/// The HTTP method of a route.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum Method {
    /// The GET method.
    Get,
    /// The POST method.
    Post,
    /// The PUT method.
    Put,
    /// The PATCH method.
    Patch,
    /// The DELETE method.
    Delete,
}

/// The part of the request that holds the input of the operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum InputSource {
    /// A JSON body.
    Json,
    /// A form body.
    Form,
    /// The query string.
    Query,
    /// The path parameters.
    Path,
    /// The operation has no input.
    None,
}

/// The authorization requirement that a route declares.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Requirement {
    /// No credential is necessary.
    Anonymous,
    /// A credential of each type is necessary: a session or an API key (AKY-1).
    Credential,
    /// A session is necessary.
    Session,
    /// A fresh session is necessary (SES-5).
    FreshSession,
    /// A fresh session whose last proof of presence used a second factor is necessary (SES-5).
    FreshSecondFactor,
    /// The named permission is necessary.
    Permission(&'static str),
}

/// The class of the rate limit by client address (ARC-7).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum RateClass {
    /// Operations that verify a credential.
    Credential,
    /// Operations that send mail or SMS.
    Send,
    /// Operations that issue or refresh tokens.
    Token,
    /// All other operations.
    Default,
}

/// The description of the operation of a route (API-10).
#[derive(Debug, Clone, PartialEq, Eq)]
// Each flag is an independent declaration.
#[allow(clippy::struct_excessive_bools)]
pub struct OperationDoc {
    /// A short summary in English.
    pub summary: &'static str,
    /// The description of the input.
    pub input: Schema,
    /// The description of the output.
    pub output: Schema,
    /// The error codes that the operation can return.
    pub errors: &'static [ErrorCode],
    /// `true` when the operation can create or replace a session for a client
    /// with the body transport (API-4). The HTTP binding then puts the token in
    /// the field `session_token`. The binding refuses to do this for an
    /// operation that does not declare it.
    pub issues_session: bool,
    /// `true` when the operation reads the transport of the client, but gives no session
    /// (API-10). For example, an options route sets a cookie only for the cookie transport. The
    /// document then shows the input field `token_transport`, but not `session_token`.
    pub selects_transport: bool,
    /// `true` when each answer of the operation is a redirect of a browser flow (ARC-2).
    pub redirects: bool,
    /// `true` when each error of the operation has the OAuth form (OAP-12).
    pub oauth_errors: bool,
    /// `true` when the client sends an access token of the OAuth provider (OAP-13).
    pub access_token: bool,
    /// `true` when the operation runs a hook. The operation then can also give each code of
    /// [`HOOK_ERRORS`](crate::hooks::HOOK_ERRORS) (ARC-8, API-10).
    pub runs_hooks: bool,
}

impl OperationDoc {
    /// Makes the description of the operation `O` from the descriptions of its types.
    #[must_use]
    pub fn of<O: Operation>(summary: &'static str, errors: &'static [ErrorCode]) -> Self {
        Self {
            summary,
            input: O::Input::describe(),
            output: O::Output::describe(),
            errors,
            issues_session: false,
            selects_transport: false,
            redirects: false,
            oauth_errors: false,
            access_token: false,
            runs_hooks: false,
        }
    }

    /// Declares that the operation runs a hook. The operation then also declares each code of
    /// [`HOOK_ERRORS`](crate::hooks::HOOK_ERRORS) (ARC-8, API-10).
    #[must_use]
    pub fn runs_hooks(mut self) -> Self {
        self.runs_hooks = true;
        self
    }

    /// Declares that the operation can create or replace a session for a client with the body transport (API-4).
    #[must_use]
    pub fn issues_session(mut self) -> Self {
        self.issues_session = true;
        self
    }

    /// Declares that the operation reads the transport of the client, but gives no session
    /// (API-10).
    #[must_use]
    pub fn selects_transport(mut self) -> Self {
        self.selects_transport = true;
        self
    }

    /// Adds the optional field `name` to the input. Use it for a field that the type of the input
    /// does not have, because the kernel gives the complete body to a contract (ARC-5).
    ///
    /// It has no effect on an input that is not an object.
    #[must_use]
    pub fn optional_input_field(mut self, name: &'static str, schema: Schema) -> Self {
        if let Schema::Object { fields, .. } = &mut self.input {
            fields.push(SchemaField {
                name,
                schema: Schema::Optional(Box::new(schema)),
            });
        }
        self
    }

    /// Declares that each answer of the operation is a redirect of a browser flow (ARC-2).
    #[must_use]
    pub fn redirects(mut self) -> Self {
        self.redirects = true;
        self
    }

    /// Declares that each error of the operation has the OAuth form, not the form of a problem
    /// document (RFC 6749, OAP-12). The client of the operation authenticates in the request.
    ///
    /// The feature must also give `true` from
    /// [`accepts_each_site`](crate::feature::Feature::accepts_each_site) for the operation. The
    /// binding then reads no cookie, and it puts the header `Authorization: Basic` in
    /// [`Caller::client_credentials`](crate::Caller::client_credentials).
    #[must_use]
    pub fn oauth_errors(mut self) -> Self {
        self.oauth_errors = true;
        self
    }

    /// Declares that the client sends an access token of the OAuth provider, not its own
    /// credentials (RFC 6750, OAP-13). It also declares [`oauth_errors`](Self::oauth_errors).
    ///
    /// The binding puts the header `Authorization: Bearer` in
    /// [`Caller::access_token`](crate::Caller::access_token). For a request with no token, the
    /// operation gives `unauthenticated`.
    #[must_use]
    pub fn access_token(mut self) -> Self {
        self.access_token = true;
        self.oauth_errors()
    }
}

/// A problem in the route table.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum RouteProblem {
    /// The route has no description: its summary is empty.
    NoDescription {
        /// The method of the route.
        method: Method,
        /// The path of the route.
        path: &'static str,
    },
    /// Two routes have the same method and the same path.
    Duplicate {
        /// The method of the routes.
        method: Method,
        /// The path of the routes.
        path: &'static str,
    },
}

/// Examines a route table and gives each problem. An empty result means that the table is correct.
pub fn check_routes<'a>(routes: impl IntoIterator<Item = &'a Route>) -> Vec<RouteProblem> {
    let mut problems = Vec::new();
    let mut seen = BTreeSet::new();
    for route in routes {
        let (method, path) = (route.method, route.path);
        if (route.describe)().summary.trim().is_empty() {
            problems.push(RouteProblem::NoDescription { method, path });
        }
        if !seen.insert((method, path)) {
            problems.push(RouteProblem::Duplicate { method, path });
        }
    }
    problems
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::describe::Schema;
    use crate::operation::{Operation, OperationId};

    struct SignIn;

    impl Operation for SignIn {
        const ID: OperationId = OperationId::new("credentials.sign_in");
        type Input = u64;
        type Output = ();
    }

    fn described() -> OperationDoc {
        OperationDoc::of::<SignIn>(
            "Signs in with a password.",
            &[ErrorCode::InvalidCredentials],
        )
    }

    fn not_described() -> OperationDoc {
        OperationDoc::of::<SignIn>("", &[])
    }

    const fn route(path: &'static str, describe: fn() -> OperationDoc) -> Route {
        Route {
            method: Method::Post,
            path,
            operation: SignIn::ID,
            input: InputSource::Json,
            requires: Requirement::Anonymous,
            rate_class: RateClass::Credential,
            browser_only: false,
            describe,
        }
    }

    static ROUTES: [Route; 2] = [
        route("/v1/sign-in/password", described),
        route("/v1/sign-out", described),
    ];

    #[test]
    fn api_10_a_route_table_with_a_description_for_each_route_passes_the_check() {
        assert_eq!(check_routes(&ROUTES), []);
        let doc = (ROUTES[0].describe)();
        assert_eq!(doc.input, Schema::Integer);
        assert_eq!(doc.output, Schema::Empty);
        assert_eq!(doc.errors, [ErrorCode::InvalidCredentials]);
    }

    #[test]
    fn api_10_a_route_with_no_description_fails_the_check() {
        let routes = [route("/v1/sign-in/password", not_described)];
        assert_eq!(
            check_routes(&routes),
            [RouteProblem::NoDescription {
                method: Method::Post,
                path: "/v1/sign-in/password",
            }]
        );
    }

    #[test]
    fn api_10_two_routes_with_the_same_method_and_path_fail_the_check() {
        let routes = [
            route("/v1/sign-in/password", described),
            route("/v1/sign-in/password", described),
        ];
        assert_eq!(
            check_routes(&routes),
            [RouteProblem::Duplicate {
                method: Method::Post,
                path: "/v1/sign-in/password",
            }]
        );
    }
}
