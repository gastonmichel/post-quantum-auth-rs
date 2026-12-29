//! The `OpenAPI` 3.1 document that comes from the route table (API-10).

use std::collections::BTreeMap;

use pqauth_core::describe::{Schema, SchemaField};
use pqauth_core::hooks::HOOK_ERRORS;
use pqauth_core::route::{
    InputSource, Method, OperationDoc, Requirement, Route, RouteProblem, check_routes,
};
use pqauth_core::session::SESSION_COOKIE;
use pqauth_core::{Auth, ErrorCode};
use serde_json::{Map, Value, json};

use crate::problem::{PROBLEM_JSON, status, title};
use crate::reply::SESSION_TOKEN_FIELD;

/// A problem that stops the generation of the document (API-10).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum OpenApiError {
    /// The route table has problems, for example a route with no description.
    Routes(Vec<RouteProblem>),
    /// Two different types have the same name. The document refers to each type by its name.
    SchemaName(&'static str),
    /// Two routes have the same operation identifier. The document must give each `operationId` one time.
    OperationId(&'static str),
}

/// Makes the `OpenAPI` 3.1 document of `routes`, as JSON text with a final newline (API-10).
///
/// # Errors
///
/// Returns [`OpenApiError::Routes`] when the route table has a problem, and
/// [`OpenApiError::OperationId`] when two routes have the same operation identifier.
pub fn document<'a>(routes: impl IntoIterator<Item = &'a Route>) -> Result<String, OpenApiError> {
    let routes: Vec<&Route> = routes.into_iter().collect();
    let problems = check_routes(routes.iter().copied());
    if !problems.is_empty() {
        return Err(OpenApiError::Routes(problems));
    }
    let mut operations = std::collections::BTreeSet::new();
    for route in &routes {
        if !operations.insert(route.operation.as_str()) {
            return Err(OpenApiError::OperationId(route.operation.as_str()));
        }
    }
    let mut schemas = Map::new();
    schemas.insert("Problem".into(), problem());
    let mut paths = Map::new();
    let mut shared = shared_responses();
    if routes.iter().any(|route| (route.describe)().oauth_errors) {
        shared.insert(OAUTH_ERROR.into(), oauth_error());
    }
    let bearer = || json!({ "type": "http", "scheme": "bearer" });
    let mut security = Map::new();
    let cookie = json!({ "type": "apiKey", "in": "cookie", "name": SESSION_COOKIE });
    security.insert("session_cookie".into(), cookie);
    security.insert("bearer".into(), bearer());
    if routes.iter().any(|route| (route.describe)().access_token) {
        security.insert(ACCESS_TOKEN.into(), bearer());
    }
    for route in routes {
        let operation = operation(route, &mut schemas)?;
        let item = paths
            .entry(route.path.replace("{*", "{"))
            .or_insert_with(|| Value::Object(Map::new()));
        if let Value::Object(item) = item {
            item.insert(method(route.method).to_owned(), operation);
        }
    }
    let doc = json!({
        "openapi": "3.1.0",
        "info": { "title": "pqauth", "version": "v1" },
        "paths": paths,
        "components": {
            "schemas": schemas,
            "responses": shared,
            "securitySchemes": security,
        },
    });
    Ok(text(&doc))
}

/// Gives the names of the parameters in a path pattern.
fn path_names(path: &'static str) -> Vec<&'static str> {
    let name = |part: &'static str| part.strip_prefix('{')?.strip_suffix('}');
    let names = path.split('/').filter_map(name);
    // `{*name}` takes the rest of the path.
    names.map(|name| name.trim_start_matches('*')).collect()
}

/// Makes the operation object of `route`. It adds each named object to `schemas`.
fn operation(route: &Route, schemas: &mut Map<String, Value>) -> Result<Value, OpenApiError> {
    let doc = (route.describe)();
    let mut operation = Map::new();
    operation.insert("operationId".into(), route.operation.as_str().into());
    operation.insert("summary".into(), doc.summary.into());
    // API-4: a route that needs a session accepts the session cookie or the bearer token.
    let (requires, security) = match route.requires {
        // OAP-13: the form can have the access token, and then there is no header.
        Requirement::Anonymous if doc.access_token && route.input == InputSource::Form => {
            ("anonymous", json!([{ ACCESS_TOKEN: [] }, {}]))
        }
        Requirement::Anonymous if doc.access_token => ("anonymous", json!([{ ACCESS_TOKEN: [] }])),
        Requirement::Anonymous => ("anonymous", json!([])),
        // AKY-1: a session or an API key. The scheme `bearer` is the header of each of them.
        Requirement::Credential => ("credential", session()),
        Requirement::Session => ("session", session()),
        Requirement::FreshSession => ("fresh_session", session()),
        Requirement::FreshSecondFactor => ("fresh_second_factor", session()),
        Requirement::Permission(permission) => {
            operation.insert("x-pqauth-permission".into(), permission.into());
            ("permission", session())
        }
        _ => ("unknown", session()),
    };
    operation.insert("security".into(), security);
    operation.insert("x-pqauth-requires".into(), requires.into());
    let in_path = path_names(route.path);
    let mut parameters: Vec<Value> = in_path
        .iter()
        .map(|name| json!({ "name": name, "in": "path", "required": true, "schema": { "type": "string" } }))
        .collect();
    if let (InputSource::Query, Schema::Object { fields, .. }) = (route.input, &doc.input) {
        for field in fields.iter().filter(|field| !in_path.contains(&field.name)) {
            parameters.push(json!({
                "name": field.name,
                "in": "query",
                "required": is_required(&field.schema),
                "schema": schema(&field.schema, schemas)?,
            }));
        }
    }
    if !parameters.is_empty() {
        operation.insert("parameters".into(), Value::Array(parameters));
    }
    let object = || json!({ "type": "object" });
    // ARC-7: a POST with no input still has a JSON object as its body.
    let body = match route.input {
        InputSource::Json if doc.input == Schema::Empty => Some(("application/json", object())),
        InputSource::Json => Some((
            "application/json",
            body_schema(&doc.input, &in_path, schemas)?,
        )),
        InputSource::Form => Some((
            "application/x-www-form-urlencoded",
            body_schema(&doc.input, &in_path, schemas)?,
        )),
        _ if route.method == Method::Post => Some(("application/json", object())),
        _ => None,
    };
    let has_body = body.is_some();
    if let Some((media_type, mut schema)) = body {
        // API-4: the binding reads the transport of the session token from a JSON body.
        if (doc.issues_session || doc.selects_transport) && route.input == InputSource::Json {
            let transport =
                json!({ "type": "string", "enum": ["cookie", "body"], "default": "cookie" });
            schema = with_property(schema, "token_transport", transport);
        }
        // OAP-13: the header can have the access token, and then the form can be absent.
        let body = json!({ "required": !doc.access_token, "content": { media_type: { "schema": schema } } });
        operation.insert("requestBody".into(), body);
    }
    let mut responses = Map::new();
    if doc.redirects {
        // ARC-2: a browser flow answers with a redirect, also for an error.
        let redirect = json!({
            "description": "A redirect to a validated target. An error code goes in the parameter `error`.",
            "headers": { "Location": { "schema": { "type": "string" } } },
        });
        responses.insert("303".into(), redirect);
    } else if doc.output == Schema::Empty {
        responses.insert("204".into(), json!({ "description": "No content." }));
        // API-4: a client with the body transport gets the token of the new session.
        if doc.issues_session {
            let token = json!({
                "type": "object",
                "properties": { SESSION_TOKEN_FIELD: { "type": "string" } },
                "required": [SESSION_TOKEN_FIELD],
            });
            let rotated = json!({
                "description": "The operation succeeded and gives the new session token to a client with the body transport.",
                "content": { "application/json": { "schema": token } },
            });
            responses.insert("200".into(), rotated);
        }
    } else {
        // A sign-up answers 202 and other operations answer 200 (CRD-1). The route table does not tell which.
        let mut output = schema(&doc.output, schemas)?;
        // API-4: a client with the body transport gets the token of a new session in the body.
        if doc.issues_session {
            output = with_property(output, SESSION_TOKEN_FIELD, json!({ "type": "string" }));
        }
        let success = json!({
            "description": "The operation succeeded.",
            "content": { "application/json": { "schema": output } },
        });
        responses.insert("2XX".into(), success);
    }
    errors(route, &doc, has_body, &mut responses);
    operation.insert("responses".into(), Value::Object(responses));
    Ok(Value::Object(operation))
}

/// Gives the JSON Schema of `schema`. A named object goes to `schemas`, and the result refers to it.
///
/// # Errors
///
/// Returns [`OpenApiError::SchemaName`] when `schemas` has a different schema with the same name.
fn schema(schema: &Schema, schemas: &mut Map<String, Value>) -> Result<Value, OpenApiError> {
    Ok(match schema {
        Schema::Boolean => json!({ "type": "boolean" }),
        Schema::Integer => json!({ "type": "integer" }),
        Schema::String => json!({ "type": "string" }),
        Schema::Optional(inner) => {
            json!({ "anyOf": [self::schema(inner, schemas)?, { "type": "null" }] })
        }
        Schema::Array(items) => json!({ "type": "array", "items": self::schema(items, schemas)? }),
        // API-10: the default is a fact of presence. The `required` list gives it.
        Schema::Defaulted(inner) => self::schema(inner, schemas)?,
        Schema::Object { name, fields } => {
            let object = object(fields, schemas)?;
            match schemas.get(*name) {
                Some(known) if *known != object => return Err(OpenApiError::SchemaName(name)),
                Some(_) => {}
                None => {
                    schemas.insert((*name).into(), object);
                }
            }
            json!({ "$ref": format!("#/components/schemas/{name}") })
        }
        // An empty input or a kind of value that this version does not know: each value.
        _ => json!({}),
    })
}

/// Gives the JSON Schema of an object with `fields`.
fn object<'a>(
    fields: impl IntoIterator<Item = &'a SchemaField>,
    schemas: &mut Map<String, Value>,
) -> Result<Value, OpenApiError> {
    let mut properties = Map::new();
    let mut required = Vec::new();
    for field in fields {
        properties.insert(field.name.into(), schema(&field.schema, schemas)?);
        if is_required(&field.schema) {
            required.push(Value::from(field.name));
        }
    }
    let mut object = Map::new();
    object.insert("type".into(), "object".into());
    object.insert("properties".into(), Value::Object(properties));
    if !required.is_empty() {
        object.insert("required".into(), Value::Array(required));
    }
    Ok(Value::Object(object))
}

/// Gives the JSON Schema of a body with the fields of `input`, but with no field of `in_path`.
///
/// The router puts the path parameters in the input of the operation. Thus the client does not
/// send them in the body. If the input has such a field, the operation has its own schema. The
/// schema with the name of the type must stay correct for the other routes that use the type.
fn body_schema(
    input: &Schema,
    in_path: &[&str],
    schemas: &mut Map<String, Value>,
) -> Result<Value, OpenApiError> {
    let from_path = |field: &&SchemaField| in_path.contains(&field.name);
    match input {
        Schema::Object { fields, .. } if fields.iter().any(|field| from_path(&field)) => {
            object(fields.iter().filter(|field| !from_path(field)), schemas)
        }
        _ => schema(input, schemas),
    }
}

/// The name of the shared response with the OAuth error form (OAP-12).
const OAUTH_ERROR: &str = "OAuthError";

/// The name of the security scheme of an operation with an access token (OAP-13).
const ACCESS_TOKEN: &str = "oauth_access_token";

/// The statuses of an operation with the OAuth error form (OAP-12).
const OAUTH_STATUSES: [&str; 7] = ["400", "401", "413", "415", "429", "500", "503"];

/// Gives the response with the OAuth error form (RFC 6749, OAP-12).
fn oauth_error() -> Value {
    json!({
        "description": "An error of an OAuth endpoint (RFC 6749).",
        "content": { "application/json": { "schema": {
            "type": "object",
            "properties": {
                "error": { "type": "string" },
                "error_description": { "type": "string" },
            },
            "required": ["error", "error_description"],
        } } },
    })
}

/// Adds a problem response to `responses` for each status that the operation of `route` can give (API-3).
///
/// The list has the errors that `doc` declares and the errors of the HTTP layer.
/// Codes with the same status go in one response.
fn errors(route: &Route, doc: &OperationDoc, has_body: bool, responses: &mut Map<String, Value>) {
    // OAP-12: such an operation gives no problem document.
    if doc.oauth_errors {
        // RFC 6750: `insufficient_scope` gives 403.
        let forbidden = doc.access_token.then_some("403");
        for status in OAUTH_STATUSES.into_iter().chain(forbidden) {
            let reference = format!("#/components/responses/{OAUTH_ERROR}");
            responses.insert(status.into(), json!({ "$ref": reference }));
        }
        return;
    }
    let mut errors: BTreeMap<u16, Vec<ErrorCode>> = BTreeMap::new();
    // ARC-8: an operation that runs a hook also declares the codes of a hook.
    let hooks = if doc.runs_hooks {
        &HOOK_ERRORS[..]
    } else {
        &[]
    };
    let declared = doc
        .errors
        .iter()
        .chain(hooks)
        .map(|code| (status(*code).as_u16(), *code));
    for (status, code) in declared.chain(layer_errors(route, has_body)) {
        let codes = errors.entry(status).or_default();
        if !codes.contains(&code) {
            codes.push(code);
        }
    }
    for (status, codes) in errors {
        let shared = SHARED_RESPONSES
            .iter()
            .find(|(_, shared, code, _)| *shared == status && codes == [*code]);
        let response = if let Some((name, ..)) = shared {
            json!({ "$ref": format!("#/components/responses/{name}") })
        } else {
            let mut titles: Vec<&str> = codes.iter().map(|code| title(*code)).collect();
            // `unavailable` and `hook_unavailable` have the same title, and they come together.
            titles.dedup();
            problem_response(status, &titles.join(" "), &codes)
        };
        responses.insert(status.to_string(), response);
    }
}

/// The problem responses that the document shares: name, status, code and description (API-3).
const SHARED_RESPONSES: [(&str, u16, ErrorCode, &str); 5] = [
    (
        "body_too_large",
        413,
        ErrorCode::MalformedRequest,
        "The body is larger than the limit.",
    ),
    (
        "media_type_not_permitted",
        415,
        ErrorCode::MalformedRequest,
        "The media type of the body is not permitted.",
    ),
    (
        "rate_limited",
        429,
        ErrorCode::RateLimited,
        "Too many requests.",
    ),
    (
        "internal",
        500,
        ErrorCode::Internal,
        "An internal error occurred.",
    ),
    (
        "unavailable",
        503,
        ErrorCode::Unavailable,
        "The server cannot do the operation at this time.",
    ),
];

/// Gives the problems that the HTTP layer can give for `route`, each with its status (API-3, ARC-7).
///
/// `body` is `true` when the operation has a request body.
fn layer_errors(route: &Route, body: bool) -> Vec<(u16, ErrorCode)> {
    let mut errors = Vec::new();
    // SES-5: the requirement of the route.
    match route.requires {
        Requirement::Anonymous => {}
        Requirement::Credential => errors.push((401, ErrorCode::Unauthenticated)),
        Requirement::FreshSession | Requirement::FreshSecondFactor => {
            errors.push((401, ErrorCode::Unauthenticated));
            errors.push((403, ErrorCode::PermissionDenied));
            errors.push((403, ErrorCode::ReauthenticationRequired));
        }
        // A session, because the route refuses an API key (AKY-1). Also a permission, or a
        // requirement that this version does not know.
        _ => {
            errors.push((401, ErrorCode::Unauthenticated));
            errors.push((403, ErrorCode::PermissionDenied));
        }
    }
    // A header or a body that is not well formed, or a path identifier that does not parse.
    errors.push((400, ErrorCode::MalformedRequest));
    // ARC-7: the server does not know the client address.
    errors.push((400, ErrorCode::ValidationFailed));
    // API-5, API-4: the cross-site check, or the body transport from an origin that is not permitted.
    errors.push((403, ErrorCode::OriginNotAllowed));
    if body {
        errors.push((413, ErrorCode::MalformedRequest));
        errors.push((415, ErrorCode::MalformedRequest));
    }
    // API-4: a token transport that is not valid, or a JSON body of a different shape.
    if route.input == InputSource::Json {
        errors.push((422, ErrorCode::ValidationFailed));
    }
    // ARC-7: the rate limit by client address. AKY-1: also the limit of an API key.
    errors.push((429, ErrorCode::RateLimited));
    errors.push((500, ErrorCode::Internal));
    // AKY-1: the server resolves an API key before it examines the requirement of the route.
    // Thus a failure of the callback for the permissions can occur on each route.
    errors.push((503, ErrorCode::Unavailable));
    errors
}

/// Makes a problem response with the status `status` and the codes `codes` (API-3).
fn problem_response(status: u16, description: &str, codes: &[ErrorCode]) -> Value {
    let codes: Vec<&str> = codes.iter().map(|code| code.as_str()).collect();
    let schema = json!({ "allOf": [
        { "$ref": "#/components/schemas/Problem" },
        { "properties": { "code": { "enum": codes } } },
    ] });
    let mut response = Map::new();
    response.insert("description".into(), description.into());
    response.insert(
        "content".into(),
        json!({ PROBLEM_JSON: { "schema": schema } }),
    );
    // ARC-7: a refused request gets the seconds to wait.
    if status == 429 {
        let retry_after = json!({ "Retry-After": {
            "description": "The number of seconds to wait before the next request.",
            "schema": { "type": "integer" },
        } });
        response.insert("headers".into(), retry_after);
    }
    Value::Object(response)
}

/// Gives the problem responses that the operations share (API-3).
fn shared_responses() -> Map<String, Value> {
    SHARED_RESPONSES
        .iter()
        .map(|(name, status, code, description)| {
            (
                (*name).to_owned(),
                problem_response(*status, description, &[*code]),
            )
        })
        .collect()
}

/// Adds the optional property `name` to the object of `schema`.
fn with_property(schema: Value, name: &str, property: Value) -> Value {
    let mut properties = Map::new();
    properties.insert(name.into(), property);
    let mut extension = Map::new();
    extension.insert("properties".into(), Value::Object(properties));
    let mut all = Map::new();
    all.insert(
        "allOf".into(),
        Value::Array(vec![schema, Value::Object(extension)]),
    );
    Value::Object(all)
}

/// Returns `true` if the input must have the field of `schema` (API-10).
///
/// An optional field and a field with a default value can be absent. The
/// nullability of the value is a different fact: the schema of the value gives it.
fn is_required(schema: &Schema) -> bool {
    !matches!(schema, Schema::Optional(_) | Schema::Defaulted(_))
}

/// Makes the `OpenAPI` 3.1 document of `auth`: the kernel routes and the routes of each feature (API-10).
///
/// # Errors
///
/// Returns an [`OpenApiError`] when the route table has a problem.
pub fn for_auth(auth: &Auth) -> Result<String, OpenApiError> {
    let kernel: Vec<&Route> = auth.kernel_routes().collect();
    document(kernel.into_iter().chain(auth.routes()))
}

/// Gives the security requirement of a route that needs a session (API-4).
fn session() -> Value {
    json!([{ "session_cookie": [] }, { "bearer": [] }])
}

/// Gives the JSON Schema of a problem document (API-3).
fn problem() -> Value {
    let string = || json!({ "type": "string" });
    json!({
        "type": "object",
        "properties": {
            "type": string(),
            "title": string(),
            "status": { "type": "integer" },
            "code": string(),
            "detail": string(),
            "errors": { "type": "array", "items": {
                "type": "object",
                "properties": { "field": string(), "code": string() },
                "required": ["field", "code"],
            } },
            "methods": { "type": "array", "items": string() },
            "disabled_until": string(),
            "request_id": string(),
        },
        "required": ["type", "title", "status", "code", "request_id"],
    })
}

/// Gives the key of `method` in a path item.
fn method(method: Method) -> &'static str {
    match method {
        Method::Get => "get",
        Method::Post => "post",
        Method::Put => "put",
        Method::Patch => "patch",
        _ => "delete",
    }
}

/// Gives the JSON text of `doc` with a final newline. The keys of a
/// `serde_json` map are in sorted sequence. Thus the same document gives the same bytes.
fn text(doc: &Value) -> String {
    // A `Value` always serializes. Thus the empty text cannot occur.
    let mut text = serde_json::to_string_pretty(doc).unwrap_or_default();
    text.push('\n');
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    use pqauth_core::ErrorCode;
    use pqauth_core::operation::{Operation, OperationId};
    use pqauth_core::route::{InputSource, Method, OperationDoc, RateClass, Requirement};

    pqauth_core::described! {
        #[derive(serde::Deserialize)]
        struct SignInInput {
            email: String,
            remember: Option<bool>,
        }
    }

    pqauth_core::described! {
        #[derive(serde::Serialize)]
        struct SignInOutput {
            status: String,
            methods: Vec<String>,
        }
    }

    struct SignIn;

    impl Operation for SignIn {
        const ID: OperationId = OperationId::new("test.sign_in");
        type Input = SignInInput;
        type Output = SignInOutput;
    }

    struct SignOut;

    impl Operation for SignOut {
        const ID: OperationId = OperationId::new("test.sign_out");
        type Input = ();
        type Output = ();
    }

    fn sign_in_doc() -> OperationDoc {
        OperationDoc::of::<SignIn>(
            "Signs in.",
            &[ErrorCode::ValidationFailed, ErrorCode::InvalidCredentials],
        )
    }

    fn sign_out_doc() -> OperationDoc {
        OperationDoc::of::<SignOut>("Signs out.", &[ErrorCode::Unauthenticated])
    }

    const SIGN_IN: Route = Route {
        method: Method::Post,
        path: "/v1/sign-in",
        operation: SignIn::ID,
        input: InputSource::Json,
        requires: Requirement::Anonymous,
        rate_class: RateClass::Credential,
        browser_only: false,
        describe: sign_in_doc,
    };

    const SIGN_OUT: Route = Route {
        method: Method::Delete,
        path: "/v1/session",
        operation: SignOut::ID,
        input: InputSource::None,
        requires: Requirement::Session,
        rate_class: RateClass::Default,
        browser_only: false,
        describe: sign_out_doc,
    };

    fn parse(text: &str) -> Value {
        serde_json::from_str(text).unwrap()
    }

    #[test]
    fn api_10_the_document_is_openapi_3_1_json_with_a_final_newline() {
        let text = document(&[]).unwrap();
        assert!(text.ends_with("}\n"), "{text}");
        let doc = parse(&text);
        assert_eq!(doc["openapi"], "3.1.0");
        assert_eq!(doc["info"]["title"], "pqauth");
        assert_eq!(doc["paths"], json!({}));
    }

    #[test]
    fn api_10_a_route_gives_its_path_its_method_its_operation_identifier_and_its_summary() {
        let doc = parse(&document(&[SIGN_IN, SIGN_OUT]).unwrap());
        assert_eq!(
            doc["paths"]["/v1/sign-in"]["post"]["operationId"],
            "test.sign_in"
        );
        assert_eq!(doc["paths"]["/v1/sign-in"]["post"]["summary"], "Signs in.");
        assert_eq!(
            doc["paths"]["/v1/session"]["delete"]["operationId"],
            "test.sign_out"
        );
        assert_eq!(
            doc["paths"]["/v1/session"]["delete"]["summary"],
            "Signs out."
        );
    }

    #[test]
    fn api_10_a_route_with_no_description_gives_no_document() {
        let undescribed = Route {
            describe: || OperationDoc::of::<SignOut>(" ", &[]),
            ..SIGN_OUT
        };
        assert_eq!(
            document(&[SIGN_IN, undescribed]),
            Err(OpenApiError::Routes(vec![RouteProblem::NoDescription {
                method: Method::Delete,
                path: "/v1/session",
            }]))
        );
    }

    #[test]
    fn api_10_a_json_input_and_an_output_refer_to_the_schemas_of_their_types() {
        let doc = parse(&document(&[SIGN_IN]).unwrap());
        let post = &doc["paths"]["/v1/sign-in"]["post"];
        assert_eq!(
            post["requestBody"],
            json!({
                "required": true,
                "content": { "application/json": {
                    "schema": { "$ref": "#/components/schemas/SignInInput" } } },
            })
        );
        assert_eq!(
            post["responses"]["2XX"]["content"]["application/json"]["schema"],
            json!({ "$ref": "#/components/schemas/SignInOutput" })
        );
        assert_eq!(
            doc["components"]["schemas"]["SignInInput"],
            json!({
                "type": "object",
                "properties": {
                    "email": { "type": "string" },
                    "remember": { "anyOf": [{ "type": "boolean" }, { "type": "null" }] },
                },
                "required": ["email"],
            })
        );
        assert_eq!(
            doc["components"]["schemas"]["SignInOutput"]["properties"]["methods"],
            json!({ "type": "array", "items": { "type": "string" } })
        );
    }

    pqauth_core::described! {
        #[derive(serde::Deserialize)]
        struct RevokeInput {
            email: String,
            #[serde(default)]
            keep: bool,
            #[serde(default)]
            name: Option<String>,
        }
    }

    struct Revoke;

    impl Operation for Revoke {
        const ID: OperationId = OperationId::new("test.revoke");
        type Input = RevokeInput;
        type Output = ();
    }

    #[test]
    fn api_10_a_field_with_a_default_is_not_required() {
        let revoke = Route {
            operation: Revoke::ID,
            describe: || OperationDoc::of::<Revoke>("Revokes.", &[]),
            ..SIGN_IN
        };
        let search = Route {
            method: Method::Get,
            operation: OperationId::new("test.search"),
            input: InputSource::Query,
            ..revoke
        };
        let doc = parse(&document(&[revoke, search]).unwrap());
        assert_eq!(
            doc["components"]["schemas"]["RevokeInput"],
            json!({
                "type": "object",
                "properties": {
                    "email": { "type": "string" },
                    "keep": { "type": "boolean" },
                    "name": { "anyOf": [{ "type": "string" }, { "type": "null" }] },
                },
                "required": ["email"],
            })
        );
        assert_eq!(
            doc["paths"]["/v1/sign-in"]["get"]["parameters"][1],
            json!({ "name": "keep", "in": "query", "required": false, "schema": { "type": "boolean" } })
        );
    }

    #[test]
    fn api_4_an_operation_that_issues_a_session_shows_the_token_transport_and_the_session_token() {
        let issuing = Route {
            describe: || sign_in_doc().issues_session(),
            ..SIGN_IN
        };
        let doc = parse(&document(&[issuing]).unwrap());
        let post = &doc["paths"]["/v1/sign-in"]["post"];
        assert_eq!(
            post["requestBody"]["content"]["application/json"]["schema"],
            json!({ "allOf": [
                { "$ref": "#/components/schemas/SignInInput" },
                { "properties": { "token_transport": {
                    "type": "string", "enum": ["cookie", "body"], "default": "cookie",
                } } },
            ] })
        );
        assert_eq!(
            post["responses"]["2XX"]["content"]["application/json"]["schema"],
            json!({ "allOf": [
                { "$ref": "#/components/schemas/SignInOutput" },
                { "properties": { "session_token": { "type": "string" } } },
            ] })
        );
        let plain = parse(&document(&[SIGN_IN]).unwrap());
        let post = &plain["paths"]["/v1/sign-in"]["post"];
        assert_eq!(
            post["requestBody"]["content"]["application/json"]["schema"],
            json!({ "$ref": "#/components/schemas/SignInInput" })
        );
    }

    #[test]
    fn api_10_an_operation_that_selects_the_transport_shows_only_the_token_transport() {
        let options = Route {
            describe: || sign_in_doc().selects_transport(),
            ..SIGN_IN
        };
        let doc = parse(&document(&[options]).unwrap());
        let post = &doc["paths"]["/v1/sign-in"]["post"];
        assert_eq!(
            post["requestBody"]["content"]["application/json"]["schema"],
            json!({ "allOf": [
                { "$ref": "#/components/schemas/SignInInput" },
                { "properties": { "token_transport": {
                    "type": "string", "enum": ["cookie", "body"], "default": "cookie",
                } } },
            ] })
        );
        assert_eq!(
            post["responses"]["2XX"]["content"]["application/json"]["schema"],
            json!({ "$ref": "#/components/schemas/SignInOutput" })
        );
    }

    #[test]
    fn api_4_an_operation_with_no_output_that_issues_a_session_also_answers_200_with_the_session_token()
     {
        let rotate = Route {
            describe: || sign_out_doc().issues_session(),
            ..SIGN_OUT
        };
        let doc = parse(&document(&[rotate]).unwrap());
        let responses = &doc["paths"]["/v1/session"]["delete"]["responses"];
        assert_eq!(responses["204"], json!({ "description": "No content." }));
        assert_eq!(
            responses["200"]["content"],
            json!({ "application/json": { "schema": {
                "type": "object",
                "properties": { "session_token": { "type": "string" } },
                "required": ["session_token"],
            } } })
        );
        assert_eq!(responses["2XX"], Value::Null);
    }

    #[test]
    fn oap_12_an_operation_with_the_oauth_error_form_shows_it_for_each_error() {
        let token = Route {
            input: InputSource::Form,
            describe: || sign_in_doc().oauth_errors(),
            ..SIGN_IN
        };
        let doc = parse(&document(&[token]).unwrap());
        let post = &doc["paths"]["/v1/sign-in"]["post"];
        let statuses: Vec<&String> = post["responses"].as_object().unwrap().keys().collect();
        assert_eq!(
            statuses,
            ["2XX", "400", "401", "413", "415", "429", "500", "503"]
        );
        for status in &statuses[1..] {
            let reference = json!({ "$ref": "#/components/responses/OAuthError" });
            assert_eq!(post["responses"][*status], reference, "{status}");
        }
        let shared = &doc["components"]["responses"]["OAuthError"]["content"];
        assert_eq!(
            shared["application/json"]["schema"],
            json!({
                "type": "object",
                "properties": {
                    "error": { "type": "string" },
                    "error_description": { "type": "string" },
                },
                "required": ["error", "error_description"],
            })
        );
        let plain = parse(&document(&[SIGN_IN]).unwrap());
        assert_eq!(plain["components"]["responses"]["OAuthError"], Value::Null);
    }

    #[test]
    fn oap_13_an_operation_with_an_access_token_shows_its_scheme_and_the_status_403() {
        let read = Route {
            input: InputSource::Form,
            describe: || sign_in_doc().access_token(),
            ..SIGN_IN
        };
        let doc = parse(&document(&[read]).unwrap());
        let post = &doc["paths"]["/v1/sign-in"]["post"];
        let reference = json!({ "$ref": "#/components/responses/OAuthError" });
        assert_eq!(post["responses"]["403"], reference);
        // The form can have the token, and then there is no header.
        let optional = json!([{ "oauth_access_token": [] }, {}]);
        assert_eq!(post["security"], optional);
        assert_eq!(post["requestBody"]["required"], false);
        let schemes = &doc["components"]["securitySchemes"];
        assert_eq!(
            schemes["oauth_access_token"],
            json!({ "type": "http", "scheme": "bearer" })
        );
        let plain = parse(&document(&[SIGN_IN]).unwrap());
        let schemes = &plain["components"]["securitySchemes"];
        assert_eq!(schemes["oauth_access_token"], Value::Null);
    }

    #[test]
    fn oap_13_an_access_token_of_a_get_is_only_in_the_header() {
        let read = Route {
            method: Method::Get,
            input: InputSource::None,
            describe: || sign_in_doc().access_token(),
            ..SIGN_IN
        };
        let doc = parse(&document(&[read]).unwrap());
        let get = &doc["paths"]["/v1/sign-in"]["get"];
        assert_eq!(get["security"], json!([{ "oauth_access_token": [] }]));
    }

    fn codes(response: &Value) -> Value {
        response["content"]["application/problem+json"]["schema"]["allOf"][1]["properties"]["code"]
            ["enum"]
            .clone()
    }

    #[test]
    fn api_3_each_operation_lists_the_errors_of_the_http_layer() {
        let fresh = Route {
            requires: Requirement::FreshSession,
            ..SIGN_OUT
        };
        let doc = parse(&document(&[SIGN_IN, fresh]).unwrap());
        let shared = |name: &str| json!({ "$ref": format!("#/components/responses/{name}") });
        let post = &doc["paths"]["/v1/sign-in"]["post"]["responses"];
        assert_eq!(
            codes(&post["400"]),
            json!(["malformed_request", "validation_failed"])
        );
        assert_eq!(codes(&post["401"]), json!(["invalid_credentials"]));
        assert_eq!(codes(&post["403"]), json!(["origin_not_allowed"]));
        assert_eq!(codes(&post["422"]), json!(["validation_failed"]));
        assert_eq!(post["413"], shared("body_too_large"));
        assert_eq!(post["415"], shared("media_type_not_permitted"));
        assert_eq!(post["429"], shared("rate_limited"));
        assert_eq!(post["500"], shared("internal"));
        let delete = &doc["paths"]["/v1/session"]["delete"]["responses"];
        assert_eq!(codes(&delete["401"]), json!(["unauthenticated"]));
        assert_eq!(
            codes(&delete["403"]),
            json!([
                "permission_denied",
                "reauthentication_required",
                "origin_not_allowed"
            ])
        );
        for absent in ["413", "415", "422"] {
            assert_eq!(delete[absent], Value::Null, "{absent}");
        }
        assert_eq!(delete["429"], shared("rate_limited"));
        let components = &doc["components"]["responses"];
        assert_eq!(
            codes(&components["body_too_large"]),
            json!(["malformed_request"])
        );
        assert_eq!(codes(&components["internal"]), json!(["internal"]));
        assert_eq!(
            components["rate_limited"]["headers"]["Retry-After"]["schema"],
            json!({ "type": "integer" })
        );
    }

    /// AKY-1: the server resolves an API key before it examines the requirement of the route.
    #[test]
    fn api_3_aky_1_each_route_lists_the_errors_of_the_resolution_of_a_key() {
        let shared = |name: &str| json!({ "$ref": format!("#/components/responses/{name}") });
        for requires in [
            Requirement::Anonymous,
            Requirement::Credential,
            Requirement::Session,
            Requirement::FreshSession,
            Requirement::FreshSecondFactor,
            Requirement::Permission("user:delete"),
        ] {
            // The second operation declares the two errors itself.
            let declares = || {
                let errors = &[ErrorCode::Unavailable, ErrorCode::RateLimited];
                OperationDoc::of::<SignOut>("Signs out.", errors)
            };
            for describe in [sign_out_doc as fn() -> OperationDoc, declares] {
                let route = Route {
                    requires,
                    describe,
                    ..SIGN_OUT
                };
                let doc = parse(&document(&[route]).unwrap());
                let responses = &doc["paths"]["/v1/session"]["delete"]["responses"];
                assert_eq!(responses["503"], shared("unavailable"), "{requires:?}");
                assert_eq!(responses["429"], shared("rate_limited"), "{requires:?}");
                let components = &doc["components"]["responses"];
                assert_eq!(codes(&components["unavailable"]), json!(["unavailable"]));
            }
        }
    }

    #[test]
    fn api_3_two_codes_with_the_same_title_give_the_title_one_time() {
        let route = Route {
            describe: || OperationDoc::of::<SignOut>("Signs out.", &[ErrorCode::HookUnavailable]),
            ..SIGN_OUT
        };
        let doc = parse(&document(&[route]).unwrap());
        let response = &doc["paths"]["/v1/session"]["delete"]["responses"]["503"];
        assert_eq!(codes(response), json!(["hook_unavailable", "unavailable"]));
        assert_eq!(
            response["description"],
            "The server cannot do the operation at this time."
        );
    }

    #[test]
    fn api_10_an_operation_with_no_output_answers_204_with_no_body() {
        let doc = parse(&document(&[SIGN_OUT]).unwrap());
        let delete = &doc["paths"]["/v1/session"]["delete"];
        assert_eq!(
            delete["responses"]["204"],
            json!({ "description": "No content." })
        );
        assert_eq!(delete["responses"]["2XX"], Value::Null);
        assert_eq!(delete["requestBody"], Value::Null);
    }

    #[test]
    fn api_10_each_parameter_of_the_path_pattern_is_a_mandatory_path_parameter() {
        let revoke = Route {
            path: "/v1/sessions/{id}",
            input: InputSource::Path,
            ..SIGN_OUT
        };
        let doc = parse(&document(&[revoke]).unwrap());
        assert_eq!(
            doc["paths"]["/v1/sessions/{id}"]["delete"]["parameters"],
            json!([{ "name": "id", "in": "path", "required": true, "schema": { "type": "string" } }])
        );
    }

    #[test]
    fn api_10_a_parameter_for_the_rest_of_the_path_has_no_star_in_the_document() {
        let rest = Route {
            path: "/v1/a/{*id}",
            input: InputSource::Path,
            ..SIGN_OUT
        };
        let doc = parse(&document(&[rest]).unwrap());
        assert_eq!(
            doc["paths"]["/v1/a/{id}"]["delete"]["parameters"][0]["name"],
            "id"
        );
    }

    #[test]
    fn api_10_each_field_of_a_query_input_is_a_query_parameter() {
        let search = Route {
            method: Method::Get,
            input: InputSource::Query,
            ..SIGN_IN
        };
        let doc = parse(&document(&[search]).unwrap());
        let get = &doc["paths"]["/v1/sign-in"]["get"];
        assert_eq!(
            get["parameters"],
            json!([
                { "name": "email", "in": "query", "required": true, "schema": { "type": "string" } },
                { "name": "remember", "in": "query", "required": false,
                  "schema": { "anyOf": [{ "type": "boolean" }, { "type": "null" }] } },
            ])
        );
        assert_eq!(get["requestBody"], Value::Null);
    }

    #[test]
    fn api_10_a_form_input_is_a_form_body() {
        let form = Route {
            input: InputSource::Form,
            ..SIGN_IN
        };
        let doc = parse(&document(&[form]).unwrap());
        assert_eq!(
            doc["paths"]["/v1/sign-in"]["post"]["requestBody"]["content"]["application/x-www-form-urlencoded"]
                ["schema"],
            json!({ "$ref": "#/components/schemas/SignInInput" })
        );
    }

    /// Gives the body schema of [`SignInInput`] when `email` comes from the path.
    fn remember_only() -> Value {
        json!({
            "type": "object",
            "properties": {
                "remember": { "anyOf": [{ "type": "boolean" }, { "type": "null" }] },
            },
        })
    }

    #[test]
    fn api_10_a_path_parameter_is_not_in_the_body_schema() {
        for (input, media_type) in [
            (InputSource::Json, "application/json"),
            (InputSource::Form, "application/x-www-form-urlencoded"),
        ] {
            let route = Route {
                path: "/v1/sign-in/{email}",
                input,
                ..SIGN_IN
            };
            let doc = parse(&document(&[route]).unwrap());
            let post = &doc["paths"]["/v1/sign-in/{email}"]["post"];
            assert_eq!(
                post["requestBody"]["content"][media_type]["schema"],
                remember_only()
            );
            assert_eq!(post["parameters"][0]["name"], "email");
        }
    }

    #[test]
    fn api_10_a_path_parameter_is_not_a_query_parameter() {
        let search = Route {
            method: Method::Get,
            path: "/v1/sign-in/{email}",
            input: InputSource::Query,
            ..SIGN_IN
        };
        let doc = parse(&document(&[search]).unwrap());
        let parameters = &doc["paths"]["/v1/sign-in/{email}"]["get"]["parameters"];
        let names: Vec<_> = parameters.as_array().unwrap().iter().collect();
        assert_eq!(names.len(), 2, "{parameters}");
        assert_eq!(
            (&names[0]["name"], &names[0]["in"]),
            (&json!("email"), &json!("path"))
        );
        assert_eq!(
            (&names[1]["name"], &names[1]["in"]),
            (&json!("remember"), &json!("query"))
        );
    }

    #[test]
    fn api_10_a_type_of_two_routes_is_correct_for_the_route_with_the_path_parameter_and_for_the_other()
     {
        let with_path = Route {
            path: "/v1/sign-in/{email}",
            ..SIGN_IN_AGAIN
        };
        let text = document(&[with_path, SIGN_IN]).unwrap();
        assert_eq!(text, document(&[SIGN_IN, with_path]).unwrap());
        let doc = parse(&text);
        let body = |path: &str| {
            doc["paths"][path]["post"]["requestBody"]["content"]["application/json"]["schema"]
                .clone()
        };
        assert_eq!(body("/v1/sign-in/{email}"), remember_only());
        assert_eq!(
            body("/v1/sign-in"),
            json!({ "$ref": "#/components/schemas/SignInInput" })
        );
        assert_eq!(
            doc["components"]["schemas"]["SignInInput"]["required"],
            json!(["email"])
        );
    }

    #[test]
    fn arc_7_a_post_with_no_input_has_a_json_object_body() {
        let post = Route {
            method: Method::Post,
            path: "/v1/sessions/{id}/end",
            input: InputSource::Path,
            ..SIGN_OUT
        };
        let doc = parse(&document(&[post]).unwrap());
        assert_eq!(
            doc["paths"]["/v1/sessions/{id}/end"]["post"]["requestBody"],
            json!({
                "required": true,
                "content": { "application/json": { "schema": { "type": "object" } } },
            })
        );
    }

    #[test]
    fn api_3_each_error_code_is_a_problem_response_with_the_status_of_the_code() {
        let route = Route {
            describe: || {
                OperationDoc::of::<SignIn>(
                    "Signs in.",
                    &[
                        ErrorCode::ValidationFailed,
                        ErrorCode::InvalidCredentials,
                        ErrorCode::Unauthenticated,
                    ],
                )
            },
            ..SIGN_IN
        };
        let doc = parse(&document(&[route]).unwrap());
        let responses = &doc["paths"]["/v1/sign-in"]["post"]["responses"];
        let problem = |codes: Value| {
            json!({ "application/problem+json": { "schema": { "allOf": [
                { "$ref": "#/components/schemas/Problem" },
                { "properties": { "code": { "enum": codes } } },
            ] } } })
        };
        assert_eq!(
            responses["422"]["content"],
            problem(json!(["validation_failed"]))
        );
        assert_eq!(
            responses["401"]["content"],
            problem(json!(["invalid_credentials", "unauthenticated"]))
        );
        assert_eq!(responses["422"]["description"], "The request is not valid.");
        let schema = &doc["components"]["schemas"]["Problem"];
        assert_eq!(
            schema["required"],
            json!(["type", "title", "status", "code", "request_id"])
        );
        assert_eq!(
            schema["properties"]["errors"]["items"]["required"],
            json!(["field", "code"])
        );
        // SES-5: only a `reauthentication_required` problem has the list of the methods.
        assert_eq!(
            schema["properties"]["methods"],
            json!({ "type": "array", "items": { "type": "string" } })
        );
        // ADM-2: only an `account_disabled` problem has the end time of the ban.
        assert_eq!(
            schema["properties"]["disabled_until"],
            json!({ "type": "string" })
        );
    }

    #[test]
    fn api_4_the_security_schemes_are_the_session_cookie_and_the_bearer_token() {
        let doc = parse(&document(&[]).unwrap());
        assert_eq!(
            doc["components"]["securitySchemes"],
            json!({
                "session_cookie": { "type": "apiKey", "in": "cookie", "name": "__Host-pqauth.session" },
                "bearer": { "type": "http", "scheme": "bearer" },
            })
        );
    }

    #[test]
    fn api_4_a_route_with_a_session_requirement_accepts_the_cookie_or_the_bearer_token() {
        let doc = parse(&document(&[SIGN_OUT]).unwrap());
        let delete = &doc["paths"]["/v1/session"]["delete"];
        assert_eq!(
            delete["security"],
            json!([{ "session_cookie": [] }, { "bearer": [] }])
        );
        assert_eq!(delete["x-pqauth-requires"], "session");
    }

    #[test]
    fn api_10_an_anonymous_route_has_no_security_requirement() {
        let doc = parse(&document(&[SIGN_IN]).unwrap());
        let post = &doc["paths"]["/v1/sign-in"]["post"];
        assert_eq!(post["security"], json!([]));
        assert_eq!(post["x-pqauth-requires"], "anonymous");
    }

    #[test]
    fn ses_5_the_document_names_a_fresh_session_requirement() {
        let fresh = Route {
            requires: Requirement::FreshSession,
            ..SIGN_OUT
        };
        let second = Route {
            method: Method::Get,
            operation: OperationId::new("test.second"),
            requires: Requirement::FreshSecondFactor,
            ..SIGN_OUT
        };
        let admin = Route {
            method: Method::Put,
            operation: OperationId::new("test.admin"),
            requires: Requirement::Permission("user:delete"),
            ..SIGN_OUT
        };
        let doc = parse(&document(&[fresh, second, admin]).unwrap());
        let item = &doc["paths"]["/v1/session"];
        assert_eq!(item["delete"]["x-pqauth-requires"], "fresh_session");
        assert_eq!(item["get"]["x-pqauth-requires"], "fresh_second_factor");
        assert_eq!(item["put"]["x-pqauth-requires"], "permission");
        assert_eq!(item["put"]["x-pqauth-permission"], "user:delete");
        assert_eq!(
            item["get"]["security"],
            json!([{ "session_cookie": [] }, { "bearer": [] }])
        );
    }

    mod other {
        pqauth_core::described! {
            #[derive(serde::Deserialize)]
            pub(super) struct SignInInput {
                pub(super) username: String,
            }
        }
    }

    struct OtherSignIn;

    impl Operation for OtherSignIn {
        const ID: OperationId = OperationId::new("test.other_sign_in");
        type Input = other::SignInInput;
        type Output = ();
    }

    #[test]
    fn api_10_two_different_schemas_with_one_name_give_no_document() {
        let other = Route {
            path: "/v1/other/sign-in",
            operation: OtherSignIn::ID,
            describe: || OperationDoc::of::<OtherSignIn>("Signs in again.", &[]),
            ..SIGN_IN
        };
        assert_eq!(
            document(&[SIGN_IN, other]),
            Err(OpenApiError::SchemaName("SignInInput"))
        );
        assert!(document(&[SIGN_IN, SIGN_IN_AGAIN]).is_ok());
    }

    struct SignInAgain;

    impl Operation for SignInAgain {
        const ID: OperationId = OperationId::new("test.sign_in_again");
        type Input = SignInInput;
        type Output = SignInOutput;
    }

    const SIGN_IN_AGAIN: Route = Route {
        path: "/v1/sign-in/again",
        operation: SignInAgain::ID,
        ..SIGN_IN
    };

    #[test]
    fn api_10_two_routes_with_one_operation_id_give_no_document() {
        let again = Route {
            path: "/v1/sign-in/again",
            ..SIGN_IN
        };
        assert_eq!(
            document(&[SIGN_IN, again]),
            Err(OpenApiError::OperationId("test.sign_in"))
        );
    }

    #[test]
    fn api_10_the_same_route_table_gives_the_same_bytes_in_a_sorted_key_sequence() {
        let first = document(&[SIGN_IN, SIGN_OUT]).unwrap();
        assert_eq!(first, document(&[SIGN_OUT, SIGN_IN]).unwrap());
        let session = first.find("\"/v1/session\"").unwrap();
        let sign_in = first.find("\"/v1/sign-in\"").unwrap();
        assert!(session < sign_in);
        assert!(first.find("\"components\"").unwrap() < first.find("\"paths\"").unwrap());
    }
}
