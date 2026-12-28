//! The generated part of the TypeScript client (API-11).
//!
//! The generator reads the `OpenAPI` document of the route table (API-10). It writes the types
//! of the components, and the types and the functions of the operations. It gives an error for
//! each construct that it does not know. Thus it never writes an incorrect type in silence.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use serde_json::{Map, Value};

/// The committed file, relative to the workspace root.
pub const FILE: &str = "clients/ts/src/generated.ts";

/// The operations that can change the answer of `GET /v1/session`, and that do not issue a
/// session token. The route table has no data for this property. The document shows only the
/// operations that can create or replace a session (API-4).
///
/// Add an operation here if it can end the session of the caller, or if it can change the user
/// or the preferred organization of this session.
pub const CHANGES_SESSION: [&str; 19] = [
    "admin.change_user",
    "admin.restore_organization",
    "admin.revoke_user_sessions",
    "credentials.confirm_email_change",
    "credentials.reset_password",
    "credentials.verify_email",
    "kernel.change_user",
    "kernel.deny_sign_in",
    "kernel.revoke_session",
    "kernel.revoke_sessions",
    "kernel.sign_out",
    "oauth_provider.confirm_logout_request",
    "organizations.accept_invitation",
    "organizations.delete",
    "organizations.leave",
    "organizations.prefer",
    "organizations.prefer_none",
    "organizations.remove_member",
    "passkeys.sign_up_verify",
];

/// The codes that the transport and the passkey helpers of the client give (PKY-6). The server
/// cannot have a code with one of these names.
const CLIENT_CODES: [&str; 7] = [
    "aborted",
    "browser_error",
    "invalid_response",
    "network_error",
    "ok",
    "request_not_sent",
    "unknown_error",
];

/// The names that a generated type or constant cannot have: the global types that the file uses,
/// the names that it imports or uses itself, and the other names that the package exports.
const RESERVED_NAMES: [&str; 24] = [
    "Array",
    "BearerOptions",
    "BrowserFailure",
    "CallOptions",
    "Client",
    "ClientOptions",
    "Failure",
    "Operation",
    "OperationEvent",
    "Operations",
    "PasskeyBrowser",
    "PasskeyCallOptions",
    "PasskeyResult",
    "Promise",
    "Record",
    "Result",
    "Send",
    "SessionState",
    "SessionStore",
    "createClient",
    "createSessionStore",
    "operations",
    "options",
    "send",
];

/// The names that a feature or an operation cannot have in the client. `await` calls a function
/// with the name `then`. The client has its own function `onResult`.
const RESERVED_MEMBERS: [&str; 2] = ["onResult", "then"];

/// The security scheme of the operations that take the OAuth access token (OAP-13).
const OAUTH_ACCESS_TOKEN: &str = "oauth_access_token";

/// The start of the path of each discovery document.
const WELL_KNOWN: &str = "/.well-known/";

/// The field that selects the transport of the session token (API-4). The client sets it.
const TOKEN_TRANSPORT: &str = "token_transport";

/// The field of a successful answer with the token of a new session (API-4).
const SESSION_TOKEN: &str = "session_token";

const HEADER: &str = "// `cargo xtask client` wrote this file from the route table (API-11). Do not change it by hand.

import type { CallOptions, Operation, Result, Send } from \"./transport.ts\";
";

/// Makes the text of the generated file from the route table.
///
/// # Errors
///
/// Returns the text of the problem when the document cannot be made, or when it has a construct
/// that the generator does not know.
pub fn generate() -> Result<String, String> {
    let document =
        serde_json::from_str(&crate::openapi::generate()?).map_err(|error| error.to_string())?;
    render(&document, &CHANGES_SESSION)
}

/// Makes the text of the generated file from `document`. `changes_session` has the operations
/// that change the session, but do not show it in the document.
///
/// # Errors
///
/// Returns the text of the problem when `document` has a construct that the generator does not
/// know, when two things have the same name, or when an operation of `changes_session` is not in
/// the client.
pub fn render(document: &Value, changes_session: &[&str]) -> Result<String, String> {
    let generator = Generator {
        schemas: object_at(document, "/components/schemas")?,
        responses: object_at(document, "/components/responses")?,
    };
    let mut names: BTreeSet<String> = RESERVED_NAMES.map(str::to_owned).into();
    let mut text = HEADER.to_owned();
    for (name, schema) in generator.schemas {
        let is_name = name.starts_with(|first: char| first.is_ascii_uppercase())
            && name.chars().all(|letter| letter.is_ascii_alphanumeric());
        if !is_name {
            return Err(format!("{name}: this is not a permitted name of a schema"));
        }
        declare(&mut names, name)?;
        let schema = generator
            .type_of(schema, "")
            .map_err(|error| format!("{name}: {error}"))?;
        let _ = write!(text, "\nexport type {name} = {schema};\n");
    }
    let mut features: BTreeMap<String, Vec<Call>> = BTreeMap::new();
    for call in generator.calls(document, changes_session)? {
        for suffix in ["Input", "Output", "Code"] {
            declare(&mut names, &format!("{}{suffix}", call.type_name))?;
        }
        declare(&mut names, &call.constant)?;
        call.write_declarations(&mut text);
        features.entry(call.feature.clone()).or_default().push(call);
    }
    write_operations(&mut text, &features);
    Ok(text)
}

/// Adds `name` to the names of the file.
fn declare(names: &mut BTreeSet<String>, name: &str) -> Result<(), String> {
    if names.insert(name.to_owned()) {
        Ok(())
    } else {
        Err(format!("{name}: the file has this name already"))
    }
}

/// Writes the interface of the operations and the function that makes them.
fn write_operations(text: &mut String, features: &BTreeMap<String, Vec<Call>>) {
    text.push_str("\n/** The operations of each feature. */\nexport interface Operations {\n");
    for (feature, calls) in features {
        let _ = writeln!(text, "  {feature}: {{");
        for call in calls {
            call.write_signature(text);
        }
        text.push_str("  };\n");
    }
    text.push_str(
        "}\n\n/** Makes the functions of the operations. Each function calls `send`. */\n\
         export function operations(send: Send): Operations {\n  return {\n",
    );
    for (feature, calls) in features {
        let _ = writeln!(text, "    {feature}: {{");
        for call in calls {
            call.write_function(text);
        }
        text.push_str("    },\n");
    }
    text.push_str("  };\n}\n");
}

/// A field of an input, with the TypeScript type of its value.
struct Field {
    name: String,
    type_text: String,
    required: bool,
}

/// One operation of the client.
struct Call {
    id: String,
    /// The name of the feature in the client, for example `oauthClient`.
    feature: String,
    /// The name of the function in the client, for example `startSignIn`.
    member: String,
    /// The start of the name of each type, for example `OauthClientStartSignIn`.
    type_name: String,
    /// The name of the constant, for example `oauthClientStartSignIn`.
    constant: String,
    summary: String,
    method: String,
    path: String,
    /// The fields of the path, of the query and of the body, in this sequence.
    input: Vec<Field>,
    query: Vec<String>,
    /// The names of the body fields, or `None` for a request with no body.
    body: Option<Vec<String>>,
    /// The kind of the successful answer: `json`, `none` or `json_or_none`.
    answer: &'static str,
    output: String,
    codes: BTreeSet<String>,
    /// `true` when the client sends `token_transport` (API-10).
    selects_transport: bool,
    issues_session: bool,
    changes_session: bool,
}

impl Call {
    fn write_declarations(&self, text: &mut String) {
        let name = &self.type_name;
        let codes: Vec<String> = self.codes.iter().map(|code| quoted(code)).collect();
        if !self.input.is_empty() {
            let _ = write!(
                text,
                "\nexport type {name}Input = {};\n",
                object_type(&self.input, "")
            );
        }
        let union = if codes.is_empty() {
            "never".to_owned()
        } else {
            codes.join(" | ")
        };
        let _ = write!(
            text,
            "\nexport type {name}Output = {};\n\nexport type {name}Code = {union};\n",
            self.output
        );
        let body = self
            .body
            .as_ref()
            .map_or("null".to_owned(), |names| list(names));
        let _ = write!(
            text,
            "\nconst {}: Operation<{name}Code> = {{\n  id: {},\n  method: {},\n  path: {},\n  \
             query: {},\n  body: {body},\n  answer: {},\n  codes: [{}],\n  \
             selectsTransport: {},\n  issuesSession: {},\n  changesSession: {},\n}};\n",
            self.constant,
            quoted(&self.id),
            quoted(&self.method),
            quoted(&self.path),
            list(&self.query),
            quoted(self.answer),
            codes.join(", "),
            self.selects_transport,
            self.issues_session,
            self.changes_session,
        );
    }

    fn write_signature(&self, text: &mut String) {
        let name = &self.type_name;
        let input = match self.input.iter().any(|field| field.required) {
            _ if self.input.is_empty() => String::new(),
            true => format!("input: {name}Input, "),
            false => format!("input?: {name}Input, "),
        };
        let _ = write!(
            text,
            "    /**\n     * {}\n     *\n     * `{} {}`\n     */\n    \
             {}({input}options?: CallOptions): Promise<Result<{name}Output, {name}Code>>;\n",
            comment(&self.summary),
            comment(&self.method),
            comment(&self.path),
            self.member,
        );
    }

    fn write_function(&self, text: &mut String) {
        let (name, member) = (&self.type_name, &self.member);
        let (parameters, input) = if self.input.is_empty() {
            ("options", "undefined")
        } else {
            ("input, options", "input")
        };
        let _ = writeln!(
            text,
            "      {member}: ({parameters}) => \
             send<{name}Output, {name}Code>({}, {input}, options),",
            self.constant
        );
    }
}

/// The components of the document.
struct Generator<'a> {
    schemas: &'a Map<String, Value>,
    responses: &'a Map<String, Value>,
}

impl<'a> Generator<'a> {
    /// Gives the operations of the client, in the sequence of their identifiers.
    fn calls(&self, document: &Value, changes_session: &[&str]) -> Result<Vec<Call>, String> {
        let mut calls = BTreeMap::new();
        for (path, item) in object_at(document, "/paths")? {
            for (method, operation) in item.as_object().ok_or(format!("{path}: no object"))? {
                let id = operation["operationId"]
                    .as_str()
                    .ok_or(format!("{method} {path}: no operationId"))?;
                let call = self
                    .call(id, method, path, operation)
                    .map_err(|error| format!("{id}: {error}"))?;
                if let Some(call) = call
                    && calls.insert(id.to_owned(), call).is_some()
                {
                    return Err(format!("{id}: two operations have this identifier"));
                }
            }
        }
        for id in changes_session {
            calls
                .get_mut(*id)
                .ok_or(format!("{id}: the client does not have this operation"))?
                .changes_session = true;
        }
        Ok(calls.into_values().collect())
    }

    /// Reads one operation. Gives `None` for an operation that answers with a redirect, takes a
    /// form, takes the OAuth access token or has a path that starts with `/.well-known/`. A
    /// browser or a standard OAuth library uses those operations.
    fn call(
        &self,
        id: &str,
        method: &str,
        path: &str,
        operation: &'a Value,
    ) -> Result<Option<Call>, String> {
        let responses = operation["responses"].as_object().ok_or("no responses")?;
        let body = operation.get("requestBody").map(content).transpose()?;
        let takes_access_token = operation["security"].as_array().is_some_and(|schemes| {
            schemes
                .iter()
                .any(|scheme| scheme.get(OAUTH_ACCESS_TOKEN).is_some())
        });
        if takes_access_token
            || path.starts_with(WELL_KNOWN)
            || responses.contains_key("303")
            || body.is_some_and(|(media_type, _)| media_type == "application/x-www-form-urlencoded")
        {
            return Ok(None);
        }
        if !["get", "post", "put", "patch", "delete"].contains(&method) {
            return Err(format!("the method {method} is not known"));
        }
        let (feature, member) = id.split_once('.').ok_or("the identifier has no feature")?;
        let (feature_type, member_type) = (pascal(feature)?, pascal(member)?);
        let (feature, member) = (uncapitalized(&feature_type), uncapitalized(&member_type));
        for name in [&feature, &member] {
            if RESERVED_MEMBERS.contains(&name.as_str()) {
                return Err(format!("the client cannot use the name {name}"));
            }
        }
        let (mut input, query) = self.parameters(path, operation)?;
        let mut selects_transport = false;
        let mut body_names = None;
        if let Some((media_type, schema)) = body {
            if media_type != "application/json" {
                return Err(format!("the media type {media_type} is not known"));
            }
            let mut fields = self.fields(schema)?;
            let count = fields.len();
            // API-4: the transport of the client sets this field.
            fields.retain(|field| field.name != TOKEN_TRANSPORT);
            selects_transport = fields.len() != count;
            // API-2: only a PATCH uses `null`. The transport omits it for the other methods.
            if method != "patch" {
                for field in fields.iter_mut().filter(|field| !field.required) {
                    if let Some(type_text) = field.type_text.strip_suffix(" | null") {
                        field.type_text = type_text.to_owned();
                    }
                }
            }
            body_names = Some(fields.iter().map(|field| field.name.clone()).collect());
            input.extend(fields);
        }
        let mut names = BTreeSet::new();
        if let Some(field) = input.iter().find(|field| !names.insert(&field.name)) {
            return Err(format!("two fields have the name {}", field.name));
        }
        let (answer, output) = self.output(responses)?;
        // API-10: only an operation with the session token in its answer issues a session.
        let issues_session = selects_transport && has_session_token(responses);
        let type_name = format!("{feature_type}{member_type}");
        Ok(Some(Call {
            id: id.to_owned(),
            feature,
            member,
            constant: uncapitalized(&type_name),
            type_name,
            summary: operation["summary"]
                .as_str()
                .ok_or("no summary")?
                .to_owned(),
            method: method.to_ascii_uppercase(),
            path: path.to_owned(),
            input,
            query,
            body: body_names,
            answer,
            output,
            codes: self.codes(responses)?,
            selects_transport,
            issues_session,
            changes_session: issues_session,
        }))
    }

    /// Reads the parameters of an operation. Gives the fields of the path and of the query, and
    /// the names of the query fields.
    fn parameters(
        &self,
        path: &str,
        operation: &Value,
    ) -> Result<(Vec<Field>, Vec<String>), String> {
        let (mut in_path, mut in_query) = (Vec::new(), Vec::new());
        let parameters = match operation.get("parameters") {
            None => &Vec::new(),
            Some(parameters) => parameters.as_array().ok_or("the parameters are no list")?,
        };
        for parameter in parameters {
            let name = parameter["name"]
                .as_str()
                .ok_or("a parameter has no name")?;
            let type_text = self.type_of(&parameter["schema"], "")?;
            let required = parameter["required"] == true;
            let field = Field {
                name: name.to_owned(),
                type_text,
                required,
            };
            let is_scalar = |kind: &str| ["string", "number", "boolean", "null"].contains(&kind);
            match parameter["in"].as_str() {
                // The transport replaces only `{name}` with the letters of `\w`.
                Some("path") if !is_word(name) => {
                    return Err(format!(
                        "{name:?} is not a permitted name of a path parameter"
                    ));
                }
                Some("path") if field.type_text == "string" && required => in_path.push(field),
                Some("query") if field.type_text.split(" | ").all(is_scalar) => {
                    in_query.push(field);
                }
                _ => return Err(format!("the parameter {name} is not known")),
            }
        }
        let in_template: BTreeSet<&str> = path
            .split('/')
            .filter_map(|part| part.strip_prefix('{')?.strip_suffix('}'))
            .collect();
        if in_template != in_path.iter().map(|field| field.name.as_str()).collect() {
            return Err(format!("the parameters are not the parameters of {path}"));
        }
        let query = in_query.iter().map(|field| field.name.clone()).collect();
        in_path.extend(in_query);
        Ok((in_path, query))
    }

    /// Gives the kind and the type of the successful answer.
    fn output(&self, responses: &Map<String, Value>) -> Result<(&'static str, String), String> {
        let success: Vec<&str> = responses
            .keys()
            .map(String::as_str)
            .filter(|status| !is_error(status))
            .collect();
        let json = |status: &str| match content(&responses[status])? {
            ("application/json", schema) => self.type_of(schema, ""),
            (media_type, _) => Err(format!("the media type {media_type} is not known")),
        };
        match success[..] {
            ["2XX"] => Ok(("json", json("2XX")?)),
            ["204"] => Ok(("none", "undefined".to_owned())),
            ["200", "204"] => Ok(("json_or_none", format!("{} | undefined", json("200")?))),
            _ => Err(format!("the responses {success:?} are not known")),
        }
    }

    /// Gives the codes of the error responses (API-3).
    fn codes(&self, responses: &Map<String, Value>) -> Result<BTreeSet<String>, String> {
        let mut codes = BTreeSet::new();
        for (status, response) in responses.iter().filter(|(status, _)| is_error(status)) {
            let response = match response["$ref"].as_str() {
                None => response,
                Some(reference) => reference
                    .strip_prefix("#/components/responses/")
                    .and_then(|name| self.responses.get(name))
                    .ok_or(format!("{reference} does not exist"))?,
            };
            let (media_type, schema) = content(response)?;
            let list = schema
                .pointer("/allOf/1/properties/code/enum")
                .and_then(Value::as_array)
                .filter(|_| media_type == "application/problem+json")
                .ok_or(format!("the response {status} has no list of codes"))?;
            for code in list {
                let code = code.as_str().ok_or("a code is not a text")?;
                if CLIENT_CODES.contains(&code) {
                    return Err(format!("the client has its own code {code}"));
                }
                codes.insert(code.to_owned());
            }
        }
        Ok(codes)
    }

    /// Gives the fields of an object schema.
    fn fields(&self, schema: &'a Value) -> Result<Vec<Field>, String> {
        if schema.get("$ref").is_some() {
            return self.fields(self.resolve(schema)?);
        }
        if let Some(parts) = schema.get("allOf") {
            keys(schema, &["allOf"])?;
            let mut fields = Vec::new();
            for part in parts.as_array().ok_or("allOf is not a list")? {
                fields.extend(self.fields(part)?);
            }
            return Ok(fields);
        }
        self.own_fields(schema, "")
    }

    /// Gives the fields of a schema with the type `object`. A part of `allOf` can have no type.
    fn own_fields(&self, schema: &Value, indent: &str) -> Result<Vec<Field>, String> {
        keys(schema, &["type", "properties", "required"])?;
        if schema.get("type").is_some_and(|kind| kind != "object") {
            return Err(format!("this schema is not an object: {schema}"));
        }
        let mut required = BTreeSet::new();
        if let Some(names) = schema.get("required") {
            for name in names.as_array().ok_or("required is not a list")? {
                required.insert(name.as_str().ok_or("a name is not a text")?);
            }
        }
        let mut fields = Vec::new();
        if let Some(properties) = schema.get("properties") {
            for (name, schema) in properties.as_object().ok_or("properties is no object")? {
                fields.push(Field {
                    name: name.clone(),
                    type_text: self.type_of(schema, &format!("{indent}  "))?,
                    required: required.remove(name.as_str()),
                });
            }
        }
        if required.is_empty() {
            Ok(fields)
        } else {
            Err(format!("the object does not have the fields {required:?}"))
        }
    }

    /// Gives the component that `schema` refers to.
    fn resolve(&self, schema: &Value) -> Result<&'a Value, String> {
        self.schemas
            .get(self.reference(schema)?)
            .ok_or_else(|| format!("{schema} does not exist"))
    }

    /// Gives the name of the component that `schema` refers to.
    fn reference<'s>(&self, schema: &'s Value) -> Result<&'s str, String> {
        keys(schema, &["$ref"])?;
        schema["$ref"]
            .as_str()
            .and_then(|reference| reference.strip_prefix("#/components/schemas/"))
            .filter(|name| self.schemas.contains_key(*name))
            .ok_or_else(|| format!("{schema} does not exist"))
    }

    /// Gives the TypeScript type of `schema`. `indent` is the indentation of the current line.
    fn type_of(&self, schema: &Value, indent: &str) -> Result<String, String> {
        if schema.get("$ref").is_some() {
            return self.reference(schema).map(str::to_owned);
        }
        if schema.get("anyOf").is_some() {
            return self.combined(schema, "anyOf", " | ", indent);
        }
        if schema.get("allOf").is_some() {
            return self.combined(schema, "allOf", " & ", indent);
        }
        let kind = match schema.get("type") {
            None if schema.get("properties").is_some() => "object",
            kind => kind.and_then(Value::as_str).unwrap_or_default(),
        };
        match kind {
            "string" => match schema.get("enum") {
                None => scalar(schema, "string"),
                Some(values) => {
                    keys(schema, &["type", "enum", "default"])?;
                    let values: Option<Vec<String>> = values
                        .as_array()
                        .and_then(|values| values.iter().map(|v| v.as_str().map(quoted)).collect());
                    values
                        .filter(|values| !values.is_empty())
                        .map(|values| values.join(" | "))
                        .ok_or_else(|| format!("this enum is not known: {schema}"))
                }
            },
            "integer" => scalar(schema, "number"),
            "boolean" => scalar(schema, "boolean"),
            "null" => scalar(schema, "null"),
            "array" => {
                keys(schema, &["type", "items"])?;
                let items = schema.get("items").ok_or("an array has no items")?;
                Ok(format!("Array<{}>", self.type_of(items, indent)?))
            }
            "object" => Ok(object_type(&self.own_fields(schema, indent)?, indent)),
            _ => Err(format!("this schema is not known: {schema}")),
        }
    }

    /// Gives the types of the list `key`, with `separator` between them.
    fn combined(
        &self,
        schema: &Value,
        key: &str,
        separator: &str,
        indent: &str,
    ) -> Result<String, String> {
        keys(schema, &[key])?;
        let parts = schema[key]
            .as_array()
            .filter(|parts| !parts.is_empty())
            .ok_or_else(|| format!("this schema is not known: {schema}"))?;
        let mut types = Vec::new();
        for part in parts {
            let text = self.type_of(part, indent)?;
            let is_union = part.get("anyOf").is_some() || part.get("enum").is_some();
            types.push(if key == "allOf" && is_union {
                format!("({text})")
            } else {
                text
            });
        }
        Ok(types.join(separator))
    }
}

/// Gives `type_text` for a schema with only a type and possibly a default value.
fn scalar(schema: &Value, type_text: &str) -> Result<String, String> {
    keys(schema, &["type", "default"])?;
    Ok(type_text.to_owned())
}

/// Gives the TypeScript type of an object with `fields`.
fn object_type(fields: &[Field], indent: &str) -> String {
    if fields.is_empty() {
        return "Record<string, unknown>".to_owned();
    }
    let mut text = "{\n".to_owned();
    for field in fields {
        let is_name = !field.name.starts_with(|first: char| first.is_ascii_digit())
            && !field.name.is_empty()
            && field
                .name
                .chars()
                .all(|letter| letter.is_ascii_alphanumeric() || letter == '_');
        let name = if is_name {
            field.name.clone()
        } else {
            quoted(&field.name)
        };
        let optional = if field.required { "" } else { "?" };
        let _ = writeln!(text, "{indent}  {name}{optional}: {};", field.type_text);
    }
    text.push_str(indent);
    text.push('}');
    text
}

/// Returns an error if `schema` has a key that is not in `known`.
fn keys(schema: &Value, known: &[&str]) -> Result<(), String> {
    let object = schema
        .as_object()
        .ok_or_else(|| format!("this schema is not known: {schema}"))?;
    match object.keys().find(|key| !known.contains(&key.as_str())) {
        Some(key) => Err(format!("the key {key} is not known: {schema}")),
        None => Ok(()),
    }
}

/// Gives `true` if a successful answer of `responses` has the field `session_token` (API-4). The
/// document puts the field in the schema of the answer, or in a part of its `allOf`.
fn has_session_token(responses: &Map<String, Value>) -> bool {
    let has_field = |schema: &Value| schema["properties"].get(SESSION_TOKEN).is_some();
    responses
        .iter()
        .filter(|(status, _)| !is_error(status))
        .filter_map(|(_, response)| content(response).ok())
        .any(|(_, schema)| {
            has_field(schema)
                || schema["allOf"]
                    .as_array()
                    .is_some_and(|parts| parts.iter().any(has_field))
        })
}

/// Gives the media type and the schema of a body with exactly one media type.
fn content(body: &Value) -> Result<(&str, &Value), String> {
    body["content"]
        .as_object()
        .filter(|content| content.len() == 1)
        .and_then(|content| content.iter().next())
        .and_then(|(media_type, body)| Some((media_type.as_str(), body.get("schema")?)))
        .ok_or_else(|| format!("this content is not known: {body}"))
}

/// Gives the object at `pointer` of `document`.
fn object_at<'a>(document: &'a Value, pointer: &str) -> Result<&'a Map<String, Value>, String> {
    document
        .pointer(pointer)
        .and_then(Value::as_object)
        .ok_or(format!("the document has no object {pointer}"))
}

/// Returns `true` for the status of an error response, for example `422`.
fn is_error(status: &str) -> bool {
    status.len() == 3
        && status.starts_with(['4', '5'])
        && status.chars().all(|digit| digit.is_ascii_digit())
}

/// Changes a name with underscores to a name with capital letters: `sign_in` gives `SignIn`.
fn pascal(name: &str) -> Result<String, String> {
    let mut text = String::new();
    for part in name.split('_') {
        let is_part = part
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit());
        let first = part.chars().next().filter(|_| is_part);
        let first = first.ok_or(format!("{name} is not a permitted name"))?;
        text.push(first.to_ascii_uppercase());
        text.push_str(&part[1..]);
    }
    if text.starts_with(|first: char| first.is_ascii_digit()) {
        return Err(format!("{name} is not a permitted name"));
    }
    Ok(text)
}

/// Changes the first letter to a small letter.
fn uncapitalized(name: &str) -> String {
    let (first, rest) = name.split_at(name.len().min(1));
    first.to_ascii_lowercase() + rest
}

/// Returns `true` if `name` matches `\w+` in JavaScript.
fn is_word(name: &str) -> bool {
    let is_letter = |letter: char| letter.is_ascii_alphanumeric() || letter == '_';
    !name.is_empty() && name.chars().all(is_letter)
}

/// Gives a string literal. A JSON string is also a TypeScript string.
fn quoted(text: &str) -> String {
    Value::from(text).to_string()
}

/// Gives a list of string literals.
fn list(texts: &[String]) -> String {
    let texts: Vec<String> = texts.iter().map(|text| quoted(text)).collect();
    format!("[{}]", texts.join(", "))
}

/// Gives `text` for one line of a comment. The text cannot close the comment or start a new
/// line, and it cannot change the direction of the text in an editor.
fn comment(text: &str) -> String {
    let is_unsafe = |letter: char| {
        letter.is_control()
            || matches!(letter, '\u{200e}' | '\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
    };
    text.replace(is_unsafe, " ").replace("*/", "*\\/")
}
