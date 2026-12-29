//! The generated part of the TypeScript client (API-11, QA-6).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use serde_json::{Value, json};
use xtask::client::render;

/// Makes a document with the component `Item` = `schema` and no operation.
fn component(schema: &Value) -> Value {
    json!({ "paths": {}, "components": { "schemas": { "Item": schema }, "responses": {} } })
}

/// Gives the TypeScript type of `schema`.
fn type_of(schema: &Value) -> Result<String, String> {
    let text = render(&component(schema), &[])?;
    let start = text.find("export type Item = ").unwrap() + "export type Item = ".len();
    let end = text[start..].find(";\n\n").unwrap();
    Ok(text[start..start + end].to_owned())
}

#[test]
fn api_11_each_scalar_schema_gives_its_type() {
    for (schema, expected) in [
        (json!({ "type": "string" }), "string"),
        (json!({ "type": "integer" }), "number"),
        (json!({ "type": "boolean" }), "boolean"),
        (json!({ "type": "null" }), "null"),
    ] {
        assert_eq!(type_of(&schema).as_deref(), Ok(expected));
    }
}

#[test]
fn api_11_an_enum_gives_a_union_of_its_texts() {
    let schema = json!({ "type": "string", "enum": ["cookie", "a\"b"], "default": "cookie" });
    assert_eq!(type_of(&schema).as_deref(), Ok(r#""cookie" | "a\"b""#));
}

#[test]
fn api_11_an_array_gives_the_type_of_its_items() {
    let schema = json!({ "type": "array", "items": { "type": "string" } });
    assert_eq!(type_of(&schema).as_deref(), Ok("Array<string>"));
}

#[test]
fn api_11_any_of_gives_a_union() {
    let schema = json!({ "anyOf": [{ "type": "string" }, { "type": "null" }] });
    assert_eq!(type_of(&schema).as_deref(), Ok("string | null"));
}

#[test]
fn api_11_a_reference_gives_the_name_of_a_component_that_exists() {
    let item = json!({ "$ref": "#/components/schemas/Item" });
    let list = json!({ "type": "array", "items": item });
    assert_eq!(type_of(&list).as_deref(), Ok("Array<Item>"));
    for missing in ["#/components/schemas/Other", "other.json#/Item"] {
        let error = type_of(&json!({ "$ref": missing })).unwrap_err();
        assert!(error.contains(missing), "{error}");
    }
}

#[test]
fn api_11_only_a_field_that_is_not_in_the_required_list_is_optional() {
    let schema = json!({
        "type": "object",
        "properties": {
            "email": { "type": "string" },
            "name": { "anyOf": [{ "type": "string" }, { "type": "null" }] },
            "not-a-name": { "type": "boolean" },
        },
        "required": ["email"],
    });
    assert_eq!(
        type_of(&schema).as_deref(),
        Ok("{\n  email: string;\n  name?: string | null;\n  \"not-a-name\"?: boolean;\n}")
    );
}

#[test]
fn api_11_an_object_in_an_object_has_its_own_fields() {
    let inner = json!({
        "type": "object",
        "properties": { "code": { "type": "string" } },
        "required": ["code"],
    });
    let schema = json!({
        "type": "object",
        "properties": { "errors": { "type": "array", "items": inner } },
    });
    assert_eq!(
        type_of(&schema).as_deref(),
        Ok("{\n  errors?: Array<{\n    code: string;\n  }>;\n}")
    );
}

#[test]
fn api_11_an_object_with_no_fields_permits_fields_that_the_client_does_not_know() {
    for schema in [
        json!({ "type": "object" }),
        json!({ "type": "object", "properties": {} }),
    ] {
        assert_eq!(type_of(&schema).as_deref(), Ok("Record<string, unknown>"));
    }
}

#[test]
fn api_11_all_of_gives_an_intersection() {
    let schema = json!({ "allOf": [
        { "anyOf": [{ "type": "string" }, { "type": "null" }] },
        { "properties": { "session_token": { "type": "string" } } },
    ] });
    assert_eq!(
        type_of(&schema).as_deref(),
        Ok("(string | null) & {\n  session_token?: string;\n}")
    );
}

#[test]
fn api_11_a_schema_that_the_generator_does_not_know_is_an_error() {
    for schema in [
        json!({}),
        json!(true),
        json!({ "type": "number" }),
        json!({ "type": ["string", "null"] }),
        json!({ "type": "string", "format": "uuid" }),
        json!({ "type": "string", "enum": [1] }),
        json!({ "type": "string", "enum": [] }),
        json!({ "type": "integer", "minimum": 1 }),
        json!({ "type": "array" }),
        json!({ "type": "array", "items": { "type": "string" }, "minItems": 1 }),
        json!({ "type": "object", "additionalProperties": { "type": "string" } }),
        json!({ "type": "object", "properties": { "a": {} } }),
        json!({ "type": "object", "properties": {}, "required": ["a"] }),
        json!({ "oneOf": [{ "type": "string" }] }),
        json!({ "anyOf": [] }),
        json!({ "anyOf": [{ "type": "string" }], "type": "string" }),
        json!({ "allOf": [{ "type": "string" }], "discriminator": "a" }),
        json!({ "$ref": "#/components/schemas/Item", "type": "string" }),
    ] {
        let error = render(&component(&schema), &[]).expect_err(&schema.to_string());
        assert!(error.contains("Item"), "{error}");
    }
}

/// The codes of an error response, as `pqauth-http` writes them (API-3).
fn problem(codes: &Value) -> Value {
    json!({ "description": "An error.", "content": { "application/problem+json": { "schema": {
        "allOf": [
            { "$ref": "#/components/schemas/Problem" },
            { "properties": { "code": { "enum": codes } } },
        ],
    } } } })
}

/// Makes a document with the operations `operations`: path, method and operation.
fn document(operations: &[(&str, &str, Value)]) -> Value {
    let mut paths = json!({});
    for (path, method, operation) in operations {
        paths[path][method] = operation.clone();
    }
    json!({
        "paths": paths,
        "components": {
            "schemas": {
                "Problem": { "type": "object", "properties": { "code": { "type": "string" } }, "required": ["code"] },
                "SignInput": {
                    "type": "object",
                    "properties": { "email": { "type": "string" }, "remember": { "type": "boolean" } },
                    "required": ["email"],
                },
                "SignOutput": { "type": "object", "properties": { "status": { "type": "string" } }, "required": ["status"] },
            },
            "responses": { "rate_limited": problem(&json!(["rate_limited"])) },
        },
    })
}

/// An operation with no input and no output.
fn plain(id: &str) -> Value {
    json!({ "operationId": id, "summary": "Does it.", "responses": { "204": { "description": "No content." } } })
}

fn json_body(schema: &Value) -> Value {
    json!({ "required": true, "content": { "application/json": { "schema": schema } } })
}

fn json_answer(schema: &Value) -> Value {
    json!({ "description": "Success.", "content": { "application/json": { "schema": schema } } })
}

fn reference(name: &str) -> Value {
    json!({ "$ref": format!("#/components/schemas/{name}") })
}

#[track_caller]
fn assert_has(text: &str, part: &str) {
    assert!(text.contains(part), "{part}\n--- is not in ---\n{text}");
}

#[test]
fn api_11_an_operation_is_a_function_of_its_feature_with_a_camel_case_name() {
    let doc = document(&[
        ("/v1/session", "delete", plain("kernel.sign_out")),
        (
            "/v1/oauth/{id}",
            "post",
            json!({
                "operationId": "oauth_client.start_step_up",
                "summary": "Starts.",
                "parameters": [{ "name": "id", "in": "path", "required": true, "schema": { "type": "string" } }],
                "responses": { "204": { "description": "No content." } },
            }),
        ),
    ]);
    let text = render(&doc, &[]).unwrap();
    assert_has(
        &text,
        "  kernel: {\n    /**\n     * Does it.\n     *\n     * `DELETE /v1/session`\n     */\n    \
         signOut(options?: CallOptions): Promise<Result<KernelSignOutOutput, KernelSignOutCode>>;\n",
    );
    assert_has(
        &text,
        "    startStepUp(input: OauthClientStartStepUpInput, options?: CallOptions): ",
    );
    assert_has(&text, "export type KernelSignOutOutput = undefined;\n");
    assert_has(&text, "export type KernelSignOutCode = never;\n");
    assert_has(
        &text,
        "signOut: (options) => send<KernelSignOutOutput, KernelSignOutCode>(kernelSignOut, undefined, options),",
    );
    assert_has(
        &text,
        "startStepUp: (input, options) => send<OauthClientStartStepUpOutput, OauthClientStartStepUpCode>(oauthClientStartStepUp, input, options),",
    );
}

#[test]
fn api_11_one_input_has_the_fields_of_the_path_the_query_and_the_body() {
    let doc = document(&[(
        "/v1/items/{id}",
        "patch",
        json!({
            "operationId": "test.change",
            "summary": "Changes.",
            "parameters": [
                { "name": "id", "in": "path", "required": true, "schema": { "type": "string" } },
                { "name": "dry_run", "in": "query", "required": false, "schema": { "type": "boolean" } },
            ],
            "requestBody": json_body(&reference("SignInput")),
            "responses": { "2XX": json_answer(&reference("SignOutput")) },
        }),
    )]);
    let text = render(&doc, &[]).unwrap();
    assert_has(
        &text,
        "export type TestChangeInput = {\n  id: string;\n  dry_run?: boolean;\n  email: string;\n  remember?: boolean;\n};\n",
    );
    assert_has(&text, "export type TestChangeOutput = SignOutput;\n");
    assert_has(
        &text,
        "const testChange: Operation<TestChangeCode> = {\n  id: \"test.change\",\n  method: \"PATCH\",\n  \
         path: \"/v1/items/{id}\",\n  query: [\"dry_run\"],\n  body: [\"email\", \"remember\"],\n  \
         answer: \"json\",\n  codes: [],\n  selectsTransport: false,\n  issuesSession: false,\n  \
         changesSession: false,\n};\n",
    );
}

#[test]
fn api_11_an_input_with_no_mandatory_field_is_optional() {
    let doc = document(&[(
        "/v1/items",
        "get",
        json!({
            "operationId": "test.list",
            "summary": "Lists.",
            "parameters": [{ "name": "limit", "in": "query", "required": false,
                "schema": { "anyOf": [{ "type": "integer" }, { "type": "null" }] } }],
            "responses": { "2XX": json_answer(&reference("SignOutput")) },
        }),
    )]);
    let text = render(&doc, &[]).unwrap();
    assert_has(
        &text,
        "list(input?: TestListInput, options?: CallOptions): ",
    );
    assert_has(&text, "  limit?: number | null;\n");
    assert_has(&text, "  body: null,\n");
}

#[test]
fn api_11_a_post_with_no_input_sends_an_empty_object() {
    let mut post = plain("test.send");
    post["requestBody"] = json_body(&json!({ "type": "object" }));
    let text = render(&document(&[("/v1/send", "post", post)]), &[]).unwrap();
    assert_has(&text, "  body: [],\n");
    assert_has(&text, "send(options?: CallOptions): ");
}

#[test]
fn api_2_only_the_body_of_a_patch_permits_null_for_an_optional_field() {
    let or_null = json!({ "anyOf": [{ "type": "string" }, { "type": "null" }] });
    let mut operation = plain("test.send");
    operation["requestBody"] = json_body(&json!({
        "type": "object",
        "properties": { "name": or_null },
    }));
    for (method, expected) in [
        ("post", "{\n  name?: string;\n}"),
        ("put", "{\n  name?: string;\n}"),
        ("patch", "{\n  name?: string | null;\n}"),
    ] {
        let doc = document(&[("/v1/send", method, operation.clone())]);
        let text = render(&doc, &[]).unwrap();
        assert_has(&text, &format!("export type TestSendInput = {expected};\n"));
    }
}

/// Finds the fields of `schema` that permit null, also in nested objects and lists. A field in
/// the result has its path and tells if it is mandatory.
fn null_fields(document: &Value, schema: &Value, path: &str, found: &mut Vec<(String, bool)>) {
    if let Some(reference) = schema["$ref"].as_str() {
        let pointer = reference.trim_start_matches('#');
        return null_fields(document, document.pointer(pointer).unwrap(), path, found);
    }
    for key in ["allOf", "anyOf"] {
        for part in schema[key].as_array().into_iter().flatten() {
            null_fields(document, part, path, found);
        }
    }
    if let Some(items) = schema.get("items") {
        null_fields(document, items, &format!("{path}[]"), found);
    }
    for (name, field) in schema["properties"].as_object().into_iter().flatten() {
        let path = format!("{path}.{name}");
        let parts = field["anyOf"].as_array().into_iter().flatten();
        if parts.into_iter().any(|part| part["type"] == "null") {
            let required = schema["required"].as_array().into_iter().flatten();
            found.push((
                path.clone(),
                required.into_iter().any(|r| r == name.as_str()),
            ));
        }
        null_fields(document, field, &path, found);
    }
}

/// The transport omits each null at the top of a body that is not the body of a PATCH (API-2).
/// This is correct only while no mandatory field and no nested field permits null.
#[test]
fn api_2_no_mandatory_or_nested_field_permits_null_if_the_method_is_not_patch() {
    let document: Value = serde_json::from_str(&xtask::openapi::generate().unwrap()).unwrap();
    let mut count = 0;
    for item in document["paths"].as_object().unwrap().values() {
        for (method, operation) in item.as_object().unwrap() {
            let schema = &operation["requestBody"]["content"]["application/json"]["schema"];
            if method == "patch" || schema.is_null() {
                continue;
            }
            let mut found = Vec::new();
            null_fields(&document, schema, "", &mut found);
            for (path, required) in found {
                let is_nested = path.matches(['.', '[']).count() > 1;
                assert!(
                    !required && !is_nested,
                    "{}: {path}",
                    operation["operationId"]
                );
                count += 1;
            }
        }
    }
    // The search finds the optional fields at the top. Thus the search operates.
    assert!(count > 0);
}

#[test]
fn api_11_the_codes_of_an_operation_are_the_codes_of_its_responses() {
    let mut operation = plain("test.sign");
    operation["responses"]["422"] = problem(&json!(["validation_failed"]));
    operation["responses"]["400"] = problem(&json!(["validation_failed", "malformed_request"]));
    operation["responses"]["429"] = json!({ "$ref": "#/components/responses/rate_limited" });
    let text = render(&document(&[("/v1/sign", "delete", operation)]), &[]).unwrap();
    assert_has(
        &text,
        "export type TestSignCode = \"malformed_request\" | \"rate_limited\" | \"validation_failed\";\n",
    );
    assert_has(
        &text,
        "  codes: [\"malformed_request\", \"rate_limited\", \"validation_failed\"],\n",
    );
}

/// An operation that can create a session, as `pqauth-http` writes it (API-4).
fn issuing(id: &str) -> Value {
    json!({
        "operationId": id,
        "summary": "Signs in.",
        "requestBody": json_body(&json!({ "allOf": [
            reference("SignInput"),
            { "properties": { "token_transport": { "type": "string", "enum": ["cookie", "body"], "default": "cookie" } } },
        ] })),
        "responses": { "2XX": json_answer(&json!({ "allOf": [
            reference("SignOutput"),
            { "properties": { "session_token": { "type": "string" } } },
        ] })) },
    })
}

#[test]
fn api_11_api_4_the_transport_selects_the_token_transport_and_not_the_input() {
    let doc = document(&[("/v1/sign-in", "post", issuing("test.sign_in"))]);
    let text = render(&doc, &[]).unwrap();
    assert!(!text.contains("token_transport"), "{text}");
    assert_has(&text, "  body: [\"email\", \"remember\"],\n");
    assert_has(&text, "  issuesSession: true,\n  changesSession: true,\n");
    assert_has(
        &text,
        "export type TestSignInOutput = SignOutput & {\n  session_token?: string;\n};\n",
    );
}

#[test]
fn api_11_api_10_an_operation_with_only_the_token_transport_issues_no_session() {
    let mut operation = issuing("test.options");
    operation["responses"] = json!({ "2XX": json_answer(&reference("SignOutput")) });
    let doc = document(&[("/v1/options", "post", operation)]);
    let text = render(&doc, &[]).unwrap();
    assert!(!text.contains("token_transport"), "{text}");
    assert_has(
        &text,
        "  selectsTransport: true,\n  issuesSession: false,\n  changesSession: false,\n",
    );
    assert_has(&text, "export type TestOptionsOutput = SignOutput;\n");
}

#[test]
fn api_11_an_operation_with_200_and_204_gives_data_or_no_data() {
    let mut operation = issuing("test.rotate");
    operation["responses"] = json!({
        "200": json_answer(&json!({
            "type": "object",
            "properties": { "session_token": { "type": "string" } },
            "required": ["session_token"],
        })),
        "204": { "description": "No content." },
    });
    let text = render(&document(&[("/v1/rotate", "post", operation)]), &[]).unwrap();
    assert_has(&text, "  answer: \"json_or_none\",\n");
    assert_has(
        &text,
        "export type TestRotateOutput = {\n  session_token: string;\n} | undefined;\n",
    );
}

#[test]
fn api_11_a_listed_operation_changes_the_session_and_each_listed_operation_exists() {
    let doc = document(&[
        ("/v1/session", "delete", plain("kernel.sign_out")),
        ("/v1/item", "delete", plain("test.delete")),
    ]);
    let text = render(&doc, &["kernel.sign_out"]).unwrap();
    assert_eq!(text.matches("changesSession: true").count(), 1, "{text}");
    let error = render(&doc, &["kernel.sign_off"]).unwrap_err();
    assert!(error.contains("kernel.sign_off"), "{error}");
}

#[test]
fn api_11_the_client_has_no_operation_that_redirects_or_takes_a_form() {
    let mut redirect = plain("test.go");
    redirect["responses"] = json!({ "303": { "description": "A redirect." } });
    let mut form = plain("test.form");
    form["requestBody"] = json!({ "required": true, "content": {
        "application/x-www-form-urlencoded": { "schema": reference("SignInput") } } });
    let doc = document(&[
        ("/v1/go", "get", redirect),
        ("/v1/form", "post", form),
        ("/v1/item", "delete", plain("test.delete")),
    ]);
    let text = render(&doc, &[]).unwrap();
    assert_has(&text, "test.delete");
    assert!(!text.contains("test.go"), "{text}");
    assert!(!text.contains("test.form"), "{text}");
}

#[test]
fn api_11_the_client_has_no_operation_that_takes_the_oauth_access_token() {
    let mut only = plain("test.claims");
    only["security"] = json!([{ "oauth_access_token": [] }]);
    let mut optional = plain("test.optional");
    optional["security"] = json!([{}, { "oauth_access_token": [] }]);
    let mut session = plain("test.session");
    session["security"] = json!([{ "session_cookie": [] }, { "bearer": [] }]);
    let doc = document(&[
        ("/oauth2/claims", "get", only),
        ("/oauth2/optional", "get", optional),
        ("/v1/session", "get", session),
    ]);
    let text = render(&doc, &[]).unwrap();
    assert_has(&text, "test.session");
    assert!(!text.contains("test.claims"), "{text}");
    assert!(!text.contains("test.optional"), "{text}");
}

#[test]
fn api_11_the_client_has_no_operation_below_the_well_known_path() {
    let doc = document(&[
        ("/.well-known/keys.json", "get", plain("test.discovery")),
        ("/v1/keys", "get", plain("test.keys")),
        ("/v1/.well-known/item", "get", plain("test.item")),
    ]);
    let text = render(&doc, &[]).unwrap();
    assert_has(&text, "test.keys");
    assert_has(&text, "test.item");
    assert!(!text.contains("test.discovery"), "{text}");
}

#[test]
fn api_11_an_operation_that_the_generator_does_not_know_is_an_error() {
    let header =
        json!([{ "name": "h", "in": "header", "required": true, "schema": { "type": "string" } }]);
    let list = json!([{ "name": "l", "in": "query", "required": true,
        "schema": { "type": "array", "items": { "type": "string" } } }]);
    let other_path = json!([{ "name": "other", "in": "path", "required": true, "schema": { "type": "string" } }]);
    let text_body = json!({ "required": true, "content": { "text/plain": { "schema": { "type": "string" } } } });
    let cases = [
        ("parameters", header),
        ("parameters", list),
        ("parameters", other_path),
        ("requestBody", text_body),
        ("requestBody", json_body(&json!({ "type": "string" }))),
        ("responses", json!({})),
        (
            "responses",
            json!({ "206": json_answer(&reference("SignOutput")) }),
        ),
        (
            "responses",
            json!({ "204": {}, "default": problem(&json!(["internal"])) }),
        ),
        (
            "responses",
            json!({ "204": {}, "400": { "description": "No codes." } }),
        ),
        (
            "responses",
            json!({ "204": {}, "400": { "$ref": "#/components/responses/missing" } }),
        ),
        (
            "responses",
            json!({ "2XX": { "description": "No schema." } }),
        ),
        ("summary", Value::Null),
    ];
    for (key, value) in cases {
        let mut operation = plain("test.item");
        operation[key] = value.clone();
        let error = render(&document(&[("/v1/item", "post", operation)]), &[])
            .expect_err(&format!("{key}: {value}"));
        assert!(error.contains("test.item"), "{error}");
    }
    // The path has a parameter that the operation does not declare.
    let doc = document(&[("/v1/item/{id}", "delete", plain("test.item"))]);
    assert!(render(&doc, &[]).is_err());
    let doc = document(&[("/v1/item", "trace", plain("test.item"))]);
    assert!(render(&doc, &[]).is_err());
}

#[test]
fn api_11_a_path_parameter_that_the_transport_cannot_replace_is_an_error() {
    for (name, is_permitted) in [
        ("user_id2", true),
        ("user-id", false),
        ("user.id", false),
        ("\u{e9}", false),
        ("", false),
    ] {
        let mut operation = plain("test.item");
        operation["parameters"] = json!([{ "name": name, "in": "path", "required": true,
            "schema": { "type": "string" } }]);
        let path = format!("/v1/item/{{{name}}}");
        let result = render(&document(&[(&path, "delete", operation)]), &[]);
        assert_eq!(result.is_ok(), is_permitted, "{name}");
        if let Err(error) = result {
            assert!(error.contains("test.item"), "{error}");
            assert!(error.contains(&format!("\"{name}\"")), "{error}");
        }
    }
}

#[test]
fn api_11_a_code_of_the_client_cannot_be_a_code_of_the_server() {
    for code in [
        "ok",
        "unknown_error",
        "network_error",
        "invalid_response",
        "aborted",
        "request_not_sent",
    ] {
        let mut operation = plain("test.item");
        operation["responses"]["400"] = problem(&json!([code]));
        let error = render(&document(&[("/v1/item", "get", operation)]), &[]).expect_err(code);
        assert!(error.contains(code), "{error}");
    }
}

#[test]
fn api_11_text_of_the_document_cannot_close_a_comment_or_a_string() {
    let mut operation = plain("test.item");
    operation["summary"] = "a */ evil(); /* b\n */ c\r\u{2028}d\u{202e}e *\0/ f".into();
    operation["responses"]["400"] = problem(&json!(["x\"; evil(); \"\\\n"]));
    let text = render(&document(&[("/v1/*/\"item", "get", operation)]), &[]).unwrap();
    assert_has(&text, "     * a *\\/ evil(); /* b  *\\/ c  d e * / f\n");
    assert_has(&text, "     * `GET /v1/*\\/\"item`\n");
    assert_has(&text, "  path: \"/v1/*/\\\"item\",\n");
    assert_has(&text, "  codes: [\"x\\\"; evil(); \\\"\\\\\\n\"],\n");
}

#[test]
fn api_11_a_reserved_word_is_a_permitted_name_of_an_operation() {
    let doc = document(&[
        ("/v1/a", "delete", plain("test.delete")),
        ("/v1/b", "get", plain("new.default")),
    ]);
    let text = render(&doc, &[]).unwrap();
    assert_has(&text, "    delete(options?: CallOptions): ");
    assert_has(&text, "const testDelete: Operation<");
    assert_has(&text, "const newDefault: Operation<");
}

#[test]
fn api_11_a_name_that_is_not_safe_is_an_error() {
    for id in [
        "kernel",
        "a.b.c",
        "Test.item",
        "test.sign-in",
        "test.",
        "test._x",
        "test.__proto__",
        "test.x; evil()",
        // `await` calls a function with this name.
        "then.item",
        "test.then",
        // The client has its own member with this name.
        "on_result.item",
    ] {
        let error = render(&document(&[("/v1/item", "get", plain(id))]), &[]).expect_err(id);
        assert!(error.contains(id), "{error}");
    }
    for name in [
        "item",
        "delete",
        "Array",
        "Promise",
        "Result",
        "Operations",
        "Client",
        "A-B",
        "A = 1; type B",
    ] {
        let mut doc = document(&[]);
        doc["components"]["schemas"][name] = json!({ "type": "string" });
        let error = render(&doc, &[]).expect_err(name);
        assert!(error.contains(name), "{error}");
    }
}

#[test]
fn api_11_two_things_with_one_name_are_an_error() {
    // Two operations have the same name in camel case.
    let doc = document(&[
        ("/v1/a", "get", plain("test.step_2")),
        ("/v1/b", "get", plain("test.step2")),
    ]);
    assert!(render(&doc, &[]).unwrap_err().contains("TestStep2"));
    // A component has the name of the output of an operation.
    let mut doc = document(&[("/v1/a", "get", plain("test.item"))]);
    doc["components"]["schemas"]["TestItemOutput"] = json!({ "type": "string" });
    assert!(render(&doc, &[]).unwrap_err().contains("TestItemOutput"));
    // A field is in the path and in the body.
    let mut operation = plain("test.item");
    operation["parameters"] = json!([{ "name": "email", "in": "path", "required": true, "schema": { "type": "string" } }]);
    operation["requestBody"] = json_body(&reference("SignInput"));
    let doc = document(&[("/v1/{email}", "post", operation)]);
    assert!(render(&doc, &[]).unwrap_err().contains("email"));
}

#[test]
fn api_11_the_same_operations_give_the_same_bytes_in_a_sorted_sequence() {
    let a = || ("/v1/z", "get", plain("a.one"));
    let b = || ("/v1/a", "get", plain("b.two"));
    let first = render(&document(&[a(), b()]), &[]).unwrap();
    assert_eq!(first, render(&document(&[b(), a()]), &[]).unwrap());
    assert!(first.find("\"a.one\"").unwrap() < first.find("\"b.two\"").unwrap());
    assert!(first.ends_with("}\n"), "{first}");
}

#[test]
fn api_11_the_committed_client_is_the_generated_client() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../..")
        .join(xtask::client::FILE);
    let committed = std::fs::read_to_string(&path).unwrap_or_default();
    let generated = xtask::client::generate();
    assert!(
        generated.as_deref() == Ok(committed.as_str()),
        "{} is not the generated text. Run `cargo xtask client` to write it again. {:?}",
        xtask::client::FILE,
        generated.err()
    );
}

#[test]
fn api_11_the_committed_client_has_each_operation_but_not_the_redirects_and_the_forms() {
    let document: Value = serde_json::from_str(&xtask::openapi::generate().unwrap()).unwrap();
    let text = xtask::client::generate().unwrap();
    let mut absent = Vec::new();
    for item in document["paths"].as_object().unwrap().values() {
        for operation in item.as_object().unwrap().values() {
            let id = operation["operationId"].as_str().unwrap();
            if !text.contains(&format!("  id: \"{id}\",\n")) {
                absent.push(id.to_owned());
            }
        }
    }
    absent.sort();
    assert_eq!(
        absent,
        [
            "oauth_client.callback",
            "oauth_client.form_callback",
            "oauth_provider.authorize",
            "oauth_provider.authorize_form",
            "oauth_provider.end_session",
            "oauth_provider.end_session_form",
            "oauth_provider.introspect",
            "oauth_provider.openid_configuration",
            "oauth_provider.path_resource_metadata",
            "oauth_provider.resource_metadata",
            "oauth_provider.revoke",
            "oauth_provider.root_server_metadata",
            "oauth_provider.server_metadata",
            "oauth_provider.token",
            "oauth_provider.userinfo",
            "oauth_provider.userinfo_form",
            "tokens.well_known_jwks",
        ]
    );
}

#[test]
fn api_11_an_operation_that_can_end_or_change_the_session_tells_the_session_store() {
    let text = xtask::client::generate().unwrap();
    let changes = |id: &str| {
        let start = text.find(&format!("  id: \"{id}\",\n")).expect(id);
        let end = text[start..].find("};").unwrap();
        text[start..start + end].contains("changesSession: true")
    };
    for id in [
        // The document shows that the operation can create or replace a session.
        "credentials.sign_in",
        "credentials.change_password",
        "kernel.verify_challenge",
        "kernel.reauthenticate",
        "passwordless.exchange_handoff",
        "passkeys.sign_in_verify",
        // The list of the generator.
        "kernel.sign_out",
        "kernel.revoke_sessions",
        "credentials.reset_password",
        "credentials.verify_email",
        "oauth_provider.confirm_logout_request",
        "organizations.prefer",
    ] {
        assert!(changes(id), "{id}");
    }
    for id in [
        "kernel.get_session",
        "kernel.list_sessions",
        "api_keys.create",
    ] {
        assert!(!changes(id), "{id}");
    }
}

/// The operations of the client that do not change the answer of `GET /v1/session` for the caller.
///
/// Before you add an operation here, examine the code of the server. The operation must not end
/// the session of the caller. It must not change the user, the session or the preferred
/// organization in that answer. If it can do this, add it to `xtask::client::CHANGES_SESSION`.
const KEEPS_SESSION: [&str; 107] = [
    "admin.ban_user",
    "admin.count_users",
    "admin.create_user",
    "admin.delete_user",
    "admin.get_user",
    "admin.list_user_sessions",
    "admin.list_users",
    "admin.plan_organization_purge",
    "admin.plan_user_purge",
    "admin.purge_organization",
    "admin.purge_user",
    "admin.reset_factors",
    "admin.reset_password",
    "admin.restore_user",
    "admin.set_global_roles",
    "admin.unban_user",
    "api_keys.change",
    "api_keys.change_for_principal",
    "api_keys.create",
    "api_keys.create_for_principal",
    "api_keys.get",
    "api_keys.get_for_principal",
    "api_keys.identity",
    "api_keys.list",
    "api_keys.list_for_principal",
    "api_keys.revoke",
    "api_keys.revoke_for_principal",
    "credentials.cancel_email_change",
    "credentials.check_reset",
    "credentials.request_email_change",
    "credentials.request_reset",
    "credentials.request_verification",
    "credentials.set_password",
    "credentials.sign_up",
    "kernel.get_capabilities",
    "kernel.get_health",
    "kernel.get_openapi",
    "kernel.get_session",
    "kernel.get_sign_in_methods",
    "kernel.get_user",
    "kernel.list_devices",
    "kernel.list_sessions",
    "kernel.revoke_device",
    "oauth_client.id_token_options",
    "oauth_client.link_identity",
    "oauth_client.list_identities",
    "oauth_client.start_sign_in",
    "oauth_client.start_step_up",
    "oauth_client.unlink_identity",
    "oauth_provider.change_client",
    "oauth_provider.change_resource",
    "oauth_provider.continue_request",
    "oauth_provider.create_client",
    "oauth_provider.create_resource",
    "oauth_provider.decide_request",
    "oauth_provider.delete_client",
    "oauth_provider.delete_consent",
    "oauth_provider.delete_resource",
    "oauth_provider.get_client",
    "oauth_provider.get_logout_request",
    "oauth_provider.get_request",
    "oauth_provider.get_resource",
    "oauth_provider.list_clients",
    "oauth_provider.list_consents",
    "oauth_provider.list_resources",
    "oauth_provider.rotate_client_secret",
    "organizations.cancel_invitation",
    "organizations.change",
    "organizations.change_member",
    "organizations.check_permissions",
    "organizations.check_slug",
    "organizations.count_members",
    "organizations.create",
    "organizations.create_invitation",
    "organizations.get",
    "organizations.get_invitation",
    "organizations.get_member",
    "organizations.list",
    "organizations.list_invitations",
    "organizations.list_members",
    "organizations.list_received_invitations",
    "organizations.reject_invitation",
    "passkeys.delete",
    "passkeys.factor_options",
    "passkeys.list",
    "passkeys.registration_options",
    "passkeys.registration_verify",
    "passkeys.rename",
    "passkeys.sign_in_options",
    "passkeys.step_up_options",
    "passkeys.sign_up_options",
    "passwordless.request_email_sign_in",
    "passwordless.request_email_step_up",
    "passwordless.request_sign_in_code",
    "passwordless.request_step_up_code",
    "passwordless.start_handoff",
    "tokens.create",
    "tokens.jwks",
    "two_factor.clear_trusted_device",
    "two_factor.confirm_totp",
    "two_factor.delete_totp",
    "two_factor.disable_passkey",
    "two_factor.enable_passkey",
    "two_factor.enroll_totp",
    "two_factor.replace_recovery_codes",
    "two_factor.start_enrollment",
    "two_factor.status",
];

#[test]
fn api_11_each_operation_is_in_the_list_that_changes_the_session_or_in_the_list_that_does_not() {
    let text = xtask::client::generate().unwrap();
    let mut keeps = Vec::new();
    for part in text.split("\n  id: \"").skip(1) {
        let id = part.split('"').next().unwrap();
        let end = part.find("\n};").unwrap();
        if part[..end].contains("changesSession: false") {
            keeps.push(id);
        }
    }
    let new = keeps.iter().filter(|id| !KEEPS_SESSION.contains(id));
    let new: Vec<_> = new.collect();
    assert!(new.is_empty(), "these operations are in no list: {new:?}");
    let old = KEEPS_SESSION.iter().filter(|id| !keeps.contains(id));
    let old: Vec<_> = old.collect();
    assert!(old.is_empty(), "KEEPS_SESSION is not correct for {old:?}");
}

#[test]
fn pky_6_the_code_of_a_browser_error_cannot_be_a_code_of_the_server() {
    let mut operation = plain("test.item");
    operation["responses"]["400"] = problem(&json!(["browser_error"]));
    let error = render(&document(&[("/v1/item", "get", operation)]), &[]).unwrap_err();
    assert!(error.contains("browser_error"), "{error}");
}

#[test]
fn pky_6_a_schema_cannot_have_the_name_of_a_type_of_the_passkey_helpers() {
    for name in [
        "BrowserFailure",
        "PasskeyBrowser",
        "PasskeyCallOptions",
        "PasskeyResult",
    ] {
        let mut doc = document(&[]);
        doc["components"]["schemas"][name] = json!({ "type": "string" });
        let error = render(&doc, &[]).expect_err(name);
        assert!(error.contains(name), "{error}");
    }
}

/// The anonymous operations with a JSON input that read the transport of the client (API-10).
/// Their documents show `token_transport`. Thus a client with the bearer transport sends
/// `"token_transport": "body"`, also when it has no token.
///
/// A client with a token sends `Authorization`, and then the server always uses the body
/// transport. Thus only an anonymous operation is in a list.
const SELECTS_TRANSPORT: [&str; 15] = [
    "credentials.reset_password",
    "credentials.sign_in",
    "credentials.sign_up",
    "credentials.verify_email",
    "kernel.verify_challenge",
    "oauth_client.id_token_options",
    "oauth_client.id_token_sign_in",
    "oauth_client.start_sign_in",
    "passkeys.sign_in_options",
    "passkeys.sign_in_verify",
    "passkeys.sign_up_verify",
    "passwordless.complete_email_sign_in",
    "passwordless.exchange_handoff",
    "passwordless.request_email_sign_in",
    "two_factor.confirm_enrollment",
];

/// The anonymous operations with a JSON input that do not read the transport of the client.
///
/// Before you add an operation here, examine the code of the server. The operation must not
/// read `caller().transport`, also through a function of the kernel. If it reads it, declare
/// `selects_transport` or `issues_session`, and add the operation to `SELECTS_TRANSPORT`.
const IGNORES_TRANSPORT: [&str; 12] = [
    "credentials.check_reset",
    "credentials.confirm_email_change",
    "credentials.request_reset",
    "credentials.request_verification",
    "kernel.deny_sign_in",
    "oauth_provider.confirm_logout_request",
    "oauth_provider.continue_request",
    "oauth_provider.decide_request",
    "passkeys.factor_options",
    "passkeys.sign_up_options",
    "passwordless.request_sign_in_code",
    "two_factor.start_enrollment",
];

#[test]
fn api_10_each_anonymous_json_operation_is_in_the_list_that_selects_the_transport_or_in_the_list_that_does_not()
 {
    let document: Value = serde_json::from_str(&xtask::openapi::generate().unwrap()).unwrap();
    let (mut selects, mut ignores) = (Vec::new(), Vec::new());
    for item in document["paths"].as_object().unwrap().values() {
        for operation in item.as_object().unwrap().values() {
            let input = &operation["requestBody"]["content"]["application/json"];
            if input.is_null() || operation["security"] != json!([]) {
                continue;
            }
            let id = operation["operationId"].as_str().unwrap();
            if input.to_string().contains("\"token_transport\"") {
                selects.push(id);
            } else {
                ignores.push(id);
            }
        }
    }
    selects.sort_unstable();
    ignores.sort_unstable();
    assert_eq!(selects, SELECTS_TRANSPORT);
    assert_eq!(ignores, IGNORES_TRANSPORT);
}
