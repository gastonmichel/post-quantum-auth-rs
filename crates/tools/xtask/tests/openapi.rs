//! The committed `openapi.json` is the document that the route table gives (API-10, QA-6).
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

#[test]
fn api_10_the_committed_openapi_json_is_the_generated_document() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../..")
        .join(xtask::openapi::FILE);
    let committed = std::fs::read_to_string(&path).unwrap_or_default();
    let generated = xtask::openapi::generate();
    assert!(
        generated.as_deref() == Ok(committed.as_str()),
        "{} is not the generated document. Run `cargo xtask openapi` to write it again.",
        xtask::openapi::FILE
    );
}

#[test]
fn api_10_the_openapi_document_has_the_routes_of_the_passwordless_feature() {
    let generated = xtask::openapi::generate().unwrap();
    let document: serde_json::Value = serde_json::from_str(&generated).unwrap();
    for path in [
        "/v1/sign-in/email",
        "/v1/sign-in/email/complete",
        "/v1/handoff",
        "/v1/handoff/exchange",
        "/v1/reauthenticate/email",
        "/v1/reauthenticate/email/complete",
    ] {
        assert!(document["paths"][path].is_object(), "{path}");
    }
}

/// The kernel gives the complete body to the verifier of the factor (ARC-5). Thus the types of the
/// kernel do not have the field `code`, but a client must send it.
#[test]
fn api_10_api_7_the_document_shows_the_code_of_a_factor_in_the_two_routes_that_take_it() {
    let generated = xtask::openapi::generate().unwrap();
    let document: serde_json::Value = serde_json::from_str(&generated).unwrap();
    for name in ["VerifyChallengeInput", "StepUpInput"] {
        let schema = &document["components"]["schemas"][name];
        assert_eq!(
            schema["properties"]["code"],
            serde_json::json!({ "anyOf": [{ "type": "string" }, { "type": "null" }] }),
            "{name}"
        );
        assert_eq!(schema["required"], serde_json::json!(["method"]), "{name}");
    }
}
