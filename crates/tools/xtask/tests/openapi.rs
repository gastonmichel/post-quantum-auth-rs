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
