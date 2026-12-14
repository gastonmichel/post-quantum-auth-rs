//! The committed `openapi.json` is the document that the route table gives (API-10, QA-6).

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
