//! The `OpenAPI` document of an `Auth` value (API-10).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod world;

use world::World;

#[test]
fn api_10_the_document_of_an_auth_value_has_the_kernel_routes_and_the_routes_of_its_features() {
    let world = World::new();
    let text = pqauth_http::openapi::for_auth(&world.auth).unwrap();
    let doc: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert_eq!(
        doc["paths"]["/v1/session"]["get"]["operationId"],
        "kernel.get_session"
    );
    assert_eq!(
        doc["paths"]["/v1/challenges/{id}/verify"]["post"]["operationId"],
        "kernel.verify_challenge"
    );
    assert_eq!(
        doc["paths"]["/v1/sign-in/test"]["post"]["operationId"],
        "test.sign_in"
    );
}

#[test]
fn pky_12_api_10_the_answer_of_a_factor_documents_the_member_credential() {
    let world = World::new();
    let text = pqauth_http::openapi::for_auth(&world.auth).unwrap();
    let doc: serde_json::Value = serde_json::from_str(&text).unwrap();
    let schemas = &doc["components"]["schemas"];
    for input in ["VerifyChallengeInput", "StepUpInput"] {
        let credential = &schemas[input]["properties"]["credential"];
        assert_eq!(
            credential["anyOf"][0]["$ref"], "#/components/schemas/AssertionCredential",
            "{input}: {credential}"
        );
        let required = schemas[input]["required"].as_array().unwrap();
        assert!(!required.contains(&"credential".into()), "{input}");
    }
    let assertion = &schemas["AssertionCredential"];
    assert_eq!(
        assertion["required"],
        serde_json::json!(["id", "rawId", "type", "response"])
    );
    assert_eq!(
        assertion["properties"]["response"]["$ref"],
        "#/components/schemas/AssertionResponse"
    );
    let response = &schemas["AssertionResponse"];
    assert_eq!(
        response["required"],
        serde_json::json!(["clientDataJSON", "authenticatorData", "signature"])
    );
    assert_eq!(response["properties"]["userHandle"]["type"], "string");
}
