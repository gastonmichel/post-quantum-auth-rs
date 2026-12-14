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
