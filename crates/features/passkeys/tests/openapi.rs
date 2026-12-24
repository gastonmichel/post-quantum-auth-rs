//! The `OpenAPI` document of a server with the passkeys (PKY-9, API-10).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod world;

use world::World;

#[test]
fn pky_9_the_openapi_document_has_the_routes_of_the_passkeys() {
    let world = World::new();
    let ada = world.client(1);
    let answer = ada.send(
        &world,
        http::Method::GET,
        "/v1/openapi.json",
        &serde_json::json!({}),
    );
    assert_eq!(answer.status, 200);
    let paths = &answer.body["paths"];
    for (path, method) in [
        ("/v1/passkeys/registration/options", "post"),
        ("/v1/passkeys/registration/verify", "post"),
        ("/v1/passkeys", "get"),
        ("/v1/passkeys/{id}", "patch"),
        ("/v1/passkeys/{id}", "delete"),
    ] {
        assert!(paths[path][method].is_object(), "{method} {path}");
    }
    let text = answer.body.to_string();
    for name in ["pubKeyCredParams", "clientDataJSON", "backup_eligible"] {
        assert!(text.contains(name), "{name}");
    }
}

#[test]
fn pky_10_oac_5_the_delete_route_documents_the_error_last_sign_in_method() {
    let world = World::new();
    let ada = world.client(1);
    let answer = ada.send(
        &world,
        http::Method::GET,
        "/v1/openapi.json",
        &serde_json::json!({}),
    );
    assert_eq!(answer.status, 200);
    let delete = &answer.body["paths"]["/v1/passkeys/{id}"]["delete"]["responses"];
    let codes = &delete["409"]["content"]["application/problem+json"]["schema"]["allOf"][1];
    let codes = &codes["properties"]["code"]["enum"];
    assert_eq!(
        codes,
        &serde_json::json!(["last_sign_in_method"]),
        "{delete}"
    );
}

#[test]
fn pky_12_api_10_the_answer_of_a_factor_and_the_passkey_sign_in_share_one_assertion() {
    let world = World::new();
    let ada = world.client(1);
    let answer = ada.send(
        &world,
        http::Method::GET,
        "/v1/openapi.json",
        &serde_json::json!({}),
    );
    assert_eq!(answer.status, 200, "{}", answer.body);
    let schemas = &answer.body["components"]["schemas"];
    let reference = "#/components/schemas/AssertionCredential";
    assert_eq!(
        schemas["PasskeySignInInput"]["properties"]["credential"]["$ref"],
        reference
    );
    for input in ["VerifyChallengeInput", "StepUpInput"] {
        let credential = &schemas[input]["properties"]["credential"];
        assert_eq!(credential["anyOf"][0]["$ref"], reference, "{input}");
    }
}
