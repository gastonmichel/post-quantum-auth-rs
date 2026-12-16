//! The full flow with a local ML-DSA key behind a fake Google Cloud KMS (CRY-13): the registration of
//! the key, a token, and the verification of the token with the public key set.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod support;

use std::sync::Arc;

use http::Request;
use pqauth_core::ports::Duration;
use pqauth_http::{AuthService, Buffered, ClientAddressSource, PeerAddress};
use pqauth_jose::{Claims, KeySet, Verifier};
use pqauth_testkit::{TestPorts, builder, now_or_never};
use pqauth_tokens::{Audience, AuthTokens as _, TokensConfig, TokensFeature};
use serde_json::{Map, Value, json};

use support::{FakeKms, NAME, signer_with};

const API: &str = "https://api.example.com";

#[test]
fn cry_13_a_token_that_google_cloud_kms_signed_passes_the_verification_with_the_public_key_set() {
    let kms = FakeKms::default();
    let signer = signer_with(kms.clone(), &["token-1", "token-2", "token-3"]);
    let ports = TestPorts::new();
    let mut config = TokensConfig::new([Audience::new(API)]);
    config.signer = Some(Arc::new(signer));
    let auth = builder(&ports)
        .unwrap()
        .feature(TokensFeature::new(config, ports.store.clone()))
        .build()
        .unwrap();
    let kid = now_or_never(auth.tokens().register_key(NAME))
        .unwrap()
        .unwrap();

    let service = AuthService::builder(auth.clone())
        .client_address(ClientAddressSource::Socket)
        .build()
        .unwrap();
    let mut request = Request::builder()
        .uri("/v1/jwks")
        .body(Buffered::empty())
        .unwrap();
    request
        .extensions_mut()
        .insert(PeerAddress("192.0.2.10".parse().unwrap()));
    let response = now_or_never(service.handle(request)).unwrap();
    assert_eq!(response.status(), 200);
    let keys = core::str::from_utf8(response.body().bytes()).unwrap();
    let keys = KeySet::from_json(keys).unwrap();
    assert_eq!(keys.keys().len(), 1);
    assert_eq!(keys.keys()[0].kid(), kid);
    let verifier = Verifier::builder()
        .issuer("https://app.example")
        .audience(API)
        .token_type("at+jwt")
        .keys(keys)
        .clock(Arc::new(ports.clock.clone()))
        .build()
        .unwrap();

    for length in [10, 5_000] {
        let data = "x".repeat(length);
        let claims: Map<String, Value> = json!({ "data": data }).as_object().unwrap().clone();
        let token =
            now_or_never(
                auth.tokens()
                    .mint("service", API, claims, Duration::from_mins(1)),
            )
            .unwrap()
            .unwrap();
        let claims: Claims<Map<String, Value>> = verifier.verify(token.expose_secret()).unwrap();
        assert_eq!(claims.custom["data"], data);
        assert!(*kms.signed.lock().unwrap().last().unwrap() > length);
    }
}
