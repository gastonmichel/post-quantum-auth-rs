//! The API keys together with the credentials feature: a password reset keeps the keys
//! (AKY-1, CRD-5).
#![cfg(all(feature = "credentials", feature = "api-keys"))]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::sync::Arc;

use http::header::{AUTHORIZATION, CONTENT_TYPE, ORIGIN};
use http::{Method, Request};
use pqauth::api_keys::store::{ApiKeyStore as _, StoredApiKey};
use pqauth::api_keys::{ApiKeysConfig, PermissionSet};
use pqauth::credentials::store::{CredentialStore as _, StoredPassword};
use pqauth::mail::OutboundEmail;
use pqauth::ports::Clock as _;
use pqauth::prelude::*;
use pqauth::user::User;
use pqauth_crypto::password::{self, Argon2Params};
use pqauth_crypto::token::{self, TokenKind};
use pqauth_http::{AuthService, Buffered, ClientAddressSource, PeerAddress};
use pqauth_testkit::{MemoryKeyValue, TestPorts, fixtures, now_or_never};
use pqauth_types::{ApiKeyId, Email, Secret, Timestamp};

/// Sends a JSON request from a browser of the application, or with the key `key`.
fn send(
    service: &AuthService,
    method: Method,
    path: &str,
    body: &str,
    key: Option<&str>,
) -> (u16, serde_json::Value) {
    let request = Request::builder().method(method).uri(path);
    let request = request
        .header(CONTENT_TYPE, "application/json")
        .extension(PeerAddress("192.0.2.10".parse().unwrap()));
    let request = match key {
        Some(key) => request.header(AUTHORIZATION, format!("Bearer {key}")),
        None => request
            .header(ORIGIN, fixtures::BASE_URL)
            .header("sec-fetch-site", "same-origin"),
    };
    let body = Buffered::from(body.as_bytes().to_vec());
    let response = now_or_never(service.handle(request.body(body).unwrap())).unwrap();
    let json = serde_json::from_slice(response.body().bytes()).unwrap_or_default();
    (response.status().as_u16(), json)
}

#[test]
fn aky_1_a_password_reset_keeps_the_key_and_the_message_has_the_count() {
    let ports = TestPorts::new();
    let permissions: PermissionSet = ["project:read".parse().unwrap()].into_iter().collect();
    let cost = Argon2Params {
        memory_kib: 8,
        iterations: 1,
        lanes: 1,
    };
    let mut config = pqauth::credentials::CredentialsConfig::default();
    config.argon2 = cost;
    let auth = pqauth::Auth::builder()
        .base_url(fixtures::BASE_URL)
        .unwrap()
        .store(ports.store.clone())
        .keyring(fixtures::keyring())
        .runtime(ports.runtime())
        .entropy(ports.entropy())
        .mailer(ports.outbox.clone())
        .key_value(MemoryKeyValue::new(Arc::new(ports.clock.clone())))
        .no_breach_check()
        .credentials(config)
        .api_keys(ApiKeysConfig::with_fixed_permissions(permissions))
        .build()
        .unwrap();
    let service = AuthService::builder(auth)
        .client_address(ClientAddressSource::Socket)
        .build()
        .unwrap();

    let now = i64::try_from(ports.clock.now().as_micros()).unwrap();
    let now = Timestamp::from_unix_micros(now).unwrap();
    let user = User {
        id: fixtures::user_id(1),
        email: Some(Email::new("user1@example.com")),
        email_verified_at: Some(now),
        name: None,
    };
    ports.store.insert_user(user.clone());
    let password = Secret::new(String::from("correct horse battery staple"));
    let password = StoredPassword {
        hash: password::hash(&cost, &password, None, &ports.entropy()).unwrap(),
        pepper_version: None,
        reset_required_at: None,
        updated_at: now,
    };
    let written = now_or_never(ports.store.create_password(user.id, &password));
    written.unwrap().unwrap();
    let secret = token::generate(TokenKind::ApiKey, &ports.entropy()).unwrap();
    let key = StoredApiKey {
        id: ApiKeyId::new(now, [1; 10]).unwrap(),
        owner_id: user.id.into(),
        created_by: Some(user.id),
        name: String::from("ci"),
        display_prefix: String::from("AAAAAAAA"),
        scopes: vec![String::from("project:read")],
        rate_limit: None,
        expires_at: None,
        last_used_at: None,
        created_at: now,
    };
    let digest = token::digest(&secret);
    let written = now_or_never(ports.store.create_api_key(&key, &digest, 50));
    assert_eq!(written.unwrap(), Ok(true));
    let identity = || {
        let key = Some(secret.expose_secret());
        send(&service, Method::GET, "/v1/identity", "", key)
    };
    let before = identity();
    assert_eq!(before.0, 200);

    let post = |path: &str, body: &str| send(&service, Method::POST, path, body, None);
    let body = r#"{"email":"user1@example.com"}"#;
    assert_eq!(post("/v1/password/reset-request", body).0, 202);
    // A task can start a task, for example the mail of a reset request (CRD-5).
    while ports.spawner.run_until_idle() > 0 {}
    let Some(OutboundEmail::PasswordReset(reset)) = ports.outbox.messages().pop() else {
        panic!("the outbox has no PasswordReset message");
    };
    let link = reset.link.split_once("token=").unwrap().1;
    let body = serde_json::json!({"token": link, "password": "a different long password 42"});
    let reset = post("/v1/password/reset", &body.to_string());
    assert!(reset.0 < 300, "{reset:?}");

    assert_eq!(identity(), before);
    // A task can start a task, for example the mail of a reset request (CRD-5).
    while ports.spawner.run_until_idle() > 0 {}
    let Some(OutboundEmail::PasswordChanged(notice)) = ports.outbox.messages().pop() else {
        panic!("the outbox has no PasswordChanged message");
    };
    assert_eq!(notice.active_api_keys, Some(1));
}
