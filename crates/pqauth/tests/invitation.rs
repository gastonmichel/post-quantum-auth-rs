//! The invitation-only mode with the features of the facade (ORG-3, ARC-13, WS-3).
#![cfg(feature = "credentials")]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::sync::Arc;

use pqauth::prelude::*;
use pqauth::users::SignUpMode;
use pqauth::{AuthBuilder, BaseUrl, ConfigWarning, WithStore};
use pqauth_testkit::{MemoryKeyValue, MemoryStore, TestPorts, fixtures};

type Builder = AuthBuilder<BaseUrl, WithStore<MemoryStore>>;

/// A builder in the invitation-only mode, with the credentials feature.
fn builder(ports: &TestPorts) -> Builder {
    let mut config = pqauth::credentials::CredentialsConfig::default();
    config.argon2.memory_kib = 8;
    config.argon2.iterations = 1;
    pqauth::Auth::builder()
        .base_url(fixtures::BASE_URL)
        .unwrap()
        .store(ports.store.clone())
        .keyring(fixtures::keyring())
        .runtime(ports.runtime())
        .mailer(ports.outbox.clone())
        .key_value(MemoryKeyValue::new(Arc::new(ports.clock.clone())))
        .no_breach_check()
        .sign_up_mode(SignUpMode::InvitationOnly)
        .credentials(config)
}

#[test]
fn arc_13_without_the_organizations_feature_the_builder_gives_a_warning() {
    let auth = builder(&TestPorts::new()).build().unwrap();
    assert!(auth.warnings().contains(&ConfigWarning::NoInvitations));
}

#[cfg(feature = "organizations")]
#[test]
fn org_3_the_credentials_and_the_organizations_features_complete_an_invitation() {
    use http::header::{CONTENT_TYPE, COOKIE, ORIGIN, SET_COOKIE};
    use pqauth::mail::OutboundEmail;
    use pqauth::ports::Clock as _;
    use pqauth_http::{AuthService, Buffered, ClientAddressSource, PeerAddress};
    use pqauth_testkit::{Invited, now_or_never};
    use serde_json::{Value, json};

    let ports = TestPorts::new();
    let config = pqauth::organizations::OrganizationsConfig::default();
    let auth = builder(&ports).organizations(config).build().unwrap();
    assert!(!auth.warnings().contains(&ConfigWarning::NoInvitations));
    let service = AuthService::builder(auth)
        .client_address(ClientAddressSource::Socket)
        .build()
        .unwrap();
    let post = |path: &str, cookie: &str, body: &Value| {
        let request = http::Request::post(path)
            .header(CONTENT_TYPE, "application/json")
            .header(ORIGIN, fixtures::BASE_URL)
            .header("sec-fetch-site", "same-origin")
            .header(COOKIE, cookie)
            .extension(PeerAddress("192.0.2.10".parse().unwrap()))
            .body(Buffered::from(body.to_string().into_bytes()))
            .unwrap();
        now_or_never(service.handle(request)).unwrap()
    };
    let now = i64::try_from(ports.clock.now().as_micros()).unwrap();
    let now = pqauth_types::Timestamp::from_unix_micros(now).unwrap();
    let invited = Invited::new(&ports.store, 101, "ada@example.com", now).unwrap();
    let body = json!({"email": "ada@example.com", "invitation": invited.token});
    let started = post("/v1/sign-up/password", "theme=dark", &body);
    assert_eq!(started.status(), 202);
    let cookie = started.headers()[SET_COOKIE].to_str().unwrap();
    let cookie = cookie.split(';').next().unwrap();
    while ports.spawner.run_until_idle() > 0 {}
    let messages = ports.outbox.messages();
    let [OutboundEmail::VerifyEmail(message)] = messages.as_slice() else {
        panic!("{messages:?}");
    };
    let (_, token) = message.link.split_once("?token=").unwrap();
    let body = json!({"token": token, "password": "correct horse battery staple"});
    let verified = post("/v1/email/verify", cookie, &body);
    assert_eq!(verified.status(), 200);
    let output: Value = serde_json::from_slice(verified.body().bytes()).unwrap();
    assert_eq!(output["status"], "complete");
    let organization = invited.organization.to_string();
    assert_eq!(output["organization_id"], organization);
    let user = output["user"]["id"].as_str().unwrap().parse().unwrap();
    assert_eq!(invited.roles(user), ["member"]);
}
