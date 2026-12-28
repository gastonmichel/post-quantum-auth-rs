//! Google, Microsoft, GitLab and the provider helpers (OAC-13).
//!
//! The discovery documents and the key sets have the form of the real ones. The test writes
//! them itself, and it sends no request to a provider. The RS256 tokens use the fake foreign
//! verifier of the testkit, because pqauth has no classical signing code (POL-5).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod world;

use std::sync::Arc;

use pqauth_codec::base64url;
use pqauth_core::ports::{ForeignAlg, ForeignKey, UrlSource};
use pqauth_oauth_client::{OAuthClientConfig, ProviderConfig, ProviderDefinition};
use pqauth_testkit::FakeForeignVerifier;
use pqauth_types::{Email, UserId};
use serde_json::{Value, json};
use world::{Browser, Sent, WELCOME, World, location, secret};

// The RSA key of the fake verifier. The fake does not examine the modulus.
const RSA_N: [u8; 256] = [0xa7; 256];
const RSA_E: [u8; 3] = [0x01, 0x00, 0x01];

/// The JWK of the RSA key with the identifier `kid`, and the members `extra`.
fn rsa_jwk(kid: &str, extra: &Value) -> Value {
    let mut key = json!({
        "kty": "RSA",
        "use": "sig",
        "kid": kid,
        "n": base64url::encode(&RSA_N),
        "e": base64url::encode(&RSA_E),
    });
    for (name, value) in extra.as_object().unwrap() {
        key[name] = value.clone();
    }
    key
}

fn encode(value: &Value) -> String {
    base64url::encode(value.to_string().as_bytes())
}

/// Signs `claims` with the fake RS256 signature of the RSA key `kid`.
fn rs_token(kid: &str, claims: &Value) -> String {
    let header = json!({ "alg": "RS256", "kid": kid, "typ": "JWT" });
    let input = format!("{}.{}", encode(&header), encode(claims));
    let key = ForeignKey::Rsa {
        n: &RSA_N,
        e: &RSA_E,
    };
    let signature = FakeForeignVerifier::signature(ForeignAlg::Rs256, &key, input.as_bytes());
    format!("{input}.{}", base64url::encode(&signature))
}

/// The test data of one provider: the addresses, the discovery document and the key set.
struct Fake {
    id: &'static str,
    client_id: &'static str,
    document_url: String,
    document: Value,
    keys: Value,
    kid: &'static str,
}

impl Fake {
    fn text(&self, name: &str) -> String {
        self.document[name].as_str().unwrap().to_owned()
    }

    /// The provider answers with its document and its key set.
    fn serve(&self, world: &World) {
        world.idp.always(&self.document_url, &self.document);
        world.idp.always(&self.text("jwks_uri"), &self.keys);
    }

    /// The token endpoint answers with the ID token `id_token`.
    fn answer(&self, world: &World, id_token: &str) {
        let body = json!({
            "access_token": format!("{}-access", self.id),
            "token_type": "Bearer",
            "expires_in": 3599,
            "id_token": id_token,
        });
        world.idp.always(&self.text("token_endpoint"), &body);
    }

    /// Comes back from the provider with the code and the state of `sent`.
    fn come_back(
        &self,
        world: &World,
        browser: &mut Browser,
        sent: &Sent,
    ) -> http::Response<pqauth_http::Buffered> {
        let state = sent.get("state");
        let path = format!("/v1/oauth/callback/{}?code=the-code&state={state}", self.id);
        browser.navigate(world, &path)
    }

    /// Starts a flow at `path`, gives the token that `claims` makes for the nonce of the flow,
    /// and comes back.
    fn round_trip_at(
        &self,
        world: &World,
        browser: &mut Browser,
        path: &str,
        claims: impl FnOnce(&str) -> Value,
    ) -> http::Response<pqauth_http::Buffered> {
        let sent = browser.start_path(world, path);
        self.answer(world, &rs_token(self.kid, &claims(sent.get("nonce"))));
        self.come_back(world, browser, &sent)
    }

    /// Does a sign-in with the token that `claims` makes for the nonce of the flow.
    fn sign_in(
        &self,
        world: &World,
        browser: &mut Browser,
        claims: impl FnOnce(&str) -> Value,
    ) -> http::Response<pqauth_http::Buffered> {
        let path = format!("/v1/sign-in/oauth/{}", self.id);
        self.round_trip_at(world, browser, &path, claims)
    }
}

/// A world with the provider `provider` of `fake`, the fake classical verifier, and the
/// change `configure`.
fn world_with(
    fake: &Fake,
    definition: ProviderDefinition,
    configure: impl FnOnce(&mut OAuthClientConfig),
) -> World {
    let provider = ProviderConfig::new(definition, fake.client_id, secret("provider-secret"));
    let world = World::configured(|config| {
        config.providers.push(provider);
        config.classical_verifier = Some(Arc::new(FakeForeignVerifier::new()));
        configure(config);
    });
    fake.serve(&world);
    world
}

/// Gives the time of the fake clock in seconds.
fn seconds(world: &World) -> u64 {
    u64::try_from(world.now().unix_micros() / 1_000_000).unwrap()
}

/// Gives the URL and the source of each request to a provider, and removes them from the list.
fn requests(world: &World) -> Vec<(String, UrlSource)> {
    let requests = world.idp.take_requests();
    requests
        .into_iter()
        .map(|r| (r.url, r.url_source))
        .collect()
}

fn user_of(world: &World, email: &str) -> UserId {
    world.find_user(email).unwrap().id
}

// Google.

const GOOGLE_CLIENT: &str = "1234987819200-abc123def456.apps.googleusercontent.com";
const GOOGLE_SUBJECT: &str = "110169484474386276334";

fn google() -> Fake {
    Fake {
        id: "google",
        client_id: GOOGLE_CLIENT,
        document_url: String::from("https://accounts.google.com/.well-known/openid-configuration"),
        document: json!({
            "issuer": "https://accounts.google.com",
            "authorization_endpoint": "https://accounts.google.com/o/oauth2/v2/auth",
            "device_authorization_endpoint": "https://oauth2.googleapis.com/device/code",
            "token_endpoint": "https://oauth2.googleapis.com/token",
            "userinfo_endpoint": "https://openidconnect.googleapis.com/v1/userinfo",
            "revocation_endpoint": "https://oauth2.googleapis.com/revoke",
            "jwks_uri": "https://www.googleapis.com/oauth2/v3/certs",
            "response_types_supported": [
                "code", "token", "id_token", "code token", "code id_token",
                "token id_token", "code token id_token", "none"
            ],
            "response_modes_supported": ["query", "fragment", "form_post"],
            "subject_types_supported": ["public"],
            "id_token_signing_alg_values_supported": ["RS256"],
            "scopes_supported": ["openid", "email", "profile"],
            "token_endpoint_auth_methods_supported": ["client_secret_post", "client_secret_basic"],
            "claims_supported": [
                "aud", "email", "email_verified", "exp", "family_name", "given_name",
                "iat", "iss", "name", "picture", "sub"
            ],
            "code_challenge_methods_supported": ["plain", "S256"],
            "grant_types_supported": [
                "authorization_code", "refresh_token",
                "urn:ietf:params:oauth:grant-type:device_code",
                "urn:ietf:params:oauth:grant-type:jwt-bearer"
            ]
        }),
        keys: json!({ "keys": [
            rsa_jwk("c8ab71530972bba20b49f78a09c9852c43ff9118", &json!({ "alg": "RS256" })),
            rsa_jwk("a3b762f871cdb3bae0044c649622fc1396eda3e3", &json!({ "alg": "RS256" })),
        ]}),
        kid: "a3b762f871cdb3bae0044c649622fc1396eda3e3",
    }
}

/// The claims of an ID token of Google.
fn google_claims(world: &World, nonce: &str) -> Value {
    let now = seconds(world);
    json!({
        "iss": "https://accounts.google.com",
        "azp": GOOGLE_CLIENT,
        "aud": GOOGLE_CLIENT,
        "sub": GOOGLE_SUBJECT,
        "hd": "example.com",
        "email": "ada@example.com",
        "email_verified": true,
        "at_hash": "HK6E_P6Dh8Y93mRNtsDB1Q",
        "nonce": nonce,
        "name": "Ada Lovelace",
        "picture": "https://lh3.googleusercontent.com/a/photo",
        "given_name": "Ada",
        "family_name": "Lovelace",
        "iat": now,
        "exp": now + 3599,
    })
}

#[test]
fn oac_13_google_is_a_constant_with_the_issuer_the_origins_and_only_rs256() {
    use pqauth_oauth_client::GOOGLE;
    use pqauth_oauth_client::id_token::IdTokenAlg;
    let oidc = GOOGLE.oidc.as_ref().unwrap();
    assert_eq!(GOOGLE.id, "google");
    assert_eq!(GOOGLE.name, "Google");
    assert_eq!(oidc.issuer, "https://accounts.google.com");
    assert_eq!(
        oidc.additional_origins.as_ref(),
        [
            "https://oauth2.googleapis.com",
            "https://www.googleapis.com",
            "https://openidconnect.googleapis.com",
        ]
    );
    assert_eq!(oidc.algorithms.as_ref(), [IdTokenAlg::Rs256]);
    assert_eq!(GOOGLE.default_scopes, ["openid", "email", "profile"]);
}

#[test]
fn oac_13_a_sign_in_with_google_uses_only_addresses_of_the_configuration() {
    let fake = google();
    let world = world_with(&fake, pqauth_oauth_client::GOOGLE, |_| {});
    let mut browser = Browser::default();
    let sent = browser.start(&world, "google");
    assert_eq!(
        sent.endpoint,
        "https://accounts.google.com/o/oauth2/v2/auth"
    );
    assert_eq!(sent.get("scope"), "openid email profile");
    assert_eq!(sent.get("client_id"), GOOGLE_CLIENT);
    fake.answer(
        &world,
        &rs_token(fake.kid, &google_claims(&world, sent.get("nonce"))),
    );
    assert_eq!(
        location(&fake.come_back(&world, &mut browser, &sent)),
        WELCOME
    );
    let user = user_of(&world, "ada@example.com");
    assert_eq!(world.signed_in(&browser), Some(user));
    let row = world.identity("google", GOOGLE_SUBJECT).unwrap();
    assert_eq!(row.email, Some(Email::new("ada@example.com")));
    assert!(row.email_verified);
    let configuration = UrlSource::Configuration;
    assert_eq!(
        requests(&world),
        [
            (fake.document_url.clone(), configuration),
            (fake.text("token_endpoint"), configuration),
            (fake.text("jwks_uri"), configuration),
        ]
    );
    // With no address in the ID token, the profile comes from the userinfo endpoint.
    let profile = json!({
        "sub": "2", "email": "bob@example.com", "email_verified": true, "name": "Bob",
    });
    world.idp.always(&fake.text("userinfo_endpoint"), &profile);
    let response = fake.sign_in(&world, &mut Browser::default(), |nonce| {
        let mut claims = google_claims(&world, nonce);
        claims["sub"] = json!("2");
        claims.as_object_mut().unwrap().remove("email");
        claims
    });
    assert_eq!(location(&response), WELCOME);
    assert!(world.identity("google", "2").is_some());
    // The document and the key set come from the cache.
    assert_eq!(
        requests(&world),
        [
            (fake.text("token_endpoint"), configuration),
            (fake.text("userinfo_endpoint"), configuration),
        ]
    );
}

// GitLab.

/// The test data of a GitLab server at `base`.
fn gitlab_at(base: &str) -> Fake {
    let url = |path: &str| format!("{base}{path}");
    Fake {
        id: "gitlab",
        client_id: "8e2b2ba6b3c7e9b3b5b0e2f6c1d2a8e0f9c3b7a1d5e4f2c6b8a0d9e7f1c3b5a2",
        document_url: url("/.well-known/openid-configuration"),
        document: json!({
            "issuer": base,
            "authorization_endpoint": url("/oauth/authorize"),
            "token_endpoint": url("/oauth/token"),
            "revocation_endpoint": url("/oauth/revoke"),
            "introspection_endpoint": url("/oauth/introspect"),
            "userinfo_endpoint": url("/oauth/userinfo"),
            "jwks_uri": url("/oauth/discovery/keys"),
            "scopes_supported": ["api", "read_user", "openid", "profile", "email"],
            "response_types_supported": ["code"],
            "response_modes_supported": ["query", "fragment"],
            "grant_types_supported": [
                "authorization_code", "password", "client_credentials",
                "device_code", "refresh_token"
            ],
            "token_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post"],
            "subject_types_supported": ["public"],
            "id_token_signing_alg_values_supported": ["RS256"],
            "claim_types_supported": ["normal"],
            "claims_supported": [
                "iss", "sub", "aud", "exp", "iat", "sub_legacy", "name", "nickname",
                "preferred_username", "email", "email_verified", "website", "profile",
                "picture", "groups", "groups_direct"
            ],
            "code_challenge_methods_supported": ["plain", "S256"]
        }),
        keys: json!({ "keys": [
            rsa_jwk("kewiQq9jiC84CvSsJYOB-N6A8WFLSV20Mb-y7IlWDSQ", &json!({ "alg": "RS256" })),
        ]}),
        kid: "kewiQq9jiC84CvSsJYOB-N6A8WFLSV20Mb-y7IlWDSQ",
    }
}

/// The claims of an ID token of the GitLab server of `fake`.
fn gitlab_claims(world: &World, fake: &Fake, nonce: &str) -> Value {
    let now = seconds(world);
    json!({
        "iss": fake.document["issuer"],
        "sub": "1234567",
        "aud": fake.client_id,
        "exp": now + 120,
        "iat": now,
        "auth_time": now - 5,
        "sub_legacy": "2bd5a1cf06d0a7c7a1c0b8bd0f1d0e3c4a6f9a5e8c1b2d3e4f5a6b7c8d9e0f1a",
        "name": "Ada Lovelace",
        "nickname": "ada",
        "preferred_username": "ada",
        "email": "ada@example.com",
        "email_verified": true,
        "website": "",
        "profile": "https://gitlab.com/ada",
        "picture": "https://gitlab.com/uploads/-/system/user/avatar/1234567/avatar.png",
        "groups_direct": ["example-group"],
        "nonce": nonce,
    })
}

#[test]
fn oac_13_gitlab_is_a_constant_with_the_issuer_of_gitlab_com() {
    use pqauth_oauth_client::GITLAB;
    use pqauth_oauth_client::id_token::IdTokenAlg;
    let oidc = GITLAB.oidc.as_ref().unwrap();
    assert_eq!(GITLAB.id, "gitlab");
    assert_eq!(GITLAB.name, "GitLab");
    assert_eq!(oidc.issuer, "https://gitlab.com");
    assert!(oidc.additional_origins.is_empty());
    assert_eq!(oidc.algorithms.as_ref(), [IdTokenAlg::Rs256]);
    assert_eq!(GITLAB.default_scopes, ["openid", "email", "profile"]);
}

#[test]
fn oac_13_the_gitlab_server_helper_gives_the_exact_issuer() {
    for address in [
        "https://gitlab.example.org",
        "https://example.org/gitlab",
        "https://gitlab.example.org:8443",
    ] {
        let definition = ProviderDefinition::gitlab_server(address);
        assert_eq!(definition.id, "gitlab");
        assert_eq!(definition.oidc.unwrap().issuer, address);
    }
}

#[test]
fn oac_13_a_sign_in_with_gitlab_com_uses_only_addresses_of_the_configuration() {
    let fake = gitlab_at("https://gitlab.com");
    let world = world_with(&fake, pqauth_oauth_client::GITLAB, |_| {});
    let mut browser = Browser::default();
    let sent = browser.start(&world, "gitlab");
    assert_eq!(sent.endpoint, "https://gitlab.com/oauth/authorize");
    let claims = gitlab_claims(&world, &fake, sent.get("nonce"));
    fake.answer(&world, &rs_token(fake.kid, &claims));
    assert_eq!(
        location(&fake.come_back(&world, &mut browser, &sent)),
        WELCOME
    );
    let user = user_of(&world, "ada@example.com");
    assert_eq!(world.signed_in(&browser), Some(user));
    assert!(world.identity("gitlab", "1234567").unwrap().email_verified);
    let configuration = UrlSource::Configuration;
    assert_eq!(
        requests(&world),
        [
            (fake.document_url.clone(), configuration),
            (fake.text("token_endpoint"), configuration),
            (fake.text("jwks_uri"), configuration),
        ]
    );
}

#[test]
fn oac_13_a_sign_in_with_a_self_managed_gitlab_server_with_a_path() {
    let fake = gitlab_at("https://example.org/gitlab");
    assert_eq!(
        fake.document_url,
        "https://example.org/gitlab/.well-known/openid-configuration"
    );
    let definition = ProviderDefinition::gitlab_server("https://example.org/gitlab");
    let world = world_with(&fake, definition, |_| {});
    let mut browser = Browser::default();
    let response = fake.sign_in(&world, &mut browser, |nonce| {
        gitlab_claims(&world, &fake, nonce)
    });
    assert_eq!(location(&response), WELCOME);
    assert!(world.identity("gitlab", "1234567").is_some());
    let configuration = UrlSource::Configuration;
    assert_eq!(
        requests(&world),
        [
            (fake.document_url.clone(), configuration),
            (fake.text("token_endpoint"), configuration),
            (fake.text("jwks_uri"), configuration),
        ]
    );
}

/// Gives the settings that the builder refuses for the configuration with the provider
/// `provider`, after `configure`.
fn refused_settings(
    provider: ProviderConfig,
    configure: impl FnOnce(&mut OAuthClientConfig),
) -> Vec<&'static str> {
    use pqauth_core::ConfigProblem;
    let ports = pqauth_testkit::TestPorts::new();
    let mut config = OAuthClientConfig::new([provider]);
    config.classical_verifier = Some(Arc::new(FakeForeignVerifier::new()));
    configure(&mut config);
    let result = pqauth_testkit::builder(&ports)
        .unwrap()
        .http_client(world::Idp::default())
        .feature(pqauth_oauth_client::OAuthClient::new(
            config,
            ports.store.clone(),
        ))
        .build();
    let Err(error) = result else {
        return Vec::new();
    };
    error
        .problems()
        .iter()
        .filter_map(|problem| match problem {
            ConfigProblem::SettingOutOfRange { setting, .. } => Some(*setting),
            _ => None,
        })
        .collect()
}

/// Gives the settings that the builder refuses for the definition `definition`.
fn refused(definition: ProviderDefinition) -> Vec<&'static str> {
    refused_settings(ProviderConfig::public(definition, "client-id"), |_| {})
}

#[test]
fn oac_13_the_builder_refuses_a_gitlab_server_that_is_not_correct() {
    for address in [
        "https://example.org/gitlab/",
        "https://gitlab.example.org/",
        "http://gitlab.example.org",
        "gitlab.example.org",
        "https://git lab.example.org",
        "https://gitlab.example.org?tenant=a",
        "https://GitLab.example.org",
        "https://gitlab.example.org/#",
        "",
    ] {
        assert_eq!(
            refused(ProviderDefinition::gitlab_server(address)),
            ["issuer"],
            "{address}"
        );
    }
    assert_eq!(refused(pqauth_oauth_client::GITLAB), [""; 0]);
    assert_eq!(
        refused(ProviderDefinition::gitlab_server(
            "https://example.org/gitlab"
        )),
        [""; 0]
    );
}
