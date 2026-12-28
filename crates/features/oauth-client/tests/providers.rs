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

// The helpers for Auth0, Okta and Keycloak.

/// The test data of a provider with the issuer `issuer` and the identifier `id`, with the
/// endpoints under `endpoints`.
fn helper_at(id: &'static str, issuer: &str, endpoints: &str) -> Fake {
    let base = issuer.strip_suffix('/').unwrap_or(issuer);
    let url = |path: &str| format!("{endpoints}{path}");
    Fake {
        id,
        client_id: "0oa1b2c3d4e5f6g7h8i9",
        document_url: format!("{base}/.well-known/openid-configuration"),
        document: json!({
            "issuer": issuer,
            "authorization_endpoint": url("/authorize"),
            "token_endpoint": url("/token"),
            "userinfo_endpoint": url("/userinfo"),
            "jwks_uri": url("/keys"),
            "response_types_supported": ["code"],
            "subject_types_supported": ["public"],
            "id_token_signing_alg_values_supported": ["RS256"],
            "code_challenge_methods_supported": ["S256"]
        }),
        keys: json!({ "keys": [rsa_jwk("helper-key-1", &json!({ "alg": "RS256" }))] }),
        kid: "helper-key-1",
    }
}

/// The claims of an ID token of the provider of `fake`.
fn helper_claims(world: &World, fake: &Fake, nonce: &str) -> Value {
    let now = seconds(world);
    json!({
        "iss": fake.document["issuer"],
        "sub": "auth0|5f7c8ec7c33c6c004bbafe82",
        "aud": fake.client_id,
        "iat": now,
        "exp": now + 3600,
        "nonce": nonce,
        "email": "ada@example.com",
        "email_verified": true,
        "name": "Ada",
    })
}

#[test]
fn oac_13_the_helpers_give_the_exact_issuer_and_the_identifier_of_the_application() {
    let cases = [
        (
            ProviderDefinition::auth0("auth0", "example.eu.auth0.com"),
            "auth0",
            "Auth0",
            "https://example.eu.auth0.com/",
        ),
        (
            ProviderDefinition::auth0("login", "login.example.com"),
            "login",
            "Auth0",
            "https://login.example.com/",
        ),
        (
            ProviderDefinition::okta("okta", "example.okta.com", None),
            "okta",
            "Okta",
            "https://example.okta.com",
        ),
        (
            ProviderDefinition::okta("okta-2", "example.okta.com", Some("default")),
            "okta-2",
            "Okta",
            "https://example.okta.com/oauth2/default",
        ),
        (
            ProviderDefinition::okta("staff", "example.okta.com", Some("aus1a2b3c4D5e6F7g8h9")),
            "staff",
            "Okta",
            "https://example.okta.com/oauth2/aus1a2b3c4D5e6F7g8h9",
        ),
        (
            ProviderDefinition::keycloak("sso", "https://sso.example.com", "staff"),
            "sso",
            "Keycloak",
            "https://sso.example.com/realms/staff",
        ),
        (
            ProviderDefinition::keycloak("old", "https://example.com/auth", "My-Realm_2.x"),
            "old",
            "Keycloak",
            "https://example.com/auth/realms/My-Realm_2.x",
        ),
        (
            ProviderDefinition::keycloak("port", "https://sso.example.com:8443", "a"),
            "port",
            "Keycloak",
            "https://sso.example.com:8443/realms/a",
        ),
    ];
    for (definition, id, name, issuer) in cases {
        assert_eq!(definition.id, id);
        assert_eq!(definition.name, name);
        let oidc = definition.oidc.as_ref().unwrap();
        assert_eq!(oidc.issuer, issuer);
        assert!(oidc.additional_origins.is_empty());
        assert_eq!(definition.default_scopes, ["openid", "email", "profile"]);
        assert_eq!(refused(definition), [""; 0], "{issuer}");
    }
}

/// Domains that are not correct: a slash, a scheme, a space, a query, an uppercase host, a
/// user, the default port and an empty text.
const BAD_DOMAINS: [&str; 10] = [
    "example.okta.com/",
    "example.okta.com/x",
    "https://example.okta.com",
    "example .okta.com",
    "example.okta.com?x=1",
    "Example.okta.com",
    "user@example.okta.com",
    "example.okta.com:443",
    "example.okta.com#x",
    "",
];

#[test]
fn oac_13_the_builder_refuses_a_helper_with_a_value_that_is_not_correct() {
    for domain in BAD_DOMAINS {
        let definitions = [
            ProviderDefinition::auth0("auth0", domain),
            ProviderDefinition::okta("okta", domain, None),
            ProviderDefinition::okta("okta", domain, Some("default")),
        ];
        for definition in definitions {
            assert_eq!(refused(definition), ["issuer"], "{domain}");
        }
    }
    for server in ["", "a/b", "a b", "a?b", "..", "default/", "a.b", "a%2Fb"] {
        let definition = ProviderDefinition::okta("okta", "example.okta.com", Some(server));
        assert_eq!(refused(definition), ["issuer"], "{server}");
    }
    for base in [
        "https://sso.example.com/",
        "http://sso.example.com",
        "sso.example.com",
        "https://sso example.com",
        "https://sso.example.com?x=1",
        "https://SSO.example.com",
        "https://sso.example.com#x",
        "",
    ] {
        let definition = ProviderDefinition::keycloak("sso", base, "staff");
        assert_eq!(refused(definition), ["issuer"], "{base}");
    }
    for realm in ["", "a/b", "a b", "a?b", "a#b", ".", "..", "a%2Fb", "ü"] {
        let definition = ProviderDefinition::keycloak("sso", "https://sso.example.com", realm);
        assert_eq!(refused(definition), ["issuer"], "{realm}");
    }
}

#[test]
fn oac_13_a_sign_in_with_each_helper_uses_only_addresses_of_the_configuration() {
    let cases = [
        (
            ProviderDefinition::auth0("auth0", "example.eu.auth0.com"),
            helper_at(
                "auth0",
                "https://example.eu.auth0.com/",
                "https://example.eu.auth0.com/oauth",
            ),
        ),
        (
            ProviderDefinition::okta("okta", "example.okta.com", Some("default")),
            helper_at(
                "okta",
                "https://example.okta.com/oauth2/default",
                "https://example.okta.com/oauth2/default/v1",
            ),
        ),
        (
            ProviderDefinition::keycloak("sso", "https://sso.example.com", "staff"),
            helper_at(
                "sso",
                "https://sso.example.com/realms/staff",
                "https://sso.example.com/realms/staff/protocol/openid-connect",
            ),
        ),
    ];
    for (definition, fake) in cases {
        let world = world_with(&fake, definition, |_| {});
        let mut browser = Browser::default();
        let response = fake.sign_in(&world, &mut browser, |nonce| {
            helper_claims(&world, &fake, nonce)
        });
        assert_eq!(location(&response), WELCOME, "{}", fake.id);
        assert_eq!(
            world.signed_in(&browser),
            Some(user_of(&world, "ada@example.com"))
        );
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
}

// Microsoft.

const MS_CLIENT: &str = "6731de76-14a6-49ae-97bc-6eba6914391e";
const TENANT_A: &str = "72f988bf-86f1-41af-91ab-2d7cd011db47";
const TENANT_B: &str = "e3b0c442-98fc-4c14-9afb-f4c8996fb924";
/// The fixed tenant of the personal accounts of Microsoft.
const CONSUMERS: &str = "9188040d-6c67-4c5b-b112-36a304b66dad";
const TEMPLATE: &str = "https://login.microsoftonline.com/{tenantid}/v2.0";
const MS_SUBJECT: &str = "AAAAAAAAAAAAAAAAAAAAAIkzqFVrSaSaFHy782bbtaQ";
const MS_KID: &str = "PoVKeirIOvmTyLQ9G9BenBwos7k";
const GRAPH_USERINFO: &str = "https://graph.microsoft.com/oidc/userinfo";

fn tenant_issuer(tenant: &str) -> String {
    format!("https://login.microsoftonline.com/{tenant}/v2.0")
}

/// A key of Microsoft with the member `issuer` set to `issuer`, or with no `issuer` for
/// `Value::Null`.
fn ms_jwk(kid: &str, issuer: &Value) -> Value {
    let mut extra = json!({
        "x5t": kid,
        "x5c": ["MIIC/TCCAeWgAwIBAgIIUd7j/OIahkYwDQYJKoZIhvcNAQELBQAw"],
        "cloud_instance_name": "microsoftonline.com",
    });
    if !issuer.is_null() {
        extra["issuer"] = issuer.clone();
    }
    rsa_jwk(kid, &extra)
}

/// The test data of Microsoft at the path `group` (`common`, `organizations` or a tenant).
/// The document has the issuer `issuer`.
fn microsoft_at(id: &'static str, group: &str, issuer: &str) -> Fake {
    let base = format!("https://login.microsoftonline.com/{group}");
    let url = |path: &str| format!("{base}{path}");
    Fake {
        id,
        client_id: MS_CLIENT,
        document_url: url("/v2.0/.well-known/openid-configuration"),
        document: json!({
            "token_endpoint": url("/oauth2/v2.0/token"),
            "token_endpoint_auth_methods_supported": [
                "client_secret_post", "private_key_jwt", "client_secret_basic"
            ],
            "jwks_uri": url("/discovery/v2.0/keys"),
            "response_modes_supported": ["query", "fragment", "form_post"],
            "subject_types_supported": ["pairwise"],
            "id_token_signing_alg_values_supported": ["RS256"],
            "response_types_supported": ["code", "id_token", "code id_token", "id_token token"],
            "scopes_supported": ["openid", "profile", "email", "offline_access"],
            "issuer": issuer,
            "request_uri_parameter_supported": false,
            "userinfo_endpoint": GRAPH_USERINFO,
            "authorization_endpoint": url("/oauth2/v2.0/authorize"),
            "device_authorization_endpoint": url("/oauth2/v2.0/devicecode"),
            "http_logout_supported": true,
            "frontchannel_logout_supported": true,
            "end_session_endpoint": url("/oauth2/v2.0/logout"),
            "claims_supported": [
                "sub", "iss", "cloud_instance_name", "cloud_instance_host_name",
                "cloud_graph_host_name", "msgraph_host", "aud", "exp", "iat", "auth_time",
                "acr", "nonce", "preferred_username", "name", "tid", "ver", "at_hash",
                "c_hash", "email"
            ],
            "kerberos_endpoint": url("/kerberos"),
            "tenant_region_scope": null,
            "cloud_instance_name": "microsoftonline.com",
            "cloud_graph_host_name": "graph.windows.net",
            "msgraph_host": "graph.microsoft.com",
            "rbac_url": "https://pas.windows.net"
        }),
        keys: json!({ "keys": [ms_jwk(MS_KID, &json!(TEMPLATE))] }),
        kid: MS_KID,
    }
}

fn common() -> Fake {
    microsoft_at("microsoft", "common", TEMPLATE)
}

fn organizations() -> Fake {
    microsoft_at("microsoft", "organizations", TEMPLATE)
}

/// The test data of the tenant `tenant`, with the provider identifier `id`.
fn tenant(id: &'static str, tenant: &str) -> Fake {
    let mut fake = microsoft_at(id, tenant, &tenant_issuer(tenant));
    fake.document["tenant_region_scope"] = json!("EU");
    fake.keys = json!({ "keys": [ms_jwk(MS_KID, &json!(tenant_issuer(tenant)))] });
    fake
}

/// The claims of an ID token of Microsoft for the tenant `tenant`.
fn ms_claims(world: &World, tenant: &str, nonce: &str) -> Value {
    let now = seconds(world);
    json!({
        "aud": MS_CLIENT,
        "iss": tenant_issuer(tenant),
        "iat": now,
        "nbf": now,
        "exp": now + 3600,
        "email": "ada@example.com",
        "name": "Ada Lovelace",
        "nonce": nonce,
        "oid": "00000000-0000-0000-66f3-3332eca7ea81",
        "preferred_username": "ada@example.com",
        "rh": "0.AXEAv4j5cvGGr0GRqy180BHbR3bedmemFK5Jl7xuumkUOR5xAAA.",
        "sid": "001ca8a5-9fe0-4f3a-a2a3-01e9d1a4b4f4",
        "sub": MS_SUBJECT,
        "tid": tenant,
        "uti": "AbCdEfGhIjKlMnOpQrStUv",
        "ver": "2.0",
        "xms_edov": true,
    })
}

fn microsoft(accounts: pqauth_oauth_client::MicrosoftAccounts) -> ProviderDefinition {
    ProviderDefinition::microsoft(accounts)
}

use pqauth_oauth_client::MicrosoftAccounts::{Common, Consumers, Organizations};

#[test]
fn oac_13_the_microsoft_constructors_give_the_identifier_the_issuer_and_graph() {
    use pqauth_oauth_client::id_token::IdTokenAlg;
    let cases = [
        (
            microsoft(Common),
            "microsoft",
            "https://login.microsoftonline.com/common/v2.0",
        ),
        (
            microsoft(Organizations),
            "microsoft",
            "https://login.microsoftonline.com/organizations/v2.0",
        ),
        (
            microsoft(Consumers),
            "microsoft",
            tenant_issuer(CONSUMERS).leak(),
        ),
        (
            ProviderDefinition::entra_id("contoso", TENANT_A),
            "contoso",
            tenant_issuer(TENANT_A).leak(),
        ),
    ];
    for (definition, id, issuer) in cases {
        assert_eq!(definition.id, id);
        let oidc = definition.oidc.as_ref().unwrap();
        assert_eq!(oidc.issuer, issuer);
        assert_eq!(
            oidc.additional_origins.as_ref(),
            ["https://graph.microsoft.com"]
        );
        assert_eq!(oidc.algorithms.as_ref(), [IdTokenAlg::Rs256]);
        assert_eq!(definition.default_scopes, ["openid", "email", "profile"]);
        assert_eq!(refused(definition), [""; 0], "{issuer}");
    }
}

#[test]
fn oac_13_the_builder_refuses_a_tenant_that_is_not_a_guid_in_lowercase_letters() {
    for tenant in [
        "72F988BF-86F1-41AF-91AB-2D7CD011DB47",
        "72f988bf-86f1-41af-91ab-2d7cd011db4",
        "72f988bf86f141af91ab2d7cd011db47",
        "72f988bf-86f1-41af-91ab-2d7cd011db47/",
        "72f988bf-86f1-41af-91ab-2d7cd011dbxx",
        "contoso.onmicrosoft.com",
        "common",
        "organizations",
        "consumers",
        "{tenantid}",
        "72f988bf-86f1-41af-91ab-2d7cd011db47?x=1",
        " 72f988bf-86f1-41af-91ab-2d7cd011db47",
        "",
    ] {
        assert_eq!(
            refused(ProviderDefinition::entra_id("contoso", tenant)),
            ["issuer"],
            "{tenant}"
        );
    }
}

#[test]
fn oac_13_no_other_definition_can_use_a_template() {
    // A generic definition with the text of the template is refused.
    let generic = ProviderDefinition::oidc("ms", "MS", TEMPLATE);
    assert_eq!(refused(generic), ["issuer"]);
    let generic = ProviderDefinition::oidc("x", "X", "https://idp.example/{tenant}");
    assert_eq!(refused(generic), ["issuer"]);
    // A Microsoft group with a different address is refused. Thus the template rule never
    // applies to a different provider.
    for issuer in [
        "https://login.example.com/common/v2.0",
        "https://login.microsoftonline.com/organizations/v2.0",
        "https://login.microsoftonline.com/common",
        &tenant_issuer(TENANT_A),
    ] {
        let mut definition = microsoft(Common);
        definition.oidc.as_mut().unwrap().issuer = issuer.to_owned().into();
        assert_eq!(refused(definition), ["issuer"], "{issuer}");
    }
    let mut definition = ProviderDefinition::entra_id("contoso", TENANT_A);
    definition.oidc.as_mut().unwrap().issuer = "https://login.example.com/x/v2.0".into();
    assert_eq!(refused(definition), ["issuer"]);
}

#[test]
fn oac_13_a_generic_provider_refuses_a_document_with_the_template() {
    // The document of a generic definition must have exactly its issuer.
    let fake = tenant("contoso", TENANT_A);
    let mut document = fake.document.clone();
    document["issuer"] = json!(TEMPLATE);
    let definition = ProviderDefinition::oidc("contoso", "Contoso", tenant_issuer(TENANT_A));
    let world = world_with(&fake, definition, |_| {});
    world.idp.always(&fake.document_url, &document);
    let mut browser = Browser::default();
    let response = browser.call(
        &world,
        http::Method::POST,
        "/v1/sign-in/oauth/contoso",
        &json!({ "redirect_to": "/welcome", "error_redirect_to": "/oops" }).to_string(),
    );
    assert_eq!(
        world::problem(&response),
        (503, String::from("unavailable"))
    );
}

/// A world with the Microsoft group `accounts` and its test data.
fn ms_world(fake: &Fake, accounts: pqauth_oauth_client::MicrosoftAccounts) -> World {
    world_with(fake, microsoft(accounts), |_| {})
}

#[test]
fn oac_13_a_sign_in_with_microsoft_common_gives_the_subject_with_the_tenant() {
    let fake = common();
    let world = ms_world(&fake, Common);
    let mut browser = Browser::default();
    let sent = browser.start(&world, "microsoft");
    assert_eq!(
        sent.endpoint,
        "https://login.microsoftonline.com/common/oauth2/v2.0/authorize"
    );
    fake.answer(
        &world,
        &rs_token(MS_KID, &ms_claims(&world, TENANT_A, sent.get("nonce"))),
    );
    assert_eq!(
        location(&fake.come_back(&world, &mut browser, &sent)),
        WELCOME
    );
    let subject = format!("{TENANT_A}:{MS_SUBJECT}");
    let row = world.identity("microsoft", &subject).unwrap();
    assert!(row.email_verified);
    assert!(world.identity("microsoft", MS_SUBJECT).is_none());
    assert_eq!(world.signed_in(&browser), Some(row.user_id));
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
fn oac_13_microsoft_gets_the_client_secret_in_the_form() {
    let fake = common();
    let world = ms_world(&fake, Common);
    world.idp.take_requests();
    let response = fake.sign_in(&world, &mut Browser::default(), |nonce| {
        ms_claims(&world, TENANT_A, nonce)
    });
    assert_eq!(location(&response), WELCOME);
    let requests = world.idp.take_requests();
    let token = requests
        .iter()
        .find(|r| r.url == fake.text("token_endpoint"))
        .unwrap();
    let form = pqauth_codec::form::Form::parse(&token.body).unwrap();
    assert_eq!(form.get("client_id"), Some(MS_CLIENT));
    assert_eq!(form.get("client_secret"), Some("provider-secret"));
    assert!(
        !token
            .headers
            .iter()
            .any(|(name, _)| name.eq_ignore_ascii_case("authorization")),
        "{:?}",
        token.headers
    );
}

#[test]
fn oac_13_the_userinfo_of_microsoft_compares_the_original_sub() {
    for (userinfo_sub, accepted) in [
        (MS_SUBJECT.to_owned(), true),
        (format!("{TENANT_A}:{MS_SUBJECT}"), false),
    ] {
        let fake = common();
        let world = ms_world(&fake, Common);
        world.idp.always(
            GRAPH_USERINFO,
            &json!({ "sub": userinfo_sub, "name": "Ada", "email": "ada@example.com" }),
        );
        let mut browser = Browser::default();
        let response = fake.sign_in(&world, &mut browser, |nonce| {
            let mut claims = ms_claims(&world, TENANT_A, nonce);
            claims.as_object_mut().unwrap().remove("email");
            claims
        });
        let subject = format!("{TENANT_A}:{MS_SUBJECT}");
        if accepted {
            assert_eq!(location(&response), world::oops("email_not_verified"));
            let urls: Vec<_> = requests(&world);
            assert_eq!(
                urls.last().unwrap(),
                &(GRAPH_USERINFO.to_owned(), UrlSource::Configuration)
            );
        } else {
            assert_eq!(location(&response), world::oops("invalid_token"));
        }
        assert!(world.identity("microsoft", &subject).is_none());
    }
}

#[test]
fn oac_13_a_sign_in_with_microsoft_organizations_refuses_personal_accounts() {
    let fake = organizations();
    let world = ms_world(&fake, Organizations);
    let mut browser = Browser::default();
    let sent = browser.start(&world, "microsoft");
    assert_eq!(
        sent.endpoint,
        "https://login.microsoftonline.com/organizations/oauth2/v2.0/authorize"
    );
    fake.answer(
        &world,
        &rs_token(MS_KID, &ms_claims(&world, TENANT_B, sent.get("nonce"))),
    );
    assert_eq!(
        location(&fake.come_back(&world, &mut browser, &sent)),
        WELCOME
    );
    assert!(
        world
            .identity("microsoft", &format!("{TENANT_B}:{MS_SUBJECT}"))
            .is_some()
    );
    // A token of the tenant of the personal accounts.
    let response = fake.sign_in(&world, &mut Browser::default(), |nonce| {
        let mut claims = ms_claims(&world, CONSUMERS, nonce);
        claims["sub"] = json!("personal");
        claims["email"] = json!("bob@example.com");
        claims
    });
    assert_eq!(location(&response), world::oops("invalid_token"));
    assert!(
        world
            .identity("microsoft", &format!("{CONSUMERS}:personal"))
            .is_none()
    );
}

#[test]
fn oac_13_a_sign_in_with_personal_accounts_of_microsoft() {
    let fake = tenant("microsoft", CONSUMERS);
    let world = ms_world(&fake, Consumers);
    let mut browser = Browser::default();
    let sent = browser.start(&world, "microsoft");
    assert_eq!(
        sent.endpoint,
        format!("https://login.microsoftonline.com/{CONSUMERS}/oauth2/v2.0/authorize")
    );
    fake.answer(
        &world,
        &rs_token(MS_KID, &ms_claims(&world, CONSUMERS, sent.get("nonce"))),
    );
    assert_eq!(
        location(&fake.come_back(&world, &mut browser, &sent)),
        WELCOME
    );
    assert!(
        world
            .identity("microsoft", &format!("{CONSUMERS}:{MS_SUBJECT}"))
            .is_some()
    );
    // A token of an organization is refused.
    let response = fake.sign_in(&world, &mut Browser::default(), |nonce| {
        let mut claims = ms_claims(&world, TENANT_A, nonce);
        claims["sub"] = json!("work");
        claims
    });
    assert_eq!(location(&response), world::oops("invalid_token"));
}

#[test]
fn oac_13_a_definition_for_one_tenant_refuses_a_different_tenant() {
    let fake = tenant("contoso", TENANT_A);
    let world = world_with(
        &fake,
        ProviderDefinition::entra_id("contoso", TENANT_A),
        |_| {},
    );
    let mut browser = Browser::default();
    let response = fake.sign_in(&world, &mut browser, |nonce| {
        ms_claims(&world, TENANT_A, nonce)
    });
    assert_eq!(location(&response), WELCOME);
    assert!(
        world
            .identity("contoso", &format!("{TENANT_A}:{MS_SUBJECT}"))
            .is_some()
    );
    let configuration = UrlSource::Configuration;
    assert_eq!(
        requests(&world),
        [
            (fake.document_url.clone(), configuration),
            (fake.text("token_endpoint"), configuration),
            (fake.text("jwks_uri"), configuration),
        ]
    );
    // A token of tenant B, also with the tid and the iss of tenant B.
    let changes: [fn(&mut Value); 3] = [
        |c| {
            c["tid"] = json!(TENANT_B);
            c["iss"] = json!(tenant_issuer(TENANT_B));
        },
        |c| c["tid"] = json!(TENANT_B),
        |c| c["iss"] = json!(tenant_issuer(TENANT_B)),
    ];
    for change in changes {
        let response = fake.sign_in(&world, &mut Browser::default(), |nonce| {
            let mut claims = ms_claims(&world, TENANT_A, nonce);
            claims["sub"] = json!("other");
            change(&mut claims);
            claims
        });
        assert_eq!(location(&response), world::oops("invalid_token"));
    }
    let user = world.find_user("ada@example.com").unwrap().id;
    assert_eq!(world.identities(user).len(), 1);
}

/// A change of the claims of a token.
type Change = Box<dyn Fn(&mut Value)>;

#[test]
fn oac_13_the_tid_is_necessary_and_the_iss_is_the_template_with_the_tid() {
    let upper = TENANT_A.to_uppercase();
    let refused: [(&str, Change); 9] = [
        (
            "iss of a different tenant",
            Box::new(|c| c["iss"] = json!(tenant_issuer(TENANT_B))),
        ),
        (
            "tid of a different tenant",
            Box::new(|c| c["tid"] = json!(TENANT_B)),
        ),
        (
            "no tid",
            Box::new(|c| {
                c.as_object_mut().unwrap().remove("tid");
            }),
        ),
        (
            "tid not a GUID",
            Box::new(|c| {
                c["tid"] = json!("contoso");
                c["iss"] = json!(tenant_issuer("contoso"));
            }),
        ),
        (
            "tid in uppercase",
            Box::new(move |c| {
                c["tid"] = json!(upper);
                c["iss"] = json!(tenant_issuer(&upper));
            }),
        ),
        ("tid that is not a text", Box::new(|c| c["tid"] = json!(7))),
        (
            "the template",
            Box::new(|c| {
                c["tid"] = json!("{tenantid}");
                c["iss"] = json!(TEMPLATE);
            }),
        ),
        (
            "the template with a real tid",
            Box::new(|c| c["iss"] = json!(TEMPLATE)),
        ),
        (
            "the address of the group",
            Box::new(|c| {
                c["iss"] = json!("https://login.microsoftonline.com/common/v2.0");
            }),
        ),
    ];
    for (name, change) in refused {
        let fake = common();
        let world = ms_world(&fake, Common);
        let response = fake.sign_in(&world, &mut Browser::default(), |nonce| {
            let mut claims = ms_claims(&world, TENANT_A, nonce);
            change(&mut claims);
            claims
        });
        assert_eq!(location(&response), world::oops("invalid_token"), "{name}");
        assert!(world.find_user("ada@example.com").is_none(), "{name}");
    }
}

#[test]
fn oac_13_a_key_with_an_issuer_fits_only_the_template_or_the_exact_iss() {
    let cases = [
        ("the template", json!(TEMPLATE), true),
        ("no issuer", Value::Null, true),
        ("the exact iss", json!(tenant_issuer(TENANT_A)), true),
        ("a different tenant", json!(tenant_issuer(TENANT_B)), false),
        (
            "the address of the group",
            json!("https://login.microsoftonline.com/common/v2.0"),
            false,
        ),
        ("not a text", json!(1), false),
        ("an empty text", json!(""), false),
    ];
    for (name, issuer, accepted) in cases {
        let mut fake = common();
        fake.keys = json!({ "keys": [ms_jwk(MS_KID, &issuer)] });
        let world = ms_world(&fake, Common);
        let response = fake.sign_in(&world, &mut Browser::default(), |nonce| {
            ms_claims(&world, TENANT_A, nonce)
        });
        let expected = if accepted {
            String::from(WELCOME)
        } else {
            world::oops("invalid_token")
        };
        assert_eq!(location(&response), expected, "{name}");
    }
    // The issuer of a key selects the key: two keys with the same identifier, and only one
    // fits the iss.
    let mut fake = common();
    fake.keys = json!({ "keys": [
        ms_jwk(MS_KID, &json!(tenant_issuer(TENANT_B))),
        ms_jwk(MS_KID, &json!(tenant_issuer(TENANT_A))),
    ]});
    let world = ms_world(&fake, Common);
    let response = fake.sign_in(&world, &mut Browser::default(), |nonce| {
        ms_claims(&world, TENANT_A, nonce)
    });
    assert_eq!(location(&response), WELCOME);
}

#[test]
fn oac_13_a_key_of_a_different_provider_ignores_the_member_issuer() {
    let mut fake = google();
    fake.keys = json!({ "keys": [
        rsa_jwk(fake.kid, &json!({ "alg": "RS256", "issuer": "https://other.example" })),
    ]});
    let world = world_with(&fake, pqauth_oauth_client::GOOGLE, |_| {});
    let response = fake.sign_in(&world, &mut Browser::default(), |nonce| {
        google_claims(&world, nonce)
    });
    assert_eq!(location(&response), WELCOME);
    let mut fake = google();
    fake.keys = json!({ "keys": [rsa_jwk(fake.kid, &json!({ "issuer": 1 }))] });
    let world = world_with(&fake, pqauth_oauth_client::GOOGLE, |_| {});
    let response = fake.sign_in(&world, &mut Browser::default(), |nonce| {
        google_claims(&world, nonce)
    });
    assert_eq!(location(&response), WELCOME);
}

#[test]
fn oac_13_the_same_sub_in_two_tenants_gives_two_users() {
    let fake = common();
    let world = ms_world(&fake, Common);
    for (tenant, email) in [(TENANT_A, "ada@a.example"), (TENANT_B, "ada@b.example")] {
        let response = fake.sign_in(&world, &mut Browser::default(), |nonce| {
            let mut claims = ms_claims(&world, tenant, nonce);
            claims["email"] = json!(email);
            claims
        });
        assert_eq!(location(&response), WELCOME, "{tenant}");
    }
    let a = world
        .identity("microsoft", &format!("{TENANT_A}:{MS_SUBJECT}"))
        .unwrap();
    let b = world
        .identity("microsoft", &format!("{TENANT_B}:{MS_SUBJECT}"))
        .unwrap();
    assert_ne!(a.user_id, b.user_id);
    assert_eq!(user_of(&world, "ada@a.example"), a.user_id);
    assert_eq!(user_of(&world, "ada@b.example"), b.user_id);
}

#[test]
fn oac_13_the_iss_of_the_answer_of_microsoft_is_the_iss_of_the_id_token() {
    let cases = [
        (tenant_issuer(TENANT_A), true),
        (tenant_issuer(TENANT_B), false),
        (
            String::from("https://login.microsoftonline.com/common/v2.0"),
            false,
        ),
        (String::from(TEMPLATE), false),
        (tenant_issuer(&TENANT_A.to_uppercase()), false),
    ];
    for (iss, accepted) in cases {
        let fake = common();
        let world = ms_world(&fake, Common);
        let mut browser = Browser::default();
        let sent = browser.start(&world, "microsoft");
        fake.answer(
            &world,
            &rs_token(MS_KID, &ms_claims(&world, TENANT_A, sent.get("nonce"))),
        );
        let state = sent.get("state");
        let query = pqauth_codec::form::encode_form([("iss", iss.as_str())]);
        let path = format!("/v1/oauth/callback/microsoft?code=the-code&state={state}&{query}");
        let response = browser.navigate(&world, &path);
        let expected = if accepted {
            String::from(WELCOME)
        } else {
            world::oops("invalid_token")
        };
        assert_eq!(location(&response), expected, "{iss}");
        assert_eq!(
            world.find_user("ada@example.com").is_some(),
            accepted,
            "{iss}"
        );
    }
}

#[test]
fn oac_13_the_groups_common_and_organizations_do_not_share_an_entry_of_the_cache() {
    let common_fake = common();
    let mut organizations_fake = organizations();
    organizations_fake.id = "work";
    organizations_fake.client_id = "work-client";
    let mut work = microsoft(Organizations);
    work.id = "work".into();
    let work = ProviderConfig::new(work, "work-client", secret("work-secret"));
    let world = world_with(&common_fake, microsoft(Common), |config| {
        config.providers.push(work);
    });
    organizations_fake.serve(&world);
    let mut browser = Browser::default();
    let first = browser.start(&world, "microsoft");
    let second = browser.start(&world, "work");
    assert_eq!(first.endpoint, common_fake.text("authorization_endpoint"));
    assert_eq!(
        second.endpoint,
        organizations_fake.text("authorization_endpoint")
    );
    let urls: Vec<_> = requests(&world).into_iter().map(|(url, _)| url).collect();
    assert_eq!(
        urls,
        [
            common_fake.document_url.clone(),
            organizations_fake.document_url.clone()
        ]
    );
    // Each provider uses its own token endpoint.
    let response = organizations_fake.sign_in(&world, &mut Browser::default(), |nonce| {
        let mut claims = ms_claims(&world, TENANT_A, nonce);
        claims["aud"] = json!("work-client");
        claims
    });
    assert_eq!(location(&response), WELCOME);
    assert!(
        world
            .identity("work", &format!("{TENANT_A}:{MS_SUBJECT}"))
            .is_some()
    );
}

#[test]
fn oac_13_the_builder_refuses_two_microsoft_definitions_with_the_same_client_and_tenants() {
    let two = |first: ProviderDefinition, mut second: ProviderDefinition, client: &str| {
        second.id = "second".into();
        let second = ProviderConfig::public(second, client);
        refused_settings(ProviderConfig::public(first, "client-id"), |config| {
            config.providers.push(second);
        })
    };
    let entra = |tenant: &str| ProviderDefinition::entra_id("contoso", tenant);
    let refused = ["providers"];
    assert_eq!(
        two(microsoft(Common), microsoft(Organizations), "client-id"),
        refused
    );
    assert_eq!(
        two(microsoft(Common), microsoft(Common), "client-id"),
        refused
    );
    assert_eq!(
        two(microsoft(Common), microsoft(Consumers), "client-id"),
        refused
    );
    assert_eq!(
        two(microsoft(Common), entra(TENANT_A), "client-id"),
        refused
    );
    assert_eq!(
        two(entra(TENANT_A), microsoft(Common), "client-id"),
        refused
    );
    assert_eq!(
        two(microsoft(Organizations), entra(TENANT_A), "client-id"),
        refused
    );
    assert_eq!(
        two(entra(TENANT_A), microsoft(Organizations), "client-id"),
        refused
    );
    assert_eq!(two(entra(TENANT_A), entra(TENANT_A), "client-id"), refused);
    let generic = ProviderDefinition::oidc("x", "X", tenant_issuer(TENANT_A));
    assert_eq!(two(microsoft(Common), generic, "client-id"), refused);
    // The tenants do not overlap, or the clients are different.
    assert_eq!(
        two(microsoft(Organizations), microsoft(Consumers), "client-id"),
        [""; 0]
    );
    assert_eq!(two(entra(TENANT_A), entra(TENANT_B), "client-id"), [""; 0]);
    assert_eq!(
        two(microsoft(Common), microsoft(Organizations), "client-2"),
        [""; 0]
    );
    assert_eq!(two(microsoft(Common), entra(TENANT_A), "client-2"), [""; 0]);
    assert_eq!(
        two(microsoft(Common), pqauth_oauth_client::GOOGLE, "client-id"),
        [""; 0]
    );
}

/// Does a sign-in at Microsoft with the claim `xms_edov` set to `value`, and then the change
/// `change`. `None` removes the claim.
fn sign_in_with_edov(
    world: &World,
    fake: &Fake,
    value: Option<Value>,
    change: fn(&mut Value),
) -> http::Response<pqauth_http::Buffered> {
    fake.sign_in(world, &mut Browser::default(), |nonce| {
        let mut claims = ms_claims(world, TENANT_A, nonce);
        match value {
            Some(value) => claims["xms_edov"] = value,
            None => {
                claims.as_object_mut().unwrap().remove("xms_edov");
            }
        }
        change(&mut claims);
        claims
    })
}

#[test]
fn oac_13_an_address_of_microsoft_is_verified_only_with_xms_edov_true() {
    let cases = [
        (Some(json!(true)), true),
        (Some(json!(false)), false),
        (None, false),
        (Some(json!("true")), false),
        (Some(json!(1)), false),
        (Some(json!("1")), false),
    ];
    let with_email_verified: fn(&mut Value) = |c| c["email_verified"] = json!(true);
    for change in [(|_: &mut Value| {}) as fn(&mut Value), with_email_verified] {
        for (value, verified) in cases.clone() {
            let fake = common();
            let world = ms_world(&fake, Common);
            let response = sign_in_with_edov(&world, &fake, value.clone(), change);
            let subject = format!("{TENANT_A}:{MS_SUBJECT}");
            if verified {
                assert_eq!(location(&response), WELCOME);
                assert!(
                    world
                        .identity("microsoft", &subject)
                        .unwrap()
                        .email_verified
                );
            } else {
                // require_email stops a new person with no verified address (OAC-8).
                assert_eq!(
                    location(&response),
                    world::oops("email_not_verified"),
                    "{value:?}"
                );
                assert!(world.identity("microsoft", &subject).is_none());
            }
        }
    }
    // Without require_email, the identity keeps the address that is not verified.
    let fake = common();
    let world = world_with(&fake, microsoft(Common), |config| {
        world::provider(config, "microsoft").require_email = false;
    });
    let response = sign_in_with_edov(&world, &fake, Some(json!("true")), |_| {});
    assert_eq!(location(&response), WELCOME);
    let row = world
        .identity("microsoft", &format!("{TENANT_A}:{MS_SUBJECT}"))
        .unwrap();
    assert_eq!(row.email, Some(Email::new("ada@example.com")));
    assert!(!row.email_verified);
}

#[test]
fn oac_13_an_implicit_link_at_microsoft_needs_xms_edov_true() {
    let cases = [
        (Some(json!(true)), true),
        (Some(json!(false)), false),
        (None, false),
        (Some(json!("true")), false),
        (Some(json!(1)), false),
        (Some(json!("1")), false),
    ];
    for (value, linked) in cases {
        let fake = common();
        let world = world_with(&fake, microsoft(Common), |config| {
            world::provider(config, "microsoft").trusted = true;
        });
        let user = world.user(1, true);
        let response = sign_in_with_edov(&world, &fake, value.clone(), |c| {
            c["email"] = json!("user1@example.com");
            c["email_verified"] = json!(true);
        });
        let subject = format!("{TENANT_A}:{MS_SUBJECT}");
        if linked {
            assert_eq!(location(&response), WELCOME);
            assert_eq!(world.identity("microsoft", &subject).unwrap().user_id, user);
        } else {
            assert_ne!(location(&response), WELCOME, "{value:?}");
            assert!(world.identity("microsoft", &subject).is_none(), "{value:?}");
        }
    }
}

#[test]
fn oac_13_only_a_microsoft_group_has_the_address_of_a_group() {
    for issuer in [
        "https://login.microsoftonline.com/common/v2.0",
        "https://login.microsoftonline.com/organizations/v2.0",
    ] {
        let generic = ProviderDefinition::oidc("ms", "MS", issuer);
        assert_eq!(refused(generic), ["issuer"], "{issuer}");
        let mut tenant = ProviderDefinition::entra_id("contoso", TENANT_A);
        tenant.oidc.as_mut().unwrap().issuer = issuer.into();
        assert_eq!(refused(tenant), ["issuer"], "{issuer}");
    }
    let generic = ProviderDefinition::oidc("ms", "MS", "https://login.microsoftonline.com/common");
    assert_eq!(refused(generic), [""; 0]);
}

// The setting `required_claims`.

/// A world with Google that permits only the domains `domains` in the claim `hd`.
fn google_with_domains(domains: &[&str]) -> (Fake, World) {
    let fake = google();
    let domains: Vec<String> = domains.iter().map(|d| (*d).to_owned()).collect();
    let world = world_with(&fake, pqauth_oauth_client::GOOGLE, |config| {
        world::provider(config, "google").required_claims = vec![("hd".to_owned(), domains)];
    });
    (fake, world)
}

/// The values of the claim `hd` that the builder refuses or accepts.
fn hd_cases() -> Vec<(&'static str, Option<Value>, bool)> {
    vec![
        ("absent", None, false),
        ("a different value", Some(json!("other.example")), false),
        ("the correct value", Some(json!("example.com")), true),
        ("a second permitted value", Some(json!("example.org")), true),
        ("a list", Some(json!(["example.com"])), false),
        ("a number", Some(json!(1)), false),
        ("null", Some(Value::Null), false),
        ("a value in uppercase", Some(json!("EXAMPLE.COM")), false),
    ]
}

/// Sets the claim `hd` to `value`, or removes it for `None`.
fn set_hd(claims: &mut Value, value: Option<&Value>) {
    match value {
        Some(value) => claims["hd"] = value.clone(),
        None => {
            claims.as_object_mut().unwrap().remove("hd");
        }
    }
}

#[test]
fn oac_13_a_sign_in_needs_each_required_claim_with_a_permitted_value() {
    for (name, value, accepted) in hd_cases() {
        let (fake, world) = google_with_domains(&["example.com", "example.org"]);
        let mut browser = Browser::default();
        let response = fake.sign_in(&world, &mut browser, |nonce| {
            let mut claims = google_claims(&world, nonce);
            set_hd(&mut claims, value.as_ref());
            claims
        });
        if accepted {
            assert_eq!(location(&response), WELCOME, "{name}");
            assert!(world.signed_in(&browser).is_some(), "{name}");
        } else {
            assert_eq!(
                location(&response),
                world::oops("permission_denied"),
                "{name}"
            );
            // No write: no user, no identity and no session.
            assert!(world.find_user("ada@example.com").is_none(), "{name}");
            assert!(world.identity("google", GOOGLE_SUBJECT).is_none(), "{name}");
            assert_eq!(world.signed_in(&browser), None, "{name}");
        }
    }
}

#[test]
fn oac_13_a_refused_sign_in_does_not_change_the_identity_or_its_tokens() {
    let (fake, world) = google_with_domains(&["example.com"]);
    let response = fake.sign_in(&world, &mut Browser::default(), |nonce| {
        google_claims(&world, nonce)
    });
    assert_eq!(location(&response), WELCOME);
    let before = world.identity("google", GOOGLE_SUBJECT).unwrap();
    world
        .ports
        .clock
        .advance(core::time::Duration::from_mins(1));
    let mut browser = Browser::default();
    let response = fake.sign_in(&world, &mut browser, |nonce| {
        let mut claims = google_claims(&world, nonce);
        claims["hd"] = json!("other.example");
        claims["email"] = json!("new@example.com");
        claims
    });
    assert_eq!(location(&response), world::oops("permission_denied"));
    let after = world.identity("google", GOOGLE_SUBJECT).unwrap();
    assert_eq!(after.updated_at, before.updated_at);
    assert_eq!(after.email, before.email);
    assert_eq!(after.tokens, before.tokens);
    assert_eq!(world.signed_in(&browser), None);
}

#[test]
fn oac_13_a_link_needs_each_required_claim() {
    for (name, value, accepted) in hd_cases() {
        let (fake, world) = google_with_domains(&["example.com", "example.org"]);
        let user = world.user(1, true);
        let mut browser = world.session_browser(user, 1);
        let response = fake.round_trip_at(
            &world,
            &mut browser,
            "/v1/user/identities/google/link",
            |nonce| {
                let mut claims = google_claims(&world, nonce);
                set_hd(&mut claims, value.as_ref());
                claims
            },
        );
        if accepted {
            assert_eq!(location(&response), WELCOME, "{name}");
            assert_eq!(
                world.identity("google", GOOGLE_SUBJECT).unwrap().user_id,
                user
            );
        } else {
            assert_eq!(
                location(&response),
                world::oops("permission_denied"),
                "{name}"
            );
            assert!(world.identity("google", GOOGLE_SUBJECT).is_none(), "{name}");
            assert!(world.identities(user).is_empty(), "{name}");
        }
    }
}

/// Gives the time of the last authentication of each session of `user`.
fn authenticated_at(world: &World, user: UserId) -> Vec<pqauth_types::Timestamp> {
    use pqauth_core::session::SessionStore as _;
    let rows = world::run(world.ports.store.list_sessions(user, world.now())).unwrap();
    rows.into_iter()
        .map(|(session, _)| session.authenticated_at)
        .collect()
}

#[test]
fn oac_13_a_step_up_needs_each_required_claim() {
    for (name, value, accepted) in hd_cases() {
        let (fake, world) = google_with_domains(&["example.com", "example.org"]);
        let mut browser = Browser::default();
        let response = fake.sign_in(&world, &mut browser, |nonce| google_claims(&world, nonce));
        assert_eq!(location(&response), WELCOME);
        let user = user_of(&world, "ada@example.com");
        world
            .ports
            .clock
            .advance(core::time::Duration::from_mins(20));
        let before = authenticated_at(&world, user);
        let response = fake.round_trip_at(
            &world,
            &mut browser,
            "/v1/reauthenticate/oauth/google",
            |nonce| {
                let mut claims = google_claims(&world, nonce);
                set_hd(&mut claims, value.as_ref());
                claims
            },
        );
        if accepted {
            assert_eq!(location(&response), WELCOME, "{name}");
            assert!(authenticated_at(&world, user)[0] > before[0], "{name}");
        } else {
            assert_eq!(
                location(&response),
                world::oops("permission_denied"),
                "{name}"
            );
            assert_eq!(authenticated_at(&world, user), before, "{name}");
        }
    }
}

#[test]
fn oac_13_each_required_claim_applies() {
    let fake = common();
    let world = world_with(&fake, microsoft(Common), |config| {
        world::provider(config, "microsoft").required_claims = vec![
            ("tid".to_owned(), vec![TENANT_A.to_owned()]),
            ("ver".to_owned(), vec!["2.0".to_owned()]),
        ];
    });
    for (tenant, version, accepted) in [
        (TENANT_A, "2.0", true),
        (TENANT_B, "2.0", false),
        (TENANT_A, "1.0", false),
    ] {
        let response = fake.sign_in(&world, &mut Browser::default(), |nonce| {
            let mut claims = ms_claims(&world, tenant, nonce);
            claims["ver"] = json!(version);
            claims["sub"] = json!(format!("{tenant}-{version}"));
            claims
        });
        let expected = if accepted {
            String::from(WELCOME)
        } else {
            world::oops("permission_denied")
        };
        assert_eq!(location(&response), expected, "{tenant} {version}");
    }
}

#[test]
fn oac_13_the_builder_refuses_required_claims_for_an_oauth_2_provider() {
    let hd = || vec![("hd".to_owned(), vec!["example.com".to_owned()])];
    let mut github = ProviderConfig::public(pqauth_oauth_client::GITHUB, "client-id");
    github.required_claims = hd();
    assert_eq!(refused_settings(github, |_| {}), ["required_claims"]);
    let mut google = ProviderConfig::public(pqauth_oauth_client::GOOGLE, "client-id");
    google.required_claims = hd();
    assert_eq!(refused_settings(google, |_| {}), [""; 0]);
    // A claim with no name or with no permitted value.
    for claims in [
        vec![(String::new(), vec!["x".to_owned()])],
        vec![("hd".to_owned(), Vec::new())],
    ] {
        let mut google = ProviderConfig::public(pqauth_oauth_client::GOOGLE, "client-id");
        google.required_claims = claims;
        assert_eq!(refused_settings(google, |_| {}), ["required_claims"]);
    }
}

// The setting `authorization_parameters`.

fn parameters(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
    pairs
        .iter()
        .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
        .collect()
}

#[test]
fn oac_13_the_authorization_parameters_are_in_the_url_with_a_correct_encoding() {
    let fake = google();
    let world = world_with(&fake, pqauth_oauth_client::GOOGLE, |config| {
        world::provider(config, "google").authorization_parameters = parameters(&[
            ("access_type", "offline"),
            ("prompt", "consent select_account"),
            ("x-odd", "a&b=c#d?é+%"),
        ]);
    });
    let mut browser = Browser::default();
    let sent = browser.start(&world, "google");
    assert_eq!(sent.get("access_type"), "offline");
    assert_eq!(sent.get("prompt"), "consent select_account");
    assert_eq!(sent.get("x-odd"), "a&b=c#d?é+%");
    assert!(
        sent.url.contains("&x-odd=a%26b%3Dc%23d%3F%C3%A9%2B%25"),
        "{}",
        sent.url
    );
    assert!(!sent.url.contains('#'), "{}", sent.url);
    // The other values of the start do not change.
    assert_eq!(sent.get("client_id"), GOOGLE_CLIENT);
    assert_eq!(sent.get("scope"), "openid email profile");
    // A step-up and a link also send the parameters.
    let user = world.user(1, true);
    let mut session = world.session_browser(user, 1);
    let sent = session.start_link(&world, "google");
    assert_eq!(sent.get("access_type"), "offline");
    // The flow completes.
    fake.answer(
        &world,
        &rs_token(fake.kid, &google_claims(&world, sent.get("nonce"))),
    );
    assert_eq!(
        location(&fake.come_back(&world, &mut session, &sent)),
        WELCOME
    );
}

#[test]
fn oac_13_an_oauth_2_provider_also_sends_the_authorization_parameters() {
    let world = World::configured(|config| {
        world::provider(config, "github").authorization_parameters =
            parameters(&[("allow_signup", "false")]);
    });
    let sent = Browser::default().start(&world, "github");
    assert_eq!(sent.get("allow_signup"), "false");
    assert_eq!(sent.get("client_id"), "github-client");
}

/// The names of the parameters that the start can send, and the names of RFC 9101 and of
/// the claims request.
const REFUSED_NAMES: [&str; 13] = [
    "response_type",
    "client_id",
    "redirect_uri",
    "state",
    "code_challenge",
    "code_challenge_method",
    "nonce",
    "scope",
    "response_mode",
    "max_age",
    "request",
    "request_uri",
    "claims",
];

#[test]
fn oac_13_the_builder_refuses_a_parameter_that_pqauth_sets_itself() {
    let with = |definition: ProviderDefinition, pairs: &[(&str, &str)]| {
        let mut provider = ProviderConfig::public(definition, "client-id");
        provider.authorization_parameters = parameters(pairs);
        refused_settings(provider, |_| {})
    };
    let refused = ["authorization_parameters"];
    for name in REFUSED_NAMES {
        assert_eq!(
            with(pqauth_oauth_client::GOOGLE, &[(name, "x")]),
            refused,
            "{name}"
        );
        assert_eq!(
            with(pqauth_oauth_client::GITHUB, &[(name, "x")]),
            refused,
            "{name}"
        );
    }
    // The parameter of the login hint of each definition.
    assert_eq!(
        with(pqauth_oauth_client::GOOGLE, &[("login_hint", "x")]),
        refused
    );
    assert_eq!(
        with(pqauth_oauth_client::GITHUB, &[("login", "x")]),
        refused
    );
    assert_eq!(
        with(pqauth_oauth_client::GITHUB, &[("login_hint", "x")]),
        [""; 0]
    );
    assert_eq!(
        with(pqauth_oauth_client::GOOGLE, &[("login", "x")]),
        [""; 0]
    );
    // A duplicate name and an empty name.
    let duplicate = [("prompt", "consent"), ("prompt", "none")];
    assert_eq!(with(pqauth_oauth_client::GOOGLE, &duplicate), refused);
    assert_eq!(with(pqauth_oauth_client::GOOGLE, &[("", "x")]), refused);
    // The comparison is exact.
    for name in ["State", "NONCE", "scope ", "access_type"] {
        assert_eq!(
            with(pqauth_oauth_client::GOOGLE, &[(name, "x")]),
            [""; 0],
            "{name}"
        );
    }
    assert_eq!(
        with(pqauth_oauth_client::GOOGLE, &[("prompt", "")]),
        [""; 0]
    );
}

// OAC-13: the rule of `xms_edov` with a different mapping of the profile.

/// A mapping that takes the address from the claim `preferred_username`, and states that it
/// is verified.
fn username_profile(
    value: &Value,
    _emails: Option<&Value>,
) -> Option<pqauth_oauth_client::Profile> {
    Some(pqauth_oauth_client::Profile {
        subject: value.get("sub")?.as_str()?.to_owned(),
        email: value.get("preferred_username")?.as_str().map(str::to_owned),
        email_verified: true,
        name: None,
        picture: None,
    })
}

/// A Microsoft world with the mapping `mapping`. `trusted` sets the provider as trusted. The
/// user 1 has a verified address.
fn ms_mapping_world(
    fake: &Fake,
    mapping: pqauth_oauth_client::ProfileMapping,
    trusted: bool,
) -> (World, UserId) {
    let mut definition = microsoft(Common);
    definition.profile = mapping;
    let world = world_with(fake, definition, |config| {
        let provider = world::provider(config, "microsoft");
        provider.trusted = trusted;
    });
    let user = world.user(1, true);
    (world, user)
}

/// Does a Microsoft sign-in with the claims after `change`, and with the userinfo answer
/// `userinfo`. Gives the redirect target and the identity of the person.
fn ms_mapped_sign_in(
    mapping: pqauth_oauth_client::ProfileMapping,
    trusted: bool,
    change: impl Fn(&mut Value),
    userinfo: Option<Value>,
) -> (String, Option<pqauth_oauth_client::store::Identity>, UserId) {
    let fake = common();
    let (world, user) = ms_mapping_world(&fake, mapping, trusted);
    if let Some(userinfo) = userinfo {
        world.idp.always(GRAPH_USERINFO, &userinfo);
    }
    let response = fake.sign_in(&world, &mut Browser::default(), |nonce| {
        let mut claims = ms_claims(&world, TENANT_A, nonce);
        claims["email"] = json!("user1@example.com");
        change(&mut claims);
        claims
    });
    let identity = world.identity("microsoft", &format!("{TENANT_A}:{MS_SUBJECT}"));
    (location(&response), identity, user)
}

/// Asserts that the address of each case is not verified: no implicit link with `trusted`,
/// and with no `require_email` the identity has an address that is not verified.
fn assert_not_verified(
    name: &str,
    mapping: pqauth_oauth_client::ProfileMapping,
    change: impl Fn(&mut Value) + Copy,
    userinfo: Option<Value>,
) {
    let (target, identity, _) = ms_mapped_sign_in(mapping, true, change, userinfo.clone());
    assert_eq!(target, world::oops("email_not_verified"), "{name}");
    assert!(identity.is_none(), "{name}");
    // With no `require_email`, the person signs up with an address that is not verified.
    let fake = common();
    let mut definition = microsoft(Common);
    definition.profile = mapping;
    let world = world_with(&fake, definition, |config| {
        world::provider(config, "microsoft").require_email = false;
    });
    if let Some(userinfo) = userinfo {
        world.idp.always(GRAPH_USERINFO, &userinfo);
    }
    let response = fake.sign_in(&world, &mut Browser::default(), |nonce| {
        let mut claims = ms_claims(&world, TENANT_A, nonce);
        claims["email"] = json!("user1@example.com");
        change(&mut claims);
        claims
    });
    assert_eq!(location(&response), WELCOME, "{name}");
    let row = world
        .identity("microsoft", &format!("{TENANT_A}:{MS_SUBJECT}"))
        .unwrap();
    assert!(!row.email_verified, "{name}");
}

#[test]
fn oac_13_the_standard_mapping_does_not_verify_an_address_of_microsoft_with_no_xms_edov() {
    assert_not_verified(
        "id token",
        pqauth_oauth_client::standard_profile,
        |c| {
            c.as_object_mut().unwrap().remove("xms_edov");
            c["email_verified"] = json!(true);
        },
        None,
    );
}

#[test]
fn oac_13_the_standard_mapping_does_not_verify_an_address_of_the_microsoft_userinfo() {
    let userinfo = json!({
        "sub": MS_SUBJECT, "email": "user1@example.com", "email_verified": true,
    });
    assert_not_verified(
        "userinfo",
        pqauth_oauth_client::standard_profile,
        |c| {
            c.as_object_mut().unwrap().remove("email");
        },
        Some(userinfo),
    );
}

#[test]
fn oac_13_an_address_of_microsoft_from_a_different_claim_is_not_verified() {
    assert_not_verified(
        "a different claim",
        username_profile,
        |c| {
            c["email"] = json!("ada@example.com");
            c["preferred_username"] = json!("user1@example.com");
            c["xms_edov"] = json!(true);
        },
        None,
    );
}

#[test]
fn oac_13_a_different_mapping_with_xms_edov_true_links_to_the_user() {
    let (target, identity, user) = ms_mapped_sign_in(
        pqauth_oauth_client::standard_profile,
        true,
        |c| {
            c["email_verified"] = json!(true);
            c["xms_edov"] = json!(true);
        },
        None,
    );
    assert_eq!(target, WELCOME);
    let identity = identity.unwrap();
    assert_eq!(identity.user_id, user);
    assert!(identity.email_verified);
}

#[test]
fn oac_13_the_definition_for_personal_accounts_keeps_its_fixed_tenant() {
    assert_eq!(refused(microsoft(Consumers)), [""; 0]);
    for issuer in [
        tenant_issuer(TENANT_A),
        tenant_issuer(TENANT_B),
        String::from("https://login.microsoftonline.com/common/v2.0"),
    ] {
        let mut definition = microsoft(Consumers);
        definition.oidc.as_mut().unwrap().issuer = issuer.clone().into();
        assert_eq!(refused(definition), ["issuer"], "{issuer}");
    }
    // A tenant definition can still have each tenant, also the fixed one.
    assert_eq!(
        refused(ProviderDefinition::entra_id("me", CONSUMERS)),
        [""; 0]
    );
}

// OAC-11: no dot segment in the path of an issuer.

/// Paths with a segment `.` or `..`, also percent-encoded.
const DOT_PATHS: [&str; 12] = [
    "/.", "/..", "/./a", "/../a", "/a/./b", "/a/../b", "/%2e", "/%2E%2E", "/.%2e/a", "/%2e./a",
    "/a/%2E/b", "/a/..",
];

/// Paths with a segment that has dots and other characters.
const DOTTED_PATHS: [&str; 6] = ["/a..b", "/.well", "/..a", "/a.", "/...", "/%2e%2e%2e"];

#[test]
fn oac_11_the_builder_refuses_an_issuer_with_a_dot_segment() {
    for path in DOT_PATHS {
        let issuer = format!("https://idp.example{path}");
        let generic = ProviderDefinition::oidc("idp", "IdP", issuer.clone());
        assert_eq!(refused(generic), ["issuer"], "{issuer}");
        let gitlab =
            ProviderDefinition::gitlab_server(&format!("https://example.org/gitlab{path}"));
        assert_eq!(refused(gitlab), ["issuer"], "{path}");
        let base = format!("https://sso.example.com{path}");
        assert_eq!(
            refused(ProviderDefinition::keycloak("sso", &base, "staff")),
            ["issuer"],
            "{path}"
        );
    }
    for path in DOTTED_PATHS {
        let issuer = format!("https://idp.example{path}");
        let generic = ProviderDefinition::oidc("idp", "IdP", issuer.clone());
        assert_eq!(refused(generic), [""; 0], "{issuer}");
        let gitlab =
            ProviderDefinition::gitlab_server(&format!("https://example.org/gitlab{path}"));
        assert_eq!(refused(gitlab), [""; 0], "{path}");
        let base = format!("https://sso.example.com{path}");
        assert_eq!(
            refused(ProviderDefinition::keycloak("sso", &base, "staff")),
            [""; 0],
            "{path}"
        );
    }
}

#[test]
fn oac_13_gitlab_sends_no_login_hint() {
    let cases = [
        (gitlab_at("https://gitlab.com"), pqauth_oauth_client::GITLAB),
        (
            gitlab_at("https://example.org/gitlab"),
            ProviderDefinition::gitlab_server("https://example.org/gitlab"),
        ),
    ];
    for (fake, definition) in cases {
        let world = world_with(&fake, definition, |_| {});
        let mut browser = Browser::default();
        let body = json!({
            "redirect_to": "/welcome",
            "error_redirect_to": "/oops",
            "login_hint": "hintada",
        });
        let response = browser.call(
            &world,
            http::Method::POST,
            "/v1/sign-in/oauth/gitlab",
            &body.to_string(),
        );
        assert_eq!(response.status().as_u16(), 200);
        let sent = world::sent(&response);
        assert_eq!(sent.endpoint, fake.text("authorization_endpoint"));
        // The hint is in no parameter, under no name.
        assert!(!sent.url.contains("hintada"), "{}", sent.url);
        assert!(!sent.has("login_hint"), "{}", sent.url);
    }
}

// OAC-13: an address at Google.

/// Writes the user `n` with the verified address `email`, and gives its identifier.
fn user_with_email(world: &World, n: u8, email: &str) -> UserId {
    let id = pqauth_testkit::fixtures::user_id(n);
    world.ports.store.insert_user(pqauth_core::user::User {
        id,
        email: Some(Email::new(email)),
        email_verified_at: Some(world.now()),
        name: None,
    });
    id
}

/// Does a sign-in of a trusted Google definition `definition` with the identifier of `fake`.
/// The user 1 has the verified address `existing`. The token has the address `email` and the
/// change `change`, and `userinfo` is the answer of the userinfo endpoint. Gives the target,
/// the identity of the person and the user 1.
fn google_link(
    fake: &Fake,
    definition: ProviderDefinition,
    existing: &str,
    email: &str,
    change: impl Fn(&mut Value),
    userinfo: Option<Value>,
) -> (String, Option<pqauth_oauth_client::store::Identity>, UserId) {
    let id = fake.id;
    let world = world_with(fake, definition, |config| {
        world::provider(config, id).trusted = true;
    });
    let user = user_with_email(&world, 1, existing);
    if let Some(userinfo) = userinfo {
        world.idp.always(&fake.text("userinfo_endpoint"), &userinfo);
    }
    let response = fake.sign_in(&world, &mut Browser::default(), |nonce| {
        let mut claims = google_claims(&world, nonce);
        claims.as_object_mut().unwrap().remove("hd");
        claims["email"] = json!(email);
        change(&mut claims);
        claims
    });
    (
        location(&response),
        world.identity(id, GOOGLE_SUBJECT),
        user,
    )
}

fn assert_no_link(
    name: &str,
    result: &(String, Option<pqauth_oauth_client::store::Identity>, UserId),
) {
    assert_eq!(result.0, world::oops("account_link_required"), "{name}");
    assert!(result.1.is_none(), "{name}");
}

fn assert_link(
    name: &str,
    result: &(String, Option<pqauth_oauth_client::store::Identity>, UserId),
) {
    assert_eq!(result.0, WELCOME, "{name}");
    assert_eq!(
        result.1.as_ref().map(|row| row.user_id),
        Some(result.2),
        "{name}"
    );
}

/// A change to the claims of a test.
type ClaimChange = fn(&mut Value);

fn google_def() -> ProviderDefinition {
    pqauth_oauth_client::GOOGLE
}

#[test]
fn oac_13_google_does_not_link_an_address_that_it_does_not_control() {
    let other = "user1@example.com";
    let cases: [(&str, ClaimChange); 3] = [
        ("no hd", |_| {}),
        ("an empty hd", |c| c["hd"] = json!("")),
        ("an hd that is a number", |c| c["hd"] = json!(1)),
    ];
    for (name, change) in cases {
        let result = google_link(&google(), google_def(), other, other, change, None);
        assert_no_link(name, &result);
    }
    for email in [
        "user@notgmail.com",
        "user@gmail.com.example",
        "user@gmail.co",
    ] {
        let result = google_link(&google(), google_def(), email, email, |_| {}, None);
        assert_no_link(email, &result);
    }
}

#[test]
fn oac_13_google_links_a_gmail_address_or_an_address_with_hd() {
    for email in ["ada@gmail.com", "ada@GMAIL.COM", "ada@Gmail.com"] {
        let result = google_link(&google(), google_def(), email, email, |_| {}, None);
        assert_link(email, &result);
    }
    let other = "user1@example.com";
    let result = google_link(
        &google(),
        google_def(),
        other,
        other,
        |c| {
            c["hd"] = json!("example.com");
        },
        None,
    );
    assert_link("hd", &result);
    // email_verified must also be true.
    let result = google_link(
        &google(),
        google_def(),
        "ada@gmail.com",
        "ada@gmail.com",
        |c| {
            c["email_verified"] = json!(false);
        },
        None,
    );
    assert_ne!(result.0, WELCOME);
    assert!(result.1.is_none());
}

#[test]
fn oac_13_the_rule_of_google_uses_the_source_of_the_address() {
    let other = "user1@example.com";
    let profile = |hd: Option<&str>| {
        let mut value = json!({
            "sub": GOOGLE_SUBJECT, "email": other, "email_verified": true,
        });
        if let Some(hd) = hd {
            value["hd"] = json!(hd);
        }
        value
    };
    let no_email = |c: &mut Value| {
        c.as_object_mut().unwrap().remove("email");
    };
    let result = google_link(
        &google(),
        google_def(),
        other,
        other,
        no_email,
        Some(profile(None)),
    );
    assert_no_link("userinfo with no hd", &result);
    // The hd of the ID token is not the source of the address.
    let result = google_link(
        &google(),
        google_def(),
        other,
        other,
        |c| {
            c.as_object_mut().unwrap().remove("email");
            c["hd"] = json!("example.com");
        },
        Some(profile(None)),
    );
    assert_no_link("hd only in the ID token", &result);
    let result = google_link(
        &google(),
        google_def(),
        other,
        other,
        no_email,
        Some(profile(Some("example.com"))),
    );
    assert_link("userinfo with hd", &result);
}

#[test]
fn oac_13_the_rule_of_google_applies_to_each_definition_with_its_issuer() {
    let mut fake = google();
    fake.id = "g";
    let mut definition = ProviderDefinition::oidc("g", "G", "https://accounts.google.com");
    definition.oidc.as_mut().unwrap().additional_origins =
        pqauth_oauth_client::GOOGLE.oidc.unwrap().additional_origins;
    let other = "user1@example.com";
    let result = google_link(&fake, definition.clone(), other, other, |_| {}, None);
    assert_no_link("ProviderDefinition::oidc", &result);
    // Also with a different mapping of the profile.
    definition.profile = username_profile;
    let result = google_link(
        &fake,
        definition,
        other,
        other,
        |c| {
            c["preferred_username"] = json!("user1@example.com");
        },
        None,
    );
    assert_no_link("a different mapping", &result);
}

#[test]
fn oac_13_a_new_person_at_google_signs_up_with_a_verified_address() {
    let fake = google();
    let world = world_with(&fake, google_def(), |config| {
        world::provider(config, "google").trusted = true;
    });
    let response = fake.sign_in(&world, &mut Browser::default(), |nonce| {
        let mut claims = google_claims(&world, nonce);
        claims.as_object_mut().unwrap().remove("hd");
        claims["email"] = json!("new@example.net");
        claims
    });
    assert_eq!(location(&response), WELCOME);
    let user = world.find_user("new@example.net").unwrap();
    assert!(user.email_verified_at.is_some());
    assert!(
        world
            .identity("google", GOOGLE_SUBJECT)
            .unwrap()
            .email_verified
    );
}

#[test]
fn oac_13_a_provider_that_is_not_google_links_as_before() {
    let fake = helper_at(
        "auth0",
        "https://example.eu.auth0.com/",
        "https://example.eu.auth0.com/oauth",
    );
    let world = world_with(
        &fake,
        ProviderDefinition::auth0("auth0", "example.eu.auth0.com"),
        |config| {
            world::provider(config, "auth0").trusted = true;
        },
    );
    let user = world.user(1, true);
    let response = fake.sign_in(&world, &mut Browser::default(), |nonce| {
        let mut claims = helper_claims(&world, &fake, nonce);
        claims["email"] = json!("user1@example.com");
        claims
    });
    assert_eq!(location(&response), WELCOME);
    let identity = world
        .identity("auth0", "auth0|5f7c8ec7c33c6c004bbafe82")
        .unwrap();
    assert_eq!(identity.user_id, user);
}

#[test]
fn oac_13_an_identity_that_exists_at_google_signs_in_as_before() {
    let fake = google();
    let world = world_with(&fake, google_def(), |config| {
        world::provider(config, "google").trusted = true;
    });
    let sign_in = || {
        fake.sign_in(&world, &mut Browser::default(), |nonce| {
            let mut claims = google_claims(&world, nonce);
            claims.as_object_mut().unwrap().remove("hd");
            claims["email"] = json!("new@example.net");
            claims
        })
    };
    assert_eq!(location(&sign_in()), WELCOME);
    let mut browser = Browser::default();
    let response = fake.sign_in(&world, &mut browser, |nonce| {
        let mut claims = google_claims(&world, nonce);
        claims.as_object_mut().unwrap().remove("hd");
        claims["email"] = json!("new@example.net");
        claims
    });
    assert_eq!(location(&response), WELCOME);
    assert_eq!(
        world.signed_in(&browser),
        Some(user_of(&world, "new@example.net"))
    );
}
