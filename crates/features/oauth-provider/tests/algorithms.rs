//! The signature algorithm of the tokens and the storage of the client secrets (OAP-4).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod world;

use http::{Method, Request};
use pqauth_codec::base64url;
use pqauth_crypto::token::{self, SecretToken, TokenKind};
use pqauth_http::Buffered;
use pqauth_oauth_provider::OAuthProviderConfig;
use pqauth_oauth_provider::store::{
    ClientAuthMethod, ConsentPolicy, Grants, OAuthProviderStore as _, StoredClient, SubjectType,
};
use pqauth_testkit::{MemoryStore, StoreSnapshot, changed_tables, now_or_never};
use serde_json::{Value, json};
use world::flow::{API, Client, Params};
use world::tokens::*;
use world::{CLIENTS, World, confidential, public, with};

const ALGORITHM: &str = "ML-DSA-65";
const METHODS: [&str; 3] = ["client_secret_basic", "client_secret_post", "none"];
/// The fields that select an algorithm in the client metadata of other servers.
const SELECTORS: [&str; 4] = [
    "id_token_signed_response_alg",
    "userinfo_signed_response_alg",
    "access_token_signed_response_alg",
    "token_endpoint_auth_signing_alg",
];

/// A client with the method `method`, and with a JWT as its access token.
fn client(world: &World, method: &str) -> Client {
    world.client_with(|body| {
        let mut new = if method == "none" {
            public()
        } else {
            with(body.clone(), "token_endpoint_auth_method", json!(method))
        };
        for field in ["resources", "scopes", "redirect_uris"] {
            new[field] = body[field].clone();
        }
        new
    })
}

/// Sends the form with the method `method` of the client.
fn token(world: &World, client: &Client, method: &str, params: &Params) -> Tokens {
    if method == "client_secret_post" {
        let params = params.clone().set("client_id", &client.id);
        return world.token_with(&params.set("client_secret", &client.secret), None);
    }
    world.token(client, params)
}

fn get(world: &World, path: &str) -> Value {
    let request = Request::builder().method(Method::GET).uri(path);
    let answer = world.send_token(request.body(Buffered::empty()).unwrap());
    answer.ok().body
}

/// Gives the protected header of a token.
fn header(token: &str) -> Value {
    let header = token.split('.').next().unwrap();
    serde_json::from_slice(&base64url::decode(header).unwrap()).unwrap()
}

/// Makes sure that the header of the token has ML-DSA-65 and a key of the key set, and that this
/// key verifies the token.
fn assert_ml_dsa(world: &World, token: &str, typ: &str, audience: &str) {
    let header = header(token);
    assert_eq!(header["alg"], ALGORITHM, "{header}");
    let keys = get(world, "/v1/jwks")["keys"].as_array().unwrap().clone();
    let key = keys.iter().find(|key| key["kid"] == header["kid"]);
    let key = key.expect("the key of the token");
    assert_eq!((&key["kty"], &key["alg"]), (&json!("AKP"), &header["alg"]));
    world.verify(token, typ, audience).unwrap();
}

/// Goes through each grant of the client, and examines each signed token.
fn assert_each_token(world: &World, client: &Client, method: &str) {
    let user = world.user(2, &[]);
    let code = world.new_code(client, user, OFFLINE);
    let first = token(world, client, method, &code_form(&code)).ok();
    let second = token(world, client, method, &refresh_form(first.refresh())).ok();
    for tokens in [&first, &second] {
        assert_ml_dsa(world, tokens.id(), "JWT", &client.id);
        assert_ml_dsa(world, tokens.access(), "at+jwt", API);
    }
    if method != "none" {
        let params = credentials_form().set("resource", API);
        let tokens = token(world, client, method, &params).ok();
        assert_ml_dsa(world, tokens.access(), "at+jwt", API);
    }
}

#[test]
fn oap_4_each_signed_token_of_each_client_type_has_an_ml_dsa_signature() {
    for method in METHODS {
        let world = World::new();
        let client = client(&world, method);
        assert_eq!(client.secret.is_empty(), method == "none");
        assert_each_token(&world, &client, method);
    }
}

#[test]
fn oap_4_the_discovery_documents_have_only_ml_dsa_in_each_algorithm_field() {
    let world = World::new();
    for path in [
        "/.well-known/openid-configuration",
        "/.well-known/oauth-authorization-server",
    ] {
        let document = get(&world, path);
        let fields = document.as_object().unwrap().iter();
        let fields: Vec<_> = fields.filter(|(name, _)| name.contains("alg")).collect();
        // A new field, for example `userinfo_signing_alg_values_supported`, must come here.
        let name = String::from("id_token_signing_alg_values_supported");
        assert_eq!(fields, [(&name, &json!([ALGORITHM]))], "{path}");
        let text = document.to_string();
        for other in [
            "HS256", "HS384", "HS512", "RS256", "PS256", "ES256", "EdDSA",
        ] {
            assert!(!text.contains(other), "{path} {other}");
        }
    }
}

/// The server ignores a field that it does not know. Thus a selector has no effect.
#[test]
fn oap_4_a_client_cannot_select_a_different_algorithm() {
    for algorithm in ["HS256", "RS256", "none"] {
        let select = |mut body: Value| {
            for name in SELECTORS {
                body[name] = json!(algorithm);
            }
            body
        };
        let world = World::new();
        let client = world.client_with(select);
        let stored = client.admin.get(&world, &client.path).body;
        for name in SELECTORS {
            assert_eq!(stored.get(name), None, "{name}");
        }
        // The update has no field that the server knows. Thus it changes nothing.
        let writes = world.racing.writes();
        let answer = client.admin.patch(&world, &client.path, &select(json!({})));
        assert_eq!((answer.status, &answer.body), (200, &stored));
        assert_eq!(world.racing.writes(), writes);
        assert_each_token(&world, &client, "client_secret_basic");
    }
}

#[test]
fn oap_4_no_input_of_the_api_and_no_setting_has_an_algorithm() {
    let world = World::new();
    let document = get(&world, "/v1/openapi.json");
    let mut examined = 0;
    for (path, operations) in document["paths"].as_object().unwrap() {
        for (method, operation) in operations.as_object().unwrap() {
            let input = format!("{}{}", operation["parameters"], operation["requestBody"]);
            let mut texts = vec![input];
            // Follow each reference to a schema.
            while let Some(text) = texts.pop() {
                examined += 1;
                for part in text.split('"') {
                    let selects = |text: &str| matches!(text, "alg" | "algorithm" | "algorithms");
                    assert!(!part.split('_').any(selects), "{method} {path} {part}");
                    if let Some(name) = part.strip_prefix("#/components/schemas/") {
                        texts.push(document["components"]["schemas"][name].to_string());
                    }
                }
            }
        }
    }
    assert!(examined > 0);
    let config = format!("{:?}", OAuthProviderConfig::new("/authorize"));
    assert!(!config.contains("alg"), "{config}");
}

#[test]
fn oap_4_the_store_has_only_the_digest_of_a_client_secret() {
    let world = World::new();
    let mut client = client(&world, "client_secret_basic");
    let rotate = format!("{}/rotate-secret", client.path);
    let rotated = client.admin.post(&world, &rotate, &json!({})).body;
    let new = rotated["client_secret"].as_str().unwrap().to_owned();
    let old = std::mem::replace(&mut client.secret, new.clone());

    // The responses after the creation and after the rotation.
    let code = world.new_code(&client, world.user(2, &[]), SCOPES);
    let tokens = world.token(&client, &code_form(&code)).ok();
    let incorrect = basic(&client.id, &old);
    let refused = world.token_with(&credentials_form(), Some(&incorrect));
    assert_eq!(refused.error(), INVALID_CLIENT);
    let admin = |path: &str| client.admin.get(&world, path).body.to_string();
    // The array reads the stored values before the last request changes them.
    let stored = format!("{:?}", world.ports.store);
    let change = json!({"name": "New"});
    let texts = [
        tokens.body.to_string(),
        refused.body.to_string(),
        world.introspect(&client, tokens.access()).body.to_string(),
        admin(&client.path),
        admin(CLIENTS),
        client
            .admin
            .patch(&world, &client.path, &change)
            .body
            .to_string(),
    ];
    for (secret, is_stored) in [(&old, false), (&new, true)] {
        let text = secret.strip_prefix("pqo_").unwrap();
        for answer in &texts {
            assert!(!answer.contains(text), "{answer}");
        }
        assert!(!stored.contains(text));
        let bytes = format!("{:?}", base64url::decode(text).unwrap());
        assert!(!stored.contains(&bytes));
        let parsed = SecretToken::parse(TokenKind::OAuthClientSecret, secret).unwrap();
        let digest = format!("{:?}", token::digest(&parsed).as_bytes());
        assert_eq!(stored.contains(&digest), is_stored);
    }
}

/// Makes sure that the request since `start` did one write, and that this write stored only
/// `client` and the digest of `secret`.
///
/// The test makes the expected row in a new store from the values of the request and from the
/// digest. Thus each other value makes the test fail: a copy of the secret, a sealed copy, or a
/// value of the earlier secret.
fn assert_one_write(world: &World, start: &StoreSnapshot, client: &StoredClient, secret: &str) {
    let writes = world.racing.take_recorded();
    let [(before, after)] = &writes[..] else {
        panic!("the request did {} writes", writes.len());
    };
    assert_eq!(changed_tables(start, before), [""; 0]);
    assert_eq!(changed_tables(before, after), ["oauth_clients"]);
    assert_eq!(
        changed_tables(after, &world.ports.store.snapshot()),
        [""; 0]
    );

    let secret = SecretToken::parse(TokenKind::OAuthClientSecret, secret).unwrap();
    let expected = MemoryStore::new();
    let digest = token::digest(&secret);
    let created = expected.create_client(client, Some(&digest));
    assert_eq!(now_or_never(created), Some(Ok(true)));
    assert!(
        after["oauth_clients"] == expected.snapshot()["oauth_clients"],
        "the row has a value that is not from the request and not the digest"
    );
}

#[test]
fn oap_4_each_write_of_a_client_has_only_the_digest_of_the_secret() {
    for (method, auth_method) in [
        ("client_secret_basic", ClientAuthMethod::SecretBasic),
        ("client_secret_post", ClientAuthMethod::SecretPost),
    ] {
        let world = World::new();
        let admin = world.administrator(1, &["admin"]);
        world.racing.record_writes();

        let start = world.ports.store.snapshot();
        let body = with(confidential(), "token_endpoint_auth_method", json!(method));
        let (path, created) = admin.client(&world, &body);
        let mut client = StoredClient {
            id: created["client"]["client_id"]
                .as_str()
                .unwrap()
                .parse()
                .unwrap(),
            name: String::from("Web"),
            auth_method,
            grants: Grants {
                authorization_code: true,
                refresh_token: true,
                client_credentials: true,
            },
            consent_policy: ConsentPolicy::Required,
            subject_type: SubjectType::Public,
            token_format: None,
            token_lifetime: None,
            redirect_uris: vec![String::from("https://app.example.com/callback")],
            post_logout_redirect_uris: Vec::new(),
            scopes: Vec::new(),
            resources: Vec::new(),
            created_at: world.at(0),
            updated_at: world.at(0),
        };
        let old = created["client_secret"].as_str().unwrap();
        assert_one_write(&world, &start, &client, old);

        world.advance(60);
        let start = world.ports.store.snapshot();
        let rotated = admin.post(&world, &format!("{path}/rotate-secret"), &json!({}));
        let new = rotated.body["client_secret"].as_str().unwrap();
        assert_ne!(new, old);
        client.updated_at = world.at(0);
        assert_one_write(&world, &start, &client, new);
    }
}
