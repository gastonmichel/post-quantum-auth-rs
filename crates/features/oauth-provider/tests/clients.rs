//! The clients through HTTP: the values, the changes, the secret and the events (OAP-11, OAP-5,
//! API-8, PLT-2).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod world;

use std::collections::BTreeSet;

use pqauth_core::events::Actor;
use pqauth_crypto::token::{self, SecretToken, TokenKind};
use pqauth_oauth_provider::store::{OAuthProviderStore as _, StoredClient};
use pqauth_testkit::{MemoryStore, now_or_never};
use pqauth_types::OAuthClientId;
use serde_json::{Value, json};
use world::{Browser, CLIENTS, CONFLICT, NOT_FOUND, World, confidential, pairwise, public, with};

fn world() -> (World, Browser) {
    let world = World::new();
    let admin = world.administrator(1, &["admin"]);
    (world, admin)
}

/// Gives the field errors of the creation of `body`. Makes sure that nothing is written.
fn refused(world: &World, admin: &Browser, body: &Value) -> Vec<(String, String)> {
    let writes = world.racing.writes();
    let answer = admin.post(world, CLIENTS, body);
    let fields = answer.fields().into_iter();
    let fields = fields.map(|(field, code)| (field.to_owned(), code.to_owned()));
    assert_eq!(world.racing.writes(), writes, "{body}");
    fields.collect()
}

fn one(field: &str, code: &str) -> Vec<(String, String)> {
    vec![(field.to_owned(), code.to_owned())]
}

/// Gives `true` if `secret` is the secret of the client at `path`.
fn operates(world: &World, path: &str, secret: &str) -> bool {
    let secret = SecretToken::parse(TokenKind::OAuthClientSecret, secret).unwrap();
    let digest = token::digest(&secret);
    let found = world
        .racing
        .store
        .has_client_secret(client_id(path), &digest);
    now_or_never(found).unwrap().unwrap()
}

fn client_id(path: &str) -> OAuthClientId {
    path.rsplit('/').next().unwrap().parse().unwrap()
}

#[test]
fn oap_11_a_new_confidential_client_has_its_values_and_a_secret() {
    let (world, admin) = world();
    let (_, resource) = admin.resource(&world, "https://api.example.com");
    let body = json!({
        "name": "Web é",
        "token_endpoint_auth_method": "client_secret_post",
        "grant_types": ["refresh_token", "authorization_code"],
        "redirect_uris": ["https://b.example.com/", "http://localhost:3000/cb", "https://a.example.com/?x=1"],
        "post_logout_redirect_uris": ["https://a.example.com/bye"],
        "scopes": ["project:read", "openid", "offline_access"],
        "resources": [resource],
        "consent_policy": "first_party",
        "token_format": "opaque",
        "token_lifetime": 86_400,
    });
    let (path, created) = admin.client(&world, &body);
    let client = &created["client"];
    let expected = json!({
        "client_id": client["client_id"],
        "name": "Web é",
        "token_endpoint_auth_method": "client_secret_post",
        "grant_types": ["authorization_code", "refresh_token"],
        "redirect_uris": ["http://localhost:3000/cb", "https://a.example.com/?x=1", "https://b.example.com/"],
        "post_logout_redirect_uris": ["https://a.example.com/bye"],
        "scopes": ["offline_access", "openid", "project:read"],
        "resources": [resource],
        "consent_policy": "first_party",
        "subject_type": "public",
        "token_format": "opaque",
        "token_lifetime": 86_400,
        "created_at": world.at(0),
        "updated_at": world.at(0),
    });
    assert_eq!(client, &expected);
    assert_eq!(admin.get(&world, &path).body, expected);
    let secret = created["client_secret"].as_str().unwrap();
    assert!(secret.starts_with("pqo_") && secret.len() == 47, "{secret}");
    assert!(operates(&world, &path, secret));
}

#[test]
fn oap_5_a_public_client_has_no_secret_and_the_default_values() {
    let (world, admin) = world();
    let (path, created) = admin.client(&world, &public());
    assert_eq!(created.get("client_secret"), None);
    let client = admin.get(&world, &path).body;
    assert_eq!(client["token_endpoint_auth_method"], "none");
    assert_eq!(client["consent_policy"], "required");
    assert_eq!(client["subject_type"], "public");
    for list in ["post_logout_redirect_uris", "scopes", "resources"] {
        assert_eq!(client[list], json!([]), "{list}");
    }
    for absent in ["token_format", "token_lifetime"] {
        assert_eq!(client.get(absent), None, "{absent}");
    }
}

#[test]
fn oap_11_the_name_has_1_to_100_characters() {
    let (world, admin) = world();
    for (name, code) in [
        (String::new(), "required"),
        (String::from(" \u{a0} "), "required"),
        ("é".repeat(101), "too_long"),
        (String::from("a\nb"), "invalid"),
        (String::from("a\0"), "invalid"),
    ] {
        let body = with(confidential(), "name", json!(name));
        assert_eq!(
            refused(&world, &admin, &body),
            one("name", code),
            "{name:?}"
        );
    }
    admin.client(
        &world,
        &with(confidential(), "name", json!("é".repeat(100))),
    );
}

#[test]
fn oap_11_a_client_has_exactly_one_known_method() {
    let (world, admin) = world();
    let field = "token_endpoint_auth_method";
    for method in ["", "private_key_jwt", "NONE", "client_secret_jwt", "none "] {
        let body = with(confidential(), field, json!(method));
        assert_eq!(refused(&world, &admin, &body), one(field, "invalid"));
    }
}

#[test]
fn oap_11_a_client_has_one_or_more_grants() {
    let (world, admin) = world();
    let body = |grants| with(confidential(), "grant_types", grants);
    let grants = |code| one("grant_types", code);
    for (value, code) in [
        (json!([]), "required"),
        (json!(["password"]), "invalid"),
        (json!(["authorization_code", "implicit"]), "invalid"),
        // The refresh grant operates only with the authorization code grant.
        (json!(["refresh_token"]), "not_permitted"),
        (
            json!(["client_credentials", "refresh_token"]),
            "not_permitted",
        ),
    ] {
        assert_eq!(refused(&world, &admin, &body(value)), grants(code));
    }
    admin.client(&world, &body(json!(["client_credentials"])));
    admin.client(&world, &body(json!(["authorization_code"])));
}

#[test]
fn oap_11_a_public_client_cannot_have_the_client_credentials_grant() {
    let (world, admin) = world();
    for grants in [
        json!(["client_credentials"]),
        json!(["authorization_code", "client_credentials"]),
    ] {
        let body = with(public(), "grant_types", grants);
        let expected = one("grant_types", "not_permitted");
        assert_eq!(refused(&world, &admin, &body), expected);
    }
}

#[test]
fn oap_11_the_authorization_code_grant_must_have_a_redirect_uri() {
    let (world, admin) = world();
    let body = with(confidential(), "redirect_uris", json!([]));
    assert_eq!(
        refused(&world, &admin, &body),
        one("redirect_uris", "required")
    );
    let credentials = with(body, "grant_types", json!(["client_credentials"]));
    admin.client(&world, &credentials);
}

#[test]
fn oap_11_a_uri_obeys_the_rules_of_the_forms() {
    let (world, admin) = world();
    for field in ["redirect_uris", "post_logout_redirect_uris"] {
        for uri in [
            "",
            "http://app.example.com/cb",
            "http://localhost.example.com/cb",
            "http://127.0.0.1.example.com/cb",
            "http://127.0.0.1:80@example.com/cb",
            "https://user@app.example.com/cb",
            "https://*.example.com/cb",
            "https://app.example.com/cb#top",
            "HTTPS://app.example.com/cb",
            "myapp:/cb",
            "javascript:alert(1)",
        ] {
            let body = with(
                confidential(),
                field,
                json!(["https://ok.example.com", uri]),
            );
            let expected = one(field, "invalid");
            assert_eq!(refused(&world, &admin, &body), expected, "{uri}");
        }
        let long = format!("https://app.example.com/{}", "a".repeat(2_048));
        let body = with(confidential(), field, json!([long]));
        assert_eq!(refused(&world, &admin, &body), one(field, "too_long"));
    }
}

/// RFC 6749, section 3.1: a parameter occurs one time only.
#[test]
fn oap_11_a_redirect_uri_has_no_parameter_that_the_server_adds() {
    let (world, admin) = world();
    let (path, _) = admin.client(&world, &public());
    let assert_refused = |field: &str, query: &str| {
        for start in [
            "https://app.example.com/cb",
            "http://localhost:3000",
            "com.example.app:/cb",
        ] {
            let uri = format!("{start}?{query}");
            let body = json!({field: ["https://ok.example.com", uri]});
            let answer = admin.patch(&world, &path, &body);
            assert_eq!(answer.fields(), [(field, "not_permitted")], "{uri}");
            let body = with(public(), field, body[field].clone());
            let expected = one(field, "not_permitted");
            assert_eq!(refused(&world, &admin, &body), expected, "{uri}");
        }
    };
    for query in [
        "code=1",
        "state=1",
        "iss=1",
        "error=1",
        "error_description=1",
        "code",
        "code=",
        "x=1&state=a&y=2",
        "&&iss",
        "%63ode=1",
        "error%5Fdescription=1",
        "error%5fdescription",
        // An incorrect field does not hide a different field.
        "%FF=1&x&state=1",
    ] {
        assert_refused("redirect_uris", query);
    }
    for query in ["state=1", "state", "x=1&st%61te=2"] {
        assert_refused("post_logout_redirect_uris", query);
    }
    let permitted = json!([
        "https://app.example.com/code?tenant=1",
        "https://app.example.com/cb?",
        "https://app.example.com/cb?Code=1&codes=1&x=code&my_state=1",
        // A plus sign is a space, and the server decodes a name one time.
        "https://app.example.com/cb?+code=1&state+=1",
        "https://app.example.com/cb?%2563ode=1",
    ]);
    admin.client(&world, &with(public(), "redirect_uris", permitted));
    // The redirect after a logout has only the state.
    let logout = json!(["https://app.example.com/bye?code=1&iss=2&error=3&error_description=4"]);
    admin.client(&world, &with(public(), "post_logout_redirect_uris", logout));
}

#[test]
fn oap_11_only_a_public_client_can_have_a_private_use_uri() {
    let (world, admin) = world();
    for field in ["redirect_uris", "post_logout_redirect_uris"] {
        let uris = json!(["com.example.app:/callback"]);
        let body = with(confidential(), field, uris.clone());
        let expected = one(field, "not_permitted");
        assert_eq!(refused(&world, &admin, &body), expected);
        admin.client(&world, &with(public(), field, uris));
    }
}

#[test]
fn oap_11_each_list_has_its_maximum() {
    let (world, admin) = world();
    let uris = |count: usize| -> Value {
        let uris = (0..count).map(|n| format!("https://app.example.com/{n}"));
        uris.collect()
    };
    let scopes = |count: usize| -> Value { (0..count).map(|n| format!("s{n}")).collect() };
    for (field, full, too_many) in [
        ("redirect_uris", uris(20), uris(21)),
        ("post_logout_redirect_uris", uris(20), uris(21)),
        ("scopes", scopes(100), scopes(101)),
    ] {
        let body = with(confidential(), field, too_many);
        assert_eq!(refused(&world, &admin, &body), one(field, "too_many"));
        let (path, _) = admin.client(&world, &with(confidential(), field, full.clone()));
        let stored = &admin.get(&world, &path).body[field];
        assert_eq!(
            stored.as_array().unwrap().len(),
            full.as_array().unwrap().len()
        );
    }
    let resources: Vec<String> = (0..101)
        .map(|n| {
            admin
                .resource(&world, &format!("https://{n}.example.com"))
                .1
        })
        .collect();
    let body = with(confidential(), "resources", json!(resources));
    assert_eq!(refused(&world, &admin, &body), one("resources", "too_many"));
    admin.client(&world, &with(body, "resources", json!(resources[..100])));
}

#[test]
fn oap_11_a_duplicate_in_a_list_is_stored_one_time() {
    let (world, admin) = world();
    let body = with(confidential(), "scopes", json!(["b", "a", "b"]));
    let (_, created) = admin.client(&world, &body);
    assert_eq!(created["client"]["scopes"], json!(["a", "b"]));
}

#[test]
fn oap_11_a_scope_has_the_characters_of_rfc_6749_and_128_bytes() {
    let (world, admin) = world();
    let body = |scope: &str| with(confidential(), "scopes", json!([scope]));
    for scope in ["", "a b", "a\"b", "a\\b", "a\u{7f}", "\t", "é", "a\0"] {
        let expected = one("scopes", "invalid");
        assert_eq!(refused(&world, &admin, &body(scope)), expected, "{scope:?}");
    }
    let long = "a".repeat(129);
    assert_eq!(
        refused(&world, &admin, &body(&long)),
        one("scopes", "too_long")
    );
    let all: String = (0x21..=0x7e)
        .map(char::from)
        .filter(|c| !matches!(c, '"' | '\\'))
        .collect();
    admin.client(&world, &body(&all));
    admin.client(&world, &body(&"a".repeat(128)));
}

#[test]
fn oap_11_an_unknown_or_malformed_resource_gives_a_field_error() {
    let (world, admin) = world();
    let (_, known) = admin.resource(&world, "https://api.example.com");
    let unknown = "0193a5e2-7c3b-7d4e-8f1a-2b3c4d5e6f70";
    let body = with(confidential(), "resources", json!([known, "x"]));
    assert_eq!(refused(&world, &admin, &body), one("resources", "invalid"));
    let body = with(confidential(), "resources", json!([known, unknown]));
    let answer = admin.post(&world, CLIENTS, &body);
    assert_eq!(answer.fields(), [("resources", "unknown")]);
    let (path, created) = admin.client(&world, &confidential());
    let change = json!({"name": "New", "resources": [unknown]});
    let answer = admin.patch(&world, &path, &change);
    assert_eq!(answer.fields(), [("resources", "unknown")]);
    assert_eq!(admin.get(&world, &path).body, created["client"]);
}

#[test]
fn oap_11_the_policy_the_subject_type_and_the_format_have_known_values() {
    let (world, admin) = world();
    for field in ["consent_policy", "subject_type", "token_format"] {
        for value in ["", "x", "PUBLIC"] {
            let body = with(confidential(), field, json!(value));
            assert_eq!(refused(&world, &admin, &body), one(field, "invalid"));
        }
    }
}

#[test]
fn oap_2_the_life_of_a_token_obeys_the_limits_of_its_format() {
    let (world, admin) = world();
    let field = "token_lifetime";
    let body = |format: Value, life: u64| {
        let body = with(confidential(), "token_format", format);
        with(body, field, json!(life))
    };
    let too_long = u64::from(u32::MAX) + 61;
    for (format, correct, incorrect) in [
        (json!("jwt"), [60, 3_600], [0, 59, 3_601, too_long]),
        // With no format, a resource can give a JWT. Thus the strict limit applies.
        (json!(null), [60, 3_600], [0, 59, 3_601, too_long]),
        (json!("opaque"), [60, 86_400], [0, 59, 86_401, too_long]),
    ] {
        for life in correct {
            let (_, created) = admin.client(&world, &body(format.clone(), life));
            assert_eq!(created["client"][field], life);
        }
        for life in incorrect {
            let fields = refused(&world, &admin, &body(format.clone(), life));
            assert_eq!(fields, one(field, "out_of_range"), "{format} {life}");
        }
    }
}

#[test]
fn oap_11_an_answer_has_an_error_for_each_incorrect_field() {
    let (world, admin) = world();
    let body = json!({
        "name": "",
        "token_endpoint_auth_method": "none",
        "grant_types": ["authorization_code", "client_credentials"],
        "redirect_uris": ["http://app.example.com/"],
        "post_logout_redirect_uris": ["x"],
        "scopes": ["a b"],
        "resources": ["x"],
        "consent_policy": "x",
        "subject_type": "x",
        "token_format": "x",
        "token_lifetime": 1,
    });
    let found: BTreeSet<String> = refused(&world, &admin, &body)
        .into_iter()
        .map(|(field, _)| field)
        .collect();
    let mut expected: BTreeSet<String> = body.as_object().unwrap().keys().cloned().collect();
    expected.remove("token_endpoint_auth_method");
    assert_eq!(found, expected);
}

#[test]
fn oap_11_a_pairwise_client_has_one_sector_with_only_https() {
    let (world, admin) = world();
    let uris = |uris: Value| with(pairwise(), "redirect_uris", uris);
    for incorrect in [
        json!(["https://a.example.com/", "https://b.example.com/"]),
        json!(["https://a.example.com/", "http://localhost/"]),
        json!(["http://127.0.0.1/"]),
    ] {
        let fields = refused(&world, &admin, &uris(incorrect));
        assert_eq!(fields, one("redirect_uris", "not_permitted"));
    }
    // The sector comes from the redirect URIs. Thus one is necessary also for other grants.
    let none = with(
        uris(json!([])),
        "grant_types",
        json!(["client_credentials"]),
    );
    let fields = refused(&world, &admin, &none);
    assert_eq!(fields, one("redirect_uris", "required"));
    let two = json!(["https://a.example.com/1", "https://a.example.com:8443/2"]);
    let (_, created) = admin.client(&world, &uris(two));
    assert_eq!(created["client"]["subject_type"], "pairwise");
}

#[test]
fn oap_11_with_no_subject_key_version_the_server_creates_no_pairwise_client() {
    let world = World::with(|_| {});
    let admin = world.administrator(1, &["admin"]);
    let fields = refused(&world, &admin, &pairwise());
    assert_eq!(fields, one("subject_type", "not_configured"));
    admin.client(&world, &confidential());
}

#[test]
fn oap_11_an_update_that_changes_the_sector_gives_conflict() {
    let (world, admin) = world();
    let (path, created) = admin.client(&world, &pairwise());
    let other = json!({"redirect_uris": ["https://other.example.com/callback"]});
    let writes = world.racing.writes();
    assert_eq!(admin.patch(&world, &path, &other).code(), CONFLICT);
    assert_eq!(world.racing.writes(), writes);
    assert_eq!(admin.get(&world, &path).body, created["client"]);
    // The same host is the same sector.
    let same = json!({"redirect_uris": ["https://app.example.com:8443/other"]});
    assert_eq!(admin.patch(&world, &path, &same).status, 200);
    // A public client has no sector.
    let (path, _) = admin.client(&world, &confidential());
    assert_eq!(admin.patch(&world, &path, &other).status, 200);
}

#[test]
fn oap_11_no_update_changes_the_subject_type() {
    let (world, admin) = world();
    for (body, other) in [(pairwise(), "public"), (confidential(), "pairwise")] {
        let (path, created) = admin.client(&world, &body);
        let answer = admin.patch(&world, &path, &json!({"subject_type": other}));
        assert_eq!(answer.fields(), [("subject_type", "not_permitted")]);
        let same = json!({"subject_type": created["client"]["subject_type"]});
        assert_eq!(admin.patch(&world, &path, &same).status, 200);
        assert_eq!(admin.get(&world, &path).body, created["client"]);
    }
}

#[test]
fn oap_11_an_update_changes_only_one_secret_method_to_the_other() {
    let (world, admin) = world();
    let method = |method: &str| json!({"token_endpoint_auth_method": method});
    let (path, created) = admin.client(&world, &confidential());
    let secret = created["client_secret"].as_str().unwrap();
    let answer = admin.patch(&world, &path, &method("client_secret_post"));
    assert_eq!(
        answer.body["token_endpoint_auth_method"],
        "client_secret_post"
    );
    assert!(operates(&world, &path, secret));
    let expected = [("token_endpoint_auth_method", "not_permitted")];
    // The refused change of the method gives no second error for the grants.
    let answer = admin.patch(&world, &path, &method("none"));
    assert_eq!(answer.fields(), expected);
    let (path, _) = admin.client(&world, &public());
    let answer = admin.patch(&world, &path, &method("client_secret_basic"));
    assert_eq!(answer.fields(), expected);
    assert_eq!(admin.patch(&world, &path, &method("none")).status, 200);
}

#[test]
fn oap_11_an_absent_field_keeps_the_value_and_null_removes_a_value_that_can_be_empty() {
    let (world, admin) = world();
    let body = with(confidential(), "token_format", json!("opaque"));
    let body = with(body, "token_lifetime", json!(600));
    let body = with(body, "scopes", json!(["a", "b"]));
    let (path, created) = admin.client(&world, &body);
    world.advance(5);
    let change = json!({"token_format": null, "scopes": ["c"]});
    let changed = admin.patch(&world, &path, &change).body;
    let mut expected = with(created["client"].clone(), "scopes", json!(["c"]));
    expected["updated_at"] = json!(world.at(0));
    expected.as_object_mut().unwrap().remove("token_format");
    assert_eq!(changed, expected);
    let changed = admin.patch(&world, &path, &json!({"token_lifetime": null}));
    assert_eq!(changed.body.get("token_lifetime"), None);
    assert_eq!(admin.get(&world, &path).body, changed.body);
    for field in [
        "name",
        "token_endpoint_auth_method",
        "grant_types",
        "redirect_uris",
        "post_logout_redirect_uris",
        "scopes",
        "resources",
        "consent_policy",
        "subject_type",
    ] {
        let answer = admin.patch(&world, &path, &json!({field: null}));
        assert_eq!(answer.code(), (422, "validation_failed"), "{field}");
    }
}

#[test]
fn oap_11_an_update_examines_the_rules_for_the_merged_values() {
    let (world, admin) = world();
    let credentials = json!({
        "name": "Service",
        "token_endpoint_auth_method": "client_secret_basic",
        "grant_types": ["client_credentials"],
        "token_format": "opaque",
        "token_lifetime": 86_400,
    });
    let (path, _) = admin.client(&world, &credentials);
    let (native, _) = admin.client(&world, &public());
    for (path, change, expected) in [
        (
            &path,
            json!({"grant_types": ["authorization_code"]}),
            ("redirect_uris", "required"),
        ),
        (
            &path,
            json!({"token_format": "jwt"}),
            ("token_lifetime", "out_of_range"),
        ),
        (
            &path,
            json!({"redirect_uris": ["com.example.app:/cb"]}),
            ("redirect_uris", "not_permitted"),
        ),
        (
            &native,
            json!({"redirect_uris": []}),
            ("redirect_uris", "required"),
        ),
        (
            &native,
            json!({"grant_types": ["client_credentials"]}),
            ("grant_types", "not_permitted"),
        ),
        (&native, json!({"name": ""}), ("name", "required")),
        (&native, json!({"scopes": ["a b"]}), ("scopes", "invalid")),
    ] {
        let answer = admin.patch(&world, path, &change);
        assert_eq!(answer.fields(), [expected], "{change}");
    }
}

#[test]
fn oap_11_a_change_that_changes_nothing_writes_nothing_and_emits_no_event() {
    let (world, admin) = world();
    let body = with(confidential(), "scopes", json!(["a", "b"]));
    let (path, created) = admin.client(&world, &body);
    let writes = world.racing.writes();
    world.advance(5);
    for change in [
        json!({}),
        json!({"name": "Web", "scopes": ["b", "a", "b"], "token_format": null}),
        created["client"].clone(),
    ] {
        let answer = admin.patch(&world, &path, &change);
        assert_eq!(answer.body, created["client"], "{change}");
    }
    assert_eq!(world.racing.writes(), writes);
    assert_eq!(world.provider_events().len(), 1);
}

#[test]
fn oap_11_plt_2_each_action_emits_its_event_with_the_administrator_and_no_subject() {
    let (world, admin) = world();
    let (path, created) = admin.client(&world, &confidential());
    let id = &created["client"]["client_id"];
    let event = |fields: Value| json!({"client_id": id, "fields": fields});
    assert_eq!(
        world.last_event(),
        json!({"oauth_client_created": event(json!([]))})
    );
    let change = json!({
        "name": "New",
        "token_endpoint_auth_method": "client_secret_post",
        "grant_types": ["authorization_code"],
        "redirect_uris": ["https://new.example.com/"],
        "post_logout_redirect_uris": ["https://new.example.com/"],
        "scopes": ["openid"],
        "consent_policy": "first_party",
        "token_format": "jwt",
        "token_lifetime": 60,
    });
    assert_eq!(admin.patch(&world, &path, &change).status, 200);
    let fields: BTreeSet<&String> = change.as_object().unwrap().keys().collect();
    let last = world.last_event();
    let emitted = last["oauth_client_changed"]["fields"].as_array().unwrap();
    let emitted: BTreeSet<String> = emitted
        .iter()
        .map(|field| field.as_str().unwrap().to_owned())
        .collect();
    assert_eq!(emitted.iter().collect::<BTreeSet<_>>(), fields);
    let name = json!({"name": "Newer", "scopes": ["openid"]});
    assert_eq!(admin.patch(&world, &path, &name).status, 200);
    assert_eq!(
        world.last_event(),
        json!({"oauth_client_changed": event(json!(["name"]))})
    );
    let rotate = format!("{path}/rotate-secret");
    assert_eq!(admin.post(&world, &rotate, &json!({})).status, 200);
    assert_eq!(
        world.last_event(),
        json!({"oauth_client_secret_rotated": event(json!([]))})
    );
    assert_eq!(admin.delete(&world, &path).status, 204);
    assert_eq!(
        world.last_event(),
        json!({"oauth_client_deleted": event(json!([]))})
    );
    let events = world.provider_events();
    assert_eq!(events.len(), 5);
    for event in events {
        assert_eq!(event.actor, Actor::Administrator(admin.user));
        assert_eq!(event.subject, None);
    }
}

#[test]
fn oap_11_an_action_that_fails_emits_no_event() {
    let (world, admin) = world();
    let (path, _) = admin.client(&world, &confidential());
    let before = world.provider_events().len();
    world.racing.fail_writes();
    let rotate = format!("{path}/rotate-secret");
    for answer in [
        admin.post(&world, CLIENTS, &confidential()),
        admin.patch(&world, &path, &json!({"name": "New"})),
        admin.post(&world, &rotate, &json!({})),
        admin.delete(&world, &path),
    ] {
        assert!(answer.status >= 500, "{answer:?}");
    }
    assert_eq!(world.provider_events().len(), before);
}

#[test]
fn oap_11_after_a_rotation_the_old_secret_does_not_match() {
    let (world, admin) = world();
    let (path, created) = admin.client(&world, &confidential());
    let old = created["client_secret"].as_str().unwrap();
    let rotate = format!("{path}/rotate-secret");
    let rotated = admin.post(&world, &rotate, &json!({}));
    let new = rotated.body["client_secret"].as_str().unwrap();
    assert!(new.starts_with("pqo_") && new != old);
    assert!(operates(&world, &path, new) && !operates(&world, &path, old));
    assert_eq!(rotated.body.as_object().unwrap().len(), 1);
}

#[test]
fn oap_11_a_public_client_has_no_secret_to_rotate() {
    let (world, admin) = world();
    let (path, _) = admin.client(&world, &public());
    let rotate = format!("{path}/rotate-secret");
    let answer = admin.post(&world, &rotate, &json!({}));
    assert_eq!(answer.code(), CONFLICT);
    assert_eq!(world.provider_events().len(), 1);
}

/// Does `change` to the one client of `store`, as a different request does.
fn change_client(store: &MemoryStore, change: impl FnOnce(&mut StoredClient)) {
    let seen = now_or_never(store.list_clients(None, 1)).unwrap().unwrap();
    let mut new = seen[0].clone();
    change(&mut new);
    let micros = new.updated_at.unix_micros() + 1;
    new.updated_at = pqauth_types::Timestamp::from_unix_micros(micros).unwrap();
    let written = now_or_never(store.update_client(&seen[0], &new)).unwrap();
    assert_eq!(written, Ok(pqauth_oauth_provider::store::Written::Done));
}

#[test]
fn oap_11_two_updates_at_the_same_time_lose_no_change() {
    let (world, admin) = world();
    let (path, _) = admin.client(&world, &confidential());
    let mut first = true;
    world.racing.before_write(move |store| {
        if std::mem::take(&mut first) {
            change_client(store, |client| client.scopes = vec![String::from("other")]);
        }
    });
    let answer = admin.patch(&world, &path, &json!({"name": "New"}));
    assert_eq!(answer.status, 200, "{answer:?}");
    let client = admin.get(&world, &path).body;
    assert_eq!(client["name"], "New");
    assert_eq!(client["scopes"], json!(["other"]));
    assert_eq!(world.provider_events().len(), 2);
}

#[test]
fn oap_11_the_rules_apply_again_after_a_change_at_the_same_time() {
    let (world, admin) = world();
    let body = with(confidential(), "grant_types", json!(["client_credentials"]));
    let (path, _) = admin.client(&world, &body);
    world.racing.before_write(|store| {
        change_client(store, |client| client.grants.authorization_code = true);
    });
    // The removal was correct for the values that the request read first.
    let answer = admin.patch(&world, &path, &json!({"redirect_uris": []}));
    assert_eq!(answer.fields(), [("redirect_uris", "required")]);
}

#[test]
fn oap_11_an_update_gives_conflict_after_three_attempts() {
    let (world, admin) = world();
    let (path, _) = admin.client(&world, &confidential());
    let writes = world.racing.writes();
    world.racing.before_write(|store| {
        change_client(store, |client| client.name.push('x'));
    });
    let answer = admin.patch(&world, &path, &json!({"scopes": ["a"]}));
    assert_eq!(answer.code(), CONFLICT);
    assert_eq!(world.racing.writes(), writes + 3);
    assert_eq!(world.provider_events().len(), 1);
}

#[test]
fn oap_11_a_rotation_at_the_same_time_as_a_different_change_gives_conflict() {
    let (world, admin) = world();
    let (path, created) = admin.client(&world, &confidential());
    world.racing.before_write(|store| {
        change_client(store, |client| client.name.push('x'));
    });
    let answer = admin.post(&world, &format!("{path}/rotate-secret"), &json!({}));
    assert_eq!(answer.code(), CONFLICT);
    assert!(operates(
        &world,
        &path,
        created["client_secret"].as_str().unwrap()
    ));
}

#[test]
fn oap_11_a_client_that_is_gone_before_the_write_gives_not_found() {
    let (world, admin) = world();
    let rotate = |path: &str| admin.post(&world, &format!("{path}/rotate-secret"), &json!({}));
    let change = |path: &str| admin.patch(&world, path, &json!({"name": "New"}));
    let delete = |path: &str| admin.delete(&world, path);
    let actions: [&dyn Fn(&str) -> world::Answer; 3] = [&rotate, &change, &delete];
    for action in actions {
        world.racing.before_write(|_| {});
        let (path, _) = admin.client(&world, &confidential());
        let id = client_id(&path);
        world.racing.before_write(move |store| {
            let _ = now_or_never(store.delete_client(id)).unwrap();
        });
        assert_eq!(action(&path).code(), NOT_FOUND);
    }
}

#[test]
fn oap_11_an_unknown_client_gives_not_found_and_a_malformed_identifier_an_error() {
    let (world, admin) = world();
    for (id, expected) in [
        ("0193a5e2-7c3b-7d4e-8f1a-2b3c4d5e6f70", NOT_FOUND),
        ("x", (400, "malformed_request")),
    ] {
        let path = format!("{CLIENTS}/{id}");
        let rotate = format!("{path}/rotate-secret");
        for answer in [
            admin.get(&world, &path),
            admin.patch(&world, &path, &json!({"name": "New"})),
            admin.delete(&world, &path),
            admin.post(&world, &rotate, &json!({})),
        ] {
            assert_eq!(answer.code(), expected);
        }
    }
    assert_eq!(world.provider_events().len(), 0);
}

#[test]
fn oap_11_a_deleted_client_is_gone_and_the_other_clients_stay() {
    let (world, admin) = world();
    let (path, _) = admin.client(&world, &confidential());
    let (other, _) = admin.client(&world, &public());
    assert_eq!(admin.delete(&world, &path).status, 204);
    assert_eq!(admin.get(&world, &path).code(), NOT_FOUND);
    assert_eq!(admin.delete(&world, &path).code(), NOT_FOUND);
    assert_eq!(admin.get(&world, &other).status, 200);
}

#[test]
fn api_8_the_list_gives_each_client_one_time_across_pages() {
    let (world, admin) = world();
    let mut all = Vec::new();
    for n in 0..5 {
        let name = json!(format!("Client {n}"));
        let (_, created) = admin.client(&world, &with(confidential(), "name", name));
        all.push(created["client"].clone());
        world.advance(1);
    }
    let mut found = Vec::new();
    let mut path = format!("{CLIENTS}?limit=2");
    let mut sizes = Vec::new();
    loop {
        let page = admin.get(&world, &path).body;
        let clients = page["clients"].as_array().unwrap().clone();
        sizes.push(clients.len());
        found.extend(clients);
        let Some(cursor) = page.get("next_cursor") else {
            break;
        };
        path = format!("{CLIENTS}?limit=2&cursor={}", cursor.as_str().unwrap());
    }
    assert_eq!(sizes, [2, 2, 1]);
    assert_eq!(found, all);
    for (query, expected) in [
        ("limit=0", ("limit", "out_of_range")),
        ("limit=201", ("limit", "out_of_range")),
        ("limit=x", ("limit", "invalid")),
        ("cursor=x", ("cursor", "invalid")),
        ("cursor=eA", ("cursor", "invalid")),
    ] {
        let answer = admin.get(&world, &format!("{CLIENTS}?{query}"));
        assert_eq!(answer.fields(), [expected], "{query}");
    }
}

#[test]
fn oap_11_only_the_creation_and_the_rotation_show_the_secret() {
    let (world, admin) = world();
    let (path, created) = admin.client(&world, &confidential());
    let first = created["client_secret"].as_str().unwrap().to_owned();
    let rotate = format!("{path}/rotate-secret");
    let rotated = admin.post(&world, &rotate, &json!({})).body;
    let second = rotated["client_secret"].as_str().unwrap().to_owned();
    let mut texts = vec![
        created["client"].to_string(),
        admin.get(&world, &path).body.to_string(),
        admin.get(&world, CLIENTS).body.to_string(),
        admin
            .patch(&world, &path, &json!({"name": "New"}))
            .body
            .to_string(),
        admin
            .patch(&world, &path, &json!({"name": ""}))
            .body
            .to_string(),
        admin.delete(&world, &path).body.to_string(),
        format!("{:?}", world.events.events()),
    ];
    for event in world.events.events() {
        texts.push(serde_json::to_string(&event).unwrap());
    }
    let parsed: pqauth_oauth_provider::CreatedClient =
        serde_json::from_value(created.clone()).unwrap();
    texts.push(format!("{parsed:?}"));
    let parsed: pqauth_oauth_provider::RotatedSecret = serde_json::from_value(rotated).unwrap();
    texts.push(format!("{parsed:?}"));
    texts.push(format!("{:?}", world.racing.store));
    for secret in [first, second] {
        let token = SecretToken::parse(TokenKind::OAuthClientSecret, &secret).unwrap();
        let digest = format!("{:?}", token::digest(&token).as_bytes());
        for text in &texts {
            assert!(!text.contains(&secret[4..]), "{text}");
        }
        // The digest is also not in an answer, an event or a `Debug` form of an output.
        for text in &texts[..texts.len() - 1] {
            assert!(!text.contains(&digest), "{text}");
        }
    }
}
