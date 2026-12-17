//! `GET` and `POST /oauth2/authorize` (OAP-7, API-5).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod world;

use pqauth_core::ConfigProblem;
use pqauth_core::feature::FeatureId;
use pqauth_core::session::SessionStore as _;
use pqauth_oauth_provider::store::{OAuthProviderStore as _, RequestPrompt};
use pqauth_oauth_provider::{OAuthProviderConfig, OAuthProviderFeature};
use pqauth_testkit::{TestPorts, now_or_never};
use pqauth_tokens::{SignToken as _, TokensConfig, TokensFeature};
use pqauth_types::ChallengeId;
use serde_json::{Value, json};
use world::flow::{API, CALLBACK, Client, PAGE, Params, Redirect, STATE, Visitor, pairs, pkce};
use world::{ISSUER, World, public, with};

type Stored = (
    pqauth_core::challenge::Challenge,
    pqauth_oauth_provider::store::AuthorizationRequest,
);

fn stored(world: &World, id: &str) -> Stored {
    let id: ChallengeId = id.parse().unwrap();
    let found = now_or_never(world.ports.store.find_authorization_request(id));
    found.unwrap().unwrap().unwrap()
}

/// The redirect must go to the client with exactly this error, the state and the issuer.
fn assert_client_error(answer: &Redirect, error: &str, name: &str) {
    assert_eq!((answer.status, answer.target()), (303, CALLBACK), "{name}");
    let expected = [("error", error), ("iss", ISSUER), ("state", STATE)]
        .map(|(name, value)| (name.to_owned(), value.to_owned()));
    assert_eq!(pairs(&answer.location), expected, "{name}");
}

/// The redirect must go to the authorization page with exactly this error.
fn assert_page_error(answer: &Redirect, error: &str, name: &str) {
    let expected = format!("{PAGE}?error={error}");
    assert_eq!(
        (answer.status, &answer.location),
        (303, &expected),
        "{name}"
    );
    assert_eq!(answer.cookies, [""; 0], "{name}");
}

#[test]
fn oap_7_a_correct_request_goes_to_the_page_with_its_identifier() {
    let world = World::new();
    let client = world.client();
    let params = Params::new(&client)
        .set("scope", "project:read openid openid email")
        .add("nonce", "n-1 ~")
        .add("prompt", "login consent")
        .add("max_age", "60")
        .add("resource", API)
        .add("response_mode", "query");
    for post in [false, true] {
        let visitor = Visitor::new();
        let answer = if post {
            visitor.authorize_form(&world, &params)
        } else {
            visitor.authorize(&world, &params)
        };
        let (challenge, request) = stored(&world, &answer.request());
        assert_eq!(challenge.created_at, world.at(0));
        assert_eq!(challenge.expires_at, world.at(30 * 60));
        assert!(challenge.user_id.is_none() && challenge.secret_digest.is_none());
        assert_eq!(request.client_id.to_string(), client.id);
        assert_eq!(request.redirect_uri, CALLBACK);
        let resource = request.resource_id.map(|id| id.to_string());
        assert_eq!(resource.as_ref(), Some(&client.resource));
        assert_eq!(request.scopes, ["email", "openid", "project:read"]);
        assert_eq!(request.state.as_deref(), Some(STATE));
        assert_eq!(request.code_challenge, [7; 32]);
        assert_eq!(request.nonce.as_deref(), Some("n-1 ~"));
        assert_eq!(request.prompt, Some(RequestPrompt::LoginConsent));
        assert_eq!(request.max_age, Some(60));
    }
}

#[test]
fn oap_7_no_redirect_goes_to_a_uri_that_is_not_registered() {
    let world = World::new();
    let client = world.client();
    let params = || Params::new(&client);
    let client_errors = [
        ("no client", params().without("client_id")),
        ("an empty client", params().set("client_id", "")),
        ("a malformed client", params().set("client_id", "x")),
        (
            "an uppercase client",
            params().set("client_id", &client.id.to_uppercase()),
        ),
        (
            "an unknown client",
            params().set("client_id", &client.resource),
        ),
        ("two clients", params().add("client_id", &client.id)),
    ];
    let uri_errors = [
        ("no URI", params().without("redirect_uri")),
        ("two URIs", params().add("redirect_uri", CALLBACK)),
        (
            "two different URIs",
            params().add("redirect_uri", "https://evil.example"),
        ),
    ];
    let visitor = Visitor::new();
    for (name, params) in client_errors {
        let answer = visitor.authorize(&world, &params);
        assert_page_error(&answer, "invalid_client", name);
        let answer = visitor.authorize_form(&world, &params);
        assert_page_error(&answer, "invalid_client", name);
    }
    for (name, params) in uri_errors {
        let answer = visitor.authorize(&world, &params);
        assert_page_error(&answer, "invalid_redirect_uri", name);
    }
    for uri in [
        "",
        "/callback",
        "https://evil.example/callback",
        "https://app.example.com",
        "https://app.example.com/",
        "https://app.example.com/callback/",
        "https://app.example.com/callback?x=1",
        "https://app.example.com/callback#x",
        "https://app.example.com/callback ",
        "https://app.example.com/Callback",
        "https://app.example.com:443/callback",
        "https://app.example.com@evil.example/callback",
        "https://app.example.com/callback\r\nset-cookie: a=b",
        "http://app.example.com/callback",
        "javascript:alert(1)",
        // The URI of the logout is not a redirect URI.
        "https://app.example.com/bye",
    ] {
        // The request also has a different error. The check of the URI comes first.
        let params = params().set("redirect_uri", uri).set("prompt", "x");
        let answer = visitor.authorize(&world, &params);
        assert_page_error(&answer, "invalid_redirect_uri", uri);
        let answer = visitor.authorize_form(&world, &params);
        assert_page_error(&answer, "invalid_redirect_uri", uri);
    }
}

#[test]
fn oap_7_each_other_error_goes_to_the_client_with_the_state_and_the_issuer() {
    let world = World::new();
    let client = world.client();
    let params = || Params::new(&client);
    let long = "n".repeat(1_025);
    let mut cases = vec![
        (
            "unsupported_response_type",
            params().set("response_type", "token"),
        ),
        (
            "unsupported_response_type",
            params().set("response_type", "code id_token"),
        ),
        (
            "unsupported_response_type",
            params().set("response_type", "CODE"),
        ),
        ("request_not_supported", params().add("request", "e30.e30.")),
        (
            "request_uri_not_supported",
            params().add("request_uri", "https://x.example"),
        ),
        (
            "invalid_target",
            params().add("resource", "https://other.example"),
        ),
        (
            "invalid_target",
            params().add("resource", "https://api.example.com/"),
        ),
        ("invalid_target", params().add("resource", "not a URI")),
        ("invalid_target", params().add("resource", "\u{0}")),
        (
            "invalid_target",
            params().add("resource", API).add("resource", API),
        ),
        (
            "invalid_target",
            params().add("resource", API).add("resource", ISSUER),
        ),
        ("invalid_scope", params().set("scope", "unknown")),
        // The scope of the resource, but the resource is the issuer.
        ("invalid_scope", params().set("scope", "project:read")),
        // The client does not have the scope.
        (
            "invalid_scope",
            params().set("scope", "project:write").add("resource", API),
        ),
        // The resource does not define the scope.
        (
            "invalid_scope",
            params().set("scope", "other").add("resource", API),
        ),
        ("invalid_scope", params().without("scope")),
        ("invalid_scope", params().set("scope", "  ")),
    ];
    for (name, value) in [
        ("response_type", ""),
        ("code_challenge", ""),
        ("code_challenge_method", ""),
        ("code_challenge_method", "plain"),
        ("code_challenge_method", "s256"),
        ("response_mode", "fragment"),
        ("response_mode", "form_post"),
        ("nonce", long.as_str()),
        ("nonce", "a\u{0}b"),
        ("nonce", "\u{e9}"),
        ("prompt", "x"),
        ("prompt", "none login"),
        ("prompt", "consent none"),
        ("prompt", "login x"),
        ("prompt", "LOGIN"),
        ("max_age", "-1"),
        ("max_age", "+1"),
        ("max_age", "1.5"),
        ("max_age", "x"),
        ("max_age", "4294967296"),
    ] {
        cases.push(("invalid_request", params().set(name, value)));
    }
    let whole = pkce();
    for challenge in [
        &whole[..42],
        &format!("{whole}A"),
        &format!("{whole}="),
        &format!("{}+", &whole[..42]),
        // The last character has bits that are not zero. Thus the text is not canonical.
        &format!("{}d", &whole[..42]),
        &"A".repeat(86),
    ] {
        cases.push(("invalid_request", params().set("code_challenge", challenge)));
    }
    let visitor = Visitor::new();
    for (error, params) in cases {
        let name = format!("{error}: {}", params.encode());
        assert_client_error(&visitor.authorize(&world, &params), error, &name);
        assert_client_error(&visitor.authorize_form(&world, &params), error, &name);
    }
    assert!(visitor.cookie.borrow().is_none());
}

#[test]
fn oap_7_a_client_without_the_code_grant_gets_unauthorized_client() {
    let world = World::new();
    let grants = json!(["client_credentials"]);
    let client = world.client_with(|body| with(body, "grant_types", grants));
    let answer = Visitor::new().authorize(&world, &Params::new(&client));
    assert_client_error(&answer, "unauthorized_client", "the grant");
}

#[test]
fn oap_7_a_parameter_that_occurs_two_times_gives_an_error() {
    let world = World::new();
    let client = world.client();
    let base = Params::new(&client)
        .add("nonce", "n")
        .add("prompt", "login")
        .add("max_age", "1")
        .add("response_mode", "query");
    let visitor = Visitor::new();
    for name in [
        "response_type",
        "code_challenge",
        "code_challenge_method",
        "scope",
        "nonce",
        "prompt",
        "max_age",
        "response_mode",
    ] {
        let (_, value) = base.0.iter().find(|(other, _)| other == name).unwrap();
        // The same value, an empty value, and a name with a percent-encoded character.
        let params = base.clone().add(name, value);
        assert_client_error(&visitor.authorize(&world, &params), "invalid_request", name);
        let params = base.clone().add(name, "");
        assert_client_error(
            &visitor.authorize_form(&world, &params),
            "invalid_request",
            name,
        );
        let (first, rest) = name.split_at(1);
        let byte = first.as_bytes()[0];
        let query = format!("%{byte:02x}{rest}=x&{}", base.encode());
        let answer = visitor.authorize_query(&world, &query);
        assert_client_error(&answer, "invalid_request", &query);
    }
    // The server does not support these parameters. One with no value is the same as none.
    for name in ["request", "request_uri"] {
        let once = base.clone().add(name, "");
        visitor.start(&world, &once);
        for value in ["", "x"] {
            let params = once.clone().add(name, value);
            assert_client_error(&visitor.authorize(&world, &params), "invalid_request", name);
            let answer = visitor.authorize_form(&world, &params);
            assert_client_error(&answer, "invalid_request", name);
        }
        let params = base.clone().add(name, "a").add(name, "b");
        assert_client_error(&visitor.authorize(&world, &params), "invalid_request", name);
    }
    // The server cannot know which state is correct. Thus the redirect has none.
    let query = format!("{}&stat%65=other", base.encode());
    let answer = visitor.authorize_query(&world, &query);
    let expected = format!("{CALLBACK}?error=invalid_request&iss=https%3A%2F%2Fapp.example%2Fauth");
    assert_eq!((answer.status, answer.location), (303, expected));
    // The server ignores an unknown parameter.
    let params = base
        .add("extra", "1")
        .add("extra", "2")
        .add("ui_locales", "de");
    visitor.start(&world, &params);
}

#[test]
fn oap_7_the_state_comes_back_without_a_change_or_not_at_all() {
    let world = World::new();
    let client = world.client();
    let visitor = Visitor::new();
    let all: String = (b' '..=b'~').map(char::from).collect();
    let longest = "s".repeat(1_024);
    for state in [all.as_str(), longest.as_str(), "a=b&code=x&iss=y", "%25+"] {
        let params = Params::new(&client).set("state", state).set("prompt", "x");
        let answer = visitor.authorize(&world, &params);
        assert_eq!(answer.query()["state"], state);
        assert_eq!(answer.query()["error"], "invalid_request");
        let params = Params::new(&client).set("state", state);
        let (_, request) = stored(&world, &visitor.start(&world, &params));
        assert_eq!(request.state.as_deref(), Some(state));
    }
    let without_state = |params: &Params, error: &str| {
        let query = visitor.authorize(&world, params).query();
        assert_eq!(query.get("error").map(String::as_str), Some(error));
        assert_eq!(query.len(), 2, "{query:?}");
        assert_eq!(query["iss"], ISSUER);
    };
    for state in [&"s".repeat(1_025), "a\u{0}", "a\nb", "\u{e9}", "\u{7f}"] {
        without_state(&Params::new(&client).set("state", state), "invalid_request");
    }
    let no_state = Params::new(&client).without("state").set("scope", "x");
    without_state(&no_state, "invalid_scope");
    // A value with no character is the same as no value (RFC 6749, section 3.1).
    let params = Params::new(&client).set("state", "").add("nonce", "");
    let (_, request) = stored(&world, &visitor.start(&world, &params));
    assert_eq!((request.state, request.nonce), (None, None));
}

#[test]
fn oap_7_the_longest_nonce_is_permitted() {
    let world = World::new();
    let client = world.client();
    let nonce = "n".repeat(1_024);
    let params = Params::new(&client).add("nonce", &nonce);
    let (_, request) = stored(&world, &Visitor::new().start(&world, &params));
    assert_eq!(request.nonce, Some(nonce));
}

/// A client with each form of a redirect URI.
fn native(world: &World, uris: &Value) -> Client {
    world.client_with(|body| {
        let native = with(public(), "redirect_uris", uris.clone());
        let native = with(native, "resources", body["resources"].clone());
        with(native, "scopes", body["scopes"].clone())
    })
}

#[test]
fn oap_7_the_redirect_keeps_the_text_of_the_registered_uri() {
    let world = World::new();
    let uris = json!([
        "https://app.example.com",
        "https://app.example.com/cb?tenant=1&x=%2F",
        "https://app.example.com/cb?",
        "http://127.0.0.1/cb",
        "com.example.app:/cb",
    ]);
    let client = native(&world, &uris);
    let visitor = Visitor::new();
    for (uri, start) in [
        ("https://app.example.com", "https://app.example.com?"),
        (
            "https://app.example.com/cb?tenant=1&x=%2F",
            "https://app.example.com/cb?tenant=1&x=%2F&",
        ),
        ("https://app.example.com/cb?", "https://app.example.com/cb?"),
        // RFC 8252: the port of a loopback URI is not registered.
        ("http://127.0.0.1:51234/cb", "http://127.0.0.1:51234/cb?"),
        ("com.example.app:/cb", "com.example.app:/cb?"),
    ] {
        let params = Params::with_redirect(&client, uri).set("state", "a b");
        let answer = visitor.authorize(&world, &params.clone().set("prompt", "x"));
        let rest = "error=invalid_request&state=a+b&iss=https%3A%2F%2Fapp.example%2Fauth";
        assert_eq!(answer.location, format!("{start}{rest}"));
        let (_, request) = stored(&world, &visitor.start(&world, &params));
        assert_eq!(request.redirect_uri, uri);
    }
}

#[test]
fn oap_7_the_server_ignores_a_scope_that_the_request_cannot_have() {
    let world = World::new();
    let client = world.client();
    let visitor = Visitor::new();
    let scopes = |client: &Client, scope: Option<&str>, resource: Option<&str>| {
        let mut params = Params::new(client).without("scope");
        for (name, value) in [("scope", scope), ("resource", resource)] {
            if let Some(value) = value {
                params = params.add(name, value);
            }
        }
        stored(&world, &visitor.start(&world, &params)).1.scopes
    };
    let all = "openid profile email offline_access project:read project:write other x";
    let api = Some(API);
    assert_eq!(
        scopes(&client, Some(all), None),
        ["email", "offline_access", "openid"]
    );
    assert_eq!(
        scopes(&client, Some(all), api),
        ["email", "offline_access", "openid", "project:read"]
    );
    // With no scope, the request has the scopes of the resource that the client also has.
    assert_eq!(scopes(&client, None, api), ["project:read"]);
    assert_eq!(scopes(&client, Some(""), api), ["project:read"]);

    let grants = json!({"grant_types": ["authorization_code"]});
    assert_eq!(
        client.admin.patch(&world, &client.path, &grants).status,
        200
    );
    assert_eq!(scopes(&client, Some(all), None), ["email", "openid"]);
    let only = Params::new(&client).set("scope", "offline_access");
    assert_client_error(
        &visitor.authorize(&world, &only),
        "invalid_scope",
        "offline",
    );
}

#[test]
fn oap_7_the_issuer_is_the_resource_of_a_request_with_no_resource() {
    let world = World::new();
    let client = world.client();
    let visitor = Visitor::new();
    let resource = |params: &Params| {
        let (_, request) = stored(&world, &visitor.start(&world, params));
        request.resource_id.map(|id| id.to_string())
    };
    let params = || Params::new(&client);
    assert_eq!(resource(&params()), None);
    assert_eq!(resource(&params().add("resource", ISSUER)), None);
    assert_eq!(resource(&params().add("resource", "")), None);
    let of_api = resource(&params().add("resource", API));
    assert_eq!(of_api.as_ref(), Some(&client.resource));
    // A resource that exists, but that the client does not have.
    client.admin.resource(&world, "https://second.example.com");
    let other = params().add("resource", "https://second.example.com");
    assert_client_error(
        &visitor.authorize(&world, &other),
        "invalid_target",
        "other",
    );
}

#[test]
fn oap_7_the_prompt_and_the_maximum_age_have_one_form_in_the_store() {
    let world = World::new();
    let client = world.client();
    let visitor = Visitor::new();
    for (text, prompt) in [
        ("none", RequestPrompt::None),
        ("login", RequestPrompt::Login),
        ("select_account", RequestPrompt::Login),
        ("login select_account", RequestPrompt::Login),
        ("consent", RequestPrompt::Consent),
        ("consent login", RequestPrompt::LoginConsent),
        ("select_account consent", RequestPrompt::LoginConsent),
    ] {
        let params = Params::new(&client).add("prompt", text);
        let (_, request) = stored(&world, &visitor.start(&world, &params));
        assert_eq!(request.prompt, Some(prompt), "{text}");
    }
    for (text, max_age) in [("0", Some(0)), ("4294967295", Some(u32::MAX)), ("", None)] {
        let params = Params::new(&client).add("max_age", text).add("prompt", "");
        let (_, request) = stored(&world, &visitor.start(&world, &params));
        assert_eq!((request.max_age, request.prompt), (max_age, None), "{text}");
    }
}

#[test]
fn oap_7_a_valid_cookie_stays_and_an_invalid_one_gets_a_new_value() {
    let world = World::new();
    let client = world.client();
    let params = Params::new(&client);
    let visitor = Visitor::new();
    let first = visitor.authorize(&world, &params);
    let value = visitor.cookie.borrow().clone().unwrap();
    assert!(value.starts_with("pqc_"), "{value}");
    let header = format!(
        "__Host-pqauth_authorize={value}; Path=/; Max-Age=1800; Secure; HttpOnly; SameSite=Lax"
    );
    assert_eq!(first.cookies, core::slice::from_ref(&header));
    let second = visitor.authorize(&world, &params);
    // The same value. The life of the cookie starts again.
    assert_eq!(second.cookies, [header]);
    let digest = |answer: &Redirect| {
        let (_, request) = stored(&world, &answer.request());
        *request.binding_digest.as_bytes()
    };
    assert_eq!(digest(&first), digest(&second));
    for other in ["x", "pqs_AAAA", &format!("{value}A"), &value.to_uppercase()] {
        *visitor.cookie.borrow_mut() = Some(other.to_owned());
        let answer = visitor.authorize(&world, &params);
        let new = visitor.cookie.borrow().clone().unwrap();
        assert!(
            new.starts_with("pqc_") && new != value && new != other,
            "{new}"
        );
        assert_ne!(digest(&answer), digest(&first));
    }
}

#[test]
fn api_4_oap_7_a_request_of_a_different_site_reads_and_changes_no_session() {
    let world = World::new();
    let client = world.client();
    let user = world.user(2, &[]);
    let visitor = world.visitor(user);
    let seen = |world: &World| {
        let sessions = now_or_never(world.ports.store.list_sessions(user, world.at(0)));
        sessions.unwrap().unwrap()[0].0.last_seen_at
    };
    let before = seen(&world);
    world.advance(86_400);
    let params = Params::new(&client);
    for answer in [
        visitor.authorize_form(&world, &params),
        visitor.authorize(&world, &params),
    ] {
        answer.request();
        assert_eq!(answer.cookies.len(), 1, "{answer:?}");
    }
    assert_eq!(seen(&world), before);
}

#[test]
fn oap_7_a_failure_of_the_server_is_also_a_redirect() {
    let world = World::new();
    let client = world.client();
    world.racing.fail_writes();
    let visitor = Visitor::new();
    let answer = visitor.authorize(&world, &Params::new(&client));
    assert_client_error(&answer, "server_error", "the write fails");
    world.racing.fail_reads();
    let answer = visitor.authorize(&world, &Params::new(&client));
    assert_page_error(&answer, "server_error", "the client is not known");
}

/// Signs an ID token for the audience `client`.
fn id_token(world: &World, client: &str) -> String {
    let claims = json!({"aud": client, "sub": "u-1"});
    let claims = claims.as_object().unwrap().clone();
    let life = core::time::Duration::from_mins(10);
    let signed = now_or_never(world.auth.sign_token("JWT", life, claims));
    signed.unwrap().unwrap().expose_secret().clone()
}

#[test]
fn oap_14_the_request_keeps_the_subject_of_the_hint() {
    let world = World::new();
    let client = world.client();
    let visitor = Visitor::new();
    let token = id_token(&world, &client.id);
    let params = Params::new(&client).add("id_token_hint", &token);
    for answer in [
        visitor.authorize(&world, &params),
        visitor.authorize_form(&world, &params),
    ] {
        let (_, request) = stored(&world, &answer.request());
        assert_eq!(request.hint_subject.as_deref(), Some("u-1"));
    }
    let empty = Params::new(&client).add("id_token_hint", "");
    let (_, request) = stored(&world, &visitor.start(&world, &empty));
    assert_eq!(request.hint_subject, None);
}

#[test]
fn oap_14_an_incorrect_hint_gives_invalid_request_to_the_client() {
    let world = World::new();
    let client = world.client();
    let (_, other) = client.admin.client(&world, &world::confidential());
    let other = other["client"]["client_id"].as_str().unwrap();
    let token = id_token(&world, &client.id);
    let visitor = Visitor::new();
    let params = |hint: &str| Params::new(&client).add("id_token_hint", hint);
    for (name, params) in [
        ("no token", params("x")),
        ("no signature", params(token.rsplit_once('.').unwrap().0)),
        ("a different client", params(&id_token(&world, other))),
        ("two hints", params(&token).add("id_token_hint", &token)),
    ] {
        let answer = visitor.authorize(&world, &params);
        assert_client_error(&answer, "invalid_request", name);
        let answer = visitor.authorize_form(&world, &params);
        assert_client_error(&answer, "invalid_request", name);
    }
    assert!(visitor.cookie.borrow().is_none());
}

fn problems(page: &str) -> Vec<ConfigProblem> {
    let ports = TestPorts::new();
    let store = ports.store.clone();
    let config = OAuthProviderConfig::new(page);
    let built = pqauth_testkit::builder(&ports)
        .unwrap()
        .feature(OAuthProviderFeature::new(config, store.clone()))
        .feature(TokensFeature::new(TokensConfig::new([]), store))
        .build();
    built.map_or_else(|error| error.problems().to_vec(), |_| Vec::new())
}

#[test]
fn oap_7_the_build_refuses_an_incorrect_authorization_page() {
    for page in ["/", "/authorize", "/app/oauth-2/authorize.html"] {
        assert_eq!(problems(page), [], "{page}");
    }
    let expected = ConfigProblem::SettingOutOfRange {
        feature: FeatureId::OAuthProvider,
        setting: "authorization_page",
    };
    for page in [
        "",
        "authorize",
        "//evil.example/authorize",
        "https://app.example/authorize",
        "/authorize?x=1",
        "/authorize#x",
        "/a b",
        "/%2e%2e/x",
        "/a\\b",
        "/caf\u{e9}",
    ] {
        assert_eq!(problems(page), core::slice::from_ref(&expected), "{page}");
    }
}
