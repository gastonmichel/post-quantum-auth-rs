//! `POST /oauth2/token`: the authentication of the client, the authorization code grant and the
//! claims of the tokens (OAP-2, OAP-3, OAP-5, OAP-11, OAP-12).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod world;

use core::time::Duration;

use http::header::{AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE, COOKIE, WWW_AUTHENTICATE};
use http::{Method, Request};
use pqauth_core::describe::{Describe as _, Schema};
use pqauth_core::session::{SESSION_COOKIE, SessionStore as _};
use pqauth_crypto::mac::{self, MacPurpose};
use pqauth_http::Buffered;
use pqauth_oauth_provider::store::OAuthProviderStore as _;
use pqauth_oauth_provider::{OAuthProviderConfig, OAuthTokenInput};
use pqauth_testkit::{fixtures, now_or_never};
use pqauth_tokens::jose::JoseError;
use serde_json::{Value, json};
use world::flow::{API, CALLBACK, Client, Visitor};
use world::tokens::*;
use world::{ISSUER, World, public, with};

/// The seconds of the clock of the world.
fn seconds(world: &World) -> i64 {
    world.at(0).unix_micros() / 1_000_000
}

fn names(claims: &Value) -> Vec<&str> {
    let mut names: Vec<&str> = claims
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    names.sort_unstable();
    names
}

/// A client with `client_secret_post`.
fn post_client(world: &World) -> Client {
    world.client_with(|body| {
        with(
            body,
            "token_endpoint_auth_method",
            json!("client_secret_post"),
        )
    })
}

fn public_client(world: &World) -> Client {
    world.client_with(|body| {
        let mut native = public();
        for field in ["resources", "scopes", "redirect_uris"] {
            native[field] = body[field].clone();
        }
        native
    })
}

// The full flow

/// The test goes through each route with HTTP: authorize, continue, decision and token. Then it
/// verifies the two tokens as a resource server and as a client do.
#[test]
fn oap_12_a_client_gets_tokens_for_a_code_and_pqauth_jose_verifies_them() {
    let world = World::new();
    let client = world.client();
    let user = world.user(2, &[]);
    let visitor = world.visitor(user);
    let code = visitor.code(&world, &request(&client, SCOPES));
    world.advance(5);
    let tokens = world.token(&client, &code_form(&code)).ok();
    assert_eq!(tokens.headers[CACHE_CONTROL], "no-store");
    assert_eq!(tokens.text("token_type"), "Bearer");
    assert_eq!(tokens.body["expires_in"], 300);
    assert_eq!(tokens.scope(), "email openid project:read");
    assert_eq!(
        names(&tokens.body),
        [
            "access_token",
            "expires_in",
            "id_token",
            "refresh_token",
            "scope",
            "token_type"
        ]
    );

    let now = seconds(&world);
    let access = world.access_claims(tokens.access(), API);
    let jti = access["jti"].as_str().unwrap();
    assert_ne!(jti, "");
    let expected = json!({
        "iss": ISSUER,
        "sub": user.to_string(),
        "aud": API,
        "client_id": client.id,
        "scope": "email openid project:read",
        "auth_time": now - 5,
        "iat": now,
        "exp": now + 300,
        "jti": jti,
    });
    assert_eq!(access, expected);

    let sessions = now_or_never(world.ports.store.list_sessions(user, world.at(0)));
    let (session, _) = sessions.unwrap().unwrap().pop().unwrap();
    let expected = json!({
        "iss": ISSUER,
        "sub": user.to_string(),
        "aud": client.id,
        "auth_time": now - 5,
        "nonce": "n-1",
        "sid": session.id.to_string(),
        "amr": ["pwd"],
        "acr": "1",
        "iat": now,
        "exp": now + 600,
    });
    assert_eq!(world.id_claims(&client, tokens.id()), expected);

    // OAP-12, TOK-3: the type makes the two tokens different.
    let swapped = world.verify(tokens.id(), "at+jwt", &client.id);
    assert_eq!(swapped, Err(JoseError::WrongType));
    let swapped = world.verify(tokens.access(), "JWT", API);
    assert_eq!(swapped, Err(JoseError::WrongType));
}

#[test]
fn oap_12_the_verifier_of_rfc_7636_appendix_b_is_correct_for_its_challenge() {
    let world = World::new();
    let client = world.client();
    let code = world.new_code(&client, world.user(2, &[]), "openid");
    let form = form(&[
        ("grant_type", "authorization_code"),
        ("code", &code),
        (
            "code_verifier",
            "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk",
        ),
    ]);
    world.token(&client, &form).ok();
}

// The request and its errors

#[test]
fn oap_12_the_grant_type_must_be_one_that_the_server_knows() {
    let world = World::new();
    let client = world.client();
    let missing = world.token(&client, &form(&[]));
    assert_eq!(missing.error(), INVALID_REQUEST);
    assert_eq!(missing.headers[CONTENT_TYPE], "application/json");
    assert_eq!(missing.headers[CACHE_CONTROL], "no-store");
    for other in ["password", "implicit", "Authorization_code"] {
        let answer = world.token(&client, &form(&[("grant_type", other)]));
        assert_eq!(answer.error(), UNSUPPORTED_GRANT_TYPE, "{other}");
        // The description never has a value of the request.
        assert!(!answer.body.to_string().contains(other));
    }
}

#[test]
fn oap_12_a_parameter_that_occurs_two_times_gives_invalid_request() {
    let world = World::new();
    let client = world.client();
    let code = world.new_code(&client, world.user(2, &[]), SCOPES);
    let form = code_form(&code).add("client_id", &client.id);
    for name in [
        "grant_type",
        "code",
        "code_verifier",
        "redirect_uri",
        "client_id",
    ] {
        let twice = form.clone().add(name, "x");
        let answer = world.token(&client, &twice);
        assert_eq!(answer.error(), INVALID_REQUEST, "{name}");
    }
    let twice = form.clone().add("resource", API).add("resource", ISSUER);
    let answer = world.token(&client, &twice);
    assert_eq!(answer.error(), INVALID_REQUEST);
    world.token(&client, &form).ok();
}

/// The list of the parameters comes from the description of the input. Thus a new parameter is in
/// this test with no change of the test.
#[test]
fn oap_12_each_parameter_that_occurs_two_times_gives_invalid_request_with_each_grant_type() {
    let world = World::new();
    let client = world.client();
    let tokens = world.tokens(&client, OFFLINE);
    let code = world.new_code(&client, world.user(3, &[]), SCOPES);
    let Schema::Object { fields, .. } = OAuthTokenInput::describe() else {
        panic!("the input is an object");
    };
    assert!(fields.iter().any(|field| field.name == "scope"));
    let forms = [
        code_form(&code),
        refresh_form(tokens.refresh()),
        credentials_form(),
    ];
    let incorrect = basic(&client.id, "incorrect");
    for form in &forms {
        for field in &fields {
            let twice = form.clone().without(field.name);
            let twice = twice.add(field.name, "a").add(field.name, "b");
            let name = format!("{} with {}", field.name, form.0[0].1);
            let answer = world.token(&client, &twice);
            assert_eq!(answer.error(), INVALID_REQUEST, "{name}");
            // The check comes before the authentication of the client.
            let answer = world.token_with(&twice, Some(&incorrect));
            assert_eq!(answer.error(), INVALID_REQUEST, "{name}");
        }
    }
    // The code and the refresh token did not change.
    for form in &forms {
        world.token(&client, form).ok();
    }
    assert_eq!(world.reuse_events().len(), 0);
}

#[test]
fn oap_12_a_missing_code_or_verifier_gives_invalid_request() {
    let world = World::new();
    let client = world.client();
    let code = world.new_code(&client, world.user(2, &[]), SCOPES);
    for name in ["code", "code_verifier"] {
        let answer = world.token(&client, &code_form(&code).without(name));
        assert_eq!(answer.error(), INVALID_REQUEST, "{name}");
        let empty = world.token(&client, &code_form(&code).set(name, ""));
        assert_eq!(empty.error(), INVALID_REQUEST, "{name}");
    }
    let answer = world.token(&client, &form(&[("grant_type", "refresh_token")]));
    assert_eq!(answer.error(), INVALID_REQUEST);
    // The redirect URI and the resource are not necessary.
    world
        .token(&client, &code_form(&code).without("redirect_uri"))
        .ok();
}

#[test]
fn oap_12_the_errors_before_the_operation_have_the_oauth_form() {
    let world = World::with(|parts| parts.token_limit = 2);
    let client = world.client();
    let json = Request::builder()
        .method(Method::POST)
        .uri(TOKEN)
        .header(CONTENT_TYPE, "application/json")
        .body(Buffered::from(b"{}".to_vec()));
    let answer = world.send_token(json.unwrap());
    assert_eq!(answer.error(), (415, "invalid_request"));
    let answers: Vec<_> = (0..3).map(|_| world.token(&client, &form(&[]))).collect();
    let last = answers.last().unwrap();
    assert_eq!(last.error(), (429, "temporarily_unavailable"));
    assert_eq!(last.headers[CACHE_CONTROL], "no-store");
}

#[test]
fn oap_12_a_store_that_fails_gives_server_error() {
    let world = World::new();
    let client = world.client();
    let code = world.new_code(&client, world.user(2, &[]), SCOPES);
    world.racing.fail_writes();
    let answer = world.token(&client, &code_form(&code));
    assert_eq!(answer.error(), SERVER_ERROR);
    world.racing.fail_reads();
    let answer = world.token(&client, &code_form(&code));
    assert_eq!(answer.error(), SERVER_ERROR);
}

// The authentication of the client

#[test]
fn oap_12_client_secret_basic_has_the_form_encoding_of_rfc_6749() {
    let world = World::new();
    let client = world.client();
    let code = world.new_code(&client, world.user(2, &[]), SCOPES);
    // The client can encode each character.
    let encoded: Vec<String> = client.id.bytes().map(|b| format!("%{b:02X}")).collect();
    let encoded = encoded.concat();
    let pair = format!("{encoded}:{}", client.secret);
    let header = format!("bAsIc {}", pqauth_codec::base64::encode(pair.as_bytes()));
    world.token_with(&code_form(&code), Some(&header)).ok();
}

#[test]
fn oap_12_an_unknown_client_an_incorrect_secret_and_a_different_method_give_invalid_client() {
    let world = World::new();
    let client = world.client();
    let (id, secret) = (client.id.as_str(), client.secret.as_str());
    let other = client.admin.client(&world, &world::confidential());
    let other_secret = other.1["client_secret"].as_str().unwrap();
    let unknown = "0193a5e2-7c3b-7d4e-8f1a-2b3c4d5e6f70";
    let form = credentials_form();
    let mut texts = Vec::new();
    for header in [
        basic(unknown, secret),
        basic("no identifier", secret),
        basic(id, other_secret),
        basic(id, "pqo_x"),
        basic(id, ""),
        String::from("Basic"),
        String::from("Basic !"),
        String::from("Basic eA=="),
        String::from("Basic JTpY"),
    ] {
        let answer = world.token_with(&form, Some(&header));
        assert_eq!(answer.error(), INVALID_CLIENT, "{header}");
        let challenge = answer.headers[WWW_AUTHENTICATE].to_str().unwrap();
        assert!(challenge.starts_with("Basic "), "{challenge}");
        texts.push(answer.body.to_string());
    }
    // The client registered client_secret_basic. Thus the body cannot have the secret.
    for body in [
        form.clone()
            .set("client_id", id)
            .set("client_secret", secret),
        form.clone().set("client_id", id),
        form.clone().set("client_secret", secret),
        form.clone().set("client_id", unknown),
        form.clone(),
        form.set("client_assertion", "x").set("client_id", id),
    ] {
        let answer = world.token_with(&body, None);
        assert_eq!(answer.error(), INVALID_CLIENT, "{:?}", body.0);
        assert!(!answer.headers.contains_key(WWW_AUTHENTICATE));
        texts.push(answer.body.to_string());
    }
    texts.dedup();
    assert_eq!(texts.len(), 1, "{texts:?}");
}

#[test]
fn oap_12_client_secret_post_sends_the_secret_in_the_body() {
    let world = World::new();
    let client = post_client(&world);
    let (id, secret) = (client.id.as_str(), client.secret.as_str());
    let form = credentials_form().set("resource", API);
    let body = form
        .clone()
        .set("client_id", id)
        .set("client_secret", secret);
    world.token_with(&body, None).ok();
    let answer = world.token_with(&form, Some(&basic(id, secret)));
    assert_eq!(answer.error(), INVALID_CLIENT);
    let answer = world.token_with(&body.set("client_secret", "pqo_x"), None);
    assert_eq!(answer.error(), INVALID_CLIENT);
}

#[test]
fn oap_12_a_public_client_sends_only_its_identifier() {
    let world = World::new();
    let client = public_client(&world);
    let code = world.new_code(&client, world.user(2, &[]), SCOPES);
    let form = code_form(&code).set("client_id", &client.id);
    for name in ["client_secret", "client_assertion"] {
        let other = form.clone().set(name, "x");
        assert_eq!(world.token_with(&other, None).error(), INVALID_CLIENT);
    }
    let header = basic(&client.id, "");
    let answer = world.token_with(&form, Some(&header));
    assert_eq!(answer.error(), INVALID_CLIENT);
    let tokens = world.token_with(&form, None).ok();
    assert!(tokens.has("refresh_token"));
}

#[test]
fn oap_12_two_methods_in_one_request_give_invalid_request() {
    let world = World::new();
    let client = world.client();
    let (id, secret) = (client.id.as_str(), client.secret.as_str());
    let header = basic(id, secret);
    for body in [
        credentials_form().set("client_secret", secret),
        credentials_form()
            .set("client_id", id)
            .set("client_secret", secret),
        credentials_form().set("client_assertion", "x"),
        // The two identifiers must be the same.
        credentials_form().set("client_id", "0193a5e2-7c3b-7d4e-8f1a-2b3c4d5e6f70"),
    ] {
        let answer = world.token_with(&body, Some(&header));
        assert_eq!(answer.error(), INVALID_REQUEST, "{:?}", body.0);
    }
    let body = credentials_form()
        .set("client_secret", secret)
        .set("client_assertion", "x");
    let answer = world.token_with(&body.set("client_id", id), None);
    assert_eq!(answer.error(), INVALID_REQUEST);
    let same = credentials_form().set("client_id", id).set("resource", API);
    world.token_with(&same, Some(&header)).ok();
}

#[test]
fn oap_12_the_endpoint_uses_no_cookie_no_session_token_and_no_api_key() {
    let world = World::new();
    let client = world.client();
    let visitor = world.visitor(world.user(2, &[]));
    let session = visitor.session.borrow().clone().unwrap();
    let script = Visitor::with_key(&world, visitor_user());
    let key = script.key.borrow().clone().unwrap();
    let send = |name, value: String, origin: &str| {
        let form = code_form("x").set("client_id", &client.id);
        let request = Request::builder()
            .method(Method::POST)
            .uri(TOKEN)
            .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header("origin", origin)
            .header("sec-fetch-site", "cross-site")
            .header(name, value)
            .body(Buffered::from(form.encode().into_bytes()));
        world.send_token(request.unwrap())
    };
    for (name, value) in [
        (COOKIE, format!("{SESSION_COOKIE}={session}")),
        (AUTHORIZATION, format!("Bearer {session}")),
        (AUTHORIZATION, format!("Bearer {key}")),
    ] {
        // The answer is the one of a request with no credential. The origin has no effect.
        let answer = send(name, value, "https://evil.example");
        assert_eq!(answer.error(), INVALID_CLIENT);
        assert_eq!(answer.headers.get("set-cookie"), None);
    }
}

fn visitor_user() -> pqauth_types::UserId {
    fixtures::user_id(2)
}

#[test]
fn oap_11_a_rotated_secret_does_not_authenticate() {
    let world = World::new();
    let client = world.client();
    let path = format!("{}/rotate-secret", client.path);
    let rotated = client.admin.post(&world, &path, &json!({}));
    assert_eq!(rotated.status, 200);
    let form = credentials_form();
    assert_eq!(world.token(&client, &form).error(), INVALID_CLIENT);
    let secret = rotated.body["client_secret"].as_str().unwrap();
    world
        .token_with(&form, Some(&basic(&client.id, secret)))
        .ok();
}

// The code

#[test]
fn oap_12_each_value_that_does_not_agree_refuses_the_code_and_keeps_it() {
    let world = World::new();
    let client = world.client();
    let code = world.new_code(&client, world.user(2, &[]), SCOPES);
    let form = code_form(&code);
    let long = "a".repeat(129);
    let wrong = format!("{}A", &VERIFIER[..42]);
    for (name, value, error) in [
        ("code_verifier", wrong.as_str(), INVALID_GRANT),
        ("code_verifier", &VERIFIER[..42], INVALID_GRANT),
        ("code_verifier", &long, INVALID_GRANT),
        ("code_verifier", CHALLENGE, INVALID_GRANT),
        (
            "redirect_uri",
            "https://app.example.com/callback/",
            INVALID_GRANT,
        ),
        (
            "redirect_uri",
            "https://app.example.com/other",
            INVALID_GRANT,
        ),
        ("resource", ISSUER, INVALID_TARGET),
        ("resource", "https://api.example.com/", INVALID_TARGET),
        ("code", "pqc_x", INVALID_GRANT),
        ("code", "x", INVALID_GRANT),
        (
            "code",
            "pqc_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            INVALID_GRANT,
        ),
    ] {
        let answer = world.token(&client, &form.clone().set(name, value));
        assert_eq!(answer.error(), error, "{name}={value}");
    }
    // A different client with the same values that needs no consent.
    let mut body = world::confidential();
    body["resources"] = json!([client.resource]);
    body["scopes"] = json!(["openid", "email", "project:read"]);
    body["consent_policy"] = json!("first_party");
    let (_, other) = client.admin.client(&world, &body);
    let id = other["client"]["client_id"].as_str().unwrap();
    let header = basic(id, other["client_secret"].as_str().unwrap());
    let answer = world.token_with(&form, Some(&header));
    assert_eq!(answer.error(), INVALID_GRANT);
    // The code stays usable, also with the resource in the request.
    world.token(&client, &form.set("resource", API)).ok();
}

/// The challenge of each verifier is correct. Only the form of the verifier is not.
#[test]
fn oap_12_a_verifier_must_have_the_form_of_rfc_7636() {
    let world = World::new();
    let client = world.client();
    let user = world.user(2, &[]);
    for (n, (verifier, works)) in [
        ("a".repeat(42), false),
        ("a".repeat(43), true),
        (format!("{}-._~", "Z9".repeat(62)), true),
        ("a".repeat(129), false),
        (format!("{}+", "a".repeat(42)), false),
    ]
    .into_iter()
    .enumerate()
    {
        let challenge = pqauth_crypto::digest::pkce_s256(&verifier);
        let challenge = pqauth_codec::base64url::encode(&challenge);
        let params = request(&client, SCOPES).set("code_challenge", &challenge);
        let visitor = world.visitor(user);
        let id = visitor.start(&world, &params);
        // The first request writes the consent.
        let answer = if n == 0 {
            visitor.decide(&world, &id, true)
        } else {
            visitor.resume(&world, &id)
        };
        let form = code_form(&answer.code_of_redirect()).set("code_verifier", &verifier);
        let tokens = world.token(&client, &form);
        if works {
            tokens.ok();
        } else {
            assert_eq!(tokens.error(), INVALID_GRANT, "{verifier}");
        }
    }
}

#[test]
fn oap_12_a_second_use_of_a_code_revokes_its_grant_only_with_the_correct_verifier() {
    let world = World::new();
    let client = world.client();
    let code = world.new_code(&client, world.user(2, &[]), OFFLINE);
    let form = code_form(&code);
    let tokens = world.token(&client, &form).ok();
    let wrong = form.clone().set("code_verifier", CHALLENGE);
    assert_eq!(world.token(&client, &wrong).error(), INVALID_GRANT);
    assert!(!world.is_revoked(tokens.refresh()));
    // The use is also examined after the life of the code.
    world.advance(120);
    assert_eq!(world.token(&client, &form).error(), INVALID_GRANT);
    assert!(world.is_revoked(tokens.refresh()));
    let answer = world.refresh(&client, tokens.refresh());
    assert_eq!(answer.error(), INVALID_GRANT);
    assert_eq!(world.token(&client, &form).error(), INVALID_GRANT);
}

#[test]
fn oap_12_two_exchanges_at_the_same_time_give_one_grant() {
    let world = World::new();
    let client = world.client();
    let code = world.new_code(&client, world.user(2, &[]), SCOPES);
    let parsed =
        pqauth_crypto::token::SecretToken::parse(pqauth_crypto::token::TokenKind::OneTime, &code);
    let digest = pqauth_crypto::token::digest(&parsed.unwrap());
    let at = world.at(0);
    // A different request consumes the code after the read of this one.
    world.racing.before_write(move |store| {
        use pqauth_core::challenge::ChallengeStore as _;
        let found = now_or_never(store.find_authorization_code(&digest)).unwrap();
        let (challenge, _) = found.unwrap().unwrap();
        now_or_never(store.claim_challenge(challenge.id, at))
            .unwrap()
            .unwrap();
    });
    let answer = world.token(&client, &code_form(&code));
    assert_eq!(answer.error(), INVALID_GRANT);
}

#[test]
fn oap_12_a_code_stops_exactly_after_60_seconds() {
    for (after, works) in [
        (Duration::from_micros(59_999_999), true),
        (Duration::from_secs(60), false),
    ] {
        let world = World::new();
        let client = world.client();
        let code = world.new_code(&client, world.user(2, &[]), SCOPES);
        world.ports.clock.advance(after);
        let answer = world.token(&client, &code_form(&code));
        if works {
            answer.ok();
        } else {
            assert_eq!(answer.error(), INVALID_GRANT);
        }
    }
}

#[test]
fn oap_12_a_code_stops_with_the_session_the_account_and_the_consent() {
    type Change = (&'static str, fn(&World, &Client));
    let changes: [Change; 4] = [
        ("session", |world, _| {
            let store = &world.ports.store;
            now_or_never(store.delete_sessions(visitor_user(), None))
                .unwrap()
                .unwrap();
        }),
        ("ban", |world, _| {
            use pqauth_admin::AuthAdmin as _;
            let ban = now_or_never(world.auth.admin().ban(visitor_user(), "x", None));
            ban.unwrap().unwrap();
        }),
        ("consent", |world, client| {
            let consent = world.consent(visitor_user(), client, Some(&client.resource));
            let removed = world
                .ports
                .store
                .delete_consent(visitor_user(), consent.unwrap().id);
            now_or_never(removed).unwrap().unwrap().unwrap();
        }),
        ("resource", |world, client| {
            let body = json!({"resources": []});
            assert_eq!(client.admin.patch(world, &client.path, &body).status, 200);
        }),
    ];
    for (name, change) in changes {
        let world = World::new();
        let client = world.client();
        let code = world.new_code(&client, world.user(2, &[]), OFFLINE);
        change(&world, &client);
        let answer = world.token(&client, &code_form(&code));
        assert_eq!(answer.error(), INVALID_GRANT, "{name}");
    }
}

/// A ban deletes the sessions. The server also examines the account, if a session is there.
#[test]
fn adm_2_a_banned_user_with_a_session_gets_no_token() {
    let world = World::new();
    let client = world.client();
    let code = world.new_code(&client, world.user(2, &[]), SCOPES);
    let form = code_form(&code);
    world.ban_with_sessions(visitor_user(), 30);
    assert_eq!(world.token(&client, &form).error(), INVALID_GRANT);
    // The ban ended. The code did not change.
    world.advance(30);
    world.token(&client, &form).ok();
}

#[test]
fn oap_12_the_client_must_continue_to_have_the_grant_type() {
    let world = World::new();
    let client = world.client();
    let code = world.new_code(&client, world.user(2, &[]), SCOPES);
    let body = json!({"grant_types": ["client_credentials"]});
    assert_eq!(client.admin.patch(&world, &client.path, &body).status, 200);
    let answer = world.token(&client, &code_form(&code));
    assert_eq!(answer.error(), UNAUTHORIZED_CLIENT);
    let answer = world.token(&client, &refresh_form("x"));
    assert_eq!(answer.error(), UNAUTHORIZED_CLIENT);
}

#[test]
fn oap_12_a_row_that_changes_before_the_write_starts_the_examination_again() {
    let world = World::new();
    let client = world.client();
    let code = world.new_code(&client, world.user(2, &[]), SCOPES);
    let id = client.id.parse().unwrap();
    let times = std::sync::atomic::AtomicI64::new(1);
    // Each write sees a client that a different request changed.
    let at = world.at(0).unix_micros();
    world.racing.before_write(move |store| {
        let seen = now_or_never(store.find_client(id))
            .unwrap()
            .unwrap()
            .unwrap();
        let mut new = seen.clone();
        let n = times.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        new.updated_at = pqauth_types::Timestamp::from_unix_micros(at + n).unwrap();
        now_or_never(store.update_client(&seen, &new))
            .unwrap()
            .unwrap();
    });
    let answer = world.token(&client, &code_form(&code));
    assert_eq!(answer.error(), TEMPORARILY_UNAVAILABLE);
    let mut changed = false;
    world.racing.before_write(move |store| {
        if !changed {
            changed = true;
            let seen = now_or_never(store.find_client(id))
                .unwrap()
                .unwrap()
                .unwrap();
            let mut new = seen.clone();
            new.updated_at = pqauth_types::Timestamp::from_unix_micros(at + 99).unwrap();
            now_or_never(store.update_client(&seen, &new))
                .unwrap()
                .unwrap();
        }
    });
    // The code did not change. Thus the second examination succeeds.
    world.token(&client, &code_form(&code)).ok();
}

#[test]
fn oap_12_a_failed_signature_does_not_use_the_code() {
    let signer = FakeSigner::default();
    let world = signer.world();
    let client = world.client();
    let code = world.new_code(&client, world.user(2, &[]), SCOPES);
    let writes = world.racing.writes();
    signer.set_down(true);
    let answer = world.token(&client, &code_form(&code));
    assert_eq!(answer.error(), TEMPORARILY_UNAVAILABLE);
    assert_eq!(world.racing.writes(), writes);
    signer.set_down(false);
    world.token(&client, &code_form(&code)).ok();
}

#[test]
fn oap_12_a_session_that_ends_during_the_signature_gives_no_token() {
    let signer = FakeSigner::default();
    let world = signer.world();
    let client = world.client();
    let code = world.new_code(&client, world.user(2, &[]), OFFLINE);
    let store = world.ports.store.clone();
    signer.at_next_signature(move || {
        now_or_never(store.delete_sessions(visitor_user(), None))
            .unwrap()
            .unwrap();
    });
    let answer = world.token(&client, &code_form(&code));
    assert_eq!(answer.error(), INVALID_GRANT);
}

// The grant and its tokens

#[test]
fn oap_12_only_a_client_with_the_refresh_grant_gets_a_refresh_token() {
    let world = World::new();
    let client = world.client_with(|body| with(body, "grant_types", json!(["authorization_code"])));
    let tokens = world.tokens(&client, OFFLINE);
    assert!(!tokens.has("refresh_token"));
    assert_eq!(tokens.scope(), "email openid project:read");
}

#[test]
fn oap_12_a_request_without_openid_gets_no_id_token() {
    let world = World::new();
    let client = world.client();
    let tokens = world.tokens(&client, "project:read");
    assert!(!tokens.has("id_token"));
    assert_eq!(tokens.scope(), "project:read");
}

#[test]
fn oap_12_a_grant_has_the_scopes_that_the_client_and_the_resource_have_now() {
    let world = World::new();
    let client = world.client();
    let user = world.user(2, &[]);
    let code = world.new_code(&client, user, SCOPES);
    let body = json!({"scopes": ["project:write"]});
    assert_eq!(
        client
            .admin
            .patch(&world, &client.resource_path, &body)
            .status,
        200
    );
    let tokens = world.token(&client, &code_form(&code)).ok();
    assert_eq!(tokens.scope(), "email openid");
    let (_, grant) = world.stored(tokens.refresh()).unwrap();
    assert_eq!(grant.scopes, ["email", "openid"]);
    assert_eq!(grant.user_id, user);
    // With no scope, there is no grant.
    let code = world.new_code(&client, world.user(3, &[]), "email");
    let body = json!({"scopes": ["openid"]});
    assert_eq!(client.admin.patch(&world, &client.path, &body).status, 200);
    let answer = world.token(&client, &code_form(&code));
    assert_eq!(answer.error(), INVALID_GRANT);
}

/// No format in the configuration asks for an opaque token here.
#[test]
fn oap_2_a_token_for_the_issuer_is_always_opaque() {
    for (client_life, life) in [(None, 3600), (Some(120), 120)] {
        let world = World::new();
        let client = world.client();
        let body = json!({"token_format": "jwt", "token_lifetime": client_life});
        assert_eq!(client.admin.patch(&world, &client.path, &body).status, 200);
        let params = request(&client, "openid email").without("resource");
        let code = world.visitor(world.user(2, &[])).code(&world, &params);
        let form = code_form(&code).set("resource", ISSUER);
        let tokens = world.token(&client, &form).ok();
        assert!(tokens.access().starts_with("pqa_"));
        assert_eq!(tokens.body["expires_in"], life);
        let live = world.live(tokens.access()).unwrap();
        assert_eq!(live.resource_id, None);
        assert_eq!(live.scopes, ["email", "openid"]);
        assert_eq!(live.expires_at, world.at(life));
        // The ID token is a JWT.
        world.id_claims(&client, tokens.id());
        let second = world.refresh(&client, tokens.refresh()).ok();
        assert_eq!(world.live(second.access()).unwrap().resource_id, None);
        assert_eq!(second.body["expires_in"], life);
    }
}

/// An opaque client can have a life of 24 hours. The life of the issuer is one hour, and the
/// shorter life applies.
#[test]
fn oap_2_a_token_for_the_issuer_lives_one_hour_or_less() {
    let world = World::new();
    let client = world.client();
    let body = json!({"token_format": "opaque", "token_lifetime": 86_400});
    assert_eq!(client.admin.patch(&world, &client.path, &body).status, 200);
    let params = request(&client, "openid").without("resource");
    let code = world.visitor(world.user(2, &[])).code(&world, &params);
    let tokens = world.token(&client, &code_form(&code)).ok();
    assert_eq!(tokens.body["expires_in"], 3600);
}

#[test]
fn oap_12_a_second_factor_changes_only_amr_and_acr_of_the_first_id_token() {
    let world = World::new();
    let client = world.client();
    let user = world.user(2, &[]);
    let visitor = world.visitor_with_second_factor(user);
    let code = visitor.code(&world, &request(&client, SCOPES));
    let tokens = world.token(&client, &code_form(&code)).ok();
    let claims = world.id_claims(&client, tokens.id());
    assert_eq!(claims["amr"], json!(["pwd", "otp"]));
    assert_eq!(claims["acr"], "2");
    let access = world.access_claims(tokens.access(), API);
    assert!(access.get("amr").is_none() && access.get("sid").is_none());
}

#[test]
fn oap_2_an_opaque_token_has_a_digest_in_the_store_and_one_hour() {
    let world = World::new();
    let client = world.client_with(|body| with(body, "token_format", json!("opaque")));
    let tokens = world.tokens(&client, OFFLINE);
    assert_eq!(tokens.body["expires_in"], 3600);
    assert!(tokens.access().starts_with("pqa_"));
    let live = world.live(tokens.access()).unwrap();
    assert_eq!(live.client_id.to_string(), client.id);
    assert_eq!(live.resource_id.unwrap().to_string(), client.resource);
    assert_eq!(live.scopes.join(" "), tokens.scope());
    assert_eq!(live.expires_at, world.at(3600));
    let grant = live.grant.unwrap();
    assert_eq!((grant.user_id, grant.session_id), (visitor_user(), None));
    // The ID token is always a JWT.
    world.id_claims(&client, tokens.id());
    world.advance(3600);
    assert_eq!(world.live(tokens.access()), None);
}

#[test]
fn oap_11_the_client_and_the_resource_select_the_format_and_the_life() {
    for (client_body, resource_body, opaque, life) in [
        (json!({}), json!({}), false, 300),
        (json!({}), json!({"token_lifetime": 60}), false, 60),
        (json!({"token_lifetime": 120}), json!({}), false, 120),
        (
            json!({"token_lifetime": 120}),
            json!({"token_lifetime": 3600}),
            false,
            120,
        ),
        (
            json!({"token_lifetime": 3600}),
            json!({"token_lifetime": 60}),
            false,
            60,
        ),
        (json!({}), json!({"token_format": "opaque"}), true, 3600),
        (
            json!({"token_format": "jwt"}),
            json!({"token_format": "opaque"}),
            true,
            3600,
        ),
        (
            json!({"token_format": "opaque"}),
            json!({"token_format": "jwt"}),
            true,
            3600,
        ),
        (
            json!({"token_format": "opaque", "token_lifetime": 86_400}),
            json!({"token_format": "jwt", "token_lifetime": 600}),
            true,
            600,
        ),
        (
            json!({"token_format": "opaque", "token_lifetime": 86_400}),
            json!({}),
            true,
            86_400,
        ),
    ] {
        let world = World::new();
        let client = world.client();
        for (path, body) in [
            (&client.path, &client_body),
            (&client.resource_path, &resource_body),
        ] {
            assert_eq!(client.admin.patch(&world, path, body).status, 200);
        }
        let tokens = world.tokens(&client, SCOPES);
        let name = format!("{client_body} {resource_body}");
        assert_eq!(tokens.access().starts_with("pqa_"), opaque, "{name}");
        assert_eq!(tokens.body["expires_in"], life, "{name}");
    }
}

#[test]
fn oap_3_a_pairwise_client_gets_its_own_subject_in_each_token() {
    let world = World::new();
    let client = world.client_with(|body| with(body, "subject_type", json!("pairwise")));
    let tokens = world.tokens(&client, SCOPES);
    let user = visitor_user().to_string();
    let message = format!("app.example.com:{user}");
    let ring = fixtures::keyring();
    let tag = mac::tag_at(&ring, MacPurpose::PairwiseSubject, 1, message.as_bytes()).unwrap();
    let subject = pqauth_codec::base64url::encode(tag.as_bytes());
    let access = world.access_claims(tokens.access(), API);
    let id = world.id_claims(&client, tokens.id());
    assert_eq!(access["sub"], subject.as_str());
    assert_eq!(id["sub"], subject.as_str());
    assert!(!access.to_string().contains(&user));
    // The session of the fixtures has the same identifier as the user. Thus the test omits it.
    let mut others = id.clone();
    others.as_object_mut().unwrap().remove("sid").unwrap();
    assert!(!others.to_string().contains(&user), "{others}");
    let refreshed = world.refresh(&client, tokens.refresh()).ok();
    let id = world.id_claims(&client, refreshed.id());
    assert_eq!(id["sub"], subject.as_str());
}

#[test]
fn oap_12_a_pairwise_subject_depends_on_the_sector_and_on_the_configured_key() {
    let subject = |redirect: &str, version: u32| {
        let world = World::with(|parts| {
            parts.config = OAuthProviderConfig::new("/authorize").subject_key_version(version);
            parts.keyring = two_keys();
        });
        let client = world.client_with(|body| {
            with(
                with(body, "subject_type", json!("pairwise")),
                "redirect_uris",
                json!([redirect]),
            )
        });
        let request = request(&client, SCOPES).set("redirect_uri", redirect);
        let code = world.visitor(world.user(2, &[])).code(&world, &request);
        let form = code_form(&code).set("redirect_uri", redirect);
        let tokens = world.token(&client, &form).ok();
        world.id_claims(&client, tokens.id())["sub"].clone()
    };
    let first = subject(CALLBACK, 1);
    assert_eq!(first, subject("https://app.example.com/other", 1));
    assert_ne!(first, subject("https://other.example.com/callback", 1));
    assert_ne!(first, subject(CALLBACK, 2));
}

/// The fixture key with the version 1, and a second key that is the current one.
fn two_keys() -> pqauth_core::Keyring {
    let second = (2, pqauth_types::Secret::new(vec![0x43; 32]));
    pqauth_core::Keyring::new([fixtures::root_key(), second]).unwrap()
}

// The secrets

#[test]
fn pol_8_the_debug_form_of_the_input_and_of_the_tokens_shows_no_secret() {
    let input = json!({
        "grant_type": "authorization_code",
        "code": "SECRET-1",
        "code_verifier": "SECRET-2",
        "refresh_token": "SECRET-3",
        "client_secret": "SECRET-4",
        "client_assertion": "SECRET-5",
        "redirect_uri": "SECRET-6",
    });
    let input: OAuthTokenInput = serde_json::from_value(input).unwrap();
    assert!(!format!("{input:?}").contains("SECRET"), "{input:?}");
    let output: pqauth_oauth_provider::OAuthTokenOutput = serde_json::from_value(json!({
        "access_token": "SECRET-1",
        "token_type": "Bearer",
        "expires_in": 300,
        "refresh_token": "SECRET-2",
        "id_token": "SECRET-3",
        "scope": "openid",
    }))
    .unwrap();
    assert!(!format!("{output:?}").contains("SECRET"), "{output:?}");
}

#[test]
fn pol_8_no_event_and_no_error_has_a_secret_of_the_request() {
    let world = World::new();
    let client = world.client();
    let code = world.new_code(&client, world.user(2, &[]), OFFLINE);
    let tokens = world.token(&client, &code_form(&code)).ok();
    let second = world.refresh(&client, tokens.refresh()).ok();
    world.advance(20);
    let mut errors = vec![
        world.refresh(&client, tokens.refresh()),
        world.refresh(&client, second.refresh()),
        world.token(&client, &code_form(&code)),
        world.token_with(&refresh_form("x"), Some(&basic(&client.id, "wrong-secret"))),
    ];
    errors.push(world.token(
        &client,
        &code_form(&code).set("code_verifier", "wrong-verifier"),
    ));
    let text: Vec<String> = errors
        .iter()
        .map(|answer| {
            assert_ne!(answer.status, 200);
            format!("{:?} {}", answer.headers, answer.body)
        })
        .chain(world.events.events().iter().map(|event| {
            let kind = serde_json::to_string(&event.kind).unwrap();
            format!("{event:?} {kind}")
        }))
        .collect();
    let text = text.join("\n");
    assert!(text.contains("refresh_token_reused"));
    for secret in [
        client.secret.as_str(),
        &code,
        VERIFIER,
        tokens.access(),
        tokens.refresh(),
        tokens.id(),
        second.refresh(),
        &basic(&client.id, &client.secret)[6..],
        "wrong-secret",
        "wrong-verifier",
    ] {
        assert!(!text.contains(secret), "{secret}");
    }
}
