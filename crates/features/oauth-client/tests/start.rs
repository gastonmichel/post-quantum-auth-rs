//! `POST /v1/sign-in/oauth/{provider}` and `POST /v1/user/identities/{provider}/link`: the
//! start of a flow (OAC-1, OAC-5, API-4, API-5).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod world;

use core::time::Duration;

use http::Method;
use http::header::{AUTHORIZATION, SET_COOKIE};
use pqauth_codec::base64url;
use pqauth_codec::origin::{Origin, TrustedOrigins};
use pqauth_core::challenge::ChallengePurpose;
use pqauth_core::ports::Clock as _;
use pqauth_crypto::digest::pkce_s256;
use pqauth_crypto::seal::{self, SealPurpose};
use pqauth_crypto::token::{self, SecretToken, TokenKind};
use pqauth_oauth_client::store::{LinkStart, OAuthClientStore as _};
use pqauth_testkit::fixtures;
use serde_json::{Value, json};
use world::{Browser, World, problem, run, sent, session_id};

const START: &str = "/v1/sign-in/oauth/github";

fn body(redirect_to: &str, error_redirect_to: &str) -> String {
    json!({ "redirect_to": redirect_to, "error_redirect_to": error_redirect_to }).to_string()
}

#[test]
fn oac_1_the_start_gives_the_authorization_url_with_pkce_s256_and_a_random_state() {
    let world = World::new();
    let sent = Browser::default().start(&world, "github");
    assert_eq!(sent.endpoint, "https://github.com/login/oauth/authorize");
    assert_eq!(sent.get("response_type"), "code");
    assert_eq!(sent.get("client_id"), "github-client");
    assert_eq!(
        sent.get("redirect_uri"),
        "https://app.example/v1/oauth/callback/github"
    );
    assert_eq!(sent.get("scope"), "read:user user:email");
    assert_eq!(sent.get("code_challenge_method"), "S256");
    assert_eq!(sent.get("code_challenge").len(), 43);
    assert!(sent.get("state").starts_with("pqc_"));
    assert!(!sent.has("response_mode"));
    assert!(!sent.has("login"));
    assert!(!sent.url.contains("github-secret"));
    let other = Browser::default().start(&world, "github");
    assert_ne!(sent.get("state"), other.get("state"));
    assert_ne!(sent.get("code_challenge"), other.get("code_challenge"));
}

#[test]
fn oac_1_the_start_stores_the_digest_of_the_state_and_the_sealed_verifier_for_10_minutes() {
    let world = World::new();
    let mut browser = Browser::default();
    let sent = browser.start(&world, "github");
    let state = SecretToken::parse(TokenKind::OneTime, sent.get("state")).unwrap();
    let (challenge, flow) = run(world.ports.store.find_flow(&token::digest(&state)))
        .unwrap()
        .unwrap();
    assert_eq!(challenge.purpose, ChallengePurpose::OAuthState);
    assert_eq!(challenge.user_id, None);
    assert_eq!(challenge.consumed_at, None);
    let lifetime = challenge.expires_at.unix_micros() - challenge.created_at.unix_micros();
    assert_eq!(lifetime, 600_000_000);
    assert_eq!(flow.provider, "github");
    assert_eq!(flow.redirect_to, "https://app.example/welcome");
    assert_eq!(flow.error_redirect_to, "https://app.example/oops?tab=1#top");
    assert_eq!(flow.link, None);
    // OAC-6: the row has the scopes of the request.
    assert_eq!(flow.scopes, ["read:user", "user:email"]);
    let verifier = seal::open(
        &fixtures::keyring(),
        SealPurpose::OAuthTokens,
        format!("{}/verifier_sealed", challenge.id).as_bytes(),
        &flow.verifier,
    )
    .unwrap();
    let verifier = String::from_utf8(verifier.expose_secret().clone()).unwrap();
    assert!((43..=128).contains(&verifier.len()));
    let expected = base64url::encode(&pkce_s256(&verifier));
    assert_eq!(sent.get("code_challenge"), expected);
    // The cookie is a different secret, and the row has only its digest.
    let cookie = browser.cookie("__Host-pqauth.oauth").unwrap();
    assert_ne!(cookie, sent.get("state"));
    let cookie = SecretToken::parse(TokenKind::OneTime, cookie).unwrap();
    assert_eq!(
        flow.binding_digest.as_bytes(),
        token::digest(&cookie).as_bytes()
    );
}

#[test]
fn oac_1_the_flow_cookie_is_lax_for_a_redirect_and_none_for_a_form() {
    let world = World::new();
    for (provider, name, same_site) in [
        ("github", "__Host-pqauth.oauth", "Lax"),
        ("forms", "__Host-pqauth.oauth-post", "None"),
    ] {
        let path = format!("/v1/sign-in/oauth/{provider}");
        let response = Browser::default().call(&world, Method::POST, &path, &body("/a", "/b"));
        let cookies: Vec<_> = response.headers().get_all(SET_COOKIE).iter().collect();
        assert_eq!(cookies.len(), 1);
        let cookie = cookies[0].to_str().unwrap();
        assert!(cookie.starts_with(&format!("{name}=pqc_")), "{cookie}");
        let end = format!("; Path=/; Max-Age=600; Secure; HttpOnly; SameSite={same_site}");
        assert!(cookie.ends_with(&end), "{cookie}");
    }
    let sent = Browser::default().start(&world, "forms");
    assert_eq!(sent.get("response_mode"), "form_post");
}

#[test]
fn api_5_the_start_refuses_a_redirect_target_that_is_not_in_the_application() {
    let origins = TrustedOrigins::new([Origin::parse("https://trusted.example").unwrap()]);
    let world = World::configured(|config| config.redirect_origins = origins);
    for target in [
        "https://evil.example/",
        "//evil.example",
        "/\\evil.example",
        "javascript:alert(1)",
        "http://app.example/",
        "https://app.example@evil.example",
        "",
        &format!("/{}", "a".repeat(2048)),
    ] {
        for (text, field) in [
            (body(target, "/ok"), "redirect_to"),
            (body("/ok", target), "error_redirect_to"),
        ] {
            // The start has the limit of a credential route (ARC-7).
            world.ports.clock.advance(Duration::from_mins(1));
            let response = Browser::default().call(&world, Method::POST, START, &text);
            assert_eq!(problem(&response), (422, "validation_failed".into()));
            let errors = &world::json(&response)["errors"];
            assert_eq!(errors[0]["field"], field, "{target}");
            assert!(response.headers().get(SET_COOKIE).is_none());
        }
    }
    for text in [r#"{"redirect_to":"/a"}"#, r#"{"error_redirect_to":"/a"}"#] {
        let response = Browser::default().call(&world, Method::POST, START, text);
        assert_eq!(problem(&response), (422, "validation_failed".into()));
    }
    let text = body("https://trusted.example/x", "https://app.example/y");
    let response = Browser::default().call(&world, Method::POST, START, &text);
    assert_eq!(response.status().as_u16(), 200);
    assert_eq!(world.ports.store.challenges().len(), 1);
}

#[test]
fn oac_4_a_client_can_ask_only_for_the_scopes_of_the_list() {
    let world = World::configured(|config| {
        let github = world::provider(config, "github");
        github.scopes = vec!["read:org".into()];
        github.optional_scopes = vec!["repo".into(), "gist".into()];
    });
    let ask = |scopes: Value| {
        let text = json!({ "redirect_to": "/", "error_redirect_to": "/", "scopes": scopes });
        Browser::default().call(&world, Method::POST, START, &text.to_string())
    };
    let response = ask(json!(["repo", "user:email", "repo"]));
    assert_eq!(
        sent(&response).get("scope"),
        "read:user user:email read:org repo"
    );
    for scopes in [
        json!(["admin:org"]),
        json!(["repo gist"]),
        json!([""]),
        json!(["openid"]),
    ] {
        let response = ask(scopes);
        assert_eq!(problem(&response), (422, "validation_failed".into()));
        assert_eq!(world::json(&response)["errors"][0]["field"], "scopes");
    }
}

#[test]
fn oac_4_the_login_hint_goes_to_the_parameter_of_the_provider() {
    let world = World::new();
    let ask = |provider: &str, hint: &str| {
        let text = json!({ "redirect_to": "/", "error_redirect_to": "/", "login_hint": hint });
        let path = format!("/v1/sign-in/oauth/{provider}");
        Browser::default().call(&world, Method::POST, &path, &text.to_string())
    };
    let github = sent(&ask("github", "octo&state=x"));
    assert_eq!(github.get("login"), "octo&state=x");
    assert!(github.get("state").starts_with("pqc_"));
    assert_eq!(sent(&ask("issuer", "ada")).get("login_hint"), "ada");
    let discord = sent(&ask("discord", "ada"));
    assert!(!discord.has("login") && !discord.has("login_hint"));
    let long = ask("github", &"a".repeat(256));
    assert_eq!(problem(&long), (422, "validation_failed".into()));
}

#[test]
fn oac_4_an_authorization_endpoint_with_a_query_keeps_its_query() {
    let world = World::configured(|config| {
        world::provider(config, "issuer")
            .definition
            .authorization_url = "https://issuer.example/authorize?tenant=a".into();
    });
    let sent = Browser::default().start(&world, "issuer");
    assert_eq!(sent.get("tenant"), "a");
    assert_eq!(sent.get("response_type"), "code");
}

#[test]
fn oac_4_the_start_with_an_unknown_provider_gives_not_found() {
    let world = World::new();
    let path = "/v1/sign-in/oauth/gitlab";
    let response = Browser::default().call(&world, Method::POST, path, &body("/a", "/b"));
    assert_eq!(problem(&response), (404, "not_found".into()));
}

#[test]
fn oac_1_the_start_is_only_for_a_browser() {
    let world = World::new();
    let text = json!({ "redirect_to": "/", "error_redirect_to": "/", "token_transport": "body" });
    let mut request = Browser::default().request(Method::POST, START, &text.to_string());
    request.headers_mut().remove("origin");
    request.headers_mut().remove("sec-fetch-site");
    let response = world.send(request);
    assert_eq!(problem(&response), (403, "handoff_required".into()));
    assert!(world.ports.store.challenges().is_empty());
}

#[test]
fn oac_5_a_link_starts_only_with_a_fresh_session() {
    let world = World::new();
    let path = "/v1/user/identities/github/link";
    let text = body("/a", "/b");
    let response = Browser::default().call(&world, Method::POST, path, &text);
    assert_eq!(problem(&response), (401, "unauthenticated".into()));
    let user = world.user(1, true);
    let started = world.now();
    let mut browser = world.session_browser(user, 1);
    let sent = browser.start_link(&world, "github");
    let state = SecretToken::parse(TokenKind::OneTime, sent.get("state")).unwrap();
    let (_, flow) = run(world.ports.store.find_flow(&token::digest(&state)))
        .unwrap()
        .unwrap();
    let link = LinkStart {
        user_id: user,
        session_id: session_id(started, 1),
    };
    assert_eq!(flow.link, Some(link));
    world.ports.clock.advance(Duration::from_mins(16));
    let response = browser.call(&world, Method::POST, path, &text);
    assert_eq!(
        problem(&response),
        (403, "reauthentication_required".into())
    );
    assert!(world.ports.clock.now() > fixtures::START);
}

#[test]
fn oac_5_a_link_with_a_bearer_credential_is_refused() {
    let world = World::new();
    let user = world.user(1, true);
    let token = world.session_browser(user, 1);
    let token = token.cookie("__Host-pqauth.session").unwrap();
    let path = "/v1/user/identities/github/link";
    let mut request = Browser::default().request(Method::POST, path, &body("/a", "/b"));
    let headers = request.headers_mut();
    headers.remove("origin");
    headers.remove("sec-fetch-site");
    headers.insert(AUTHORIZATION, format!("Bearer {token}").parse().unwrap());
    let response = world.send(request);
    assert_eq!(problem(&response), (403, "handoff_required".into()));
}

#[test]
fn pol_8_the_output_of_the_start_shows_no_state_in_its_debug_form() {
    let output = pqauth_oauth_client::start::StartOutput {
        authorization_url: String::from("https://idp.example/?state=pqc_secret"),
    };
    let text = format!("{output:?}");
    assert!(!text.contains("pqc_secret"), "{text}");
}
