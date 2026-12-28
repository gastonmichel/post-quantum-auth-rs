//! The `OpenID` Connect engine in the redirect flow (OAC-12).
//!
//! The provider of these tests has a discovery document, a key set, a token endpoint and a
//! userinfo endpoint (`world::oidc`).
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
use pqauth_codec::form::{Form, encode_form};
use pqauth_core::ports::{HttpClientError, UrlSource};
use pqauth_core::session::{AuthMethod, Session, SessionStore as _, Strength};
use pqauth_crypto::digest::{pkce_s256, sha256};
use pqauth_oauth_client::OAuthClientConfig;
use pqauth_oauth_client::id_token::IdTokenAlg;
use pqauth_types::{Email, UserId};
use serde_json::{Value, json};
use world::oidc::{
    self, ACCESS, AUTHORIZE, CLIENT_ID, DOCUMENT, EMAIL, ISSUER, JWKS, REFRESH, SUBJECT, TOKEN,
    USERINFO, claims, ml_token, round_trip, rs_token, sign_in_with,
};
use world::{Browser, Sent, WELCOME, World, location, oops, problem, provider, run};

const MINUTE: Duration = Duration::from_mins(1);

/// A change of the claims of an ID token.
type Change = fn(&mut Value);

/// A world with the provider `oidc`. `configure` changes the configuration after that.
fn world_with(configure: impl FnOnce(&mut OAuthClientConfig)) -> World {
    let world = World::configured(|config| {
        oidc::add(config);
        configure(config);
    });
    oidc::serve(&world);
    world
}

fn oidc_world() -> World {
    world_with(|_| {})
}

fn start_body() -> String {
    json!({ "redirect_to": "/welcome", "error_redirect_to": "/oops?tab=1#top" }).to_string()
}

/// Gives the sessions of `user` with their methods and strengths.
fn sessions(world: &World, user: UserId) -> Vec<(Session, Vec<(AuthMethod, Strength)>)> {
    let rows = run(world.ports.store.list_sessions(user, world.now())).unwrap();
    rows.into_iter()
        .map(|(session, methods)| {
            let methods = methods.iter().map(|m| (m.method, m.strength)).collect();
            (session, methods)
        })
        .collect()
}

fn user_of(world: &World) -> UserId {
    world.find_user(EMAIL).unwrap().id
}

/// Gives the URLs of the requests to the provider, and removes them from the list.
fn requests(world: &World) -> Vec<String> {
    let requests = world.idp.take_requests();
    requests.into_iter().map(|r| r.url).collect()
}

#[test]
fn oac_12_oac_11_the_builder_sends_no_request() {
    let world = oidc_world();
    assert_eq!(requests(&world), [""; 0]);
}

// The start.

#[test]
fn oac_12_the_start_sends_the_browser_to_the_authorization_endpoint_of_the_document() {
    let world = oidc_world();
    let mut browser = Browser::default();
    let sent = browser.start(&world, "oidc");
    assert_eq!(sent.endpoint, AUTHORIZE);
    assert_eq!(sent.get("client_id"), CLIENT_ID);
    assert_eq!(sent.get("response_type"), "code");
    assert_eq!(sent.get("scope"), "openid email profile");
    assert_eq!(sent.get("code_challenge_method"), "S256");
    assert_eq!(
        sent.get("redirect_uri"),
        "https://app.example/v1/oauth/callback/oidc"
    );
    assert!(!sent.has("max_age"));
    // The start fetched only the document, from the configuration (OAC-11).
    let requests = world.idp.take_requests();
    let urls: Vec<_> = requests
        .iter()
        .map(|r| (r.url.as_str(), r.url_source))
        .collect();
    assert_eq!(urls, [(DOCUMENT, UrlSource::Configuration)]);
}

#[test]
fn oac_12_a_failure_of_the_document_at_the_start_gives_unavailable_and_no_flow() {
    for answer in [None, Some(json!({ "issuer": "https://other.example" }))] {
        let world = oidc_world();
        match &answer {
            Some(body) => world.idp.always(DOCUMENT, body),
            None => world
                .idp
                .always_raw(DOCUMENT, Err(HttpClientError::Transport)),
        }
        let user = world.user(1, true);
        for (path, session) in [
            ("/v1/sign-in/oauth/oidc", 0),
            ("/v1/user/identities/oidc/link", 1),
            ("/v1/reauthenticate/oauth/oidc", 2),
        ] {
            let mut browser = if session == 0 {
                Browser::default()
            } else {
                world.session_browser(user, session)
            };
            let before = browser.cookies.clone();
            let response = browser.call(&world, Method::POST, path, &start_body());
            assert_eq!(
                problem(&response),
                (503, String::from("unavailable")),
                "{path}"
            );
            assert!(world.ports.store.challenges().is_empty());
            assert!(response.headers().get(SET_COOKIE).is_none());
            assert_eq!(
                browser.cookies.keys().collect::<Vec<_>>(),
                before.keys().collect::<Vec<_>>()
            );
        }
    }
}

/// Gives the nonce and the PKCE challenge of a start.
fn nonce_of(sent: &Sent) -> (String, String) {
    (
        sent.get("nonce").to_owned(),
        sent.get("code_challenge").to_owned(),
    )
}

#[test]
fn oac_12_the_nonce_is_in_the_url_different_for_each_flow_and_not_the_pkce_challenge() {
    let world = oidc_world();
    let mut browser = Browser::default();
    let (first, challenge) = nonce_of(&browser.start(&world, "oidc"));
    let (second, _) = nonce_of(&browser.start(&world, "oidc"));
    let (third, _) = nonce_of(&Browser::default().start(&world, "oidc"));
    assert_ne!(first, second);
    assert_ne!(first, third);
    assert_ne!(second, third);
    assert_ne!(first, challenge);
    // A digest of 32 bytes in base64url.
    assert_eq!(base64url::decode(&first).unwrap().len(), 32);
    // The OAuth 2 engine sends no nonce.
    assert!(!browser.start(&world, "github").has("nonce"));
}

#[test]
fn oac_12_the_nonce_is_the_digest_of_the_fixed_label_and_the_verifier_of_the_flow() {
    // The test calculates the nonce itself, from the PKCE verifier that the server sends in
    // the code exchange of the same flow.
    let world = oidc_world();
    world
        .idp
        .always(TOKEN, &json!({ "error": "invalid_grant" }));
    let mut browser = Browser::default();
    let sent = browser.start(&world, "oidc");
    oidc::come_back(&world, &mut browser, &sent, "");
    let requests = world.idp.take_requests();
    let exchange = requests.iter().find(|r| r.url == TOKEN).unwrap();
    let form = Form::parse(&exchange.body).unwrap();
    let verifier = form.get("code_verifier").unwrap();
    let input = [
        b"pqauth oauth-client nonce\0".as_slice(),
        verifier.as_bytes(),
    ]
    .concat();
    assert_eq!(sent.get("nonce"), base64url::encode(&sha256(&input)));
}

#[test]
fn oac_12_the_nonce_is_not_a_digest_of_the_verifier_alone() {
    // The verifier is in the code exchange of the callback. The nonce of the flow is not its
    // PKCE challenge and not its plain digest.
    let world = oidc_world();
    world
        .idp
        .always(TOKEN, &json!({ "error": "invalid_grant" }));
    let mut browser = Browser::default();
    let sent = browser.start(&world, "oidc");
    oidc::come_back(&world, &mut browser, &sent, "");
    let requests = world.idp.take_requests();
    let exchange = requests.iter().find(|r| r.url == TOKEN).unwrap();
    let form = Form::parse(&exchange.body).unwrap();
    let verifier = form.get("code_verifier").unwrap();
    let nonce = sent.get("nonce");
    assert_ne!(nonce, base64url::encode(&pkce_s256(verifier)));
    assert_ne!(nonce, base64url::encode(&sha256(verifier.as_bytes())));
    assert!(!nonce.contains(verifier));
}

#[test]
fn oac_12_a_document_that_does_not_announce_pkce_does_not_change_the_start() {
    let world = oidc_world();
    let mut value = oidc::document();
    value["code_challenge_methods_supported"] = json!(["plain"]);
    value["claims_parameter_supported"] = json!(false);
    world.idp.always(DOCUMENT, &value);
    let sent = Browser::default().start(&world, "oidc");
    assert_eq!(sent.endpoint, AUTHORIZE);
    assert_eq!(sent.get("code_challenge_method"), "S256");
    assert_eq!(
        base64url::decode(sent.get("code_challenge")).unwrap().len(),
        32
    );
    assert_eq!(base64url::decode(sent.get("nonce")).unwrap().len(), 32);
}

#[test]
fn oac_12_an_authorization_endpoint_with_a_query_keeps_its_query() {
    let world = oidc_world();
    let mut value = oidc::document();
    value["authorization_endpoint"] = json!("https://oidc.example/authorize?tenant=a");
    world.idp.always(DOCUMENT, &value);
    let sent = Browser::default().start(&world, "oidc");
    assert_eq!(sent.endpoint, "https://oidc.example/authorize");
    assert_eq!(sent.get("tenant"), "a");
    assert!(sent.has("nonce"));
}

// The callback.

#[test]
fn oac_12_a_sign_up_with_an_ml_dsa_token_gives_a_post_quantum_session() {
    let world = oidc_world();
    let mut browser = Browser::default();
    world.idp.take_requests();
    let response = sign_in_with(&world, &mut browser, |_| {});
    assert_eq!(location(&response), WELCOME);
    let user = world.find_user(EMAIL).unwrap();
    assert_eq!(user.email, Some(Email::new(EMAIL)));
    assert!(user.email_verified_at.is_some());
    assert_eq!(user.name.as_deref(), Some("Ada"));
    assert_eq!(world.signed_in(&browser), Some(user.id));
    let row = world.identity("oidc", SUBJECT).unwrap();
    assert_eq!(row.user_id, user.id);
    assert!(row.email_verified);
    assert!(row.tokens.is_some());
    let sessions = sessions(&world, user.id);
    assert!(!sessions[0].0.classical);
    assert_eq!(
        sessions[0].1,
        [(AuthMethod::Provider, Strength::PostQuantum)]
    );
    // The address is in the ID token. Thus the server does not fetch the profile.
    assert_eq!(requests(&world), [DOCUMENT, TOKEN, JWKS]);
}

#[test]
fn oac_12_the_code_exchange_goes_to_the_token_endpoint_of_the_document() {
    let world = oidc_world();
    let mut browser = Browser::default();
    let sent = browser.start(&world, "oidc");
    oidc::answer(&world, Some(&ml_token(&claims(&world, sent.get("nonce")))));
    world.idp.take_requests();
    assert_eq!(
        location(&oidc::come_back(&world, &mut browser, &sent, "")),
        WELCOME
    );
    let requests = world.idp.take_requests();
    let exchange = &requests[0];
    assert_eq!(exchange.url, TOKEN);
    assert_eq!(exchange.url_source, UrlSource::Configuration);
    let form = Form::parse(&exchange.body).unwrap();
    assert_eq!(form.get("grant_type"), Some("authorization_code"));
    assert_eq!(form.get("code"), Some("the-code"));
    let verifier = form.get("code_verifier").unwrap();
    assert_eq!(
        base64url::encode(&pkce_s256(verifier)),
        sent.get("code_challenge")
    );
    let basic = exchange
        .headers
        .iter()
        .find(|(name, _)| name == AUTHORIZATION.as_str());
    assert!(basic.unwrap().1.starts_with("Basic "));
    assert_eq!(requests[1].url, JWKS);
    assert_eq!(requests[1].url_source, UrlSource::Configuration);
}

#[test]
fn oac_12_a_sign_in_with_an_rs256_token_gives_a_classical_session() {
    let world = oidc_world();
    let mut browser = Browser::default();
    let response = round_trip(&world, &mut browser, |nonce| {
        Some(rs_token(&claims(&world, nonce)))
    });
    assert_eq!(location(&response), WELCOME);
    let user = user_of(&world);
    let sessions = sessions(&world, user);
    assert!(sessions[0].0.classical);
    assert_eq!(sessions[0].1, [(AuthMethod::Provider, Strength::Classical)]);
}

#[test]
fn oac_12_a_second_sign_in_finds_the_user_by_the_subject_of_the_id_token() {
    let world = oidc_world();
    assert_eq!(
        location(&sign_in_with(&world, &mut Browser::default(), |_| {})),
        WELCOME
    );
    let user = user_of(&world);
    // The second sign-in has a different address. The subject finds the identity.
    let mut browser = Browser::default();
    let response = sign_in_with(&world, &mut browser, |claims| {
        claims["email"] = json!("other@example.com");
    });
    assert_eq!(location(&response), WELCOME);
    assert_eq!(world.signed_in(&browser), Some(user));
    let row = world.identity("oidc", SUBJECT).unwrap();
    assert_eq!(row.email, Some(Email::new("other@example.com")));
    assert_eq!(world.identities(user).len(), 1);
}

#[test]
fn oac_12_a_signed_in_user_links_the_provider() {
    let world = oidc_world();
    let user = world.user(1, true);
    let mut browser = world.session_browser(user, 1);
    let response = oidc::round_trip_at(
        &world,
        &mut browser,
        "/v1/user/identities/oidc/link",
        |nonce| Some(ml_token(&claims(&world, nonce))),
        "",
    );
    assert_eq!(location(&response), WELCOME);
    let row = world.identity("oidc", SUBJECT).unwrap();
    assert_eq!(row.user_id, user);
    assert_eq!(row.email, Some(Email::new(EMAIL)));
}

/// Asserts that the callback went to the error target with `code`, and that no user and no
/// identity exist.
fn refused_with(world: &World, response: &http::Response<pqauth_http::Buffered>, code: &str) {
    assert_eq!(location(response), oops(code));
    assert!(world.find_user(EMAIL).is_none());
    assert!(world.identity("oidc", SUBJECT).is_none());
}

#[test]
fn oac_12_an_answer_with_no_id_token_gives_unavailable() {
    let world = oidc_world();
    let mut browser = Browser::default();
    let response = round_trip(&world, &mut browser, |_| None);
    refused_with(&world, &response, "unavailable");
    assert_eq!(world.signed_in(&browser), None);
}

#[test]
fn oac_12_a_token_that_is_not_correct_gives_no_user_no_identity_and_no_session() {
    let changes: [(&str, Change); 6] = [
        ("audience", |c| c["aud"] = json!("other-client")),
        ("issuer", |c| c["iss"] = json!("https://other.example")),
        ("nonce", |c| c["nonce"] = json!("a-different-nonce")),
        ("age", |c| {
            let iat = c["iat"].as_u64().unwrap() - 11 * 60 - 1;
            c["iat"] = json!(iat);
        }),
        ("expiry", |c| {
            let now = c["iat"].as_u64().unwrap();
            c["exp"] = json!(now - 61);
        }),
        ("subject", |c| c["sub"] = json!("")),
    ];
    for (name, change) in changes {
        let world = oidc_world();
        let mut browser = Browser::default();
        let response = sign_in_with(&world, &mut browser, change);
        refused_with(&world, &response, "invalid_token");
        assert_eq!(world.signed_in(&browser), None, "{name}");
    }
    // A wrong signature.
    let world = oidc_world();
    let mut browser = Browser::default();
    let response = round_trip(&world, &mut browser, |nonce| {
        let token = ml_token(&claims(&world, nonce));
        let (input, _) = token.rsplit_once('.').unwrap();
        let other = ml_token(&json!({ "x": 1 }));
        Some(format!("{input}.{}", other.rsplit_once('.').unwrap().1))
    });
    refused_with(&world, &response, "invalid_token");
    // An RS256 token of a provider that permits only ML-DSA.
    let world = world_with(|config| {
        let oidc = provider(config, "oidc").definition.oidc.as_mut().unwrap();
        oidc.algorithms = vec![IdTokenAlg::MlDsa65].into();
    });
    let response = round_trip(&world, &mut Browser::default(), |nonce| {
        Some(rs_token(&claims(&world, nonce)))
    });
    refused_with(&world, &response, "invalid_token");
}

#[test]
fn oac_12_a_token_that_is_not_correct_does_not_change_the_identity_or_its_tokens() {
    let world = oidc_world();
    assert_eq!(
        location(&sign_in_with(&world, &mut Browser::default(), |_| {})),
        WELCOME
    );
    let before = world.identity("oidc", SUBJECT).unwrap();
    world.ports.clock.advance(MINUTE);
    // The answer has new provider tokens, and an ID token for a different client.
    let mut browser = Browser::default();
    let sent = browser.start(&world, "oidc");
    let mut value = claims(&world, sent.get("nonce"));
    value["aud"] = json!("other-client");
    let body = json!({
        "access_token": "new-access", "token_type": "Bearer", "id_token": ml_token(&value),
    });
    world.idp.always(TOKEN, &body);
    let response = oidc::come_back(&world, &mut browser, &sent, "");
    assert_eq!(location(&response), oops("invalid_token"));
    let after = world.identity("oidc", SUBJECT).unwrap();
    assert_eq!(after.updated_at, before.updated_at);
    assert_eq!(after.tokens, before.tokens);
    assert_eq!(world.signed_in(&browser), None);
}

#[test]
fn oac_12_a_token_with_the_nonce_of_a_different_flow_is_refused() {
    let world = oidc_world();
    let mut first = Browser::default();
    let earlier = first.start(&world, "oidc");
    let mut second = Browser::default();
    let sent = second.start(&world, "oidc");
    oidc::answer(
        &world,
        Some(&ml_token(&claims(&world, earlier.get("nonce")))),
    );
    let response = oidc::come_back(&world, &mut second, &sent, "");
    refused_with(&world, &response, "invalid_token");
    // The token of the first flow completes the first flow.
    let response = oidc::come_back(&world, &mut first, &earlier, "");
    assert_eq!(location(&response), WELCOME);
}

/// The query part `iss` of a callback.
fn iss(value: &str) -> String {
    format!("&{}", encode_form([("iss", value)]))
}

#[test]
fn oac_12_the_iss_of_the_callback_must_be_the_issuer() {
    for (announced, extra, accepted) in [
        (false, String::new(), true),
        (false, iss(ISSUER), true),
        (false, iss("https://other.example"), false),
        (false, iss("https://oidc.example/"), false),
        (true, String::new(), false),
        (true, iss(ISSUER), true),
        (true, iss("https://other.example"), false),
    ] {
        let world = oidc_world();
        let mut document = oidc::document();
        document["authorization_response_iss_parameter_supported"] = json!(announced);
        world.idp.always(DOCUMENT, &document);
        let mut browser = Browser::default();
        let response = oidc::round_trip_at(
            &world,
            &mut browser,
            "/v1/sign-in/oauth/oidc",
            |nonce| Some(ml_token(&claims(&world, nonce))),
            &extra,
        );
        if accepted {
            assert_eq!(location(&response), WELCOME, "{announced} {extra}");
        } else {
            refused_with(&world, &response, "invalid_token");
            // The server did not exchange the code.
            assert!(!requests(&world).contains(&String::from(TOKEN)));
        }
    }
}

// The userinfo endpoint.

fn userinfo(world: &World, value: &Value) {
    world.idp.always(USERINFO, value);
}

#[test]
fn oac_12_the_server_fetches_the_profile_only_when_the_id_token_has_no_address() {
    let world = oidc_world();
    userinfo(&world, &json!({ "sub": SUBJECT, "email": "x@example.com" }));
    world.idp.take_requests();
    assert_eq!(
        location(&sign_in_with(&world, &mut Browser::default(), |_| {})),
        WELCOME
    );
    assert!(!requests(&world).contains(&String::from(USERINFO)));
    assert!(world.find_user("x@example.com").is_none());

    let world = oidc_world();
    userinfo(
        &world,
        &json!({ "sub": SUBJECT, "email": EMAIL, "email_verified": true, "name": "Profile name", "picture": "https://oidc.example/a.png" }),
    );
    world.idp.take_requests();
    let response = sign_in_with(&world, &mut Browser::default(), |claims| {
        claims.as_object_mut().unwrap().remove("email");
        claims.as_object_mut().unwrap().remove("email_verified");
    });
    assert_eq!(location(&response), WELCOME);
    let requests = world.idp.take_requests();
    let fetched = requests.iter().find(|r| r.url == USERINFO).unwrap();
    assert_eq!(fetched.url_source, UrlSource::Configuration);
    let bearer = fetched
        .headers
        .iter()
        .find(|(name, _)| name == AUTHORIZATION.as_str());
    assert_eq!(bearer.unwrap().1, format!("Bearer {ACCESS}"));
    let user = world.find_user(EMAIL).unwrap();
    assert!(user.email_verified_at.is_some());
    // A field of the ID token comes first.
    assert_eq!(user.name.as_deref(), Some("Ada"));
}

#[test]
fn oac_12_the_profile_gives_the_name_when_the_id_token_has_none() {
    let world = oidc_world();
    userinfo(
        &world,
        &json!({ "sub": SUBJECT, "email": EMAIL, "email_verified": true, "name": "Profile name" }),
    );
    let response = sign_in_with(&world, &mut Browser::default(), |claims| {
        let claims = claims.as_object_mut().unwrap();
        claims.remove("email");
        claims.remove("name");
    });
    assert_eq!(location(&response), WELCOME);
    assert_eq!(
        world.find_user(EMAIL).unwrap().name.as_deref(),
        Some("Profile name")
    );
}

#[test]
fn oac_12_a_profile_with_a_different_subject_or_no_subject_is_refused() {
    for profile in [
        json!({ "sub": "a-different-subject", "email": EMAIL, "email_verified": true }),
        json!({ "sub": "OIDC-SUBJECT-1", "email": EMAIL, "email_verified": true }),
        json!({ "email": EMAIL, "email_verified": true }),
        json!({ "sub": null, "email": EMAIL, "email_verified": true }),
        json!({ "sub": 1, "email": EMAIL, "email_verified": true }),
    ] {
        let world = oidc_world();
        userinfo(&world, &profile);
        let mut browser = Browser::default();
        let response = sign_in_with(&world, &mut browser, |claims| {
            claims.as_object_mut().unwrap().remove("email");
        });
        refused_with(&world, &response, "invalid_token");
        assert_eq!(world.signed_in(&browser), None, "{profile}");
    }
}

#[test]
fn oac_12_the_address_and_its_verified_state_come_from_the_same_source() {
    // The ID token states "verified" but has no address. The profile has the address with no
    // verified state. Thus the address is not verified.
    let world = oidc_world();
    userinfo(&world, &json!({ "sub": SUBJECT, "email": EMAIL }));
    let response = sign_in_with(&world, &mut Browser::default(), |claims| {
        claims.as_object_mut().unwrap().remove("email");
    });
    assert_eq!(location(&response), oops("email_not_verified"));
    assert!(world.find_user(EMAIL).is_none());

    let world = world_with(|config| provider(config, "oidc").require_email = false);
    userinfo(&world, &json!({ "sub": SUBJECT, "email": EMAIL }));
    let response = sign_in_with(&world, &mut Browser::default(), |claims| {
        claims.as_object_mut().unwrap().remove("email");
    });
    assert_eq!(location(&response), WELCOME);
    let row = world.identity("oidc", SUBJECT).unwrap();
    assert_eq!(row.email, Some(Email::new(EMAIL)));
    assert!(!row.email_verified);
}

#[test]
fn oac_12_with_no_address_and_no_userinfo_endpoint_the_identity_has_no_address() {
    let world = oidc_world();
    let mut document = oidc::document();
    document
        .as_object_mut()
        .unwrap()
        .remove("userinfo_endpoint");
    world.idp.always(DOCUMENT, &document);
    let response = sign_in_with(&world, &mut Browser::default(), |claims| {
        claims.as_object_mut().unwrap().remove("email");
    });
    // OAC-8: require_email is on by default.
    assert_eq!(location(&response), oops("email_required"));
    assert!(!requests(&world).contains(&String::from(USERINFO)));
}

// OAC-5 and OAC-8 with an `OpenID` Connect provider.

#[test]
fn oac_12_oac_5_a_trusted_provider_links_by_a_verified_address() {
    let world = world_with(|config| provider(config, "oidc").trusted = true);
    let user = world.user(1, true);
    let response = sign_in_with(&world, &mut Browser::default(), |claims| {
        claims["email"] = json!("user1@example.com");
    });
    assert_eq!(location(&response), WELCOME);
    assert_eq!(world.identity("oidc", SUBJECT).unwrap().user_id, user);
}

#[test]
fn oac_12_oac_5_a_provider_that_is_not_trusted_or_an_address_that_is_not_verified_does_not_link() {
    let world = oidc_world();
    let user = world.user(1, true);
    let response = sign_in_with(&world, &mut Browser::default(), |claims| {
        claims["email"] = json!("user1@example.com");
    });
    assert_eq!(location(&response), oops("account_link_required"));
    assert!(world.identity("oidc", SUBJECT).is_none());

    let world = world_with(|config| provider(config, "oidc").trusted = true);
    world.user(1, true);
    let response = sign_in_with(&world, &mut Browser::default(), |claims| {
        claims["email"] = json!("user1@example.com");
        claims["email_verified"] = json!(false);
    });
    assert_eq!(location(&response), oops("email_not_verified"));
    assert!(world.identity("oidc", SUBJECT).is_none());
    assert_eq!(world.identities(user).len(), 0);
}

#[test]
fn oac_12_oac_8_require_email_applies_to_an_openid_connect_provider() {
    let no_address = |claims: &mut Value| {
        let claims = claims.as_object_mut().unwrap();
        claims.remove("email");
        claims.remove("email_verified");
    };
    let world = oidc_world();
    userinfo(&world, &json!({ "sub": SUBJECT }));
    let response = sign_in_with(&world, &mut Browser::default(), no_address);
    assert_eq!(location(&response), oops("email_required"));

    let world = world_with(|config| provider(config, "oidc").require_email = false);
    userinfo(&world, &json!({ "sub": SUBJECT }));
    let mut browser = Browser::default();
    let response = sign_in_with(&world, &mut browser, no_address);
    assert_eq!(location(&response), WELCOME);
    let row = world.identity("oidc", SUBJECT).unwrap();
    assert_eq!(row.email, None);
    assert_eq!(world.signed_in(&browser), Some(row.user_id));
}

// The step-up (SES-5).

const STEP_UP: &str = "/v1/reauthenticate/oauth/oidc";

/// Signs up the person of the provider with an ML-DSA token, and waits until the session is
/// not fresh. The clock is then at a whole second.
fn signed_in(world: &World) -> (UserId, Browser) {
    let mut browser = Browser::default();
    assert_eq!(
        location(&sign_in_with(world, &mut browser, |_| {})),
        WELCOME
    );
    let user = user_of(world);
    world.ports.clock.advance(20 * MINUTE);
    let fraction = world.now().unix_micros() % 1_000_000;
    if fraction != 0 {
        let rest = u64::try_from(1_000_000 - fraction).unwrap();
        world.ports.clock.advance(Duration::from_micros(rest));
    }
    world.idp.take_requests();
    (user, browser)
}

/// Does a step-up with the ID token of `token` for the nonce of the flow.
fn step_up(
    world: &World,
    browser: &mut Browser,
    token: impl FnOnce(&str) -> Option<String>,
) -> String {
    location(&oidc::round_trip_at(world, browser, STEP_UP, token, ""))
}

/// Does a step-up with an ML-DSA token with `auth_time` set to `value`, or with no
/// `auth_time` for `None`.
fn step_up_at(world: &World, browser: &mut Browser, value: Option<Value>) -> String {
    step_up(world, browser, |nonce| {
        let mut claims = claims(world, nonce);
        if let Some(value) = value {
            claims["auth_time"] = value;
        }
        Some(ml_token(&claims))
    })
}

#[test]
fn oac_12_ses_5_a_step_up_sends_max_age_0_and_a_nonce() {
    let world = oidc_world();
    let (_, mut browser) = signed_in(&world);
    let sent = browser.start_path(&world, STEP_UP);
    assert_eq!(sent.endpoint, AUTHORIZE);
    assert_eq!(sent.get("max_age"), "0");
    assert_eq!(base64url::decode(sent.get("nonce")).unwrap().len(), 32);
}

#[test]
fn oac_12_ses_5_a_step_up_with_an_ml_dsa_token_keeps_the_session_post_quantum() {
    let world = oidc_world();
    let (user, mut browser) = signed_in(&world);
    let before = sessions(&world, user)[0].0.authenticated_at;
    let now = oidc::seconds(&world);
    assert_eq!(step_up_at(&world, &mut browser, Some(json!(now))), WELCOME);
    let after = sessions(&world, user);
    assert_eq!(after.len(), 1);
    assert!(after[0].0.authenticated_at > before);
    assert!(!after[0].0.classical);
    assert!(
        after[0]
            .1
            .iter()
            .all(|method| *method == (AuthMethod::Provider, Strength::PostQuantum))
    );
    assert_eq!(world.signed_in(&browser), Some(user));
}

#[test]
fn oac_12_ses_5_a_step_up_with_an_rs256_token_marks_the_session_as_classical() {
    let world = oidc_world();
    let (user, mut browser) = signed_in(&world);
    assert!(!sessions(&world, user)[0].0.classical);
    let target = step_up(&world, &mut browser, |nonce| {
        Some(rs_token(&claims(&world, nonce)))
    });
    assert_eq!(target, WELCOME);
    let after = sessions(&world, user);
    assert!(after[0].0.classical);
    assert!(
        after[0]
            .1
            .contains(&(AuthMethod::Provider, Strength::Classical))
    );
}

#[test]
fn oac_12_ses_5_the_auth_time_of_a_step_up_is_not_before_the_start() {
    let cases = |start: u64| {
        [
            (Some(json!(start - 61)), false),
            (Some(json!(start - 60)), true),
            (Some(json!(start)), true),
            (Some(json!(start + 5)), true),
            (None, true),
            (Some(json!(start.to_string())), false),
            (
                Some(serde_json::from_str(&format!("{start}.5")).unwrap()),
                false,
            ),
            (Some(json!(-1)), false),
            (Some(json!(null)), false),
        ]
    };
    for index in 0..cases(1_000).len() {
        let world = oidc_world();
        let (user, mut browser) = signed_in(&world);
        let before = sessions(&world, user)[0].0.authenticated_at;
        let (value, accepted) = cases(oidc::seconds(&world))[index].clone();
        let target = step_up_at(&world, &mut browser, value.clone());
        let after = sessions(&world, user)[0].0.authenticated_at;
        if accepted {
            assert_eq!(target, WELCOME, "{value:?}");
            assert!(after > before);
        } else {
            assert_eq!(target, oops("invalid_token"), "{value:?}");
            assert_eq!(after, before);
        }
    }
}

#[test]
fn oac_12_ses_5_a_step_up_accepts_only_the_linked_identity() {
    let world = oidc_world();
    let (user, mut browser) = signed_in(&world);
    let before = sessions(&world, user)[0].0.authenticated_at;
    let target = step_up(&world, &mut browser, |nonce| {
        let mut claims = claims(&world, nonce);
        claims["sub"] = json!("a-different-person");
        Some(ml_token(&claims))
    });
    assert_eq!(target, oops("invalid_credentials"));
    assert_eq!(sessions(&world, user)[0].0.authenticated_at, before);
    assert!(world.identity("oidc", "a-different-person").is_none());
}

// The refresh of the provider tokens (OAC-6).

fn provider_token(world: &World, user: UserId) -> Result<String, pqauth_core::ErrorCode> {
    use pqauth_oauth_client::ProviderTokens as _;
    run(world.auth.provider_token(user, "oidc"))
        .map(|token| token.access_token.expose_secret().clone())
        .map_err(|error| error.code())
}

#[test]
fn oac_12_oac_6_a_refresh_uses_the_token_endpoint_of_the_document_and_ignores_an_id_token() {
    let world = oidc_world();
    assert_eq!(
        location(&sign_in_with(&world, &mut Browser::default(), |_| {})),
        WELCOME
    );
    let user = user_of(&world);
    assert_eq!(provider_token(&world, user).unwrap(), ACCESS);
    world.ports.clock.advance(2 * 60 * MINUTE);
    // The answer has an ID token that is not correct. The server ignores it.
    let body = json!({
        "access_token": "refreshed-access", "token_type": "Bearer", "id_token": "not.a.token",
    });
    world.idp.always(TOKEN, &body);
    world.idp.take_requests();
    assert_eq!(provider_token(&world, user).unwrap(), "refreshed-access");
    let requests = world.idp.take_requests();
    let urls: Vec<_> = requests.iter().map(|r| r.url.as_str()).collect();
    assert_eq!(urls, [DOCUMENT, TOKEN]);
    assert_eq!(requests[1].url_source, UrlSource::Configuration);
    let form = Form::parse(&requests[1].body).unwrap();
    assert_eq!(form.get("grant_type"), Some("refresh_token"));
    assert_eq!(form.get("refresh_token"), Some(REFRESH));
    // The server kept the earlier refresh token, and it stored no ID token.
    let row = world.identity("oidc", SUBJECT).unwrap();
    assert!(row.tokens.unwrap().refresh.is_some());
}

#[test]
fn oac_12_oac_6_a_refresh_with_no_document_gives_unavailable_and_releases_the_claim() {
    let world = oidc_world();
    assert_eq!(
        location(&sign_in_with(&world, &mut Browser::default(), |_| {})),
        WELCOME
    );
    let user = user_of(&world);
    world.ports.clock.advance(2 * 60 * MINUTE);
    world
        .idp
        .always_raw(DOCUMENT, Err(HttpClientError::Transport));
    assert_eq!(
        provider_token(&world, user),
        Err(pqauth_core::ErrorCode::Unavailable)
    );
    oidc::serve(&world);
    world.idp.always(
        TOKEN,
        &json!({ "access_token": "refreshed-access", "token_type": "Bearer" }),
    );
    assert_eq!(provider_token(&world, user).unwrap(), "refreshed-access");
}

// One configuration, and the secrets.

#[test]
fn oac_12_two_providers_of_different_kinds_operate_in_one_configuration() {
    let world = oidc_world();
    world.github_with(7, "octo@example.com", true);
    let mut github = Browser::default();
    world.idp.take_requests();
    assert_eq!(github.sign_in(&world, "github"), WELCOME);
    // The OAuth 2 engine fetches no document and no key set.
    let urls = requests(&world);
    assert!(!urls.iter().any(|url| url.starts_with(ISSUER)), "{urls:?}");
    let octo = world.find_user("octo@example.com").unwrap().id;
    assert_eq!(
        sessions(&world, octo)[0].1,
        [(AuthMethod::Provider, Strength::Classical)]
    );

    let mut browser = Browser::default();
    assert_eq!(
        location(&sign_in_with(&world, &mut browser, |_| {})),
        WELCOME
    );
    let user = user_of(&world);
    assert_ne!(user, octo);
    assert_eq!(
        sessions(&world, user)[0].1,
        [(AuthMethod::Provider, Strength::PostQuantum)]
    );
    // The capabilities document names each provider (OAC-4).
    let document = pqauth_core::deployment::capabilities(&world.auth);
    let ids: Vec<&str> = document.providers.iter().map(|p| p.id.as_str()).collect();
    assert_eq!(ids, ["github", "discord", "issuer", "forms", "oidc"]);
    assert_eq!(document.providers[4].name, "Example OIDC");
}

#[test]
fn oac_12_pol_8_no_token_nonce_or_code_is_in_an_event_or_a_debug_form() {
    let world = oidc_world();
    let mut browser = Browser::default();
    let sent = browser.start(&world, "oidc");
    let nonce = sent.get("nonce").to_owned();
    let token = ml_token(&claims(&world, &nonce));
    oidc::answer(&world, Some(&token));
    let response = oidc::come_back(&world, &mut browser, &sent, "");
    assert_eq!(location(&response), WELCOME);
    // A refused token also gives no text of the token.
    let mut other = Browser::default();
    let refused = sign_in_with(&world, &mut other, |claims| claims["aud"] = json!("x"));
    assert_eq!(location(&refused), oops("invalid_token"));

    let events = format!("{:?}", world.event_list());
    let headers = format!("{:?} {:?}", response.headers(), refused.headers());
    let (_, payload) = token.split_once('.').unwrap();
    let secrets = [
        token.as_str(),
        payload,
        nonce.as_str(),
        "the-code",
        ACCESS,
        REFRESH,
        sent.get("state"),
    ];
    for text in [&events, &headers] {
        for secret in secrets {
            assert!(!text.contains(secret), "{secret} in {text}");
        }
    }
    assert!(events.contains("SignIn"), "{events}");
}

#[test]
fn oac_12_pol_8_no_part_of_a_refused_token_nonce_or_code_is_in_an_event_or_a_header() {
    let world = oidc_world();
    let mut browser = Browser::default();
    let sent = browser.start(&world, "oidc");
    let nonce = sent.get("nonce").to_owned();
    let state = sent.get("state").to_owned();
    let mut value = claims(&world, &nonce);
    value["aud"] = json!("refused-client");
    let token = ml_token(&value);
    oidc::answer(&world, Some(&token));
    let code = "refused-code-77";
    let path = format!("/v1/oauth/callback/oidc?code={code}&state={state}");
    let response = browser.navigate(&world, &path);

    let events = format!("{:?}", world.event_list());
    let headers = format!("{:?}", response.headers());
    let parts: Vec<&str> = token.split('.').collect();
    assert_eq!(parts.len(), 3);
    let mut secrets = vec![token.as_str(), nonce.as_str(), code, state.as_str(), ACCESS];
    secrets.extend(parts);
    for text in [&events, &headers] {
        for secret in &secrets {
            assert!(
                !text.contains(secret),
                "{} in {text}",
                &secret[..8.min(secret.len())]
            );
        }
    }
    assert_eq!(location(&response), oops("invalid_token"));
}
