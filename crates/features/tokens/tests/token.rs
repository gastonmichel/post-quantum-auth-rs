//! The route `POST /v1/token`, from the session to the verifier of a service (TOK-1, TOK-3).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod world;

use core::time::Duration;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};

use http::Method;
use pqauth_codec::base64url;
use pqauth_core::events::EventKind;
use pqauth_core::limits::LimitScope;
use pqauth_core::ports::{BoxFuture, Counted, KeyValue, KvError};
use pqauth_core::session::{
    AuthMethod, MethodRecord, Session, SessionRows, SessionStore as _, Strength,
};
use pqauth_core::user::UserStore as _;
use pqauth_core::{Cx, ErrorCode};
use pqauth_crypto::token::{self, TokenKind};
use pqauth_jose::JoseError;
use pqauth_testkit::{FakeEntropy, MemoryKeyValue, TestPorts, now_or_never};
use pqauth_tokens::store::TokenStore as _;
use pqauth_tokens::{ClaimsError, ClaimsProvider, ClaimsRequest, REGISTERED_CLAIMS};
use serde_json::{Map, Value, json};
use world::{
    API, Client, FakeKms, ISSUER, REPORTS, World, config, kid_of, problem, text, token_request,
};

#[test]
fn tok_1_a_session_gets_a_token_that_a_service_verifies_through_the_key_set() {
    let world = World::new();
    let client = world.client(1);
    let response = client.ask(&world, API);
    assert_eq!(response.status(), 200);
    assert_eq!(response.headers()["cache-control"], "no-store");
    // TOK-5: the token is in the body only.
    assert!(!response.headers().contains_key("set-cookie"));
    let body = world::json(&response);
    assert_eq!(body["expires_in"], 300);
    assert_eq!(body.as_object().unwrap().len(), 2);

    let claims = world.verify(body["token"].as_str().unwrap()).unwrap();
    let iat = world.now().unix_micros() / 1_000_000;
    assert_eq!(claims["iss"], ISSUER);
    assert_eq!(claims["sub"], client.user.to_string());
    assert_eq!(claims["aud"], API);
    assert_eq!(claims["iat"], iat);
    assert_eq!(claims["exp"], iat + 300);
    assert_eq!(claims["sid"], client.session.to_string());
    assert_eq!(claims["amr"], json!(["pwd", "otp"]));
    assert_eq!(claims["acr"], "2");
    assert!(claims["jti"].as_str().unwrap().len() >= 22);
    // No profile data: only the claims of the record.
    assert_eq!(claims.len(), 10 - 1);
}

#[test]
fn tok_1_the_life_of_the_audience_is_the_life_of_the_token() {
    let world = World::new();
    let response = world.client(1).ask(&world, REPORTS);
    let body = world::json(&response);
    assert_eq!(body["expires_in"], 3600);
    let token = body["token"].as_str().unwrap();
    let claims = world.verify_for(token, REPORTS).unwrap();
    let (iat, exp) = (&claims["iat"], &claims["exp"]);
    assert_eq!(exp.as_u64().unwrap() - iat.as_u64().unwrap(), 3600);
}

#[test]
fn tok_1_acr_is_the_assurance_of_the_session() {
    let world = World::new();
    let client = world.client_with(1, &[AuthMethod::EmailLink], 1);
    let claims = world.verify(&client.token(&world)).unwrap();
    assert_eq!(claims["acr"], "1");
    assert_eq!(claims["amr"], json!(["email_link"]));
}

#[test]
fn tok_1_a_bearer_client_also_gets_a_token() {
    let world = World::new();
    let response = world.client(1).ask_with_bearer(&world, API);
    assert_eq!(response.status(), 200);
    let token = world::json(&response)["token"].as_str().unwrap().to_owned();
    world.verify(&token).unwrap();
}

#[test]
fn tok_3_a_wrong_audience_an_expired_token_and_a_revoked_key_fail() {
    let world = World::new();
    let token = world.client(1).token(&world);
    let wrong = world.verify_for(&token, REPORTS);
    assert_eq!(wrong, Err(JoseError::WrongAudience));
    world.advance(309);
    world.verify(&token).unwrap();
    world.advance(1);
    assert_eq!(world.verify(&token), Err(JoseError::Expired));

    let token = world.client(2).token(&world);
    now_or_never(world.tokens().revoke_key(&kid_of(&token)))
        .unwrap()
        .unwrap();
    assert_eq!(world.verify(&token), Err(JoseError::UnknownKid));
}

#[test]
fn tok_3_a_token_of_a_different_kind_is_not_an_access_token() {
    use pqauth_tokens::SignToken as _;
    let world = World::new();
    let claims = || Map::from_iter([("aud".to_owned(), json!(API)), ("sub".into(), json!("u"))]);
    let life = Duration::from_mins(10);
    let sign = |typ, life, claims| now_or_never(world.auth.sign_token(typ, life, claims)).unwrap();
    let token = sign("id+jwt", life, claims()).unwrap();
    let result = world.verify(token.expose_secret());
    assert_eq!(result, Err(JoseError::WrongType));
    // The OAuth provider makes its access tokens with the same function (OAP-2).
    let token = sign("at+jwt", life, claims()).unwrap();
    let verified = world.verify(token.expose_secret()).unwrap();
    let seconds = verified["exp"].as_u64().unwrap() - verified["iat"].as_u64().unwrap();
    assert_eq!(seconds, 600);

    let mut issuer = claims();
    issuer.insert("iss".into(), json!("https://evil.example"));
    let mut no_audience = claims();
    no_audience.remove("aud");
    let long = Duration::from_secs(3601);
    for (life, claims) in [(life, issuer), (life, no_audience), (long, claims())] {
        let error = sign("at+jwt", life, claims).unwrap_err();
        assert_eq!(error.code(), ErrorCode::ValidationFailed);
    }
}

#[test]
fn oap_12_an_id_token_has_the_type_jwt_and_no_identifier() {
    use pqauth_tokens::{ID_TOKEN_TYPE, SignToken as _};
    let world = World::new();
    let claims = Map::from_iter([("aud".to_owned(), json!(API)), ("sub".into(), json!("u"))]);
    let call = world
        .auth
        .sign_token(ID_TOKEN_TYPE, Duration::from_mins(10), claims);
    let token = now_or_never(call).unwrap().unwrap();
    let token = token.expose_secret();
    // No verifier of an access token accepts it (TOK-3).
    assert_eq!(world.verify(token), Err(JoseError::WrongType));
    let part = |n| base64url::decode(token.split('.').nth(n).unwrap()).unwrap();
    let json = |n| serde_json::from_slice::<Value>(&part(n)).unwrap();
    assert_eq!(json(0)["typ"], "JWT");
    let names: Vec<String> = json(1).as_object().unwrap().keys().cloned().collect();
    assert_eq!(names, ["aud", "exp", "iat", "iss", "sub"]);
}

#[test]
fn oap_11_a_different_feature_gets_the_issuer_of_the_tokens() {
    use pqauth_tokens::SignToken as _;
    let world = World::new();
    let issuer = now_or_never(world.auth.issuer()).unwrap().unwrap();
    assert_eq!(issuer, ISSUER);
}

#[test]
fn tok_1_each_audience_of_a_signed_token_is_a_text_that_is_not_empty() {
    use pqauth_tokens::SignToken as _;
    let world = World::new();
    let sign = |audience: &Value| {
        let claims = Map::from_iter([("aud".to_owned(), audience.clone())]);
        let call = world
            .auth
            .sign_token("at+jwt", Duration::from_mins(5), claims);
        now_or_never(call).unwrap()
    };
    for audience in [
        json!([null]),
        json!([API, 1]),
        json!(["", API]),
        json!([[API]]),
        json!([]),
        json!(""),
        json!(null),
    ] {
        let code = sign(&audience).map(|_| ()).map_err(|error| error.code());
        assert_eq!(code, Err(ErrorCode::ValidationFailed), "{audience}");
    }
    for audience in [json!(API), json!([API, REPORTS])] {
        let token = sign(&audience).unwrap();
        let claims = world.verify(token.expose_secret()).unwrap();
        assert_eq!(claims["aud"], audience);
    }
}

#[test]
fn tok_1_a_request_with_no_session_gets_no_token() {
    let world = World::new();
    let body = json!({ "audience": API }).to_string().into_bytes();
    let request = token_request().body(pqauth_http::Buffered::from(body));
    let response = world.send(request.unwrap());
    assert_eq!(problem(&response), (401, "unauthenticated".into()));
    assert_eq!(world.kids(), [""; 0]);
}

#[test]
fn tok_1_an_expired_a_revoked_and_a_deleted_session_get_no_token() {
    let world = World::new();
    let refused = |client: &Client| {
        let response = client.ask(&world, API);
        assert_eq!(problem(&response), (401, "unauthenticated".into()));
    };
    let revoked = world.client(1);
    now_or_never(world.ports.store.delete_sessions(revoked.user, None))
        .unwrap()
        .unwrap();
    refused(&revoked);

    let deleted = world.client(2);
    let now = world.now();
    now_or_never(world.ports.store.delete_user(deleted.user, now))
        .unwrap()
        .unwrap();
    refused(&deleted);

    let expired = world.client(3);
    world.advance(100 * 24 * 60 * 60);
    refused(&expired);
}

#[test]
fn tok_1_a_revocation_between_the_resolution_and_the_issue_stops_the_token() {
    use pqauth_core::feature::RawInput;
    let world = World::new();
    let client = world.client(1);
    let caller = pqauth_core::Caller {
        credential: Some(pqauth_types::Secret::new(client.secret.clone())),
        ..pqauth_core::Caller::default()
    };
    let cx = now_or_never(Cx::resolve(&world.auth, caller))
        .unwrap()
        .unwrap();
    assert!(cx.session().is_some());
    now_or_never(world.ports.store.delete_user(client.user, world.now()))
        .unwrap()
        .unwrap();
    let feature = world.auth.features().next().unwrap();
    let body = json!({ "audience": API }).to_string();
    let input = RawInput {
        body: body.as_bytes(),
    };
    let operation = <pqauth_tokens::CreateToken as pqauth_core::operation::Operation>::ID;
    let error = now_or_never(feature.call(&cx, operation, input))
        .unwrap()
        .unwrap_err();
    assert_eq!(error.code(), ErrorCode::Unauthenticated);
}

#[test]
fn tok_1_an_unknown_audience_gets_no_token_and_its_text_is_not_in_the_answer() {
    let world = World::new();
    let client = world.client(1);
    for audience in [
        "https://evil.example/<script>alert(1)</script>",
        "",
        "https://api.example.com/",
        "HTTPS://API.EXAMPLE.COM",
    ] {
        let response = client.ask(&world, audience);
        let body = text(&response);
        assert_eq!(
            problem(&response),
            (422, "validation_failed".into()),
            "{body}"
        );
        assert!(body.contains("audience"), "{body}");
        assert!(!body.contains("evil") && !body.contains("script"), "{body}");
    }
    for body in ["{}", "[]", r#"{"audience":1}"#, r#"{"audience":["a"]}"#] {
        let response = client.ask_with(&world, body);
        assert!(response.status().is_client_error(), "{body}");
    }
    assert_eq!(world.kids(), [""; 0]);
}

#[test]
fn tok_1_a_different_method_issues_no_token() {
    let world = World::new();
    let mut request = token_request()
        .body(pqauth_http::Buffered::empty())
        .unwrap();
    *request.method_mut() = Method::GET;
    assert!(world.send(request).status().is_client_error());
}

// The limit for each session and audience

#[test]
fn tok_1_a_session_gets_a_new_token_after_half_of_the_life_of_the_last_one() {
    let world = World::new();
    let client = world.client(1);
    client.token(&world);
    world.advance(50);
    let response = client.ask(&world, API);
    assert_eq!(problem(&response), (429, "rate_limited".into()));
    assert_eq!(response.headers()["retry-after"], "100");
    assert!(
        world
            .events
            .events()
            .iter()
            .any(|event| { event.kind == EventKind::RateLimited(LimitScope::TokenAudience) })
    );
    // A different audience and a different session have their own count.
    client.token_for(&world, REPORTS);
    let user = client.user;
    world
        .session(user, 7, &[AuthMethod::Password], 1)
        .token(&world);

    world.advance(99);
    assert_eq!(client.ask(&world, API).status(), 429);
    world.advance(1);
    client.token(&world);
    assert_eq!(client.ask(&world, API).status(), 429);
    // The life of the other audience is 1 hour. Thus its limit is 30 minutes.
    world.advance(1600);
    assert_eq!(client.ask(&world, REPORTS).status(), 429);
    world.advance(100);
    client.token_for(&world, REPORTS);
}

/// One key-value store of two instances.
#[derive(Clone)]
struct Shared(Arc<MemoryKeyValue>);

impl KeyValue for Shared {
    fn get<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<Option<Vec<u8>>, KvError>> {
        self.0.get(key)
    }
    fn set<'a>(
        &'a self,
        key: &'a str,
        value: &'a [u8],
        ttl: Duration,
    ) -> BoxFuture<'a, Result<(), KvError>> {
        self.0.set(key, value, ttl)
    }
    fn delete<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<(), KvError>> {
        self.0.delete(key)
    }
    fn increment<'a>(
        &'a self,
        key: &'a str,
        window: Duration,
    ) -> BoxFuture<'a, Result<Counted, KvError>> {
        self.0.increment(key, window)
    }
}

#[test]
fn tok_1_two_instances_share_the_limit_of_a_session() {
    let ports = TestPorts::new();
    let clock = Arc::new(ports.clock.clone());
    let shared = Shared(Arc::new(MemoryKeyValue::new(clock)));
    let instance = |n| {
        let shared = shared.clone();
        World::instance(ports.clone(), n, config(), |builder| {
            builder.key_value(shared)
        })
    };
    let (a, b) = (instance(1), instance(2));
    let client = a.client(1);
    client.token(&a);
    assert_eq!(client.ask(&b, API).status(), 429);
}

#[test]
fn tok_2_after_a_revocation_a_session_gets_a_token_of_the_new_key_at_once() {
    let world = World::new();
    let client = world.client(1);
    let old = client.token(&world);
    now_or_never(world.tokens().revoke_key(&kid_of(&old)))
        .unwrap()
        .unwrap();
    let new = client.token(&world);
    assert_ne!(kid_of(&new), kid_of(&old));
    world.verify(&new).unwrap();
    assert_eq!(world.verify(&old), Err(JoseError::UnknownKid));
    assert_eq!(world.kids(), [kid_of(&new)]);
}

// The claims callback

/// A callback that gives fixed claims, or fails with `None`. It keeps each request.
struct Fixed {
    claims: Option<Value>,
    requests: Arc<Mutex<Vec<String>>>,
}

impl ClaimsProvider for Fixed {
    fn claims<'a>(
        &'a self,
        request: &'a ClaimsRequest<'a>,
    ) -> BoxFuture<'a, Result<Map<String, Value>, ClaimsError>> {
        let text = format!(
            "{} {} {}",
            request.user.id, request.session.id, request.audience
        );
        self.requests.lock().unwrap().push(text);
        let claims = self.claims.clone();
        Box::pin(async move {
            let claims = claims.ok_or(ClaimsError)?;
            Ok(claims.as_object().unwrap().clone())
        })
    }
}

fn with_claims(claims: Option<Value>) -> (World, Arc<Mutex<Vec<String>>>) {
    let requests = Arc::default();
    let mut config = config();
    config.claims = Some(Arc::new(Fixed {
        claims,
        requests: Arc::clone(&requests),
    }));
    (World::with_config(config), requests)
}

#[test]
fn tok_1_the_claims_callback_adds_claims_of_the_application() {
    let (world, requests) = with_claims(Some(json!({ "plan": "pro", "roles": ["admin"] })));
    let client = world.client(1);
    let claims = world.verify(&client.token(&world)).unwrap();
    assert_eq!(claims["plan"], "pro");
    assert_eq!(claims["roles"], json!(["admin"]));
    assert_eq!(claims["sub"], client.user.to_string());
    let expected = format!("{} {} {API}", client.user, client.session);
    assert_eq!(*requests.lock().unwrap(), [expected]);
}

#[test]
fn tok_1_the_claims_callback_cannot_replace_a_registered_claim() {
    let names = [
        "iss", "sub", "aud", "exp", "nbf", "iat", "jti", "sid", "amr", "acr",
    ];
    assert_eq!(REGISTERED_CLAIMS, names);
    for name in names {
        let (world, _) = with_claims(Some(json!({ name: "evil-value", "plan": "pro" })));
        let client = world.client(1);
        for _ in 0..2 {
            // The second call shows that the failure used no count of the limit.
            let response = client.ask(&world, API);
            assert_eq!(problem(&response), (500, "internal".into()), "{name}");
            assert!(!text(&response).contains("evil-value"), "{name}");
        }
    }
}

#[test]
fn tok_1_a_claims_callback_that_fails_gives_no_token() {
    let (world, _) = with_claims(None);
    let client = world.client(1);
    for _ in 0..2 {
        let response = client.ask(&world, API);
        assert_eq!(problem(&response), (503, "hook_unavailable".into()));
    }
}

/// A change that occurs while the callback operates.
type Change = fn(&TestPorts, &ClaimsRequest<'_>);

/// A callback that does a change in the store or in the clock, and then gives no claim.
struct Changing(TestPorts, Change);

impl ClaimsProvider for Changing {
    fn claims<'a>(
        &'a self,
        request: &'a ClaimsRequest<'a>,
    ) -> BoxFuture<'a, Result<Map<String, Value>, ClaimsError>> {
        Box::pin(async move {
            (self.1)(&self.0, request);
            Ok(Map::new())
        })
    }
}

fn with_change(change: Change) -> World {
    let ports = TestPorts::new();
    let mut config = config();
    config.claims = Some(Arc::new(Changing(ports.clone(), change)));
    World::instance(ports, 1, config, |builder| builder)
}

#[test]
fn tok_1_a_session_that_is_revoked_during_the_claims_callback_gives_no_token() {
    let world = with_change(|ports, request| {
        let deleted = now_or_never(ports.store.delete_sessions(request.user.id, None));
        assert_eq!(deleted.unwrap().unwrap(), [request.session.id]);
    });
    let response = world.client(1).ask(&world, API);
    assert_eq!(problem(&response), (401, "unauthenticated".into()));
}

#[test]
fn tok_1_a_session_that_expires_during_the_claims_callback_gives_no_token() {
    let world = with_change(|ports, _| ports.clock.advance(Duration::from_hours(100 * 24)));
    let response = world.client(1).ask(&world, API);
    assert_eq!(problem(&response), (401, "unauthenticated".into()));
}

#[test]
fn tok_1_a_key_that_is_revoked_during_the_claims_callback_does_not_sign() {
    let world = with_change(|ports, request| {
        let store = &ports.store;
        let keys = now_or_never(store.list_live_signing_keys());
        let kid = &keys.unwrap().unwrap()[0].kid;
        let revoked = now_or_never(store.revoke_signing_key(kid, request.session.created_at));
        assert!(revoked.unwrap().unwrap());
    });
    let token = world.client(1).token(&world);
    world.verify(&token).unwrap();
    assert_eq!(world.kids(), [kid_of(&token)]);
    let keys = now_or_never(world.tokens().keys()).unwrap().unwrap();
    assert_eq!(keys.len(), 2);
}

#[test]
fn tok_1_amr_and_acr_come_from_the_session_after_the_claims_callback() {
    let world = with_change(|ports, request| {
        let method = |method| MethodRecord {
            method,
            strength: Strength::Symmetric,
            at: request.session.created_at,
        };
        let secret = token::generate(TokenKind::Session, &FakeEntropy::with_seed(77)).unwrap();
        let rows = SessionRows {
            session: Session {
                assurance: 2,
                ..request.session.clone()
            },
            token_digest: token::digest(&secret),
            methods: vec![method(AuthMethod::Password), method(AuthMethod::Totp)],
        };
        now_or_never(ports.store.delete_sessions(request.user.id, None))
            .unwrap()
            .unwrap();
        now_or_never(ports.store.create_session(&rows))
            .unwrap()
            .unwrap();
    });
    let client = world.client_with(1, &[AuthMethod::Password], 1);
    let claims = world.verify(&client.token(&world)).unwrap();
    assert_eq!(claims["acr"], "2");
    assert_eq!(claims["amr"], json!(["pwd", "otp"]));
}

/// A callback that never answers.
struct Silent;

impl ClaimsProvider for Silent {
    fn claims<'a>(
        &'a self,
        _request: &'a ClaimsRequest<'a>,
    ) -> BoxFuture<'a, Result<Map<String, Value>, ClaimsError>> {
        Box::pin(core::future::pending())
    }
}

#[test]
fn tok_1_a_claims_callback_that_does_not_answer_stops_at_the_time_limit() {
    let mut config = config();
    config.claims = Some(Arc::new(Silent));
    let world = World::instance(TestPorts::new(), 1, config, |builder| {
        builder.hook_time_limit(Duration::ZERO)
    });
    let response = world.client(1).ask(&world, API);
    assert_eq!(problem(&response), (503, "hook_unavailable".into()));
}

#[test]
fn tok_3_the_server_issues_no_token_that_is_longer_than_the_limit_of_a_verifier() {
    let (world, _) = with_claims(Some(json!({ "data": "x".repeat(9000) })));
    let client = world.client(1);
    assert_eq!(problem(&client.ask(&world, API)).0, 500);
    let (world, _) = with_claims(Some(json!({ "data": "x".repeat(8000) })));
    let token = world.client(1).token(&world);
    world.verify(&token).unwrap();
}

// The external signer

#[test]
fn cry_13_a_signer_that_fails_gives_unavailable_and_uses_no_count() {
    let kms = FakeKms::new();
    let mut config = config();
    config.signer = Some(Arc::new(kms.clone()));
    let world = World::with_config(config);
    let client = world.client(1);
    // The operator registered no key.
    assert_eq!(
        problem(&client.ask(&world, API)),
        (503, "unavailable".into())
    );
    world::block_on(world.tokens().register_key("key-1")).unwrap();
    kms.down.store(true, Ordering::Relaxed);
    assert_eq!(
        problem(&client.ask(&world, API)),
        (503, "unavailable".into())
    );
    kms.down.store(false, Ordering::Relaxed);
    kms.wrong.store(true, Ordering::Relaxed);
    assert_eq!(problem(&client.ask(&world, API)), (500, "internal".into()));
    kms.wrong.store(false, Ordering::Relaxed);
    world.verify(&client.token(&world)).unwrap();
}
