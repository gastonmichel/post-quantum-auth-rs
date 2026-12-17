//! The life of the signing keys, the key set and the server-side functions (CRY-4, TOK-2).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod world;

use core::time::Duration;
use std::sync::Arc;

use pqauth_core::ErrorCode;
use pqauth_core::events::{Actor, EventKind, Outcome};
use pqauth_core::ports::BoxFuture;
use pqauth_core::store::StoreError;
use pqauth_crypto::seal::Sealed;
use pqauth_testkit::{MemoryStore, TestPorts, now_or_never};
use pqauth_tokens::store::{PrivateKey, StoredSigningKey, TokenStore};
use pqauth_tokens::{Audience, SigningKeyInfo, SigningKeyState, TokensConfig};
use pqauth_types::Timestamp;
use serde_json::{Map, json};
use world::{API, FakeKms, World, block_on, config, keyring, kid_of, text};

/// 90 days in seconds.
const INTERVAL: u64 = 90 * 24 * 60 * 60;

/// Starts a rotation one microsecond later. Thus the keys have different times of creation.
fn rotate(world: &World) -> SigningKeyInfo {
    world.ports.clock.advance(Duration::from_micros(1));
    now_or_never(world.tokens().rotate_key()).unwrap().unwrap()
}

fn keys(world: &World) -> Vec<SigningKeyInfo> {
    now_or_never(world.tokens().keys()).unwrap().unwrap()
}

fn states(world: &World) -> Vec<SigningKeyState> {
    keys(world).into_iter().map(|key| key.state).collect()
}

use SigningKeyState::{Active, Published, Retired, Retiring};

// The key set

#[test]
fn tok_2_the_two_routes_give_the_same_cacheable_key_set() {
    let world = World::new();
    let kid = kid_of(&world.mint());
    let a = world.get("/auth/v1/jwks");
    let b = world.get("/auth/.well-known/jwks.json");
    for response in [&a, &b] {
        assert_eq!(response.status(), 200);
        assert_eq!(response.headers()["cache-control"], "public, max-age=300");
        assert_eq!(response.headers()["content-type"], "application/json");
    }
    assert_eq!(text(&a), text(&b));
    let body = world::json(&a);
    let key = body["keys"][0].as_object().unwrap();
    let mut members: Vec<_> = key.keys().map(String::as_str).collect();
    members.sort_unstable();
    assert_eq!(members, ["alg", "kid", "kty", "pub", "use"]);
    assert_eq!(
        (&key["kty"], &key["alg"]),
        (&json!("AKP"), &json!("ML-DSA-65"))
    );
    assert_eq!(key["kid"], kid.as_str());
}

#[test]
fn cry_4_the_kid_is_the_thumbprint_of_the_public_key() {
    let world = World::new();
    world.mint();
    let set = world.key_set();
    let key = &set.keys()[0];
    let expected = pqauth_jose::PublicJwk::with_thumbprint(key.key().clone());
    assert_eq!(key, &expected);
}

#[test]
fn tok_2_a_read_of_the_key_set_writes_no_key() {
    let world = World::new();
    assert_eq!(text(&world.get("/auth/v1/jwks")), r#"{"keys":[]}"#);
    assert_eq!(keys(&world), []);
}

// The rotation

#[test]
fn tok_2_the_first_token_makes_a_key_that_is_active_at_once() {
    let world = World::new();
    let token = world.mint();
    let key = &keys(&world)[0];
    assert_eq!((key.state, key.external), (Active, false));
    assert_eq!(
        (key.created_at, key.activate_at),
        (world.now(), world.now())
    );
    assert_eq!(key.kid, kid_of(&token));
    world.verify(&token).unwrap();
}

#[test]
fn tok_2_the_first_rotation_makes_a_key_that_is_active_at_once() {
    let world = World::new();
    assert_eq!(rotate(&world).state, Active);
    assert_eq!(kid_of(&world.mint()), keys(&world)[0].kid);
}

#[test]
fn tok_2_a_new_key_is_in_the_key_set_for_one_cache_lifetime_before_it_signs() {
    let world = World::new();
    let old = kid_of(&world.mint());
    let new = rotate(&world);
    assert_eq!(new.state, Published);
    assert_eq!(
        new.activate_at.unix_micros() - new.created_at.unix_micros(),
        300_000_000
    );
    assert_eq!(world.kids(), [old.clone(), new.kid.clone()]);
    world.advance(299);
    assert_eq!(kid_of(&world.mint()), old);
    world.advance(1);
    let token = world.mint();
    assert_eq!(kid_of(&token), new.kid);
    world.verify(&token).unwrap();
    assert_eq!(states(&world), [Retiring, Active]);
}

#[test]
fn cry_4_a_retiring_key_stays_for_the_longest_life_of_a_token_and_the_skew() {
    let world = World::new();
    // The last token of the old key has the longest life.
    let hour = Duration::from_hours(1);
    let mint = || {
        let token = now_or_never(world.tokens().mint("s", API, Map::new(), hour));
        token.unwrap().unwrap().expose_secret().clone()
    };
    let old = mint();
    rotate(&world);
    world.advance(299);
    let last = mint();
    assert_eq!(kid_of(&last), kid_of(&old));
    world.advance(1);
    world.mint();
    world.advance(3599);
    world.verify(&last).unwrap();
    world.advance(60);
    assert_eq!(world.kids().len(), 2);
    world.advance(1);
    // The key leaves the set at its time, also if no maintenance ran.
    assert_eq!(world.kids(), [kid_of(&world.mint())]);
    assert_eq!(states(&world), [Retiring, Active]);
    world.maintain();
    assert_eq!(states(&world), [Retired, Active]);
}

#[test]
fn oap_14_a_different_feature_gets_also_the_retired_keys() {
    use pqauth_tokens::SignToken as _;
    let world = World::new();
    let kids = || {
        let set = now_or_never(world.auth.each_key()).unwrap().unwrap();
        let kids = set.keys().iter().map(|key| key.kid().to_owned());
        kids.collect::<Vec<_>>()
    };
    assert_eq!(kids(), Vec::<String>::new());
    let first = rotate(&world).kid;
    let second = rotate(&world).kid;
    world.advance(300);
    world.maintain();
    world.advance(3_900);
    world.maintain();
    assert_eq!(
        states(&world),
        [SigningKeyState::Retired, SigningKeyState::Active]
    );
    // The public key set does not have the retired key (TOK-2).
    assert_eq!(world.kids(), core::slice::from_ref(&second));
    assert_eq!(kids(), [first, second]);
}

#[test]
fn cry_4_the_maintenance_call_rotates_the_key_each_90_days() {
    let world = World::new();
    world.maintain();
    assert_eq!(keys(&world), [], "the maintenance makes no first key");
    let first = kid_of(&world.mint());
    world.advance(INTERVAL - 1);
    world.maintain();
    assert_eq!(states(&world), [Active]);
    world.advance(1);
    world.maintain();
    world.maintain();
    assert_eq!(states(&world), [Active, Published]);
    assert_eq!(kid_of(&world.mint()), first);
    // The next maintenance call also makes the key active, with no token between.
    world.advance(300);
    world.maintain();
    assert_eq!(states(&world), [Retiring, Active]);
    world.advance(3660);
    world.maintain();
    assert_eq!(states(&world), [Retired, Active]);
}

#[test]
fn cry_4_the_application_sets_the_time_between_two_rotations() {
    let mut config = config();
    config.rotation_interval = Duration::from_hours(24);
    let world = World::with_config(config);
    world.mint();
    world.advance(24 * 60 * 60);
    world.maintain();
    assert_eq!(states(&world), [Active, Published]);
}

#[test]
fn tok_2_a_second_rotation_gives_the_key_that_is_published_already() {
    let world = World::new();
    world.mint();
    let first = rotate(&world);
    world.advance(10);
    assert_eq!(rotate(&world), first);
    assert_eq!(keys(&world).len(), 2);
}

#[test]
fn tok_2_two_instances_sign_with_the_same_key() {
    let ports = TestPorts::new();
    let a = World::instance(ports.clone(), 1, config(), |builder| builder);
    let b = World::instance(ports, 2, config(), |builder| builder);
    let token = a.mint();
    assert_eq!(kid_of(&b.mint()), kid_of(&token));
    b.verify(&token).unwrap();
    let new = rotate(&a);
    assert_eq!(rotate(&b), new);
    a.advance(300);
    assert_eq!(kid_of(&b.mint()), new.kid);
    assert_eq!(kid_of(&a.mint()), new.kid);
}

/// A store that loses the first insert: a different instance writes its key between the read
/// and the write of this one.
#[derive(Clone)]
struct Beaten {
    inner: MemoryStore,
    other: Arc<World>,
}

impl TokenStore for Beaten {
    fn list_live_signing_keys(&self) -> BoxFuture<'_, Result<Vec<StoredSigningKey>, StoreError>> {
        self.inner.list_live_signing_keys()
    }
    fn list_signing_keys(&self) -> BoxFuture<'_, Result<Vec<StoredSigningKey>, StoreError>> {
        self.inner.list_signing_keys()
    }
    fn insert_active_signing_key<'a>(
        &'a self,
        key: &'a StoredSigningKey,
    ) -> BoxFuture<'a, Result<bool, StoreError>> {
        self.other.mint();
        self.inner.insert_active_signing_key(key)
    }
    fn insert_published_signing_key<'a>(
        &'a self,
        key: &'a StoredSigningKey,
        active: &'a str,
    ) -> BoxFuture<'a, Result<bool, StoreError>> {
        rotate(&self.other);
        self.inner.insert_published_signing_key(key, active)
    }
    fn activate_signing_key<'a>(
        &'a self,
        kid: &'a str,
        now: Timestamp,
        remove_at: Timestamp,
    ) -> BoxFuture<'a, Result<bool, StoreError>> {
        self.other.mint();
        self.inner.activate_signing_key(kid, now, remove_at)
    }
    fn revoke_signing_key<'a>(
        &'a self,
        kid: &'a str,
        now: Timestamp,
    ) -> BoxFuture<'a, Result<bool, StoreError>> {
        self.inner.revoke_signing_key(kid, now)
    }
    fn retire_signing_keys(&self, now: Timestamp) -> BoxFuture<'_, Result<u64, StoreError>> {
        self.inner.retire_signing_keys(now)
    }
    fn reseal_signing_key<'a>(
        &'a self,
        kid: &'a str,
        expected: u32,
        seed: &'a Sealed,
    ) -> BoxFuture<'a, Result<bool, StoreError>> {
        self.inner.reseal_signing_key(kid, expected, seed)
    }
    fn count_signing_keys_with_key_version(
        &self,
        version: u32,
    ) -> BoxFuture<'_, Result<u64, StoreError>> {
        self.inner.count_signing_keys_with_key_version(version)
    }
}

#[test]
fn tok_2_an_instance_that_loses_a_race_uses_the_key_of_the_winner() {
    let ports = TestPorts::new();
    let other = Arc::new(World::instance(ports.clone(), 1, config(), |builder| {
        builder
    }));
    let store = Beaten {
        inner: ports.store.clone(),
        other: Arc::clone(&other),
    };
    let world = World::with_store(ports, 2, config(), store, |builder| builder);
    // The first key.
    let token = world.mint();
    world.verify(&token).unwrap();
    assert_eq!(states(&world), [Active]);
    // The rotation.
    let new = rotate(&world);
    assert_eq!(states(&world), [Active, Published]);
    // The activation.
    world.advance(300);
    assert_eq!(kid_of(&world.mint()), new.kid);
    assert_eq!(states(&world), [Retiring, Active]);
    // Only the winner emits the event of a key.
    assert_eq!(world.key_events(), []);
    assert_eq!(other.key_events().len(), 2);
}

// The emergency revocation

#[test]
fn tok_2_after_the_revocation_of_the_active_key_the_next_token_uses_a_new_key() {
    let world = World::new();
    let old = world.mint();
    let revoke = |kid: &str| now_or_never(world.tokens().revoke_key(kid)).unwrap();
    revoke(&kid_of(&old)).unwrap();
    assert_eq!(world.kids(), [""; 0]);
    world.ports.clock.advance(Duration::from_micros(1));
    let new = world.mint();
    assert_ne!(kid_of(&new), kid_of(&old));
    assert_eq!(world.kids(), [kid_of(&new)]);
    assert_eq!(states(&world), [Retired, Active]);
    // An operator can send the command again. An unknown key is an error.
    revoke(&kid_of(&old)).unwrap();
    assert_eq!(revoke("unknown").unwrap_err().code(), ErrorCode::NotFound);
}

#[test]
fn tok_2_after_the_revocation_of_the_active_key_a_published_key_signs_at_once() {
    let world = World::new();
    let old = kid_of(&world.mint());
    let next = rotate(&world);
    now_or_never(world.tokens().revoke_key(&old))
        .unwrap()
        .unwrap();
    assert_eq!(world.kids(), core::slice::from_ref(&next.kid));
    assert_eq!(kid_of(&world.mint()), next.kid);
    assert_eq!(states(&world), [Retired, Active]);
}

#[test]
fn plt_2_a_new_key_and_a_revocation_emit_one_event_with_the_public_kid() {
    let world = World::new();
    let first = kid_of(&world.client(1).token(&world));
    let second = rotate(&world).kid;
    for _ in 0..2 {
        now_or_never(world.tokens().revoke_key(&first))
            .unwrap()
            .unwrap();
    }
    let events = world.key_events();
    let kinds: Vec<_> = events.iter().map(|event| event.kind.clone()).collect();
    assert_eq!(
        kinds,
        [
            EventKind::SigningKeyCreated(first.clone()),
            EventKind::SigningKeyCreated(second),
            EventKind::SigningKeyRevoked(first),
        ]
    );
    for event in events {
        assert_eq!(
            (event.actor, event.outcome),
            (Actor::System, Outcome::Success)
        );
        assert_eq!(event.subject, None);
    }
}

// The root key

#[test]
fn cry_3_a_key_signs_after_a_root_key_rotation_and_the_maintenance_seals_it_again() {
    let ports = TestPorts::new();
    let old = World::instance(ports.clone(), 1, config(), |b| b.keyring(keyring(&[1])));
    let kid = kid_of(&old.mint());
    rotate(&old);
    let new = World::instance(ports.clone(), 2, config(), |b| b.keyring(keyring(&[1, 2])));
    let rows = |world: &World| -> Vec<(u32, u64)> {
        let status = now_or_never(world.auth.key_status()).unwrap().unwrap();
        status.iter().map(|s| (s.version, s.rows)).collect()
    };
    assert_eq!(rows(&new), [(1, 2), (2, 0)]);
    assert_eq!(kid_of(&new.mint()), kid);
    new.maintain();
    assert_eq!(rows(&new), [(1, 0), (2, 2)]);
    // The operator can now remove the root key of version 1.
    let last = World::instance(ports, 3, config(), |b| b.keyring(keyring(&[2])));
    let token = last.mint();
    assert_eq!(kid_of(&token), kid);
    last.verify(&token).unwrap();
}

#[test]
fn cry_3_an_instance_with_the_old_key_ring_does_not_seal_a_newer_seed_again() {
    let ports = TestPorts::new();
    let new = World::instance(ports.clone(), 1, config(), |b| b.keyring(keyring(&[1, 2])));
    new.mint();
    let old = World::instance(ports, 2, config(), |b| b.keyring(keyring(&[1])));
    old.maintain();
    let status = now_or_never(new.auth.key_status()).unwrap().unwrap();
    assert_eq!((status[0].rows, status[1].rows), (0, 1));
}

// The external signer

#[test]
fn cry_13_an_external_key_goes_through_the_same_life() {
    let kms = FakeKms::new();
    let mut config = config();
    config.signer = Some(Arc::new(kms.clone()));
    let world = World::with_config(config);
    let mint = || {
        let minute = Duration::from_mins(1);
        let token = block_on(world.tokens().mint("s", API, Map::new(), minute));
        token.unwrap().expose_secret().clone()
    };
    let register = |name: &str| block_on(world.tokens().register_key(name));
    let first = register("key-1").unwrap();
    let calls = || kms.calls.load(std::sync::atomic::Ordering::Relaxed);
    // pqauth gets the public key one time. Then each token is one call.
    assert_eq!(calls(), 1);
    let token = mint();
    assert_eq!((calls(), kid_of(&token)), (2, first.clone()));
    world.verify(&token).unwrap();

    let second = register("key-2").unwrap();
    let again = register("key-3").unwrap_err();
    assert_eq!(again.code(), ErrorCode::Conflict);
    assert_eq!(kid_of(&mint()), first);
    world.advance(300);
    let token = mint();
    assert_eq!(kid_of(&token), second);
    world.verify(&token).unwrap();
    let known = register("key-1").unwrap_err();
    assert_eq!(known.code(), ErrorCode::AlreadyExists);
    assert!(keys(&world).iter().all(|key| key.external));

    // pqauth makes no key of its own, also not after a long time.
    world.advance(INTERVAL);
    world.maintain();
    assert_eq!(keys(&world).len(), 2);
    let error = now_or_never(world.tokens().rotate_key())
        .unwrap()
        .unwrap_err();
    assert_eq!(error.code(), ErrorCode::Unavailable);
}

#[test]
fn cry_13_a_key_of_an_external_signer_needs_the_signer() {
    let world = World::new();
    let error = now_or_never(world.tokens().register_key("key-1"));
    assert_eq!(error.unwrap().unwrap_err().code(), ErrorCode::Unavailable);
    let mut config = config();
    config.signer = Some(Arc::new(FakeKms::new()));
    let world = World::with_config(config);
    for (name, code) in [
        ("", ErrorCode::ValidationFailed),
        ("unknown", ErrorCode::Internal),
    ] {
        let error = block_on(world.tokens().register_key(name)).unwrap_err();
        assert_eq!(error.code(), code);
    }
}

// The server-side functions

#[test]
fn tok_1_mint_gives_a_token_for_a_service_with_the_same_limits() {
    let world = World::new();
    let mint = |subject: &str, audience: &str, claims: &serde_json::Value, seconds| {
        let claims = claims.as_object().unwrap().clone();
        let ttl = Duration::from_secs(seconds);
        now_or_never(world.tokens().mint(subject, audience, claims, ttl)).unwrap()
    };
    let token = mint("billing", API, &json!({ "scope": "read" }), 90).unwrap();
    let claims = world.verify(token.expose_secret()).unwrap();
    assert_eq!(claims["sub"], "billing");
    assert_eq!(claims["scope"], "read");
    let life = claims["exp"].as_u64().unwrap() - claims["iat"].as_u64().unwrap();
    assert_eq!(life, 90);
    for name in ["sid", "amr", "acr"] {
        assert!(!claims.contains_key(name));
    }

    let none = json!({});
    for seconds in [60, 3600] {
        mint("billing", API, &none, seconds).unwrap();
    }
    let long = "s".repeat(256);
    for (subject, audience, claims, seconds) in [
        ("billing", API, &none, 59),
        ("billing", API, &none, 3601),
        ("billing", "https://other.example", &none, 60),
        ("", API, &none, 60),
        (long.as_str(), API, &none, 60),
        ("billing", API, &json!({ "sub": "admin" }), 60),
        ("billing", API, &json!({ "acr": "2" }), 60),
        ("billing", API, &json!({ "exp": 9_999_999_999_u64 }), 60),
    ] {
        let error = mint(subject, audience, claims, seconds).unwrap_err();
        assert_eq!(error.code(), ErrorCode::ValidationFailed, "{claims}");
    }
}

#[test]
fn tok_1_the_server_side_functions_are_unavailable_with_no_tokens_feature() {
    use pqauth_tokens::AuthTokens as _;
    let auth = pqauth_testkit::builder(&TestPorts::new())
        .unwrap()
        .build()
        .unwrap();
    let error = now_or_never(auth.tokens().keys()).unwrap().unwrap_err();
    assert_eq!(error.code(), ErrorCode::Unavailable);
    let minute = Duration::from_mins(1);
    let token = now_or_never(auth.tokens().mint("s", API, Map::new(), minute));
    assert_eq!(token.unwrap().unwrap_err().code(), ErrorCode::Unavailable);
}

#[test]
fn tok_1_no_route_calls_a_server_side_operation() {
    use pqauth_core::feature::RawInput;
    use pqauth_core::operation::OperationId;
    let world = World::new();
    let cx = pqauth_core::Cx::new(&world.auth, pqauth_core::Caller::default());
    let feature = world.auth.features().next().unwrap();
    for id in [
        "tokens.mint",
        "tokens.sign",
        "tokens.register_key",
        "tokens.each_key",
    ] {
        assert!(
            world
                .auth
                .routes()
                .all(|route| route.operation.as_str() != id)
        );
        let input = RawInput { body: b"{}" };
        let error = now_or_never(feature.call(&cx, OperationId::new(id), input));
        assert_eq!(error.unwrap().unwrap_err().code(), ErrorCode::NotFound);
    }
}

#[test]
fn tok_1_build_refuses_a_life_that_is_out_of_the_range() {
    let audience = Audience::new(API).lifetime(Duration::from_secs(59));
    let ports = TestPorts::new();
    let feature =
        pqauth_tokens::TokensFeature::new(TokensConfig::new([audience]), ports.store.clone());
    let error = pqauth_testkit::builder(&ports)
        .unwrap()
        .feature(feature)
        .build()
        .err()
        .unwrap();
    let text = error.to_string();
    assert!(
        text.contains("the setting lifetime of the feature tokens"),
        "{text}"
    );
}

#[test]
fn tok_5_the_sample_size_is_the_size_of_a_real_token_of_the_configuration() {
    let world = World::with_config(TokensConfig::new([Audience::new(API)]));
    let len = now_or_never(world.tokens().sample_token_len())
        .unwrap()
        .unwrap();
    assert_eq!(keys(&world), [], "the sample writes nothing");
    // A token is approximately 5 KB.
    assert!((4_800..5_300).contains(&len), "{len}");
    assert_eq!(len, world.client(1).token(&world).len());
    let keys = world.auth.contracts().signing_keys().unwrap();
    let cx = pqauth_core::Cx::system(&world.auth);
    assert_eq!(
        now_or_never(keys.sample_token_len(&cx)).unwrap().unwrap(),
        len
    );
}

// Secrets

#[test]
fn pol_8_no_seed_and_no_token_is_in_a_debug_form_an_event_or_an_answer() {
    let world = World::new();
    let client = world.client(1);
    let response = client.ask(&world, API);
    let token = world::json(&response)["token"].as_str().unwrap().to_owned();
    let row = now_or_never(world.ports.store.list_signing_keys())
        .unwrap()
        .unwrap()
        .remove(0);
    let PrivateKey::Sealed(sealed) = &row.private_key else {
        panic!("the seed is sealed");
    };
    let ring = pqauth_testkit::fixtures::keyring();
    let purpose = pqauth_crypto::seal::SealPurpose::SigningKey;
    let seed = pqauth_crypto::seal::open(&ring, purpose, row.kid.as_bytes(), sealed).unwrap();
    let mut forms = vec![
        format!("{row:?}"),
        format!("{:?}", keys(&world)),
        format!("{:?}", world.events.events()),
        format!("{:?}", world.tokens()),
        format!("{:?}", config()),
        text(&world.get("/auth/v1/jwks")),
        format!("{:?}", now_or_never(world.tokens().revoke_key("x"))),
    ];
    let output = pqauth_tokens::TokenOutput {
        token: token.clone(),
        expires_in: 300,
    };
    forms.push(format!("{output:?}"));
    for secret in [seed.expose_secret().as_slice(), sealed.as_bytes()] {
        let encoded = pqauth_codec::base64url::encode(secret);
        let debug = format!("{secret:?}");
        let inner = debug.trim_matches(['[', ']']);
        for form in &forms {
            assert!(!form.contains(&encoded) && !form.contains(inner), "{form}");
        }
    }
    let signature = token.rsplit('.').next().unwrap();
    for form in &forms {
        assert!(!form.contains(signature), "{form}");
    }
}
