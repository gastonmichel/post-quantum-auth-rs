//! The scenarios of the explicit maintenance call (STO-9).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod world;

use pqauth_core::challenge::{Challenge, ChallengePurpose};
use pqauth_core::maintenance::MAINTENANCE_BATCH;
use pqauth_core::session::{Session, SessionRows};
use pqauth_core::store::TokenDigest;
use pqauth_testkit::conformance::ConformanceStore as _;
use pqauth_testkit::now_or_never;
use pqauth_types::{ChallengeId, SessionId, Timestamp, UserId};
use world::World;

/// Gives ten bytes that are different for each `n`.
fn random(n: u32) -> [u8; 10] {
    let mut bytes = [0; 10];
    bytes[..4].copy_from_slice(&n.to_be_bytes());
    bytes
}

/// Writes the session `n` of `user`, which ends at `ends_at`.
fn given_session(world: &World, user: UserId, n: u32, ends_at: Timestamp) {
    let now = world.now();
    let mut digest = [0; 32];
    digest[..4].copy_from_slice(&n.to_be_bytes());
    let session = Session {
        id: SessionId::new(now, random(n)).unwrap(),
        user_id: user,
        created_at: now,
        last_seen_at: now,
        idle_expires_at: ends_at,
        absolute_expires_at: ends_at,
        authenticated_at: now,
        assurance: 1,
        fresh_assurance: 1,
        classical: false,
        persistent: true,
        ip: None,
        user_agent: None,
    };
    let rows = SessionRows {
        session,
        token_digest: TokenDigest::from_bytes(digest),
        methods: Vec::new(),
    };
    now_or_never(world.auth.store().create_session(&rows))
        .unwrap()
        .unwrap();
}

/// Writes the challenge `n`, which expires at `expires_at`.
fn given_challenge(world: &World, n: u32, expires_at: Timestamp) -> ChallengeId {
    let challenge = Challenge {
        id: ChallengeId::new(world.now(), random(n)).unwrap(),
        purpose: ChallengePurpose::EmailVerification,
        user_id: None,
        secret_digest: None,
        attempts: 0,
        max_attempts: 1,
        created_at: world.now(),
        expires_at,
        consumed_at: None,
        denied_after_sign_in: None,
    };
    now_or_never(world.auth.store().create_challenge(&challenge))
        .unwrap()
        .unwrap();
    challenge.id
}

#[test]
fn sto_9_maintenance_deletes_the_expired_rows_in_bounded_batches_and_keeps_the_others() {
    let world = World::new();
    let user = world.user(1);
    let (now, later) = (
        world.now(),
        world.now_plus(core::time::Duration::from_secs(1)),
    );
    for n in 0..=MAINTENANCE_BATCH {
        given_session(&world, user, n, now);
    }
    given_session(&world, user, MAINTENANCE_BATCH + 1, later);
    given_challenge(&world, 1, now);
    let open = given_challenge(&world, 2, later);
    let store = &world.ports.store;
    now_or_never(store.insert_counter("ended", now)).unwrap();
    now_or_never(store.insert_counter("open", later)).unwrap();

    now_or_never(world.auth.maintenance()).unwrap().unwrap();

    assert_eq!(store.session_count(user), 1);
    let ids: Vec<ChallengeId> = store.challenges().into_iter().map(|c| c.id).collect();
    assert_eq!(ids, [open]);
    assert!(!now_or_never(store.counter_exists("ended")).unwrap());
    assert!(now_or_never(store.counter_exists("open")).unwrap());
}
