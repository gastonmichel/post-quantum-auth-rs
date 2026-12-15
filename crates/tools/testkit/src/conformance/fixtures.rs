//! The rows that the cases of the suite write.

#[allow(unused_imports)]
use pqauth_core::{
    challenge::ChallengeStore as _, device::DeviceStore as _, session::SessionStore as _,
    user::UserStore as _,
};

use core::net::IpAddr;

pub(crate) use pqauth_core::challenge::Challenge;
use pqauth_core::challenge::{ChallengePurpose, PendingSignIn};
use pqauth_core::contracts::FactorKind;
use pqauth_core::device::KnownDevice;
pub(crate) use pqauth_core::session::Session;
use pqauth_core::session::{AuthMethod, MethodRecord, SessionRows, Strength};
use pqauth_core::store::TokenDigest;
use pqauth_core::user::User;
use pqauth_types::{ChallengeId, DeviceId, Email, SessionId, Timestamp, UserId};

use pqauth_core::Store;

/// A fixed instant of 2026, in Unix microseconds.
const BASE: i64 = 1_796_460_191_000_000;

/// A time `seconds` after a fixed instant.
pub(crate) fn at(seconds: i64) -> Timestamp {
    Timestamp::from_unix_micros(BASE + seconds * 1_000_000).unwrap()
}

/// A time with a count of microseconds that is not a full second, before 1970 (STO-4).
pub(crate) fn before_1970() -> Timestamp {
    Timestamp::from_unix_micros(-86_400_000_001).unwrap()
}

pub(crate) fn digest(n: u8) -> TokenDigest {
    TokenDigest::from_bytes([n; 32])
}

pub(crate) fn user_id(n: u8) -> UserId {
    UserId::new(at(0), [n; 10]).unwrap()
}

pub(crate) fn session_id(n: u8) -> SessionId {
    SessionId::new(at(0), [n; 10]).unwrap()
}

pub(crate) fn challenge_id(n: u8) -> ChallengeId {
    ChallengeId::new(at(0), [n; 10]).unwrap()
}

pub(crate) fn device_id(n: u8) -> DeviceId {
    DeviceId::new(at(0), [n; 10]).unwrap()
}

pub(crate) fn user(n: u8, email: Option<&str>) -> User {
    User {
        id: user_id(n),
        email: email.map(Email::new),
        email_verified_at: Some(before_1970()),
        name: Some(format!("User {n}")),
    }
}

/// Creates the user `n` with a unique address, and gives it.
pub(crate) async fn given_user<S: Store>(store: &S, n: u8) -> User {
    let user = user(n, Some(&format!("user{n}@example.com")));
    store.create_user(&user, at(0)).await.unwrap();
    user
}

pub(crate) fn method(method: AuthMethod, strength: Strength, seconds: i64) -> MethodRecord {
    MethodRecord {
        method,
        strength,
        at: at(seconds),
    }
}

pub(crate) fn password(seconds: i64) -> MethodRecord {
    method(AuthMethod::Password, Strength::Symmetric, seconds)
}

pub(crate) fn totp(seconds: i64) -> MethodRecord {
    method(AuthMethod::Totp, Strength::Symmetric, seconds)
}

/// A session of `user` that is live from `at(0)` to `at(600)`.
pub(crate) fn session(n: u8, user: UserId) -> Session {
    Session {
        id: session_id(n),
        user_id: user,
        created_at: at(0),
        last_seen_at: at(0),
        idle_expires_at: at(600),
        absolute_expires_at: at(3600),
        authenticated_at: at(0),
        assurance: 1,
        fresh_assurance: 1,
        classical: false,
        persistent: true,
        ip: Some(IpAddr::from([2001, 0xdb8, 0, 0, 0, 0, 0, 1])),
        user_agent: Some(String::from("Mozilla/5.0")),
    }
}

pub(crate) fn rows(session: Session, token: u8, methods: Vec<MethodRecord>) -> SessionRows {
    SessionRows {
        session,
        token_digest: digest(token),
        methods,
    }
}

/// Creates the session `n` of `user` with the token digest `n` and one password method.
pub(crate) async fn given_session<S: Store>(store: &S, n: u8, user: UserId) -> Session {
    let session = session(n, user);
    store
        .create_session(&rows(session.clone(), n, vec![password(0)]))
        .await
        .unwrap();
    session
}

/// Sorts methods in a fixed sequence. The suite does not ask for a sequence of methods.
pub(crate) fn sorted(mut methods: Vec<MethodRecord>) -> Vec<MethodRecord> {
    methods.sort_by_key(|m| format!("{:?}", m.method));
    methods
}

pub(crate) fn challenge(n: u8, user: Option<UserId>) -> Challenge {
    Challenge {
        id: challenge_id(n),
        purpose: ChallengePurpose::SignInPending,
        user_id: user,
        secret_digest: Some(digest(n)),
        attempts: 0,
        max_attempts: 2,
        created_at: at(0),
        expires_at: at(600),
        consumed_at: None,
        denied_after_sign_in: None,
    }
}

pub(crate) fn pending(known_device: Option<DeviceId>, binding: u8) -> PendingSignIn {
    PendingSignIn {
        first: password(-5),
        persistent: true,
        known_device,
        binding_digest: digest(binding),
        factors: vec![FactorKind::Totp, FactorKind::RecoveryCode],
        identity: None,
    }
}

/// Creates the challenge `n` of `user` with a pending sign-in row.
pub(crate) async fn given_pending<S: Store>(store: &S, n: u8, user: UserId) -> Challenge {
    let challenge = challenge(n, Some(user));
    store
        .create_pending_sign_in(&challenge, &pending(None, 100 + n))
        .await
        .unwrap();
    challenge
}

/// Reads the challenge `id` through its pending sign-in row.
pub(crate) async fn read_challenge<S: Store>(store: &S, id: ChallengeId) -> Challenge {
    store.find_pending_sign_in(id).await.unwrap().unwrap().0
}

pub(crate) fn assert_same_challenge(found: &Challenge, expected: &Challenge) {
    assert_eq!(found.id, expected.id);
    assert_eq!(found.purpose, expected.purpose);
    assert_eq!(found.user_id, expected.user_id);
    assert_eq!(
        found.secret_digest.map(|d| *d.as_bytes()),
        expected.secret_digest.map(|d| *d.as_bytes())
    );
    assert_eq!(found.attempts, expected.attempts);
    assert_eq!(found.max_attempts, expected.max_attempts);
    assert_eq!(found.created_at, expected.created_at);
    assert_eq!(found.expires_at, expected.expires_at);
    assert_eq!(found.consumed_at, expected.consumed_at);
}

pub(crate) fn assert_same_pending(found: &PendingSignIn, expected: &PendingSignIn) {
    assert_eq!(found.first, expected.first);
    assert_eq!(found.persistent, expected.persistent);
    assert_eq!(found.known_device, expected.known_device);
    assert_eq!(
        found.binding_digest.as_bytes(),
        expected.binding_digest.as_bytes()
    );
    assert_eq!(found.factors, expected.factors);
    assert_eq!(found.identity, expected.identity);
}

pub(crate) fn device(n: u8, user: UserId) -> KnownDevice {
    KnownDevice {
        id: device_id(n),
        user_id: user,
        token_digest: digest(200 + n),
        label: Some(String::from("Firefox on Linux")),
        ip: Some(IpAddr::from([192, 0, 2, 7])),
        created_at: at(0),
        last_used_at: at(0),
        expires_at: at(600),
        skip_second_factor_until: Some(at(300)),
    }
}

pub(crate) fn assert_same_device(found: &KnownDevice, expected: &KnownDevice) {
    assert_eq!(found.id, expected.id);
    assert_eq!(found.user_id, expected.user_id);
    assert_eq!(
        found.token_digest.as_bytes(),
        expected.token_digest.as_bytes()
    );
    assert_eq!(found.label, expected.label);
    assert_eq!(found.ip, expected.ip);
    assert_eq!(found.created_at, expected.created_at);
    assert_eq!(found.last_used_at, expected.last_used_at);
    assert_eq!(found.expires_at, expected.expires_at);
    assert_eq!(
        found.skip_second_factor_until,
        expected.skip_second_factor_until
    );
}
