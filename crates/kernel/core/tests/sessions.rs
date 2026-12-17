//! The scenarios of the sessions (SES-1 to SES-6, SES-8).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod world;

use core::time::Duration;

use world::{World, caller_with_token};

const MINUTE: Duration = Duration::from_mins(1);
const HOUR: Duration = Duration::from_hours(1);
const DAY: Duration = Duration::from_hours(24);

#[test]
fn ses_1_a_session_token_is_pqs_and_43_characters() {
    let world = World::new();
    let user = world.user(1);
    let issued = world.sign_in(user);
    let token = issued.token.expose_secret();
    assert!(token.starts_with("pqs_"), "{token}");
    assert_eq!(token.len(), 4 + 43);
}

#[test]
fn ses_1_the_kernel_finds_the_session_from_the_digest_of_the_token() {
    let world = World::new();
    let user = world.user(1);
    let issued = world.sign_in(user);
    let cx = world.cx_with_token(issued.token.expose_secret());
    let resolved = cx.session().unwrap();
    assert_eq!(resolved.session.id, issued.id);
    assert_eq!(resolved.user.id, user);
}

#[test]
fn ses_1_a_malformed_or_unknown_token_gives_an_anonymous_request() {
    let world = World::new();
    let user = world.user(1);
    let issued = world.sign_in(user);
    let other = issued.token.expose_secret().replace("pqs_", "pqk_");
    for token in [
        "pqs_short",
        other.as_str(),
        "pqs_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
    ] {
        assert!(world.cx_with_token(token).session().is_none(), "{token}");
    }
}

#[test]
fn ses_2_a_session_ends_after_the_idle_timeout_with_no_use() {
    let world = World::new();
    let issued = world.sign_in(world.user(1));
    world.advance((7 * DAY).checked_sub(Duration::from_secs(1)).unwrap());
    assert!(
        world
            .cx_with_token(issued.token.expose_secret())
            .session()
            .is_some()
    );
    let world2 = World::new();
    let issued2 = world2.sign_in(world2.user(1));
    world2.advance(7 * DAY);
    assert!(
        world2
            .cx_with_token(issued2.token.expose_secret())
            .session()
            .is_none()
    );
}

#[test]
fn ses_2_each_use_after_the_touch_interval_extends_the_idle_limit() {
    let world = World::new();
    let issued = world.sign_in(world.user(1));
    let token = issued.token.expose_secret();
    for _ in 0..3 {
        world.advance(6 * DAY);
        assert!(world.cx_with_token(token).session().is_some());
    }
}

#[test]
fn ses_2_a_use_in_the_touch_interval_does_not_write_the_session() {
    let world = World::new();
    let issued = world.sign_in(world.user(1));
    let token = issued.token.expose_secret();
    world.advance(4 * MINUTE);
    let first = world
        .cx_with_token(token)
        .session()
        .unwrap()
        .session
        .clone();
    assert_eq!(first.last_seen_at, first.created_at);
    world.advance(2 * MINUTE);
    let second = world
        .cx_with_token(token)
        .session()
        .unwrap()
        .session
        .clone();
    assert_eq!(second.last_seen_at, world.now());
    assert!(second.idle_expires_at > first.idle_expires_at);
}

#[test]
fn ses_2_a_session_ends_at_the_absolute_timeout_also_when_it_is_in_use() {
    let world = World::new();
    let issued = world.sign_in(world.user(1));
    let token = issued.token.expose_secret();
    for _ in 0..4 {
        world.advance(6 * DAY);
        assert!(world.cx_with_token(token).session().is_some());
    }
    world.advance(5 * DAY + 23 * HOUR);
    assert!(world.cx_with_token(token).session().is_some());
    world.advance(HOUR);
    assert!(world.cx_with_token(token).session().is_none());
}

#[test]
fn ses_2_a_session_without_persistence_has_an_idle_timeout_of_24_hours() {
    use pqauth_core::contracts::Authenticated;
    use pqauth_core::session::{AuthMethod, Strength};
    use pqauth_core::sign_in::SignInOutcome;

    let world = World::new();
    let user = world.user(1);
    let attempt = Authenticated::new(user)
        .method(AuthMethod::EmailLink, Strength::Symmetric)
        .persistent(false);
    let Ok(SignInOutcome::Complete(issued)) =
        world.complete(&world.cx(pqauth_core::Caller::default()), attempt)
    else {
        panic!("the sign-in did not complete");
    };
    assert!(!issued.persistent);
    world.advance(24 * HOUR);
    assert!(
        world
            .cx_with_token(issued.token.expose_secret())
            .session()
            .is_none()
    );
}

#[test]
fn ses_2_a_touch_of_a_persistent_browser_session_gives_the_new_cookie_expiry() {
    let world = World::new();
    let issued = world.sign_in(world.user(1));
    let token = issued.token.expose_secret();
    world.advance(4 * MINUTE);
    let untouched = world.cx_with_token(token);
    assert_eq!(untouched.session().unwrap().refresh_cookie_until, None);
    world.advance(2 * MINUTE);
    let touched = world.cx_with_token(token);
    let resolved = touched.session().unwrap();
    assert_eq!(resolved.refresh_cookie_until, Some(world.now_plus(7 * DAY)));
    assert_eq!(
        resolved.refresh_cookie_until,
        Some(resolved.session.idle_expires_at)
    );
}

#[test]
fn ses_2_a_touch_gives_no_cookie_expiry_without_persistence_or_for_a_bearer_client() {
    use pqauth_core::Transport;
    use pqauth_core::contracts::Authenticated;
    use pqauth_core::session::{AuthMethod, Strength};
    use pqauth_core::sign_in::SignInOutcome;

    let world = World::new();
    let user = world.user(1);
    let attempt = Authenticated::new(user)
        .method(AuthMethod::EmailLink, Strength::Symmetric)
        .persistent(false);
    let Ok(SignInOutcome::Complete(browser)) =
        world.complete(&world.cx(pqauth_core::Caller::default()), attempt)
    else {
        panic!("the sign-in did not complete");
    };
    let bearer = world.sign_in(user);
    world.advance(6 * MINUTE);
    let not_persistent = world.cx_with_token(browser.token.expose_secret());
    let resolved = not_persistent.session().unwrap();
    assert_eq!(resolved.session.last_seen_at, world.now());
    assert_eq!(resolved.refresh_cookie_until, None);
    let mut caller = caller_with_token(bearer.token.expose_secret());
    caller.transport = Transport::Body;
    let bearer_cx = world.resolve(caller).unwrap();
    let resolved = bearer_cx.session().unwrap();
    assert_eq!(resolved.session.last_seen_at, world.now());
    assert_eq!(resolved.refresh_cookie_until, None);
}

#[test]
fn ses_8_a_session_works_only_while_its_row_exists() {
    let world = World::new();
    let user = world.user(1);
    let issued = world.sign_in(user);
    let token = issued.token.expose_secret();
    assert_eq!(world.ports.store.session_count(user), 1);
    let cx = world.resolve(caller_with_token(token)).unwrap();
    assert!(cx.session().is_some());
    pqauth_testkit::now_or_never(pqauth_core::session::SessionStore::delete_session(
        &world.ports.store,
        user,
        issued.id,
    ))
    .unwrap()
    .unwrap();
    assert!(world.cx_with_token(token).session().is_none());
}

#[test]
fn ses_8_the_session_of_a_deleted_user_does_not_resolve() {
    let world = World::new();
    let user = world.user(1);
    let issued = world.sign_in(user);
    world.ports.store.soft_delete_user(user);
    assert!(
        world
            .cx_with_token(issued.token.expose_secret())
            .session()
            .is_none()
    );
}

#[test]
fn ses_11_remember_browser_makes_the_browser_a_known_device() {
    use pqauth_core::device::DEVICE_COOKIE;
    use pqauth_core::sessions::remember_browser;
    use pqauth_testkit::now_or_never;

    let world = World::new();
    let user = world.user(1);
    let cx = world.cx(pqauth_core::Caller::default());
    let state = now_or_never(remember_browser(&cx, user))
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(state.name, DEVICE_COOKIE);
    assert_eq!(
        state.max_age,
        world.auth.session_config().known_device_lifetime
    );
    let token = state.value.unwrap();
    assert!(token.starts_with("pqd_"), "{token}");
    let parsed = pqauth_crypto::token::SecretToken::parse(
        pqauth_crypto::token::TokenKind::KnownDevice,
        &token,
    )
    .unwrap();
    let digest = pqauth_crypto::token::digest(&parsed);
    let device = now_or_never(pqauth_core::device::DeviceStore::find_device(
        &world.ports.store,
        user,
        &digest,
        world.now(),
    ))
    .unwrap()
    .unwrap();
    assert!(device.is_some());
}

#[test]
fn ses_2_a_use_at_exactly_the_touch_interval_does_not_write_the_session() {
    use pqauth_core::{Auth, Cx};
    use pqauth_testkit::{MemoryKeyValue, TestPorts, fixtures, now_or_never};
    use std::sync::Arc;

    let ports = TestPorts::new();
    let auth = Auth::builder_unchecked()
        .base_url(fixtures::BASE_URL)
        .unwrap()
        .store(touch_fails::TouchFails(ports.store.clone()))
        .keyring(fixtures::keyring())
        .runtime(ports.runtime())
        .entropy(ports.entropy())
        .key_value(MemoryKeyValue::new(Arc::new(ports.clock.clone())))
        .build()
        .unwrap();
    let world = World { ports, auth };
    let issued = world.sign_in(world.user(1));
    let interval = world.auth.session_config().touch_interval;
    world.advance(interval);
    // At exactly the touch interval, the kernel does not write the use. Thus the failed write
    // does not stop the request.
    let resolved = now_or_never(Cx::resolve(
        &world.auth,
        caller_with_token(issued.token.expose_secret()),
    ))
    .unwrap()
    .unwrap();
    assert_eq!(resolved.session().unwrap().session.id, issued.id);
}

mod touch_fails {
    use core::net::IpAddr;

    use pqauth_core::challenge::{Challenge, ChallengeStore, PendingSignIn};
    use pqauth_core::device::{DeviceStore, KnownDevice};
    use pqauth_core::maintenance::MaintenanceStore;
    use pqauth_core::ports::BoxFuture;
    use pqauth_core::session::{MethodRecord, Rotation, Session, SessionRows, SessionStore};
    use pqauth_core::store::{StoreError, TokenDigest};
    use pqauth_core::user::{TableRows, User, UserStore};
    use pqauth_testkit::MemoryStore;
    use pqauth_types::{ChallengeId, DeviceId, Email, SessionId, Timestamp, UserId};

    /// A kernel store in memory whose write of a session use always fails (SES-2).
    #[derive(Clone)]
    pub(super) struct TouchFails(pub(super) MemoryStore);

    impl UserStore for TouchFails {
        fn find_user_profile(
            &self,
            id: UserId,
        ) -> BoxFuture<'_, Result<Option<pqauth_core::user::UserProfile>, StoreError>> {
            self.0.find_user_profile(id)
        }

        fn change_user_profile<'a>(
            &'a self,
            id: UserId,
            update: pqauth_core::user::ProfileUpdate<'a>,
            at: Timestamp,
        ) -> BoxFuture<'a, Result<Option<pqauth_core::user::ProfileChange>, StoreError>> {
            self.0.change_user_profile(id, update, at)
        }

        fn update_user_profile<'a>(
            &'a self,
            id: UserId,
            update: pqauth_core::user::ProfileUpdate<'a>,
            at: Timestamp,
        ) -> BoxFuture<'a, Result<Option<pqauth_core::user::UserProfile>, StoreError>> {
            self.0.update_user_profile(id, update, at)
        }

        fn find_user(&self, id: UserId) -> BoxFuture<'_, Result<Option<User>, StoreError>> {
            self.0.find_user(id)
        }

        fn create_user<'a>(
            &'a self,
            user: &'a User,
            created_at: Timestamp,
        ) -> BoxFuture<'a, Result<(), StoreError>> {
            self.0.create_user(user, created_at)
        }

        fn delete_user(
            &self,
            id: UserId,
            at: Timestamp,
        ) -> BoxFuture<'_, Result<bool, StoreError>> {
            self.0.delete_user(id, at)
        }

        fn restore_user(&self, id: UserId) -> BoxFuture<'_, Result<bool, StoreError>> {
            self.0.restore_user(id)
        }

        fn count_purge(
            &self,
            id: UserId,
        ) -> BoxFuture<'_, Result<Option<Vec<TableRows>>, StoreError>> {
            self.0.count_purge(id)
        }

        fn purge_user(&self, id: UserId) -> BoxFuture<'_, Result<bool, StoreError>> {
            self.0.purge_user(id)
        }

        fn set_user_email<'a>(
            &'a self,
            id: UserId,
            email: &'a Email,
            at: Timestamp,
        ) -> BoxFuture<'a, Result<Option<pqauth_core::user::EmailReplaced>, StoreError>> {
            self.0.set_user_email(id, email, at)
        }
    }

    impl SessionStore for TouchFails {
        fn find_session<'a>(
            &'a self,
            digest: &'a TokenDigest,
            now: Timestamp,
        ) -> BoxFuture<'a, Result<Option<(Session, User)>, StoreError>> {
            self.0.find_session(digest, now)
        }

        fn find_session_by_id(
            &self,
            id: SessionId,
            now: Timestamp,
        ) -> BoxFuture<'_, Result<Option<(Session, User, TokenDigest)>, StoreError>> {
            self.0.find_session_by_id(id, now)
        }

        fn create_session<'a>(
            &'a self,
            rows: &'a SessionRows,
        ) -> BoxFuture<'a, Result<(), StoreError>> {
            self.0.create_session(rows)
        }

        fn touch_session(
            &self,
            _id: SessionId,
            _seen_at: Timestamp,
            _idle_expires_at: Timestamp,
            _older_than: Timestamp,
        ) -> BoxFuture<'_, Result<bool, StoreError>> {
            Box::pin(async { Err(StoreError::Unavailable) })
        }

        fn rotate_session<'a>(
            &'a self,
            id: SessionId,
            old: &'a TokenDigest,
            rotation: &'a Rotation,
        ) -> BoxFuture<'a, Result<bool, StoreError>> {
            self.0.rotate_session(id, old, rotation)
        }

        fn list_sessions(
            &self,
            user: UserId,
            now: Timestamp,
        ) -> BoxFuture<'_, Result<Vec<(Session, Vec<MethodRecord>)>, StoreError>> {
            self.0.list_sessions(user, now)
        }

        fn delete_session(
            &self,
            user: UserId,
            id: SessionId,
        ) -> BoxFuture<'_, Result<bool, StoreError>> {
            self.0.delete_session(user, id)
        }

        fn delete_sessions(
            &self,
            user: UserId,
            except: Option<SessionId>,
        ) -> BoxFuture<'_, Result<Vec<SessionId>, StoreError>> {
            self.0.delete_sessions(user, except)
        }
    }

    impl ChallengeStore for TouchFails {
        fn replace_challenge<'a>(
            &'a self,
            challenge: &'a Challenge,
        ) -> BoxFuture<'a, Result<(), StoreError>> {
            self.0.replace_challenge(challenge)
        }

        fn create_challenge<'a>(
            &'a self,
            challenge: &'a Challenge,
        ) -> BoxFuture<'a, Result<(), StoreError>> {
            self.0.create_challenge(challenge)
        }

        fn create_pending_sign_in<'a>(
            &'a self,
            challenge: &'a Challenge,
            pending: &'a PendingSignIn,
        ) -> BoxFuture<'a, Result<(), StoreError>> {
            self.0.create_pending_sign_in(challenge, pending)
        }

        fn find_pending_sign_in(
            &self,
            id: ChallengeId,
        ) -> BoxFuture<'_, Result<Option<(Challenge, PendingSignIn)>, StoreError>> {
            self.0.find_pending_sign_in(id)
        }

        fn claim_challenge(
            &self,
            id: ChallengeId,
            now: Timestamp,
        ) -> BoxFuture<'_, Result<bool, StoreError>> {
            self.0.claim_challenge(id, now)
        }

        fn count_failure(
            &self,
            id: ChallengeId,
            now: Timestamp,
        ) -> BoxFuture<'_, Result<bool, StoreError>> {
            self.0.count_failure(id, now)
        }

        fn expire_challenge(
            &self,
            id: ChallengeId,
            now: Timestamp,
        ) -> BoxFuture<'_, Result<bool, StoreError>> {
            self.0.expire_challenge(id, now)
        }

        fn deny_challenge(
            &self,
            id: ChallengeId,
            now: Timestamp,
        ) -> BoxFuture<'_, Result<Option<bool>, StoreError>> {
            self.0.deny_challenge(id, now)
        }

        fn deny_sign_ins(
            &self,
            user: UserId,
            now: Timestamp,
        ) -> BoxFuture<'_, Result<(), StoreError>> {
            self.0.deny_sign_ins(user, now)
        }

        fn deny_email_sign_ins(
            &self,
            user: UserId,
            now: Timestamp,
        ) -> BoxFuture<'_, Result<(), StoreError>> {
            self.0.deny_email_sign_ins(user, now)
        }
    }

    impl DeviceStore for TouchFails {
        fn find_device<'a>(
            &'a self,
            user: UserId,
            digest: &'a TokenDigest,
            now: Timestamp,
        ) -> BoxFuture<'a, Result<Option<KnownDevice>, StoreError>> {
            self.0.find_device(user, digest, now)
        }

        fn create_device<'a>(
            &'a self,
            device: &'a KnownDevice,
        ) -> BoxFuture<'a, Result<(), StoreError>> {
            self.0.create_device(device)
        }

        fn touch_device(
            &self,
            id: DeviceId,
            used_at: Timestamp,
            expires_at: Timestamp,
            ip: Option<IpAddr>,
        ) -> BoxFuture<'_, Result<(), StoreError>> {
            self.0.touch_device(id, used_at, expires_at, ip)
        }

        fn delete_devices(&self, user: UserId) -> BoxFuture<'_, Result<(), StoreError>> {
            self.0.delete_devices(user)
        }

        fn set_device_skip(
            &self,
            user: UserId,
            device: DeviceId,
            sign_in: ChallengeId,
            until: Timestamp,
        ) -> BoxFuture<'_, Result<bool, StoreError>> {
            self.0.set_device_skip(user, device, sign_in, until)
        }

        fn clear_device_skip(
            &self,
            user: UserId,
            device: DeviceId,
        ) -> BoxFuture<'_, Result<bool, StoreError>> {
            self.0.clear_device_skip(user, device)
        }

        fn list_devices(
            &self,
            user: UserId,
            now: Timestamp,
        ) -> BoxFuture<'_, Result<Vec<KnownDevice>, StoreError>> {
            self.0.list_devices(user, now)
        }

        fn delete_device(
            &self,
            user: UserId,
            id: DeviceId,
        ) -> BoxFuture<'_, Result<bool, StoreError>> {
            self.0.delete_device(user, id)
        }
    }

    impl MaintenanceStore for TouchFails {
        fn delete_expired_sessions(
            &self,
            now: Timestamp,
            limit: u32,
        ) -> BoxFuture<'_, Result<u64, StoreError>> {
            self.0.delete_expired_sessions(now, limit)
        }

        fn delete_expired_challenges(
            &self,
            now: Timestamp,
            limit: u32,
        ) -> BoxFuture<'_, Result<u64, StoreError>> {
            self.0.delete_expired_challenges(now, limit)
        }

        fn delete_expired_counters(
            &self,
            now: Timestamp,
            limit: u32,
        ) -> BoxFuture<'_, Result<u64, StoreError>> {
            self.0.delete_expired_counters(now, limit)
        }

        fn list_deleted_users(
            &self,
            before: Timestamp,
            after: Option<UserId>,
            limit: u32,
        ) -> BoxFuture<'_, Result<Vec<UserId>, StoreError>> {
            self.0.list_deleted_users(before, after, limit)
        }

        fn purge_deleted_user(
            &self,
            id: UserId,
            before: Timestamp,
        ) -> BoxFuture<'_, Result<bool, StoreError>> {
            self.0.purge_deleted_user(id, before)
        }
    }
}
