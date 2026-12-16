//! The scenarios of the rate limits, the lock for unknown browsers and the
//! counters over the key-value port (ARC-7, STO-8).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod world;

use core::net::IpAddr;
use core::time::Duration;
use std::sync::Arc;

use pqauth_core::challenge::{Challenge, ChallengeStore, PendingSignIn};
use pqauth_core::device::{DeviceStore, KnownDevice};
use pqauth_core::events::{Actor, EventKind, Outcome};
use pqauth_core::limits::{
    Limit, LimitScope, LockPolicy, RateLimits, check_password_lock, count_password_failure,
    forget_token, limit_address, limit_identifier, limit_recipient, limit_sender, limit_token,
};
use pqauth_core::mail::{OutboundEmail, SignInLocked};
use pqauth_core::maintenance::MaintenanceStore;
use pqauth_core::ports::{BoxFuture, Counted, KeyValue, KvError};
use pqauth_core::route::RateClass;
use pqauth_core::session::{MethodRecord, Rotation, Session, SessionRows, SessionStore};
use pqauth_core::store::{StoreError, TokenDigest};
use pqauth_core::user::{TableRows, User, UserStore};
use pqauth_core::{Auth, AuthError, Caller, ErrorCode};
use pqauth_testkit::{
    MemoryEventSink, MemoryKeyValue, MemoryStore, TestPorts, fixtures, now_or_never,
};
use pqauth_types::{ChallengeId, DeviceId, Email, Secret, SessionId, Timestamp, UserId};
use world::World;

const MINUTE: Duration = Duration::from_mins(1);

fn from(address: &str) -> Caller {
    Caller {
        client_address: Some(address.parse::<IpAddr>().unwrap()),
        ..Caller::default()
    }
}

fn address(world: &World, caller: Caller, class: RateClass) -> Result<(), AuthError> {
    now_or_never(limit_address(&world.cx(caller), class)).unwrap()
}

/// Sends `count` requests of `class` from `caller`, and gives the result of each one.
fn burst(
    world: &World,
    caller: &str,
    class: RateClass,
    count: usize,
) -> Vec<Result<(), ErrorCode>> {
    (0..count)
        .map(|_| address(world, from(caller), class).map_err(|error| error.code()))
        .collect()
}

#[test]
fn arc_7_the_credential_class_permits_5_requests_in_a_minute_for_each_address() {
    let world = World::new();
    let results = burst(&world, "192.0.2.7", RateClass::Credential, 6);
    assert_eq!(results[..5], [Ok(()); 5]);
    assert_eq!(results[5], Err(ErrorCode::RateLimited));
    assert_eq!(
        burst(&world, "192.0.2.8", RateClass::Credential, 1),
        [Ok(())]
    );
    world.advance(MINUTE);
    assert_eq!(
        burst(&world, "192.0.2.7", RateClass::Credential, 1),
        [Ok(())]
    );
}

#[test]
fn arc_7_each_class_has_the_default_limit_of_the_record() {
    let limits = RateLimits::default();
    assert_eq!(limits.credential, Limit::new(5, MINUTE));
    assert_eq!(limits.send, Limit::new(3, MINUTE));
    assert_eq!(limits.default, Limit::new(100, Duration::from_secs(10)));
    let world = World::new();
    let send = burst(&world, "192.0.2.7", RateClass::Send, 4);
    assert_eq!(send[3], Err(ErrorCode::RateLimited));
    let default = burst(&world, "192.0.2.7", RateClass::Default, 101);
    assert_eq!(default[99], Ok(()));
    assert_eq!(default[100], Err(ErrorCode::RateLimited));
}

#[test]
fn adp_8_the_ipv6_addresses_of_one_64_network_share_one_counter() {
    let world = World::new();
    burst(&world, "2001:db8:1:2::1", RateClass::Credential, 5);
    assert_eq!(
        burst(&world, "2001:db8:1:2:ffff::9", RateClass::Credential, 1),
        [Err(ErrorCode::RateLimited)]
    );
    assert_eq!(
        burst(&world, "2001:db8:1:3::1", RateClass::Credential, 1),
        [Ok(())]
    );
}

#[test]
fn adp_8_an_ipv4_mapped_address_counts_as_its_plain_ipv4_address() {
    let world = World::new();
    burst(&world, "192.0.2.7", RateClass::Credential, 5);
    assert_eq!(
        burst(&world, "::ffff:192.0.2.7", RateClass::Credential, 1),
        [Err(ErrorCode::RateLimited)]
    );
}

#[test]
fn arc_7_each_class_has_its_own_counter() {
    let world = World::new();
    burst(&world, "192.0.2.7", RateClass::Credential, 5);
    assert_eq!(burst(&world, "192.0.2.7", RateClass::Send, 1), [Ok(())]);
}

#[test]
fn arc_7_the_application_can_configure_the_limit_of_a_class() {
    let world = World::with(|builder| {
        builder.rate_limits(RateLimits {
            credential: Limit::new(2, MINUTE),
            ..RateLimits::default()
        })
    });
    let results = burst(&world, "192.0.2.7", RateClass::Credential, 3);
    assert_eq!(results[2], Err(ErrorCode::RateLimited));
}

#[test]
fn arc_7_a_refused_request_gives_the_time_for_retry_after() {
    let world = World::new();
    burst(&world, "192.0.2.7", RateClass::Credential, 5);
    let error = address(&world, from("192.0.2.7"), RateClass::Credential).unwrap_err();
    assert_eq!(error.code(), ErrorCode::RateLimited);
    assert_eq!(error.retry_after(), Some(MINUTE));
}

/// A key-value port that many `Auth` values share, as many instances share one store.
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

/// A key-value port that cannot connect to its store.
struct Down;

impl KeyValue for Down {
    fn get<'a>(&'a self, _key: &'a str) -> BoxFuture<'a, Result<Option<Vec<u8>>, KvError>> {
        Box::pin(async { Err(KvError::Unavailable) })
    }

    fn set<'a>(
        &'a self,
        _key: &'a str,
        _value: &'a [u8],
        _ttl: Duration,
    ) -> BoxFuture<'a, Result<(), KvError>> {
        Box::pin(async { Err(KvError::Unavailable) })
    }

    fn delete<'a>(&'a self, _key: &'a str) -> BoxFuture<'a, Result<(), KvError>> {
        Box::pin(async { Err(KvError::Unavailable) })
    }

    fn increment<'a>(
        &'a self,
        _key: &'a str,
        _window: Duration,
    ) -> BoxFuture<'a, Result<Counted, KvError>> {
        Box::pin(async { Err(KvError::Unavailable) })
    }
}

#[test]
fn sto_8_two_instances_that_share_the_key_value_store_share_the_counts() {
    let first = World::new();
    let store = Shared(Arc::new(MemoryKeyValue::new(Arc::new(
        first.ports.clock.clone(),
    ))));
    let one = World::with_ports(first.ports.clone(), |builder| {
        builder.key_value(store.clone())
    });
    let two = World::with_ports(first.ports.clone(), |builder| {
        builder.key_value(store.clone())
    });
    burst(&one, "192.0.2.7", RateClass::Credential, 3);
    let results = burst(&two, "192.0.2.7", RateClass::Credential, 3);
    assert_eq!(results, [Ok(()), Ok(()), Err(ErrorCode::RateLimited)]);
}

#[test]
fn sto_8_when_the_store_is_not_available_the_instance_uses_its_own_counters() {
    let world = World::with(|builder| builder.key_value(Down));
    let results = burst(&world, "192.0.2.7", RateClass::Credential, 6);
    assert_eq!(results[..5], [Ok(()); 5]);
    assert_eq!(results[5], Err(ErrorCode::RateLimited));
}

#[test]
fn arc_7_retry_after_is_the_time_that_remains_in_the_window() {
    let store = |world: &World| MemoryKeyValue::new(Arc::new(world.ports.clock.clone()));
    let first = World::new();
    let shared = World::with_ports(first.ports.clone(), |builder| {
        builder.key_value(store(&first))
    });
    for world in [&shared, &World::with(|builder| builder.key_value(Down))] {
        burst(world, "192.0.2.7", RateClass::Credential, 5);
        world.advance(Duration::from_millis(20_500));
        let error = address(world, from("192.0.2.7"), RateClass::Credential).unwrap_err();
        assert_eq!(error.retry_after(), Some(Duration::from_millis(39_500)));
        let error = identifier_error(world, "ada@example.com", 11);
        assert_eq!(error.retry_after(), Some(MINUTE));
    }
}

/// A key-value port that gives a count over each limit and no time that remains.
struct Ended;

impl KeyValue for Ended {
    fn get<'a>(&'a self, _key: &'a str) -> BoxFuture<'a, Result<Option<Vec<u8>>, KvError>> {
        Box::pin(async { Ok(None) })
    }

    fn set<'a>(
        &'a self,
        _key: &'a str,
        _value: &'a [u8],
        _ttl: Duration,
    ) -> BoxFuture<'a, Result<(), KvError>> {
        Box::pin(async { Ok(()) })
    }

    fn delete<'a>(&'a self, _key: &'a str) -> BoxFuture<'a, Result<(), KvError>> {
        Box::pin(async { Ok(()) })
    }

    fn increment<'a>(
        &'a self,
        _key: &'a str,
        _window: Duration,
    ) -> BoxFuture<'a, Result<Counted, KvError>> {
        Box::pin(async {
            Ok(Counted {
                count: u64::MAX,
                remaining: Duration::ZERO,
            })
        })
    }
}

#[test]
fn arc_7_retry_after_is_a_minimum_of_one_second() {
    let world = World::with(|builder| builder.key_value(Ended));
    let error = address(&world, from("192.0.2.7"), RateClass::Credential).unwrap_err();
    assert_eq!(error.retry_after(), Some(Duration::from_secs(1)));
}

/// Sends `count` requests for `name` from different addresses, and gives the last error.
fn identifier_error(world: &World, name: &str, count: u8) -> AuthError {
    (0..count)
        .filter_map(|n| {
            now_or_never(limit_identifier(
                &world.cx(from(&format!("192.0.2.{n}"))),
                name,
            ))
            .unwrap()
            .err()
        })
        .collect::<Vec<_>>()
        .pop()
        .unwrap()
}

fn recipient(world: &World, address: &str) -> bool {
    now_or_never(limit_recipient(&world.cx(from("192.0.2.7")), address)).unwrap()
}

#[test]
fn arc_7_the_recipient_limit_permits_3_messages_in_one_hour_for_each_address() {
    let world = World::new();
    assert_eq!(
        RateLimits::default().recipient,
        Limit::new(3, Duration::from_hours(1))
    );
    let results: Vec<bool> = [
        "ada@example.com",
        "ADA@example.com",
        " Ada@Example.com ",
        "ada@example.com",
    ]
    .into_iter()
    .map(|address| recipient(&world, address))
    .collect();
    assert_eq!(results, [true, true, true, false]);
    assert!(recipient(&world, "bob@example.com"));
    world.ports.clock.advance(Duration::from_hours(1));
    assert!(recipient(&world, "ada@example.com"));
}

/// ADM-4: an administrator can know that the limit stopped the message.
#[test]
fn arc_7_adm_4_the_recipient_limit_for_an_administrator_gives_rate_limited() {
    let (world, sink) = with_sink(|sink| World::with(|builder| builder.event_sink(sink.clone())));
    let check = || {
        let cx = world.cx(Caller::default());
        now_or_never(pqauth_core::limits::check_recipient(&cx, "Ada@example.com")).unwrap()
    };
    // The counter is the counter of the other messages to this address.
    assert!(recipient(&world, "ada@example.com"));
    assert!(check().is_ok());
    assert!(check().is_ok());
    let error = check().unwrap_err();
    assert_eq!(error.code(), ErrorCode::RateLimited);
    assert_eq!(error.retry_after(), Some(Duration::from_hours(1)));
    let last = sink.events().pop().unwrap();
    assert_eq!(last.kind, EventKind::RateLimited(LimitScope::Recipient));
}

#[test]
fn sto_8_when_the_store_is_not_available_the_recipient_limit_uses_the_local_counters() {
    let world = World::with(|builder| builder.key_value(Down));
    let results: Vec<bool> = (0..4)
        .map(|_| recipient(&world, "ada@example.com"))
        .collect();
    assert_eq!(results, [true, true, true, false]);
}

fn sender(world: &World, caller: Caller, user: u8) -> Result<(), AuthError> {
    now_or_never(limit_sender(&world.cx(caller), fixtures::user_id(user))).unwrap()
}

#[test]
fn arc_7_the_sender_limit_permits_the_count_of_the_class_send_for_each_user() {
    let (world, sink) = with_sink(|sink| World::with(|builder| builder.event_sink(sink.clone())));
    for n in 0..3 {
        let caller = from(&format!("192.0.2.{n}"));
        assert!(sender(&world, caller, 1).is_ok());
    }
    world.advance(MINUTE / 4);
    let error = sender(&world, from("198.51.100.1"), 1).unwrap_err();
    assert_eq!(error.code(), ErrorCode::RateLimited);
    assert_eq!(error.retry_after(), Some(MINUTE / 4 * 3));
    let event = sink.events().pop().unwrap();
    assert_eq!(event.kind, EventKind::RateLimited(LimitScope::Send));
    assert_eq!(event.outcome, Outcome::Failure);
    // A different user has a different counter, and the address also has its own counter.
    assert!(sender(&world, from("198.51.100.1"), 2).is_ok());
    assert!(address(&world, from("198.51.100.1"), RateClass::Send).is_ok());
    world.advance(MINUTE / 4 * 3);
    assert!(sender(&world, from("198.51.100.1"), 1).is_ok());
}

#[test]
fn arc_7_the_sender_limit_applies_to_a_call_from_the_application() {
    let send = Limit::new(1, MINUTE);
    let world = World::with(|builder| {
        builder.rate_limits(RateLimits {
            send,
            ..RateLimits::default()
        })
    });
    assert!(sender(&world, Caller::default(), 1).is_ok());
    let error = sender(&world, Caller::default(), 1).unwrap_err();
    assert_eq!(error.code(), ErrorCode::RateLimited);
}

fn identifier(world: &World, caller: &str, name: &str) -> Result<(), ErrorCode> {
    now_or_never(limit_identifier(&world.cx(from(caller)), name))
        .unwrap()
        .map_err(|error| error.code())
}

#[test]
fn arc_7_the_identifier_limit_stops_a_distributed_attack_on_one_account() {
    let world = World::new();
    assert_eq!(RateLimits::default().identifier, Limit::new(10, MINUTE));
    for n in 0..10 {
        let caller = format!("192.0.2.{n}");
        assert_eq!(identifier(&world, &caller, "ada@example.com"), Ok(()));
    }
    assert_eq!(
        identifier(&world, "198.51.100.1", "ADA@example.com"),
        Err(ErrorCode::RateLimited)
    );
    assert_eq!(
        identifier(&world, "198.51.100.1", "bob@example.com"),
        Ok(())
    );
}

fn fail(world: &World, name: &str, times: usize) {
    fail_for(world, name, None, times);
}

fn fail_for(world: &World, name: &str, user: Option<UserId>, times: usize) {
    for _ in 0..times {
        let cx = world.cx(from("192.0.2.7"));
        now_or_never(count_password_failure(&cx, name, user))
            .unwrap()
            .unwrap();
    }
}

fn lock(world: &World, caller: Caller, name: &str, user: Option<UserId>) -> Result<(), AuthError> {
    now_or_never(check_password_lock(&world.cx(caller), name, user)).unwrap()
}

#[test]
fn arc_7_ten_wrong_passwords_in_15_minutes_lock_password_sign_in_for_15_minutes() {
    let world = World::new();
    let user = world.user(1);
    fail(&world, "user1@example.com", 9);
    assert!(lock(&world, from("192.0.2.7"), "user1@example.com", Some(user)).is_ok());
    fail(&world, "user1@example.com", 1);
    let error = lock(&world, from("192.0.2.7"), "user1@example.com", Some(user)).unwrap_err();
    assert_eq!(error.code(), ErrorCode::RateLimited);
    assert_eq!(error.retry_after(), Some(15 * MINUTE));
    world.advance(5 * MINUTE);
    let error = lock(&world, from("192.0.2.9"), "user1@example.com", Some(user)).unwrap_err();
    assert_eq!(error.retry_after(), Some(10 * MINUTE));
    world.advance(10 * MINUTE);
    assert!(lock(&world, from("192.0.2.7"), "user1@example.com", Some(user)).is_ok());
}

#[test]
fn arc_7_failures_out_of_the_window_do_not_lock() {
    let world = World::new();
    fail(&world, "ada@example.com", 9);
    world.advance(15 * MINUTE);
    fail(&world, "ada@example.com", 1);
    assert!(lock(&world, from("192.0.2.7"), "ada@example.com", None).is_ok());
}

#[test]
fn arc_7_a_known_browser_is_exempt_from_the_lock() {
    let world = World::new();
    let user = world.user(1);
    let device = world.sign_in(user).device.unwrap();
    fail(&world, "user1@example.com", 10);
    let known = Caller {
        known_device: Some(Secret::new(device.expose_secret().to_owned())),
        ..from("192.0.2.7")
    };
    assert!(lock(&world, known, "user1@example.com", Some(user)).is_ok());
    let other = world.user(2);
    let wrong_account = Caller {
        known_device: Some(Secret::new(device.expose_secret().to_owned())),
        ..from("192.0.2.7")
    };
    fail(&world, "user2@example.com", 10);
    let error = lock(&world, wrong_account, "user2@example.com", Some(other)).unwrap_err();
    assert_eq!(error.code(), ErrorCode::RateLimited);
}

#[test]
fn arc_7_the_lock_response_for_an_unknown_identifier_is_the_same_as_for_a_known_identifier() {
    let world = World::new();
    let user = world.user(1);
    fail(&world, "user1@example.com", 10);
    fail(&world, "nobody@example.com", 10);
    let known = lock(&world, from("192.0.2.7"), "user1@example.com", Some(user)).unwrap_err();
    let unknown = lock(&world, from("192.0.2.7"), "nobody@example.com", None).unwrap_err();
    assert_eq!(known.code(), unknown.code());
    assert_eq!(known.retry_after(), unknown.retry_after());
    assert_eq!(known.detail(), unknown.detail());
    assert_eq!(format!("{known}"), format!("{unknown}"));
}

#[test]
fn arc_7_the_application_can_configure_the_lock() {
    let world = World::with(|builder| {
        builder.rate_limits(RateLimits {
            lock: LockPolicy {
                failures: 3,
                window: MINUTE,
                duration: 2 * MINUTE,
            },
            ..RateLimits::default()
        })
    });
    assert_eq!(
        RateLimits::default().lock,
        LockPolicy {
            failures: 10,
            window: 15 * MINUTE,
            duration: 15 * MINUTE,
        }
    );
    fail(&world, "ada@example.com", 3);
    let error = lock(&world, from("192.0.2.7"), "ada@example.com", None).unwrap_err();
    assert_eq!(error.retry_after(), Some(2 * MINUTE));
}

fn with_sink(configure: impl FnOnce(&MemoryEventSink) -> World) -> (World, MemoryEventSink) {
    let sink = MemoryEventSink::new();
    (configure(&sink), sink)
}

#[test]
fn plt_2_a_rate_limit_that_stops_a_request_emits_an_event() {
    let (world, sink) = with_sink(|sink| World::with(|builder| builder.event_sink(sink.clone())));
    burst(&world, "192.0.2.7", RateClass::Credential, 6);
    for n in 0..11 {
        let _ = identifier(&world, &format!("192.0.2.{n}"), "ada@example.com");
    }
    fail(&world, "ada@example.com", 10);
    lock(&world, from("192.0.2.7"), "ada@example.com", None).unwrap_err();
    let refused: Vec<(EventKind, Outcome)> = sink
        .events()
        .into_iter()
        .filter(|event| matches!(event.kind, EventKind::RateLimited(_)))
        .map(|event| (event.kind, event.outcome))
        .collect();
    assert_eq!(
        refused,
        [
            (
                EventKind::RateLimited(LimitScope::Credential),
                Outcome::Failure
            ),
            (
                EventKind::RateLimited(LimitScope::Identifier),
                Outcome::Failure
            ),
            (
                EventKind::RateLimited(LimitScope::PasswordLock),
                Outcome::Failure
            ),
        ]
    );
    let first = &sink.events()[0];
    assert_eq!(first.client_address, from("192.0.2.7").client_address);
}

#[test]
fn arc_7_each_lock_emits_one_event_for_the_notice_to_the_user() {
    let (world, sink) = with_sink(|sink| World::with(|builder| builder.event_sink(sink.clone())));
    let user = world.user(1);
    fail_for(&world, "user1@example.com", Some(user), 12);
    let locks: Vec<_> = sink
        .events()
        .into_iter()
        .filter(|event| event.kind == EventKind::SignInLocked)
        .collect();
    assert_eq!(locks.len(), 1);
    assert_eq!(locks[0].subject, Some(user.into()));
    assert_eq!(locks[0].actor, Actor::System);
}

#[test]
fn sto_8_an_outage_of_the_store_emits_one_alert_event() {
    let (world, sink) =
        with_sink(|sink| World::with(|builder| builder.key_value(Down).event_sink(sink.clone())));
    burst(&world, "192.0.2.7", RateClass::Credential, 3);
    let alerts: Vec<_> = sink
        .events()
        .into_iter()
        .filter(|event| event.kind == EventKind::KeyValueUnavailable)
        .collect();
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].actor, Actor::System);
}

#[test]
fn arc_7_a_wrong_password_after_the_limit_starts_the_lock_again_when_the_last_lock_ended() {
    let (world, sink) = with_sink(|sink| {
        World::with(|builder| {
            builder.event_sink(sink.clone()).rate_limits(RateLimits {
                lock: LockPolicy {
                    failures: 10,
                    window: 15 * MINUTE,
                    duration: MINUTE,
                },
                ..RateLimits::default()
            })
        })
    });
    fail(&world, "ada@example.com", 10);
    lock(&world, from("192.0.2.7"), "ada@example.com", None).unwrap_err();
    world.advance(MINUTE);
    assert!(lock(&world, from("192.0.2.7"), "ada@example.com", None).is_ok());
    fail(&world, "ada@example.com", 1);
    let error = lock(&world, from("192.0.2.7"), "ada@example.com", None).unwrap_err();
    assert_eq!(error.code(), ErrorCode::RateLimited);
    assert_eq!(error.retry_after(), Some(MINUTE));
    let locks = sink
        .events()
        .into_iter()
        .filter(|event| event.kind == EventKind::SignInLocked)
        .count();
    assert_eq!(locks, 2);
}

/// Gives the `SignInLocked` messages that the spawner sent.
fn sign_in_locked(world: &World) -> Vec<SignInLocked> {
    world.ports.spawner.run_until_idle();
    world
        .ports
        .outbox
        .messages()
        .into_iter()
        .filter_map(|message| match message {
            OutboundEmail::SignInLocked(locked) => Some(locked),
            _ => None,
        })
        .collect()
}

#[test]
fn adp_20_each_new_lock_sends_one_sign_in_locked_message_to_a_verified_address() {
    let world = World::new();
    let user = world.user(1);
    let start = world.now();
    fail_for(&world, "user1@example.com", Some(user), 12);
    let messages = sign_in_locked(&world);
    assert_eq!(messages.len(), 1);
    let message = &messages[0];
    assert_eq!(message.to, Email::new("user1@example.com"));
    assert_eq!(message.display_name.as_deref(), Some("User 1"));
    assert_eq!(message.occurred_at, start);
    assert_eq!(message.locked_until, world.now_plus(15 * MINUTE));
    assert_eq!(
        message.request.client_address,
        from("192.0.2.7").client_address
    );
}

#[test]
fn adp_20_an_identifier_with_no_account_gets_no_sign_in_locked_message() {
    let world = World::new();
    fail(&world, "nobody@example.com", 10);
    assert!(lock(&world, from("192.0.2.7"), "nobody@example.com", None).is_err());
    assert_eq!(world.ports.spawner.pending(), 0);
    assert_eq!(world.ports.outbox.messages(), []);
}

#[test]
fn adp_20_an_account_with_no_verified_address_gets_no_sign_in_locked_message() {
    let world = World::new();
    let user = fixtures::user_id(2);
    world.ports.store.insert_user(User {
        id: user,
        email: Some(Email::new("user2@example.com")),
        email_verified_at: None,
        name: None,
    });
    fail_for(&world, "user2@example.com", Some(user), 10);
    assert!(lock(&world, from("192.0.2.7"), "user2@example.com", Some(user)).is_err());
    assert_eq!(sign_in_locked(&world), []);
}

#[test]
fn adp_20_with_no_mailer_a_new_lock_sends_nothing_and_does_not_fail() {
    let ports = TestPorts::new();
    let auth = Auth::builder_unchecked()
        .base_url(fixtures::BASE_URL)
        .unwrap()
        .store(ports.store.clone())
        .keyring(fixtures::keyring())
        .runtime(ports.runtime())
        .entropy(ports.entropy())
        .key_value(MemoryKeyValue::new(Arc::new(ports.clock.clone())))
        .build()
        .unwrap();
    let world = World { ports, auth };
    let user = world.user(1);
    fail_for(&world, "user1@example.com", Some(user), 10);
    assert!(lock(&world, from("192.0.2.7"), "user1@example.com", None).is_err());
    assert_eq!(world.ports.spawner.pending(), 0);
}

/// A kernel store in memory whose user lookup always fails.
#[derive(Clone)]
struct NoUserLookup(MemoryStore);

impl UserStore for NoUserLookup {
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

    fn find_user(&self, _id: UserId) -> BoxFuture<'_, Result<Option<User>, StoreError>> {
        Box::pin(async { Err(StoreError::Unavailable) })
    }

    fn create_user<'a>(
        &'a self,
        user: &'a User,
        created_at: Timestamp,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        self.0.create_user(user, created_at)
    }

    fn delete_user(&self, id: UserId, at: Timestamp) -> BoxFuture<'_, Result<bool, StoreError>> {
        self.0.delete_user(id, at)
    }

    fn restore_user(&self, id: UserId) -> BoxFuture<'_, Result<bool, StoreError>> {
        self.0.restore_user(id)
    }

    fn count_purge(&self, id: UserId) -> BoxFuture<'_, Result<Option<Vec<TableRows>>, StoreError>> {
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

impl SessionStore for NoUserLookup {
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
        id: SessionId,
        seen_at: Timestamp,
        idle_expires_at: Timestamp,
        older_than: Timestamp,
    ) -> BoxFuture<'_, Result<bool, StoreError>> {
        self.0
            .touch_session(id, seen_at, idle_expires_at, older_than)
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

impl ChallengeStore for NoUserLookup {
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

    fn deny_sign_ins(&self, user: UserId, now: Timestamp) -> BoxFuture<'_, Result<(), StoreError>> {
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

impl DeviceStore for NoUserLookup {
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

    fn delete_device(&self, user: UserId, id: DeviceId) -> BoxFuture<'_, Result<bool, StoreError>> {
        self.0.delete_device(user, id)
    }
}

#[test]
fn arc_7_a_failed_user_lookup_does_not_stop_the_sign_in_locked_event_of_a_new_lock() {
    let ports = TestPorts::new();
    let sink = MemoryEventSink::new();
    let auth = Auth::builder_unchecked()
        .base_url(fixtures::BASE_URL)
        .unwrap()
        .store(NoUserLookup(ports.store.clone()))
        .keyring(fixtures::keyring())
        .runtime(ports.runtime())
        .entropy(ports.entropy())
        .mailer(ports.outbox.clone())
        .event_sink(sink.clone())
        .key_value(MemoryKeyValue::new(Arc::new(ports.clock.clone())))
        .build()
        .unwrap();
    let world = World { ports, auth };
    let user = world.user(1);
    let results: Vec<_> = (0..12)
        .map(|_| {
            let cx = world.cx(from("192.0.2.7"));
            now_or_never(count_password_failure(&cx, "user1@example.com", Some(user))).unwrap()
        })
        .collect();
    let locks: Vec<_> = sink
        .events()
        .into_iter()
        .filter(|event| event.kind == EventKind::SignInLocked)
        .collect();
    assert_eq!(locks.len(), 1);
    assert_eq!(locks[0].subject, Some(user.into()));
    assert!(results.iter().all(Result::is_ok));
    assert!(lock(&world, from("192.0.2.7"), "user1@example.com", Some(user)).is_err());
}

/// A shared key-value store. When it is armed, a caller that reads a lock key waits until all callers read it.
struct LockReadGate {
    store: MemoryKeyValue,
    armed: std::sync::atomic::AtomicBool,
    barrier: std::sync::Barrier,
}

/// A key-value port over a [`LockReadGate`] that many callers share.
#[derive(Clone)]
struct Gated(Arc<LockReadGate>);

impl KeyValue for Gated {
    fn get<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<Option<Vec<u8>>, KvError>> {
        let read = self.0.store.get(key);
        if key.starts_with("pqauth:lock:") && self.0.armed.load(std::sync::atomic::Ordering::SeqCst)
        {
            self.0.barrier.wait();
        }
        read
    }

    fn set<'a>(
        &'a self,
        key: &'a str,
        value: &'a [u8],
        ttl: Duration,
    ) -> BoxFuture<'a, Result<(), KvError>> {
        self.0.store.set(key, value, ttl)
    }

    fn delete<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<(), KvError>> {
        self.0.store.delete(key)
    }

    fn increment<'a>(
        &'a self,
        key: &'a str,
        window: Duration,
    ) -> BoxFuture<'a, Result<Counted, KvError>> {
        self.0.store.increment(key, window)
    }
}

#[test]
fn arc_7_when_n_wrong_passwords_reach_the_limit_at_the_same_time_one_lock_sends_one_notice() {
    const CALLERS: usize = 8;
    let ports = TestPorts::new();
    let gate = Arc::new(LockReadGate {
        store: MemoryKeyValue::new(Arc::new(ports.clock.clone())),
        armed: std::sync::atomic::AtomicBool::new(false),
        barrier: std::sync::Barrier::new(CALLERS),
    });
    let sink = MemoryEventSink::new();
    let world = World::with_ports(ports, |builder| {
        builder
            .key_value(Gated(gate.clone()))
            .event_sink(sink.clone())
    });
    let user = world.user(1);
    fail_for(&world, "user1@example.com", Some(user), 9);
    gate.armed.store(true, std::sync::atomic::Ordering::SeqCst);
    std::thread::scope(|scope| {
        for _ in 0..CALLERS {
            scope.spawn(|| fail_for(&world, "user1@example.com", Some(user), 1));
        }
    });
    gate.armed.store(false, std::sync::atomic::Ordering::SeqCst);
    let locks = sink
        .events()
        .into_iter()
        .filter(|event| event.kind == EventKind::SignInLocked)
        .count();
    assert_eq!(locks, 1);
    assert_eq!(sign_in_locked(&world).len(), 1);
    assert!(lock(&world, from("192.0.2.7"), "user1@example.com", Some(user)).is_err());
}

impl MaintenanceStore for NoUserLookup {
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

#[test]
fn arc_7_an_in_process_call_with_no_client_address_has_no_address_limit() {
    let (world, sink) = with_sink(|sink| World::with(|builder| builder.event_sink(sink.clone())));
    for _ in 0..6 {
        assert!(address(&world, Caller::default(), RateClass::Credential).is_ok());
    }
    assert!(
        !sink
            .events()
            .iter()
            .any(|event| matches!(event.kind, EventKind::RateLimited(_)))
    );
    let results = burst(&world, "192.0.2.7", RateClass::Credential, 6);
    assert_eq!(results[5], Err(ErrorCode::RateLimited));
}

#[test]
fn arc_7_an_in_process_call_with_no_client_address_keeps_the_other_limits() {
    let world = World::new();
    let in_process = || world.cx(Caller::default());
    let identifier: Vec<_> = (0..11)
        .map(|_| now_or_never(limit_identifier(&in_process(), "ada@example.com")).unwrap())
        .map(|result| result.map_err(|error| error.code()))
        .collect();
    assert_eq!(identifier[9], Ok(()));
    assert_eq!(identifier[10], Err(ErrorCode::RateLimited));
    let recipient: Vec<bool> = (0..4)
        .map(|_| now_or_never(limit_recipient(&in_process(), "bob@example.com")).unwrap())
        .collect();
    assert_eq!(recipient, [true, true, true, false]);
    for _ in 0..10 {
        now_or_never(count_password_failure(
            &in_process(),
            "eve@example.com",
            None,
        ))
        .unwrap()
        .unwrap();
    }
    let error = lock(&world, Caller::default(), "eve@example.com", None).unwrap_err();
    assert_eq!(error.code(), ErrorCode::RateLimited);
}

/// A key-value store that obeys the contract of the port. The connection to the store fails for
/// each claim of a lock after the first claim. Then the kernel counts the claim in its local
/// counters (STO-8).
struct ClaimFails {
    store: MemoryKeyValue,
    claims: std::sync::atomic::AtomicUsize,
}

impl KeyValue for ClaimFails {
    fn get<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<Option<Vec<u8>>, KvError>> {
        self.store.get(key)
    }

    fn set<'a>(
        &'a self,
        key: &'a str,
        value: &'a [u8],
        ttl: Duration,
    ) -> BoxFuture<'a, Result<(), KvError>> {
        self.store.set(key, value, ttl)
    }

    fn delete<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<(), KvError>> {
        self.store.delete(key)
    }

    fn increment<'a>(
        &'a self,
        key: &'a str,
        window: Duration,
    ) -> BoxFuture<'a, Result<Counted, KvError>> {
        if key.starts_with("pqauth:lock-claim:")
            && self
                .claims
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
                > 0
        {
            return Box::pin(async { Err(KvError::Unavailable) });
        }
        self.store.increment(key, window)
    }
}

#[test]
fn arc_7_a_wrong_password_during_a_lock_starts_no_new_lock_when_the_claim_uses_the_local_counters()
{
    let ports = TestPorts::new();
    let store = ClaimFails {
        store: MemoryKeyValue::new(Arc::new(ports.clock.clone())),
        claims: std::sync::atomic::AtomicUsize::new(0),
    };
    let world = World::with_ports(ports, |builder| builder.key_value(store));
    let user = world.user(1);
    fail_for(&world, "user1@example.com", Some(user), 12);
    assert_eq!(sign_in_locked(&world).len(), 1);
}

/// A key-value store that obeys the contract of the port. Time passes while it writes a lock:
/// the fake clock moves by `delay` before the store writes the value.
struct SlowLockWrite {
    store: MemoryKeyValue,
    clock: pqauth_testkit::FakeClock,
    delay: Duration,
}

impl KeyValue for SlowLockWrite {
    fn get<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<Option<Vec<u8>>, KvError>> {
        self.store.get(key)
    }

    fn set<'a>(
        &'a self,
        key: &'a str,
        value: &'a [u8],
        ttl: Duration,
    ) -> BoxFuture<'a, Result<(), KvError>> {
        if key.starts_with("pqauth:lock:") {
            self.clock.advance(self.delay);
        }
        self.store.set(key, value, ttl)
    }

    fn delete<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<(), KvError>> {
        self.store.delete(key)
    }

    fn increment<'a>(
        &'a self,
        key: &'a str,
        window: Duration,
    ) -> BoxFuture<'a, Result<Counted, KvError>> {
        self.store.increment(key, window)
    }
}

#[test]
fn arc_7_a_lock_ends_at_its_end_also_when_the_store_writes_the_lock_late() {
    let ports = TestPorts::new();
    let delay = Duration::from_secs(1);
    let store = SlowLockWrite {
        store: MemoryKeyValue::new(Arc::new(ports.clock.clone())),
        clock: ports.clock.clone(),
        delay,
    };
    let world = World::with_ports(ports, |builder| {
        builder.key_value(store).rate_limits(RateLimits {
            lock: LockPolicy {
                failures: 10,
                window: 30 * MINUTE,
                duration: 15 * MINUTE,
            },
            ..RateLimits::default()
        })
    });
    let rest = (15 * MINUTE).checked_sub(delay).unwrap();
    let user = world.user(1);
    fail_for(&world, "user1@example.com", Some(user), 10);
    assert!(lock(&world, from("192.0.2.7"), "user1@example.com", Some(user)).is_err());
    // Now is the end of the lock. The store keeps the value until `delay` after the end.
    world.advance(rest);
    assert!(lock(&world, from("192.0.2.7"), "user1@example.com", Some(user)).is_ok());
    // The count is still over the limit in its window. Thus this failure starts a new lock.
    fail_for(&world, "user1@example.com", Some(user), 1);
    assert_eq!(sign_in_locked(&world).len(), 2);
    let error = lock(&world, from("192.0.2.7"), "user1@example.com", Some(user)).unwrap_err();
    assert_eq!(error.retry_after(), Some(rest));
}

/// A `user_purging` hook that restores the other user of `users`, as a different instance does.
struct RestoreTheOther {
    store: MemoryStore,
    users: [UserId; 2],
}

impl pqauth_core::hooks::Hooks for RestoreTheOther {
    fn user_purging(
        &self,
        user: UserId,
    ) -> BoxFuture<'_, Result<pqauth_core::hooks::HookDecision, pqauth_core::hooks::HookError>>
    {
        let other = if user == self.users[0] {
            self.users[1]
        } else {
            self.users[0]
        };
        now_or_never(self.store.restore_user(other))
            .unwrap()
            .unwrap();
        Box::pin(async { Ok(pqauth_core::hooks::HookDecision::Continue(())) })
    }
}

/// This test is in this file because the file has the store whose user lookup fails.
#[test]
fn sto_9_a_failed_read_in_the_plan_of_a_purge_stops_the_maintenance_call() {
    let ports = TestPorts::new();
    let users = [1, 2].map(fixtures::user_id);
    let auth = Auth::builder_unchecked()
        .base_url(fixtures::BASE_URL)
        .unwrap()
        .store(NoUserLookup(ports.store.clone()))
        .keyring(fixtures::keyring())
        .runtime(ports.runtime())
        .entropy(ports.entropy())
        .key_value(MemoryKeyValue::new(Arc::new(ports.clock.clone())))
        .retention_time(Duration::from_hours(24))
        .hooks(RestoreTheOther {
            store: ports.store.clone(),
            users,
        })
        .build()
        .unwrap();
    let world = World { ports, auth };
    for (n, user) in [1, 2].into_iter().zip(users) {
        assert_eq!(world.user(n), user);
        assert!(
            now_or_never(world.ports.store.delete_user(user, world.now()))
                .unwrap()
                .unwrap()
        );
    }
    world.advance(Duration::from_hours(25));
    // The plan of the restored user reads the user, and the read fails.
    let error = now_or_never(world.auth.maintenance()).unwrap().unwrap_err();
    assert_eq!(
        error.code(),
        AuthError::from(StoreError::Unavailable).code()
    );
}

// The limit of new tokens (TOK-1)

#[test]
fn tok_1_the_token_limit_permits_one_token_in_the_window_for_each_name() {
    let world = World::new();
    let cx = world.cx(Caller::default());
    let window = Duration::from_secs(150);
    let count = |name| now_or_never(limit_token(&cx, name, window)).unwrap();
    count("a").unwrap();
    count("b").unwrap();
    world.advance(Duration::from_secs(50));
    let error = count("a").unwrap_err();
    assert_eq!(error.code(), ErrorCode::RateLimited);
    assert_eq!(error.retry_after(), Some(Duration::from_secs(100)));
    world.advance(Duration::from_secs(100));
    count("a").unwrap();
}

#[test]
fn tok_1_a_token_that_the_server_did_not_issue_does_not_count() {
    let world = World::new();
    let cx = world.cx(Caller::default());
    let window = Duration::from_secs(150);
    now_or_never(limit_token(&cx, "a", window))
        .unwrap()
        .unwrap();
    now_or_never(forget_token(&cx, "a")).unwrap();
    now_or_never(limit_token(&cx, "a", window))
        .unwrap()
        .unwrap();
}
