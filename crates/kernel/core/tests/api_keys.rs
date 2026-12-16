//! The bearer of an API key in the kernel: the resolution, the refusal on a session route, the
//! limit, the events and the contracts (AKY-1, AKY-3, ARC-5, ARC-7, PLT-2).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod world;

use core::time::Duration;
use std::sync::{Arc, Mutex};

use pqauth_core::contracts::{
    ActiveKeys, Bearer, Contracts, CredentialResolver, KeyAction, KeyOwner, KeyOwnerPolicy,
    active_key_count,
};
use pqauth_core::events::{Actor, Event, EventKind, KeyChange, Outcome, Principal, record};
use pqauth_core::feature::{Feature, FeatureId, RawInput, RawReply};
use pqauth_core::limits::{Limit, LimitScope, RateLimits, limit_api_key};
use pqauth_core::operation::{OperationId, SessionEffect};
use pqauth_core::ports::BoxFuture;
use pqauth_core::route::{Requirement, Route};
use pqauth_core::sessions::{get_session, list_sessions, require, rotate_token, sign_out};
use pqauth_core::user::User;
use pqauth_core::{AuthError, Caller, ConfigProblem, Cx, ErrorCode};
use pqauth_testkit::{MemoryEventSink, TestPorts, fixtures, now_or_never};
use pqauth_types::{ApiKeyId, PrincipalKind, Secret, Timestamp, UserId};
use serde_json::json;
use world::{World, caller_with_token};

const KEY: &str = "pqk_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

fn key_id() -> ApiKeyId {
    ApiKeyId::new(Timestamp::from_unix_micros(0).unwrap(), [9; 10]).unwrap()
}

/// The bearer of a key of the user 1.
fn bearer() -> Bearer {
    Bearer::ApiKey {
        key_id: key_id(),
        owner: KeyOwner::from(fixtures::user_id(1)),
        scopes: vec![String::from("project:read")],
    }
}

/// The answer of the resolver, and the credentials that it got.
#[derive(Clone)]
struct Keys {
    answer: Result<Option<Bearer>, ErrorCode>,
    count: Result<u64, ErrorCode>,
    seen: Arc<Mutex<Vec<String>>>,
}

impl Keys {
    fn new(answer: Result<Option<Bearer>, ErrorCode>) -> Self {
        Self {
            answer,
            count: Ok(3),
            seen: Arc::default(),
        }
    }
}

impl CredentialResolver for Keys {
    fn resolve<'a>(
        &'a self,
        cx: &'a Cx<'a>,
        credential: &'a str,
    ) -> BoxFuture<'a, Result<Option<Bearer>, AuthError>> {
        assert!(cx.session().is_none());
        self.seen.lock().unwrap().push(credential.to_owned());
        let answer = self.answer.clone().map_err(AuthError::new);
        Box::pin(async { answer })
    }
}

impl ActiveKeys for Keys {
    fn count_active_keys<'a>(
        &'a self,
        _cx: &'a Cx<'a>,
        _user: UserId,
    ) -> BoxFuture<'a, Result<u64, AuthError>> {
        let count = self.count.map_err(AuthError::new);
        Box::pin(async { count })
    }
}

impl Feature for Keys {
    fn id(&self) -> FeatureId {
        FeatureId::ApiKeys
    }

    fn routes(&self) -> &'static [Route] {
        &[]
    }

    fn contracts(&self, reg: &mut Contracts) {
        reg.credential_resolver(Arc::new(self.clone()));
        reg.count_keys_with(Arc::new(self.clone()));
    }

    fn call<'a>(
        &'a self,
        _cx: &'a Cx<'a>,
        _op: OperationId,
        _input: RawInput<'a>,
    ) -> BoxFuture<'a, Result<RawReply, AuthError>> {
        Box::pin(async { Err(AuthError::new(ErrorCode::NotFound)) })
    }
}

fn caller_with_key(key: &str) -> Caller {
    Caller {
        api_key: Some(Secret::new(key.to_owned())),
        ..Caller::default()
    }
}

const SESSION_REQUIREMENTS: [Requirement; 4] = [
    Requirement::Session,
    Requirement::FreshSession,
    Requirement::FreshSecondFactor,
    Requirement::Permission("user:read"),
];

#[test]
fn aky_1_the_kernel_gives_the_key_of_the_caller_to_the_resolver() {
    let keys = Keys::new(Ok(Some(bearer())));
    let world = World::with(|builder| builder.feature(keys.clone()));
    let cx = world.resolve(caller_with_key(KEY)).unwrap();
    assert_eq!(cx.bearer(), Some(&bearer()));
    assert!(cx.session().is_none());
    assert_eq!(*keys.seen.lock().unwrap(), [KEY]);
}

#[test]
fn aky_1_a_session_credential_never_goes_to_the_resolver() {
    let keys = Keys::new(Ok(Some(bearer())));
    let world = World::with(|builder| builder.feature(keys.clone()));
    let issued = world.sign_in(world.user(1));
    // A key in the session cookie is not a key.
    for token in [issued.token.expose_secret(), KEY] {
        assert!(world.cx_with_token(token).bearer().is_none());
    }
    assert!(keys.seen.lock().unwrap().is_empty());
}

#[test]
fn aky_1_a_key_is_refused_on_each_kind_of_session_route() {
    let world = World::with(|builder| builder.feature(Keys::new(Ok(Some(bearer())))));
    let cx = world.resolve(caller_with_key(KEY)).unwrap();
    for requirement in SESSION_REQUIREMENTS {
        let error = require(&cx, requirement).unwrap_err();
        assert_eq!(error.code(), ErrorCode::PermissionDenied, "{requirement:?}");
    }
    assert!(require(&cx, Requirement::Anonymous).is_ok());
    assert!(require(&cx, Requirement::Credential).is_ok());
    // The operations of the kernel examine the session also without the route.
    let error = now_or_never(list_sessions(&cx)).unwrap().unwrap_err();
    assert_eq!(error.code(), ErrorCode::PermissionDenied);
    let error = now_or_never(sign_out(&cx)).unwrap().unwrap_err();
    assert_eq!(error.code(), ErrorCode::PermissionDenied);
    let error = now_or_never(rotate_token(&cx)).unwrap().unwrap_err();
    assert_eq!(error.code(), ErrorCode::PermissionDenied);
}

#[test]
fn aky_1_the_credential_requirement_accepts_a_session_and_refuses_an_anonymous_request() {
    let world = World::new();
    let issued = world.sign_in(world.user(1));
    let cx = world.cx_with_token(issued.token.expose_secret());
    assert!(require(&cx, Requirement::Credential).is_ok());
    let error = require(&world.cx(Caller::default()), Requirement::Credential).unwrap_err();
    assert_eq!(error.code(), ErrorCode::Unauthenticated);
}

#[test]
fn aky_1_a_key_with_the_session_of_a_different_user_gives_no_session() {
    let world = World::with(|builder| builder.feature(Keys::new(Ok(Some(bearer())))));
    let issued = world.sign_in(world.user(2));
    let caller = Caller {
        api_key: Some(Secret::new(KEY.to_owned())),
        ..caller_with_token(issued.token.expose_secret())
    };
    let cx = world.resolve(caller).unwrap();
    assert!(cx.session().is_none());
    assert!(cx.caller().credential.is_none());
    assert_eq!(cx.bearer(), Some(&bearer()));
    // The answer does not show the session, and it does not remove the cookie.
    let reply = now_or_never(get_session(&cx)).unwrap().unwrap();
    assert!(reply.body.session.is_none());
    assert!(matches!(reply.effects.session, SessionEffect::Keep));
}

#[test]
fn aky_1_a_key_that_no_resolver_knows_is_unauthenticated_also_with_a_session_cookie() {
    for world in [
        World::with(|builder| builder.feature(Keys::new(Ok(None)))),
        World::new(),
    ] {
        let issued = world.sign_in(world.user(2));
        let caller = Caller {
            api_key: Some(Secret::new(KEY.to_owned())),
            ..caller_with_token(issued.token.expose_secret())
        };
        let cx = world.resolve(caller).unwrap();
        assert!(cx.session().is_none());
        assert!(cx.bearer().is_none());
        for requirement in SESSION_REQUIREMENTS {
            let error = require(&cx, requirement).unwrap_err();
            assert_eq!(error.code(), ErrorCode::Unauthenticated);
        }
    }
}

#[test]
fn aky_1_an_error_of_the_resolver_refuses_the_request() {
    for code in [ErrorCode::Unavailable, ErrorCode::RateLimited] {
        let world = World::with(|builder| builder.feature(Keys::new(Err(code))));
        let error = world.resolve(caller_with_key(KEY)).err().unwrap();
        assert_eq!(error.code(), code);
    }
}

#[test]
fn aky_1_the_debug_form_of_the_caller_does_not_show_the_key() {
    let text = format!("{:?}", caller_with_key(KEY));
    assert!(!text.contains("AAAA"), "{text}");
}

#[test]
fn aky_1_the_limit_of_a_key_is_its_count_of_requests_in_one_minute() {
    let log = MemoryEventSink::default();
    let world = World::with(|builder| builder.event_sink(log.clone()));
    let cx = world.cx(Caller::default());
    let limited = || now_or_never(limit_api_key(&cx, key_id(), 2)).unwrap();
    assert!(limited().is_ok());
    assert!(limited().is_ok());
    let error = limited().unwrap_err();
    assert_eq!(error.code(), ErrorCode::RateLimited);
    assert!(error.retry_after().is_some());
    let events = log.events();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].kind, EventKind::RateLimited(LimitScope::ApiKey));
    assert_eq!(events[0].actor, Actor::ApiKey(key_id()));
    world.advance(Duration::from_mins(1));
    assert!(limited().is_ok());
}

#[test]
fn plt_2_aky_1_the_actor_of_an_event_of_a_request_with_a_key_is_the_key() {
    let log = MemoryEventSink::default();
    let world = World::with(|builder| {
        let keys = Keys::new(Ok(Some(bearer())));
        builder.feature(keys).event_sink(log.clone())
    });
    let cx = world.resolve(caller_with_key(KEY)).unwrap();
    now_or_never(record(
        &cx,
        Event::new(EventKind::EmailChanged, Outcome::Success),
    ))
    .unwrap();
    assert_eq!(log.events()[0].actor, Actor::ApiKey(key_id()));
}

#[test]
fn plt_2_an_event_of_a_request_with_a_key_has_the_key_as_the_actor_and_each_kind_of_subject() {
    let log = MemoryEventSink::default();
    let world = World::with(|builder| {
        let keys = Keys::new(Ok(Some(bearer())));
        builder.feature(keys).event_sink(log.clone())
    });
    let cx = world.resolve(caller_with_key(KEY)).unwrap();
    let organization = Principal {
        id: fixtures::user_id(8).into(),
        kind: "organization".parse().unwrap(),
    };
    let event = Event::new(
        EventKind::ApiKeyRevoked(KeyChange { key_id: key_id() }),
        Outcome::Success,
    );
    now_or_never(record(&cx, event.subject(organization.clone()))).unwrap();
    let event = &log.events()[0];
    assert_eq!(event.subject.as_ref(), Some(&organization));
    let json = serde_json::to_value(event).unwrap();
    assert_eq!(
        json["subject"],
        json!({ "kind": "organization", "id": organization.id })
    );
    assert_eq!(json["actor"], json!({ "type": "api_key", "id": key_id() }));
    assert_eq!(
        json["kind"],
        json!({ "api_key_revoked": { "key_id": key_id() } })
    );
}

struct NoPolicy(PrincipalKind);

impl KeyOwnerPolicy for NoPolicy {
    fn kind(&self) -> PrincipalKind {
        self.0.clone()
    }

    fn can_manage<'a>(
        &'a self,
        _cx: &'a Cx<'a>,
        _caller: UserId,
        _owner: &'a KeyOwner,
        _action: KeyAction,
    ) -> BoxFuture<'a, Result<bool, AuthError>> {
        Box::pin(async { Ok(false) })
    }

    fn grantable<'a>(
        &'a self,
        _cx: &'a Cx<'a>,
        _caller: UserId,
        _owner: &'a KeyOwner,
        _action: KeyAction,
        _scopes: &'a [String],
    ) -> BoxFuture<'a, Result<Vec<String>, AuthError>> {
        Box::pin(async { Ok(Vec::new()) })
    }

    fn effective<'a>(
        &'a self,
        _cx: &'a Cx<'a>,
        _owner: &'a KeyOwner,
        _scopes: &'a [String],
    ) -> BoxFuture<'a, Result<Vec<String>, AuthError>> {
        Box::pin(async { Ok(Vec::new()) })
    }

    fn notice_recipients<'a>(
        &'a self,
        _cx: &'a Cx<'a>,
        _owner: &'a KeyOwner,
        _created_by: Option<UserId>,
    ) -> BoxFuture<'a, Result<Vec<User>, AuthError>> {
        Box::pin(async { Ok(Vec::new()) })
    }
}

#[test]
fn arc_5_aky_3_the_registry_gives_the_policy_of_the_kind_of_the_owner() {
    let team: PrincipalKind = "team".parse().unwrap();
    let mut contracts = Contracts::default();
    contracts.key_owner_policy(Arc::new(NoPolicy(team.clone())));
    contracts.key_owner_policy(Arc::new(NoPolicy(PrincipalKind::USER)));
    assert_eq!(contracts.policy_of(&team).unwrap().kind(), team);
    let user = contracts.policy_of(&PrincipalKind::USER).unwrap();
    assert_eq!(user.kind(), PrincipalKind::USER);
    assert!(contracts.policy_of(&"project".parse().unwrap()).is_none());
}

/// A feature that registers a policy for each kind in its list.
struct Policies(&'static [&'static str]);

impl Feature for Policies {
    fn id(&self) -> FeatureId {
        FeatureId::Organizations
    }

    fn routes(&self) -> &'static [Route] {
        &[]
    }

    fn contracts(&self, reg: &mut Contracts) {
        for kind in self.0 {
            reg.key_owner_policy(Arc::new(NoPolicy(kind.parse().unwrap())));
        }
    }

    fn call<'a>(
        &'a self,
        _cx: &'a Cx<'a>,
        _op: OperationId,
        _input: RawInput<'a>,
    ) -> BoxFuture<'a, Result<RawReply, AuthError>> {
        Box::pin(async { Err(AuthError::new(ErrorCode::NotFound)) })
    }
}

#[test]
fn arc_10_aky_3_the_builder_refuses_two_policies_for_one_kind() {
    let ports = TestPorts::new();
    let error = pqauth_testkit::builder(&ports)
        .unwrap()
        .rate_limits(RateLimits {
            send: Limit::new(0, Duration::from_mins(1)),
            ..RateLimits::default()
        })
        .feature(Policies(&["user", "team", "project"]))
        .feature(Policies(&["user", "team", "user"]))
        .build()
        .err()
        .unwrap();
    let duplicate = |kind: &str| ConfigProblem::DuplicateKeyOwnerPolicy {
        kind: kind.parse().unwrap(),
    };
    // The builder reports each kind one time, together with the other problems.
    assert_eq!(
        error.problems(),
        [
            ConfigProblem::ZeroLimit { limit: "send" },
            duplicate("user"),
            duplicate("team"),
        ]
    );
    assert!(error.to_string().contains("the kind team"), "{error}");
}

#[test]
fn arc_10_aky_3_the_builder_accepts_one_policy_for_each_kind() {
    let ports = TestPorts::new();
    let built = pqauth_testkit::builder(&ports)
        .unwrap()
        .feature(Policies(&["user"]))
        .feature(Policies(&["team"]))
        .build();
    assert!(built.is_ok());
}

#[test]
fn aky_3_only_an_owner_of_the_kind_user_gives_a_user() {
    let user = fixtures::user_id(1);
    let owner = KeyOwner::from(user);
    assert_eq!(owner.kind, PrincipalKind::USER);
    assert_eq!(owner.user(), Some(user));
    let team = KeyOwner {
        id: owner.id,
        kind: "team".parse().unwrap(),
    };
    assert_eq!(team.user(), None);
}

#[test]
fn aky_1_the_count_of_the_active_keys_is_absent_with_no_feature_or_after_a_failure() {
    let count = |world: &World| {
        let cx = world.cx(Caller::default());
        now_or_never(active_key_count(&cx, fixtures::user_id(1))).unwrap()
    };
    assert_eq!(count(&World::new()), None);
    let mut keys = Keys::new(Ok(None));
    assert_eq!(count(&World::with(|b| b.feature(keys.clone()))), Some(3));
    keys.count = Err(ErrorCode::Internal);
    assert_eq!(count(&World::with(|b| b.feature(keys))), None);
}
