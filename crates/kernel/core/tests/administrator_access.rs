//! The contract `AdministratorAccess`, the checks of the builder for a necessary feature and
//! for a named key version, and the events of the OAuth provider (OAP-11, ARC-5, ARC-10,
//! CRY-3, PLT-2).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod world;

use std::sync::{Arc, Mutex};

use pqauth_core::contracts::{AdministratorAccess, Contracts, administrator_access};
use pqauth_core::events::{
    Actor, Event, EventKind, OAuthClientChange, OAuthConsentChange, OAuthGrantChange,
    OAuthResourceChange,
};
use pqauth_core::events::{Outcome, record};
use pqauth_core::feature::{Feature, FeatureId, RawInput, RawReply};
use pqauth_core::operation::OperationId;
use pqauth_core::ports::BoxFuture;
use pqauth_core::route::Route;
use pqauth_core::{AuthError, Caller, ConfigProblem, Cx, ErrorCode};
use pqauth_testkit::{MemoryEventSink, TestPorts, now_or_never};
use pqauth_types::{OAuthClientId, OAuthResourceId, UserId};
use serde_json::json;
use world::World;

/// A feature with the parts that these tests examine.
#[derive(Default)]
struct Probe {
    id: Option<FeatureId>,
    access: Option<Arc<Access>>,
    features: &'static [FeatureId],
    versions: Vec<(&'static str, u32)>,
}

impl Feature for Probe {
    fn id(&self) -> FeatureId {
        self.id.unwrap_or(FeatureId::OAuthProvider)
    }

    fn routes(&self) -> &'static [Route] {
        &[]
    }

    fn contracts(&self, reg: &mut Contracts) {
        if let Some(access) = &self.access {
            reg.examine_administrators_with(access.clone());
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

    fn required_features(&self) -> &'static [FeatureId] {
        self.features
    }

    fn key_versions(&self) -> Vec<(&'static str, u32)> {
        self.versions.clone()
    }
}

/// An access that permits one user, and keeps the rules that it got.
struct Access {
    administrator: UserId,
    rules: Mutex<Vec<(&'static str, bool)>>,
}

impl AdministratorAccess for Access {
    fn examine<'a>(
        &'a self,
        cx: &'a Cx<'a>,
        permission: &'static str,
        changes: bool,
    ) -> BoxFuture<'a, Result<UserId, AuthError>> {
        self.rules.lock().unwrap().push((permission, changes));
        let caller = cx.session().map(|resolved| resolved.user.id);
        Box::pin(async move {
            caller
                .filter(|user| *user == self.administrator)
                .ok_or_else(|| AuthError::new(ErrorCode::PermissionDenied))
        })
    }
}

fn access(administrator: UserId) -> Arc<Access> {
    Arc::new(Access {
        administrator,
        rules: Mutex::default(),
    })
}

#[test]
fn oap_11_with_no_contract_the_access_of_a_request_gives_unavailable() {
    let world = World::new();
    let cx = world.cx(Caller::default());
    let refused = now_or_never(administrator_access(&cx, "oauth_client:list", false)).unwrap();
    assert_eq!(refused.err().unwrap().code(), ErrorCode::Unavailable);
}

#[test]
fn oap_11_a_call_of_the_application_examines_no_permission() {
    let access = access(pqauth_testkit::fixtures::user_id(1));
    let with = World::with(|builder| {
        builder.feature(Probe {
            access: Some(access.clone()),
            ..Probe::default()
        })
    });
    for world in [World::new(), with] {
        let cx = Cx::system(&world.auth);
        let action = now_or_never(administrator_access(&cx, "oauth_client:create", true));
        assert!(action.unwrap().unwrap().is_system());
    }
    assert_eq!(access.rules.lock().unwrap().as_slice(), []);
}

#[test]
fn oap_11_the_contract_gets_the_rule_and_gives_the_context_of_the_administrator() {
    let sink = MemoryEventSink::new();
    let access = access(pqauth_testkit::fixtures::user_id(1));
    let world = World::with(|builder| {
        builder.event_sink(sink.clone()).feature(Probe {
            access: Some(access.clone()),
            ..Probe::default()
        })
    });
    let (admin, other) = (world.user(1), world.user(2));
    let token = world.sign_in(other).token.expose_secret().to_owned();
    let cx = world.cx_with_token(&token);
    let refused = now_or_never(administrator_access(&cx, "oauth_client:create", true)).unwrap();
    assert_eq!(refused.err().unwrap().code(), ErrorCode::PermissionDenied);

    let token = world.sign_in(admin).token.expose_secret().to_owned();
    let cx = world.cx_with_token(&token);
    let action = now_or_never(administrator_access(&cx, "oauth_client:list", false))
        .unwrap()
        .unwrap();
    assert!(!action.is_system());
    let kind = EventKind::OAuthClientDeleted(OAuthClientChange {
        client_id: client(),
        fields: Vec::new(),
    });
    now_or_never(record(&action, Event::new(kind, Outcome::Success))).unwrap();
    let last = sink.events().pop().unwrap();
    assert_eq!(last.actor, Actor::Administrator(admin));
    assert_eq!(last.subject, None);
    assert_eq!(
        access.rules.lock().unwrap().as_slice(),
        [("oauth_client:create", true), ("oauth_client:list", false)]
    );
}

#[test]
fn oap_11_arc_10_the_build_fails_if_a_necessary_feature_is_not_there() {
    let ports = TestPorts::new();
    let builder = || pqauth_testkit::builder(&ports).unwrap();
    let needs = || Probe {
        features: &[FeatureId::Tokens],
        ..Probe::default()
    };
    let error = builder().feature(needs()).build().err().unwrap();
    let problem = ConfigProblem::MissingFeature {
        feature: FeatureId::OAuthProvider,
        necessary: FeatureId::Tokens,
    };
    assert_eq!(error.problems(), std::slice::from_ref(&problem));
    let text = problem.to_string();
    assert!(
        text.contains("oauth_provider") && text.contains("tokens"),
        "{text}"
    );
    // The sequence of the features has no effect.
    let tokens = Probe {
        id: Some(FeatureId::Tokens),
        ..Probe::default()
    };
    assert!(builder().feature(needs()).feature(tokens).build().is_ok());
}

#[test]
fn cry_3_the_build_fails_for_a_setting_with_a_key_version_that_the_ring_does_not_have() {
    let ports = TestPorts::new();
    let build = |version| {
        let feature = Probe {
            versions: vec![("subject_key_version", version)],
            ..Probe::default()
        };
        pqauth_testkit::builder(&ports)
            .unwrap()
            .feature(feature)
            .build()
    };
    assert!(build(1).is_ok());
    let error = build(2).err().unwrap();
    let problem = ConfigProblem::MissingKeyVersion {
        feature: FeatureId::OAuthProvider,
        setting: "subject_key_version",
        version: 2,
    };
    assert_eq!(error.problems(), std::slice::from_ref(&problem));
    let text = problem.to_string();
    assert!(
        text.contains("subject_key_version") && text.contains('2'),
        "{text}"
    );
}

const ID: &str = "0193a5e2-7c3b-7d4e-8f1a-2b3c4d5e6f70";

fn client() -> OAuthClientId {
    ID.parse().unwrap()
}

#[test]
fn plt_2_oap_11_the_events_of_the_oauth_provider_have_their_stable_names() {
    let client = |fields: &[&'static str]| OAuthClientChange {
        client_id: client(),
        fields: fields.to_vec(),
    };
    let resource = |fields: &[&'static str]| OAuthResourceChange {
        resource_id: ID.parse::<OAuthResourceId>().unwrap(),
        fields: fields.to_vec(),
    };
    let table = [
        (
            EventKind::OAuthClientCreated(client(&[])),
            json!({"oauth_client_created": {"client_id": ID, "fields": []}}),
        ),
        (
            EventKind::OAuthClientChanged(client(&["name", "scopes"])),
            json!({"oauth_client_changed": {"client_id": ID, "fields": ["name", "scopes"]}}),
        ),
        (
            EventKind::OAuthClientSecretRotated(client(&[])),
            json!({"oauth_client_secret_rotated": {"client_id": ID, "fields": []}}),
        ),
        (
            EventKind::OAuthClientDeleted(client(&[])),
            json!({"oauth_client_deleted": {"client_id": ID, "fields": []}}),
        ),
        (
            EventKind::OAuthResourceCreated(resource(&[])),
            json!({"oauth_resource_created": {"resource_id": ID, "fields": []}}),
        ),
        (
            EventKind::OAuthResourceChanged(resource(&["name"])),
            json!({"oauth_resource_changed": {"resource_id": ID, "fields": ["name"]}}),
        ),
        (
            EventKind::OAuthResourceDeleted(resource(&[])),
            json!({"oauth_resource_deleted": {"resource_id": ID, "fields": []}}),
        ),
    ];
    for (kind, expected) in table {
        assert_eq!(serde_json::to_value(&kind).unwrap(), expected);
    }
}

#[test]
fn plt_2_oap_12_the_event_of_a_reused_refresh_token_has_its_stable_name() {
    let reused = EventKind::RefreshTokenReused(OAuthGrantChange {
        client_id: client(),
        grant_id: ID.parse().unwrap(),
    });
    assert_eq!(
        serde_json::to_value(reused).unwrap(),
        json!({"refresh_token_reused": {"client_id": ID, "grant_id": ID}})
    );
}

#[test]
fn plt_2_oap_13_the_event_of_a_revoked_grant_has_its_stable_name() {
    let revoked = EventKind::OAuthGrantRevoked(OAuthGrantChange {
        client_id: client(),
        grant_id: ID.parse().unwrap(),
    });
    assert_eq!(
        serde_json::to_value(revoked).unwrap(),
        json!({"oauth_grant_revoked": {"client_id": ID, "grant_id": ID}})
    );
}

#[test]
fn plt_2_oap_7_the_events_of_a_consent_have_their_stable_names() {
    let consent = |resource_id: Option<&str>| OAuthConsentChange {
        client_id: client(),
        resource_id: resource_id.map(|id| id.parse().unwrap()),
        scopes: vec![String::from("email"), String::from("openid")],
    };
    assert_eq!(
        serde_json::to_value(EventKind::ConsentGranted(consent(Some(ID)))).unwrap(),
        json!({"consent_granted": {
            "client_id": ID, "resource_id": ID, "scopes": ["email", "openid"],
        }})
    );
    // The issuer as the resource has no row, thus it has no identifier.
    assert_eq!(
        serde_json::to_value(EventKind::ConsentRevoked(consent(None))).unwrap(),
        json!({"consent_revoked": {
            "client_id": ID, "resource_id": null, "scopes": ["email", "openid"],
        }})
    );
}
