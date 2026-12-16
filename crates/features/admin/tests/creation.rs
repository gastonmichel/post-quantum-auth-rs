//! The creation of a user by an administrator, and the links to set a password (ADM-4, CRD-5,
//! ARC-7, ARC-13).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod world;

use core::time::Duration;

use pqauth_admin::{AdminConfig, AdminFeature, AuthAdmin as _, UserCreation};
use pqauth_core::contracts::{
    AddedAdministrator, Contracts, FactorKind, PasswordInvitation, PasswordLinks,
};
use pqauth_core::events::{Actor, AuditEvent, EventKind};
use pqauth_core::feature::{Feature, FeatureId, RawInput, RawReply};
use pqauth_core::hooks::{HookDecision, HookError, Hooks, UserCreating, UserCreatingChanges};
use pqauth_core::limits::limit_recipient;
use pqauth_core::mail::{DeliveryError, Mailer, OutboundEmail};
use pqauth_core::operation::OperationId;
use pqauth_core::ports::BoxFuture;
use pqauth_core::route::Route;
use pqauth_core::user::{User, UserStore as _};
use pqauth_core::users::{SignUpMode, SignUpSource};
use pqauth_core::{Auth, AuthError, Cx, ErrorCode};
use pqauth_credentials::store::CredentialStore as _;
use pqauth_testkit::{MemoryKeyValue, MemoryStore, TestPorts, fixtures, now_or_never};
use pqauth_types::{Email, Timestamp, UserId};
use serde_json::{Value, json};
use world::{Answer, Browser, CONFLICT, DENIED, DONE, NOT_FOUND, World, give, user_path};

const USERS: &str = "/v1/admin/users";
const ADA: &str = "ada@example.com";
const NEW: &str = "a new and long enough password";
const WEEK: u64 = 7 * 86_400;
const EXISTS: (u16, &str) = (409, "already_exists");

fn run<T>(call: impl Future<Output = Result<T, AuthError>>) -> Result<T, ErrorCode> {
    now_or_never(call).unwrap().map_err(|error| error.code())
}

fn admin() -> (World, Browser) {
    let world = World::new();
    let admin = world.administrator(1, &["admin"]);
    (world, admin)
}

/// Sends the creation of `ada@example.com` with the fields of `more`.
fn create(world: &World, browser: &mut Browser, more: &Value) -> Answer {
    let mut body = json!({"email": ADA});
    let fields = more.as_object().unwrap().clone();
    body.as_object_mut().unwrap().extend(fields);
    browser.post(world, USERS, &body)
}

fn send_link(world: &World, browser: &mut Browser, user: UserId) -> Answer {
    let path = format!("{}/password-reset", user_path(user));
    browser.post(world, &path, &json!({}))
}

/// Gives the token and the expiry time of the message `message`.
fn link(message: &OutboundEmail) -> (String, Timestamp) {
    let (link, expires_at) = match message {
        OutboundEmail::SetPasswordInvitation(mail) => (&mail.link, mail.expires_at),
        OutboundEmail::AdminPasswordReset(mail) => (&mail.link, mail.expires_at),
        other => panic!("{other:?}"),
    };
    let (page, token) = link.split_once("?token=").unwrap();
    assert_eq!(page, "https://app.example/reset-password");
    (token.to_owned(), expires_at)
}

/// Gives the token of the last message.
fn last_token(world: &World) -> String {
    link(world.messages().last().unwrap()).0
}

/// Completes the link with the password `password`, in a new browser.
fn set_password(world: &World, token: &str, password: &str) -> (Browser, Answer) {
    let mut browser = Browser::new(fixtures::user_id(1));
    let body = json!({"token": token, "password": password});
    let answer = browser.post(world, "/v1/password/reset", &body);
    (browser, answer)
}

/// Makes sure that no user, no challenge, no message and no event stay.
fn examine_nothing_written(world: &World, users: u64) {
    assert_eq!(world.find(ADA), None);
    assert_eq!(world.ports.store.challenges().len(), 0);
    assert_eq!(world.messages().len(), 0);
    assert_eq!(world.admin_events().len(), 0);
    let all = run(world
        .auth
        .admin()
        .count(&pqauth_admin::UserQuery::default()));
    assert_eq!(all, Ok(users));
}

#[test]
fn adm_4_the_creation_of_a_user_sends_the_link() {
    let (world, mut admin) = admin();
    let answer = create(&world, &mut admin, &json!({"name": "Ada"}));
    assert_eq!(answer.status, 200, "{answer:?}");
    let user = world.owner_of(ADA);
    assert_eq!(answer.body, json!({"id": user}));
    let found = world.stored(user);
    assert_eq!(found.user.name.as_deref(), Some("Ada"));
    assert_eq!(found.user.email_verified_at, None);
    assert_eq!(found.roles, [""; 0]);
    let messages = world.messages();
    let [OutboundEmail::SetPasswordInvitation(mail)] = messages.as_slice() else {
        panic!("{messages:?}");
    };
    assert_eq!(mail.to.as_str(), ADA);
    assert_eq!(mail.display_name.as_deref(), Some("Ada"));
    assert_eq!(mail.expires_at, world.at(7 * 86_400));
    // With no role, only the event of the new user exists. Its actor is the administrator.
    assert_eq!(world.admin_events().len(), 0);
    let events = world.events.events();
    let created: Vec<_> = events
        .iter()
        .filter(|event| event.subject == Some(user.into()))
        .collect();
    assert_eq!(created.len(), 1, "{created:?}");
    assert!(matches!(created[0].kind, EventKind::UserCreated));
    assert_eq!(created[0].actor, Actor::Administrator(admin.user));
}

#[test]
fn adm_4_the_creation_with_roles_writes_them_and_emits_the_change() {
    let (world, mut admin) = admin();
    let body = json!({"roles": ["support", "desk", "support"]});
    assert_eq!(create(&world, &mut admin, &body).status, 200);
    let user = world.owner_of(ADA);
    assert_eq!(world.roles(user), ["desk", "support"]);
    let events = world.admin_events();
    assert_eq!(events.len(), 1, "{events:?}");
    let EventKind::GlobalRolesChanged(change) = &events[0].kind else {
        panic!("{events:?}");
    };
    assert_eq!(change.before, [""; 0]);
    assert_eq!(change.after, ["desk", "support"]);
    assert_eq!(events[0].subject, Some(user.into()));
    assert_eq!(events[0].actor, Actor::Administrator(admin.user));
}

#[test]
fn adm_4_a_creation_with_a_role_that_the_administrator_cannot_give_writes_nothing() {
    let world = World::new();
    // `desk` has user:create and no user:set_role.
    let mut desk = world.administrator(1, &["desk"]);
    for roles in [json!(["desk"]), json!(["support"]), json!(["owner"])] {
        let answer = create(&world, &mut desk, &json!({"roles": roles}));
        assert_eq!(answer.code(), DENIED, "{roles}");
    }
    // With `support` the administrator has user:set_role, but not user:set_email.
    let mut both = world.administrator(2, &["desk", "support"]);
    for role in ["admin", "identity"] {
        let answer = create(&world, &mut both, &json!({"roles": ["support", role]}));
        assert_eq!(answer.code(), DENIED, "{role}");
    }
    let answer = create(&world, &mut both, &json!({"roles": ["owner"]}));
    assert_eq!(answer.field(), ("roles", "unknown"));
    examine_nothing_written(&world, 2);
    let answer = create(&world, &mut both, &json!({"roles": ["support"]}));
    assert_eq!(answer.status, 200, "{answer:?}");
}

#[test]
fn adm_4_a_creation_with_a_value_that_is_not_valid_writes_nothing() {
    let (world, mut admin) = admin();
    let long = "x".repeat(101);
    for (body, field) in [
        (json!({"email": "no address"}), "email"),
        (json!({"name": ""}), "name"),
        (json!({"name": long}), "name"),
    ] {
        let answer = create(&world, &mut admin, &body);
        assert_eq!(answer.field().0, field, "{body}");
    }
    examine_nothing_written(&world, 1);
}

#[test]
fn adm_4_a_creation_with_send_link_false_sends_no_message() {
    let (world, mut admin) = admin();
    let answer = create(&world, &mut admin, &json!({"send_link": false}));
    assert_eq!(answer.status, 200, "{answer:?}");
    let user = world.owner_of(ADA);
    assert_eq!(world.stored(user).user.email_verified_at, None);
    assert_eq!(world.ports.store.challenges().len(), 0);
    assert_eq!(world.messages().len(), 0);
}

#[test]
fn adm_4_an_address_that_has_an_account_gives_already_exists_also_after_a_deletion() {
    for deleted in [false, true] {
        let (world, mut admin) = admin();
        let user = world.user(2);
        if deleted {
            world.delete(user);
        }
        for email in ["user2@example.com", "USER2@Example.com"] {
            let answer = create(&world, &mut admin, &json!({"email": email}));
            assert_eq!(answer.code(), EXISTS, "{deleted} {email}");
        }
        assert_eq!(world.ports.store.challenges().len(), 0);
        assert_eq!(world.messages().len(), 0);
        assert_eq!(world.admin_events().len(), 0);
    }
}

/// Writes a user with the address `ada@example.com`, as a different request does.
fn write_ada(store: &MemoryStore, at: Timestamp) {
    let user = User {
        id: fixtures::user_id(60),
        email: Some(Email::new(ADA)),
        email_verified_at: Some(at),
        name: None,
    };
    now_or_never(store.create_user(&user, at)).unwrap().unwrap();
}

#[test]
fn adm_4_two_creations_at_the_same_time_make_one_user() {
    let (world, mut admin) = admin();
    let now = world.now();
    world
        .racing
        .before_write(move |store| write_ada(store, now));
    let answer = create(&world, &mut admin, &json!({"roles": ["support"]}));
    assert_eq!(answer.code(), EXISTS);
    // The user of the other request stays, with no role and no link of this request.
    assert_eq!(world.owner_of(ADA), fixtures::user_id(60));
    assert_eq!(world.roles(fixtures::user_id(60)), [""; 0]);
    assert_eq!(world.ports.store.challenges().len(), 0);
    assert_eq!(world.messages().len(), 0);
    assert_eq!(world.admin_events().len(), 0);
}

#[test]
fn adm_4_the_loss_of_a_role_before_the_write_stops_the_creation() {
    for (roles, banned) in [(&["identity"][..], false), (&["admin"][..], true)] {
        let (world, mut admin) = admin();
        let (now, caller) = (world.now(), admin.user);
        world.racing.before_write(move |store| {
            give(store, caller, roles, now);
            if banned {
                world::ban(store, caller, now, None);
            }
        });
        let answer = create(&world, &mut admin, &json!({"roles": ["support"]}));
        let expected = if banned { world::DISABLED } else { DENIED };
        assert_eq!(answer.code(), expected);
        examine_nothing_written(&world, 1);
    }
}

#[test]
fn adm_4_a_permitted_role_change_of_the_administrator_does_not_stop_the_creation() {
    let (world, mut admin) = admin();
    let (now, caller) = (world.now(), admin.user);
    world
        .racing
        .before_write(move |store| give(store, caller, &["admin", "support"], now));
    let answer = create(&world, &mut admin, &json!({"roles": ["support"]}));
    assert_eq!(answer.status, 200, "{answer:?}");
    assert_eq!(world.roles(world.owner_of(ADA)), ["support"]);
    assert_eq!(world.messages().len(), 1);
}

/// A hook that refuses each new user of a server-side call, or that fails.
struct NoUsers {
    fails: bool,
}

impl Hooks for NoUsers {
    fn user_creating<'a>(
        &'a self,
        user: &'a UserCreating,
    ) -> BoxFuture<'a, Result<HookDecision<UserCreatingChanges>, HookError>> {
        assert_eq!(user.source, SignUpSource::ServerApi);
        let refused = AuthError::new(ErrorCode::PermissionDenied).with_detail("no seat is free");
        let answer = if self.fails {
            Err(HookError)
        } else {
            Ok(HookDecision::Refuse(refused))
        };
        Box::pin(async move { answer })
    }
}

#[test]
fn adm_4_arc_8_a_hook_that_refuses_or_fails_stops_the_creation() {
    for fails in [false, true] {
        let world = World::with_builder(|builder| builder.hooks(NoUsers { fails }));
        let mut admin = world.administrator(1, &["admin"]);
        let answer = create(&world, &mut admin, &json!({"roles": ["support"]}));
        if fails {
            assert_eq!(answer.code(), (503, "hook_unavailable"));
        } else {
            assert_eq!(answer.code(), DENIED);
            assert_eq!(answer.body["detail"], "no seat is free");
        }
        examine_nothing_written(&world, 1);
    }
}

#[test]
fn adm_4_arc_7_the_limit_of_the_recipient_stops_the_creation_and_the_reset_link() {
    let (world, mut admin) = admin();
    let user = world.user(2);
    for _ in 0..3 {
        assert_eq!(send_link(&world, &mut admin, user).code(), DONE);
    }
    let answer = send_link(&world, &mut admin, user);
    assert_eq!(answer.code(), (429, "rate_limited"));
    assert_eq!(world.messages().len(), 3);
    assert_eq!(world.admin_events().len(), 3);
    // The address of a message is also the address of a new user.
    world.ports.store.insert_user(User {
        id: user,
        email: Some(Email::new("moved@example.com")),
        email_verified_at: None,
        name: None,
    });
    let before = world.ports.store.challenges().len();
    let body = json!({"email": "user2@example.com"});
    let answer = create(&world, &mut admin, &body);
    assert_eq!(answer.code(), (429, "rate_limited"));
    assert_eq!(world.find("user2@example.com"), None);
    assert_eq!(world.ports.store.challenges().len(), before);
    // With no message, the limit has no effect.
    let body = json!({"email": "user2@example.com", "send_link": false});
    assert_eq!(create(&world, &mut admin, &body).status, 200);
}

/// A feature with the contract of the links. The builder refuses the credentials feature with no
/// mailer, thus this feature takes its place.
struct Links;

impl Feature for Links {
    fn id(&self) -> FeatureId {
        FeatureId::Credentials
    }
    fn routes(&self) -> &'static [Route] {
        &[]
    }
    fn contracts(&self, reg: &mut Contracts) {
        reg.send_password_links(std::sync::Arc::new(Links));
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

impl PasswordLinks for Links {
    fn invitation(
        &self,
        _cx: &Cx<'_>,
        _user: &User,
        _at: Timestamp,
    ) -> Result<PasswordInvitation, AuthError> {
        panic!("the server makes no link without a mailer")
    }
    fn send<'a>(
        &'a self,
        _cx: &'a Cx<'a>,
        _user: &'a User,
    ) -> BoxFuture<'a, Result<(), AuthError>> {
        Box::pin(async { Err(AuthError::new(ErrorCode::Unavailable)) })
    }
    fn invite_again<'a>(
        &'a self,
        _cx: &'a Cx<'a>,
        _user: &'a User,
    ) -> BoxFuture<'a, Result<Option<OutboundEmail>, AuthError>> {
        Box::pin(async { Err(AuthError::new(ErrorCode::Unavailable)) })
    }
}

/// Builds with only the admin feature, and with no mailer. `links` adds the contract of the links.
fn small(ports: &TestPorts, links: bool) -> Auth {
    let mut config = AdminConfig::default();
    config.require_second_factor = false;
    let clock = std::sync::Arc::new(ports.clock.clone());
    let mut builder = Auth::builder_unchecked()
        .base_url(fixtures::BASE_URL)
        .unwrap()
        .store(ports.store.clone())
        .keyring(fixtures::keyring())
        .runtime(ports.runtime())
        .entropy(ports.entropy())
        .key_value(MemoryKeyValue::new(clock))
        .feature(AdminFeature::new(config, ports.store.clone()));
    if links {
        builder = builder.feature(Links);
    }
    builder.build().unwrap()
}

#[test]
fn adm_4_without_the_credentials_feature_the_creation_sends_no_message() {
    let ports = TestPorts::new();
    let auth = small(&ports, false);
    let user = run(auth.admin().create(UserCreation::new(Email::new(ADA)))).unwrap();
    assert_eq!(run(auth.admin().get(user)).unwrap().user.id, user);
    assert_eq!(ports.store.challenges().len(), 0);
    // The reset route has no other effect than the message. Thus it gives an error.
    let sent = run(auth.admin().send_password_link(user));
    assert_eq!(sent, Err(ErrorCode::Unavailable));
    // The command also creates the user, and it says that no message was sent.
    let administrators = auth.contracts().administrators().unwrap();
    let email = Email::new("first@example.com");
    let added = run(administrators.add(&Cx::system(&auth), &email));
    assert_eq!(added, Ok(AddedAdministrator::Created { link_sent: false }));
}

#[test]
fn adm_4_without_a_mailer_the_creation_gives_unavailable_and_writes_nothing() {
    let ports = TestPorts::new();
    let auth = small(&ports, true);
    let mut new = UserCreation::new(Email::new(ADA));
    new.roles = vec![String::from("admin")];
    let created = run(auth.admin().create(new.clone()));
    assert_eq!(created, Err(ErrorCode::Unavailable));
    let all = run(auth.admin().count(&pqauth_admin::UserQuery::default()));
    assert_eq!(all, Ok(0));
    assert_eq!(ports.store.challenges().len(), 0);
    // With no link, no mailer is necessary.
    new.send_link = false;
    let user = run(auth.admin().create(new)).unwrap();
    assert_eq!(run(auth.admin().get(user)).unwrap().user.roles, ["admin"]);
}

#[test]
fn adm_4_the_first_password_signs_the_user_in_and_verifies_the_address() {
    let (world, mut admin) = admin();
    assert_eq!(create(&world, &mut admin, &json!({})).status, 200);
    let user = world.owner_of(ADA);
    let (_, answer) = set_password(&world, &last_token(&world), NEW);
    assert!(answer.status < 300, "{answer:?}");
    assert!(world.stored(user).user.email_verified_at.is_some());
    let mut browser = world.known_browser(user);
    let body = json!({"email": ADA, "password": NEW});
    let answer = browser.post(&world, "/v1/sign-in/password", &body);
    assert_eq!(answer.body["status"], "complete", "{answer:?}");
    assert!(browser.is_signed_in(&world));
}

#[test]
fn adm_4_a_second_link_ends_the_first_one() {
    let (world, mut admin) = admin();
    assert_eq!(create(&world, &mut admin, &json!({})).status, 200);
    let first = last_token(&world);
    let user = world.owner_of(ADA);
    assert_eq!(send_link(&world, &mut admin, user).code(), DONE);
    let second = last_token(&world);
    assert_ne!(first, second);
    assert!(set_password(&world, &first, NEW).1.status >= 400);
    assert_eq!(world.stored(user).user.email_verified_at, None);
    assert!(set_password(&world, &second, NEW).1.status < 300);
}

#[test]
fn adm_4_a_change_of_the_address_ends_the_link() {
    let (world, mut admin) = admin();
    assert_eq!(create(&world, &mut admin, &json!({})).status, 200);
    let (token, user) = (last_token(&world), world.owner_of(ADA));
    let changed = admin.patch(&world, user, &json!({"email": "new@example.com"}));
    assert_eq!(changed.code(), DONE);
    assert!(set_password(&world, &token, NEW).1.status >= 400);
}

#[test]
fn adm_4_the_first_link_is_valid_for_7_days() {
    for (seconds, valid) in [(WEEK - 1, true), (WEEK, false)] {
        let (world, mut admin) = admin();
        assert_eq!(create(&world, &mut admin, &json!({})).status, 200);
        let token = last_token(&world);
        world.advance(seconds);
        let answer = set_password(&world, &token, NEW).1;
        assert_eq!(answer.status < 300, valid, "{seconds}: {answer:?}");
        if !valid {
            // ADM-4: an administrator can send the invitation again after the expiry time.
            let mut admin = world.session(fixtures::user_id(1), world::Proof::Totp);
            let user = world.owner_of(ADA);
            assert_eq!(send_link(&world, &mut admin, user).code(), DONE);
            let messages = world.messages();
            let (token, expires_at) = link(messages.last().unwrap());
            assert_eq!(expires_at, world.at(7 * 86_400));
            assert!(set_password(&world, &token, NEW).1.status < 300);
        }
    }
}

#[test]
fn adm_4_the_reset_link_of_a_user_with_a_password_has_the_usual_life() {
    let (world, mut admin) = admin();
    let user = world.user(2);
    assert_eq!(send_link(&world, &mut admin, user).code(), DONE);
    let messages = world.messages();
    assert!(matches!(
        messages.as_slice(),
        [OutboundEmail::AdminPasswordReset(_)]
    ));
    let (token, expires_at) = link(&messages[0]);
    let life: Duration = world.auth.session_config().password_reset_lifetime;
    assert_eq!(expires_at, world.at(i64::try_from(life.as_secs()).unwrap()));
    let events = world.admin_events();
    assert_eq!(events.len(), 1);
    assert!(matches!(events[0].kind, EventKind::PasswordResetSent));
    assert_eq!(events[0].subject, Some(user.into()));
    assert_eq!(events[0].actor, Actor::Administrator(admin.user));
    assert!(set_password(&world, &token, NEW).1.status < 300);
    let body = json!({"email": "user2@example.com", "password": NEW});
    let mut browser = world.known_browser(user);
    let answer = browser.post(&world, "/v1/sign-in/password", &body);
    assert_eq!(answer.body["status"], "complete");
}

#[test]
fn adm_4_the_reset_route_refuses_a_user_whose_mailbox_is_not_sure() {
    let (world, mut admin) = admin();
    let user = |n: u8, email: Option<&str>| {
        world.ports.store.insert_user(User {
            id: fixtures::user_id(n),
            email: email.map(Email::new),
            email_verified_at: None,
            name: None,
        });
        fixtures::user_id(n)
    };
    let no_address = user(5, None);
    let provider = user(6, Some("six@example.com"));
    world.link_github(provider);
    for target in [no_address, provider] {
        assert_eq!(send_link(&world, &mut admin, target).code(), CONFLICT);
    }
    let deleted = world.user(7);
    world.delete(deleted);
    for target in [deleted, fixtures::user_id(99)] {
        assert_eq!(send_link(&world, &mut admin, target).code(), NOT_FOUND);
    }
    assert_eq!(world.messages().len(), 0);
    assert_eq!(world.admin_events().len(), 0);
}

#[test]
fn adm_4_a_banned_user_can_get_a_link_but_cannot_sign_in_with_it() {
    let (world, mut admin) = admin();
    let user = world.user(2);
    world.ban(user, None);
    assert_eq!(send_link(&world, &mut admin, user).code(), DONE);
    let (_, _) = set_password(&world, &last_token(&world), NEW);
    let body = json!({"email": "user2@example.com", "password": NEW});
    let mut browser = world.known_browser(user);
    let answer = browser.post(&world, "/v1/sign-in/password", &body);
    assert_eq!(answer.code(), world::DISABLED, "{answer:?}");
}

#[test]
fn adm_4_the_token_of_a_link_is_in_no_response_event_or_debug_text() {
    let (world, mut admin) = admin();
    let created = create(&world, &mut admin, &json!({"roles": ["support"]}));
    let user = world.owner_of(ADA);
    let sent = send_link(&world, &mut admin, user);
    assert_eq!(sent.code(), DONE);
    let details = admin.get(&world, &user_path(user));
    let messages = world.messages();
    assert_eq!(messages.len(), 2);
    let texts = [
        format!("{created:?}"),
        format!("{sent:?}"),
        format!("{details:?}"),
        format!("{:?}", world.events.events()),
        format!("{messages:?}"),
        format!("{:?}", world.ports.store.challenges()),
    ];
    for message in &messages {
        let (token, _) = link(message);
        for text in &texts {
            assert!(!text.contains(&token), "{text}");
        }
    }
}

#[test]
fn adm_4_arc_13_the_first_administrator_of_a_closed_service_enrolls_totp_at_the_sign_in() {
    let world = World::with_builder(|builder| builder.sign_up_mode(SignUpMode::Closed));
    let administrators = world.auth.contracts().administrators().unwrap();
    let cx = Cx::system(&world.auth);
    let added = run(administrators.add(&cx, &Email::new(ADA)));
    assert_eq!(added, Ok(AddedAdministrator::Created { link_sent: true }));
    let user = world.owner_of(ADA);
    assert_eq!(world.roles(user), ["admin"]);
    let events = world.admin_events();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].actor, Actor::System);

    let (mut browser, first) = set_password(&world, &last_token(&world), NEW);
    assert!(first.status < 300, "{first:?}");
    browser.user = user;
    assert!(!browser.is_signed_in(&world));
    let mut browser = world.known_browser(user);
    let body = json!({"email": ADA, "password": NEW});
    let answer = browser.post(&world, "/v1/sign-in/password", &body);
    assert_eq!(answer.body["status"], "challenge_required", "{answer:?}");
    let methods = &answer.body["challenge"]["methods"];
    assert_eq!(*methods, json!([FactorKind::TotpEnrollment.as_str()]));
    let id = answer.body["challenge"]["id"].as_str().unwrap();
    let path = format!("/v1/challenges/{id}/totp-enrollment");
    let started = browser.post(&world, &path, &json!({}));
    assert_eq!(started.status, 200, "{started:?}");
    let code = world.totp(started.body["secret"].as_str().unwrap());
    let confirm = format!("{path}/confirm");
    let done = browser.post(&world, &confirm, &json!({"code": code}));
    assert_eq!(done.status, 200, "{done:?}");
    assert!(browser.is_signed_in(&world));
    assert_eq!(browser.get(&world, USERS).status, 200);
}

/// Makes sure that no message to `email` counted on the limit of the recipient.
fn examine_no_count(world: &World, email: &str) {
    let cx = Cx::system(&world.auth);
    for _ in 0..3 {
        assert!(now_or_never(limit_recipient(&cx, email)).unwrap());
    }
    assert!(!now_or_never(limit_recipient(&cx, email)).unwrap());
}

#[test]
fn adm_4_the_address_of_a_deleted_account_gives_already_exists_before_the_limit_and_the_hook() {
    // The hook refuses each new user. Thus a call of the hook gives a different answer.
    let world = World::with_builder(|builder| builder.hooks(NoUsers { fails: false }));
    let mut admin = world.administrator(1, &["admin"]);
    let user = world.user(2);
    world.delete(user);
    for email in ["user2@example.com", "USER2@Example.com"] {
        let answer = create(&world, &mut admin, &json!({"email": email}));
        assert_eq!(answer.code(), EXISTS, "{email}");
    }
    examine_no_count(&world, "user2@example.com");
    assert_eq!(world.messages().len(), 0);
}

#[test]
fn adm_4_the_address_of_a_deleted_account_gives_already_exists_also_without_a_mailer() {
    let ports = TestPorts::new();
    let auth = small(&ports, true);
    write_ada(&ports.store, Timestamp::from_unix_micros(1).unwrap());
    run(auth.users().delete(fixtures::user_id(60))).unwrap();
    let created = run(auth.admin().create(UserCreation::new(Email::new(ADA))));
    assert_eq!(created, Err(ErrorCode::AlreadyExists));
}

#[test]
fn adm_4_the_command_stops_at_a_deleted_account_with_no_hook_and_no_count() {
    let world = World::with_builder(|builder| builder.hooks(NoUsers { fails: false }));
    let user = world.user(2);
    world.delete(user);
    let administrators = world.auth.contracts().administrators().unwrap();
    let email = Email::new("user2@example.com");
    let added = run(administrators.add(&Cx::system(&world.auth), &email));
    assert_eq!(added, Ok(AddedAdministrator::Deleted));
    examine_no_count(&world, email.as_str());
}

/// Runs the command `admin create` for `ada@example.com`.
fn add_ada(auth: &Auth) -> Result<AddedAdministrator, ErrorCode> {
    let administrators = auth.contracts().administrators().unwrap();
    run(administrators.add(&Cx::system(auth), &Email::new(ADA)))
}

/// Writes the user 60 with the address `ada@example.com`, which is not verified, and no method to
/// sign in.
fn insert_ada(store: &MemoryStore) -> UserId {
    let id = fixtures::user_id(60);
    store.insert_user(User {
        id,
        email: Some(Email::new(ADA)),
        email_verified_at: None,
        name: None,
    });
    id
}

#[test]
fn adm_4_the_command_sends_the_link_again_to_an_account_with_no_method_to_sign_in() {
    let (world, mut admin) = admin();
    assert_eq!(create(&world, &mut admin, &json!({})).status, 200);
    let user = world.owner_of(ADA);
    assert_eq!(world.messages().len(), 1);
    // The first link is not valid at this time.
    world.advance(WEEK);
    let added = add_ada(&world.auth);
    assert_eq!(added, Ok(AddedAdministrator::Invited { link_sent: true }));
    assert_eq!(world.roles(user), ["admin"]);
    // The command waits for the mailer. Thus the message is in the outbox with no spawned task.
    let messages = world.ports.outbox.messages();
    let [.., OutboundEmail::SetPasswordInvitation(mail)] = messages.as_slice() else {
        panic!("{messages:?}");
    };
    assert_eq!(mail.to.as_str(), ADA);
    assert_eq!(mail.expires_at, world.at(7 * 86_400));
    let events = world.admin_events();
    let [roles, sent] = events.as_slice() else {
        panic!("{events:?}");
    };
    assert!(matches!(roles.kind, EventKind::GlobalRolesChanged(_)));
    assert!(matches!(sent.kind, EventKind::PasswordResetSent));
    for event in [roles, sent] {
        assert_eq!(event.subject, Some(user.into()));
        assert_eq!(event.actor, Actor::System);
    }
    assert!(set_password(&world, &last_token(&world), NEW).1.status < 300);
    assert!(world.stored(user).user.email_verified_at.is_some());
}

#[test]
fn adm_4_the_command_run_again_sends_a_new_link_and_ends_the_first_one() {
    let world = World::new();
    let first = add_ada(&world.auth);
    assert_eq!(first, Ok(AddedAdministrator::Created { link_sent: true }));
    let old = last_token(&world);
    let second = add_ada(&world.auth);
    assert_eq!(second, Ok(AddedAdministrator::Invited { link_sent: true }));
    assert_eq!(world.roles(world.owner_of(ADA)), ["admin"]);
    let changes = world.admin_events();
    let changes = changes.iter();
    let changes = changes.filter(|e| matches!(e.kind, EventKind::GlobalRolesChanged(_)));
    assert_eq!(changes.count(), 1);
    let answer = set_password(&world, &old, NEW).1;
    assert_eq!(answer.code(), (410, "challenge_expired"));
    assert!(set_password(&world, &last_token(&world), NEW).1.status < 300);
}

#[test]
fn adm_4_the_command_writes_nothing_for_a_user_with_a_method_and_no_verified_address() {
    for provider in [false, true] {
        let world = World::new();
        let store = &world.ports.store;
        let user = if provider {
            let user = insert_ada(store);
            world.link_github(user);
            user
        } else {
            let password = now_or_never(store.find_password(world.user(2))).unwrap();
            let password = password.unwrap().unwrap();
            let ada = User {
                id: fixtures::user_id(60),
                email: Some(Email::new(ADA)),
                email_verified_at: None,
                name: None,
            };
            let written = store.create_user_with_password(&ada, &password, world.now());
            now_or_never(written).unwrap().unwrap();
            ada.id
        };
        assert_eq!(world.stored(user).user.email_verified_at, None);
        let before = (world.ports.store.challenges().len(), world.messages().len());
        let added = add_ada(&world.auth);
        assert_eq!(added, Ok(AddedAdministrator::NotVerified), "{provider}");
        assert_eq!(world.roles(user), [""; 0]);
        let after = (world.ports.store.challenges().len(), world.messages().len());
        assert_eq!(after, before);
        assert_eq!(world.admin_events().len(), 0);
    }
}

#[test]
fn adm_4_without_the_credentials_feature_the_command_refuses_an_address_that_is_not_verified() {
    let ports = TestPorts::new();
    let auth = small(&ports, false);
    let user = insert_ada(&ports.store);
    assert_eq!(add_ada(&auth), Ok(AddedAdministrator::NotVerified));
    let details = run(auth.admin().get(user)).unwrap();
    assert_eq!(details.user.roles, [""; 0]);
}

#[test]
fn adm_4_an_error_of_the_link_stops_the_command_before_it_writes_the_role() {
    // No mailer.
    let ports = TestPorts::new();
    let auth = small(&ports, true);
    let user = insert_ada(&ports.store);
    assert_eq!(add_ada(&auth), Err(ErrorCode::Unavailable));
    let details = run(auth.admin().get(user)).unwrap();
    assert_eq!(details.user.roles, [""; 0]);
    // The limit of the recipient (ARC-7).
    let world = World::new();
    let user = insert_ada(&world.ports.store);
    examine_no_count(&world, ADA);
    assert_eq!(add_ada(&world.auth), Err(ErrorCode::RateLimited));
    assert_eq!(world.roles(user), [""; 0]);
    assert_eq!(world.ports.store.challenges().len(), 0);
    assert_eq!(world.messages().len(), 0);
}

/// A mailer that fails for each message.
struct BrokenMailer;

impl Mailer for BrokenMailer {
    fn send<'a>(&'a self, _: &'a OutboundEmail) -> BoxFuture<'a, Result<(), DeliveryError>> {
        Box::pin(async { Err(DeliveryError::Permanent) })
    }
}

#[test]
fn adm_4_the_command_says_that_the_mailer_failed_for_the_second_link() {
    let world = World::with_builder(|builder| builder.mailer(BrokenMailer));
    let user = insert_ada(&world.ports.store);
    let added = add_ada(&world.auth);
    assert_eq!(added, Ok(AddedAdministrator::Invited { link_sent: false }));
    assert_eq!(world.roles(user), ["admin"]);
    let events = world.admin_events();
    let sent = |event: &AuditEvent| matches!(event.kind, EventKind::PasswordResetSent);
    assert!(!events.iter().any(sent), "{events:?}");
}

#[test]
fn adm_4_a_verification_before_the_write_of_the_role_sends_no_second_link() {
    let world = World::new();
    let user = insert_ada(&world.ports.store);
    let now = world.now();
    world.racing.before_write(move |store| {
        now_or_never(store.mark_email_verified(user, now))
            .unwrap()
            .unwrap();
    });
    // The user verified the address with a different message. Thus the first rule applies.
    assert_eq!(add_ada(&world.auth), Ok(AddedAdministrator::Done));
    assert_eq!(world.roles(user), ["admin"]);
    assert_eq!(world.messages().len(), 0);
}
