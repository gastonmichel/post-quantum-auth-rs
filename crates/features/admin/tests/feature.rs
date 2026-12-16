//! The configuration, the contracts and the server-side functions of the feature (ADM-1, ADM-2,
//! ADM-4, TFA-5, TFA-8, ARC-5, ARC-10, PLT-2).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod world;

use pqauth_admin::{
    ADMIN_RESOURCES, AccessControl, AdminConfig, AdminFeature, AuthAdmin as _, BanOutput,
    BanUserInput, Change, UserChanges, UserQuery,
};
use pqauth_core::contracts::{AddedAdministrator, FactorKind};
use pqauth_core::events::{Actor, EventKind};
use pqauth_core::feature::FeatureId;
use pqauth_core::user::UserStore as _;
use pqauth_core::{AuthError, ConfigProblem, ConfigWarning, Cx, ErrorCode};
use pqauth_passwordless::{Passwordless, PasswordlessConfig};
use pqauth_testkit::{MemoryStore, TestPorts, fixtures, now_or_never};
use pqauth_two_factor::{TwoFactor, TwoFactorConfig, base32, totp};
use pqauth_types::{Email, Timestamp, UserId};
use serde_json::json;
use world::{Browser, PASSWORD, REASON, World};

fn run<T>(call: impl Future<Output = Result<T, AuthError>>) -> Result<T, ErrorCode> {
    now_or_never(call).unwrap().map_err(|error| error.code())
}

/// Builds with the admin feature, and with the factors `totp` and `code`. Gives the problems and
/// the warnings.
fn build(
    change: impl FnOnce(&mut AdminConfig),
    totp: bool,
    code: bool,
) -> (Vec<ConfigProblem>, Vec<ConfigWarning>) {
    let ports = TestPorts::new();
    let mut config = AdminConfig::default();
    change(&mut config);
    let mut passwordless = PasswordlessConfig::default();
    passwordless.second_factor = code;
    let mut builder = pqauth_testkit::builder(&ports)
        .unwrap()
        .feature(AdminFeature::new(config, ports.store.clone()))
        .feature(Passwordless::new(passwordless, ports.store.clone()));
    if totp {
        builder = builder.feature(TwoFactor::new(
            TwoFactorConfig::default(),
            ports.store.clone(),
        ));
    }
    match builder.build() {
        Ok(auth) => (Vec::new(), auth.warnings().to_vec()),
        Err(error) => (error.problems().to_vec(), Vec::new()),
    }
}

fn missing(factor: FactorKind) -> ConfigProblem {
    ConfigProblem::MissingFactor {
        feature: FeatureId::Admin,
        factor,
    }
}

#[test]
fn tfa_8_the_builder_refuses_a_rule_that_no_factor_can_satisfy() {
    assert_eq!(build(|_| {}, true, false).0, []);
    assert_eq!(build(|_| {}, false, true).0, [missing(FactorKind::Totp)]);
    let email = |config: &mut AdminConfig| config.accept_email_code = true;
    assert_eq!(
        build(email, true, false).0,
        [missing(FactorKind::EmailCode)]
    );
    assert_eq!(build(email, true, true).0, []);
    let none = |config: &mut AdminConfig| config.require_second_factor = false;
    assert_eq!(build(none, false, false).0, []);
}

#[test]
fn tfa_8_the_weaker_settings_give_a_warning() {
    let admin = |(_, warnings): (Vec<ConfigProblem>, Vec<ConfigWarning>)| {
        let mut warnings = warnings;
        warnings.retain(|warning| {
            matches!(
                warning,
                ConfigWarning::AdministratorsWithoutSecondFactor
                    | ConfigWarning::AdministratorEmailCode
            )
        });
        warnings
    };
    assert_eq!(admin(build(|_| {}, true, true)), []);
    let email = build(|config| config.accept_email_code = true, true, true);
    assert_eq!(admin(email), [ConfigWarning::AdministratorEmailCode]);
    let none = build(|config| config.require_second_factor = false, true, true);
    assert_eq!(
        admin(none),
        [ConfigWarning::AdministratorsWithoutSecondFactor]
    );
}

#[test]
fn adm_4_the_configuration_must_have_the_role_admin() {
    let access = AccessControl::builder()
        .resources(ADMIN_RESOURCES)
        .role("root", |r| r.allow("user", ["list"]))
        .build()
        .unwrap();
    let (problems, _) = build(|config| config.access = access, true, true);
    let expected = ConfigProblem::SettingOutOfRange {
        feature: FeatureId::Admin,
        setting: "access",
    };
    assert_eq!(problems, [expected]);
}

#[test]
fn adm_1_the_default_role_admin_has_each_permission_of_the_admin_list() {
    let access = AdminConfig::default().access;
    let held = access.grant_permissions(["admin"]).unwrap();
    for (resource, actions) in ADMIN_RESOURCES {
        for action in *actions {
            let permission = format!("{resource}:{action}").parse().unwrap();
            assert!(held.contains(&permission), "{permission}");
        }
    }
}

/// Signs the user `n` in with a password in a browser that the server knows.
fn sign_in(world: &World, browser: &mut Browser, n: u8) -> serde_json::Value {
    let body = json!({"email": format!("user{n}@example.com"), "password": PASSWORD});
    let answer = browser.post(world, "/v1/sign-in/password", &body);
    assert_eq!(answer.status, 200, "{answer:?}");
    answer.body
}

fn code(world: &World, secret: &str) -> String {
    let seconds = u64::try_from(world.now().unix_micros() / 1_000_000).unwrap();
    let key = base32::decode(secret).unwrap();
    let code = totp::code(&key, totp::step_at(seconds), totp::DIGITS).unwrap();
    code.expose_secret().clone()
}

#[test]
fn tfa_8_a_user_with_a_global_role_must_enroll_at_the_next_sign_in() {
    let world = World::new();
    let user = world.user(2);
    let mut browser = world.known_browser(user);
    assert_eq!(sign_in(&world, &mut browser, 2)["status"], "complete");
    // Each role counts, also a role that is no longer in the configuration.
    for role in ["admin", "sessions", "past_role"] {
        world.give(user, &[role]);
        let mut browser = world.known_browser(user);
        let body = sign_in(&world, &mut browser, 2);
        assert_eq!(body["status"], "challenge_required", "{role}");
        assert_eq!(body["challenge"]["methods"], json!(["totp_enrollment"]));
        assert!(!browser.is_signed_in(&world));
    }
    world.give(user, &[]);
    let mut browser = world.known_browser(user);
    assert_eq!(sign_in(&world, &mut browser, 2)["status"], "complete");
}

#[test]
fn tfa_8_without_the_second_factor_setting_an_administrator_signs_in_with_one_factor() {
    let world = World::with(|config| config.require_second_factor = false);
    let user = world.user(2);
    world.give(user, &["admin"]);
    let mut browser = world.known_browser(user);
    assert_eq!(sign_in(&world, &mut browser, 2)["status"], "complete");
    assert_eq!(browser.get(&world, "/v1/admin/users").status, 200);
}

#[test]
fn tfa_8_the_email_code_is_sufficient_at_the_sign_in_only_with_its_setting() {
    for accept in [false, true] {
        let world = World::with_codes(true, |config| config.accept_email_code = accept);
        let user = world.user(2);
        world.give(user, &["admin"]);
        let mut browser = world.known_browser(user);
        let body = sign_in(&world, &mut browser, 2);
        let expected = if accept {
            "email_code"
        } else {
            "totp_enrollment"
        };
        let methods = body["challenge"]["methods"].as_array().unwrap();
        assert!(methods.contains(&json!(expected)), "{accept}: {body}");
        assert_eq!(methods.contains(&json!("email_code")), accept);
    }
}

#[test]
fn tfa_5_a_user_with_a_global_role_cannot_skip_the_second_factor_on_a_known_device() {
    let world = World::new();
    let user = world.user(2);
    let mut session = world.session(user, world::Proof::One);
    let start = session.post(&world, "/v1/two-factor/totp/enroll", &json!({}));
    let secret = start.body["secret"].as_str().unwrap().to_owned();
    let body = json!({"code": code(&world, &secret)});
    let done = session.post(&world, "/v1/two-factor/totp/confirm", &body);
    assert_eq!(done.status, 200, "{done:?}");
    world.advance(30);

    // The user with no role asks for the skip, and the next sign-in has one factor.
    let mut browser = world.known_browser(user);
    let answer = |browser: &mut Browser| {
        let body = sign_in(&world, browser, 2);
        let challenge = &body["challenge"];
        let id = challenge["id"].as_str().unwrap();
        let verify = json!({
            "method": "totp", "code": code(&world, &secret), "trust_device": true,
        });
        let path = format!("/v1/challenges/{id}/verify");
        let done = browser.post(&world, &path, &verify);
        assert_eq!(done.status, 200, "{done:?}");
        world.advance(30);
        challenge["trust_device_available"].clone()
    };
    assert_eq!(answer(&mut browser), json!(true));
    assert_eq!(sign_in(&world, &mut browser, 2)["status"], "complete");

    // The role stops the skip of this same device.
    world.give(user, &["sessions"]);
    assert_eq!(answer(&mut browser), json!(false));
    assert_eq!(
        sign_in(&world, &mut browser, 2)["status"],
        "challenge_required"
    );
}

#[test]
fn adm_4_the_contract_adds_the_role_admin_to_an_account_that_exists() {
    let world = World::new();
    let (user, deleted) = (world.user(2), world.user(3));
    world.give(user, &["support"]);
    world.delete(deleted);
    let administrators = world.auth.contracts().administrators().unwrap();
    let cx = Cx::system(&world.auth);
    let add = |email: &str| run(administrators.add(&cx, &Email::new(email)));
    assert_eq!(add("USER2@example.com"), Ok(AddedAdministrator::Done));
    assert_eq!(world.roles(user), ["admin", "support"]);
    // The second call changes nothing.
    assert_eq!(add("user2@example.com"), Ok(AddedAdministrator::Done));
    assert_eq!(world.admin_events().len(), 1);
    assert_eq!(world.admin_events()[0].actor, Actor::System);
    assert_eq!(add("user3@example.com"), Ok(AddedAdministrator::Deleted));
    assert_eq!(world.roles(deleted), [""; 0]);
    assert_eq!(world.admin_events().len(), 1);
}

/// Writes `email` as the verified address of `user`, as a different request does.
fn move_to(store: &MemoryStore, user: UserId, email: &str, at: Timestamp) {
    let written = now_or_never(store.set_user_email(user, &Email::new(email), at)).unwrap();
    assert!(written.unwrap().is_some());
}

/// A different request changes the address of the user 2 before the write of the role.
#[test]
fn adm_4_the_role_admin_does_not_go_to_a_user_who_lost_the_address() {
    for next in [None, Some(3)] {
        let world = World::new();
        let (first, second) = (world.user(2), world.user(3));
        let now = world.now();
        let mut open = true;
        world.racing.before_write(move |store| {
            if core::mem::take(&mut open) {
                move_to(store, first, "new@example.com", now);
                if next.is_some() {
                    move_to(store, second, "user2@example.com", now);
                }
            }
        });
        let administrators = world.auth.contracts().administrators().unwrap();
        let cx = Cx::system(&world.auth);
        let added = run(administrators.add(&cx, &Email::new("user2@example.com")));
        assert_eq!(world.roles(first), [""; 0]);
        // The server looks for the address again. Thus the new owner of the address is the user.
        if next.is_some() {
            assert_eq!(added, Ok(AddedAdministrator::Done));
            assert_eq!(world.roles(second), ["admin"]);
        } else {
            // No user has the address. Thus the command creates a user.
            assert_eq!(added, Ok(AddedAdministrator::Created { link_sent: true }));
            assert_eq!(world.roles(second), [""; 0]);
            assert_eq!(world.roles(world.owner_of("user2@example.com")), ["admin"]);
        }
    }
}

#[test]
fn adm_4_a_change_of_the_address_after_the_search_gives_no_role() {
    let world = World::new();
    let user = world.user(2);
    let now = world.now();
    world
        .racing
        .after_email_search(move |store| move_to(store, user, "new@example.com", now));
    let administrators = world.auth.contracts().administrators().unwrap();
    let cx = Cx::system(&world.auth);
    let added = run(administrators.add(&cx, &Email::new("user2@example.com")));
    assert_eq!(added, Ok(AddedAdministrator::Created { link_sent: true }));
    assert_eq!(world.roles(user), [""; 0]);
}

#[test]
fn adm_4_admin_create_gives_conflict_if_the_user_changes_at_each_attempt() {
    let world = World::new();
    let user = world.user(2);
    let now = world.now();
    let mut seconds = 0;
    world.racing.before_write(move |store| {
        seconds += 1;
        let at = Timestamp::from_unix_micros(now.unix_micros() + seconds).unwrap();
        move_to(store, user, "user2@example.com", at);
    });
    let administrators = world.auth.contracts().administrators().unwrap();
    let cx = Cx::system(&world.auth);
    let added = run(administrators.add(&cx, &Email::new("user2@example.com")));
    assert_eq!(added, Err(ErrorCode::Conflict));
    assert_eq!(world.roles(user), [""; 0]);
}

#[test]
fn adm_1_auth_admin_does_each_action_with_the_actor_system_and_no_permission() {
    let world = World::new();
    let user = world.user(2);
    let mut session = world.session(user, world::Proof::One);
    let admin = world.auth.admin();

    assert_eq!(run(admin.set_roles(user, &["support", "admin"])), Ok(()));
    let changes = UserChanges {
        name: Change::Set(String::from("New")),
        email: Some(Email::new("new@example.com")),
    };
    assert_eq!(run(admin.change(user, changes)), Ok(()));
    assert!(!session.is_signed_in(&world));
    let end = Some(world.at(60));
    assert_eq!(run(admin.ban(user, REASON, end)), Ok(()));

    let found = run(admin.get(user)).unwrap();
    assert_eq!(found.user.name.as_deref(), Some("New"));
    assert_eq!(found.user.email.as_deref(), Some("new@example.com"));
    assert_eq!(found.user.roles, ["admin", "support"]);
    let ban = found.user.ban.unwrap();
    assert_eq!((ban.reason.as_str(), ban.expires_at), (REASON, end));
    assert_eq!(ban.banned_by, None);
    assert!(!found.second_factor);

    assert_eq!(run(admin.unban(user)), Ok(()));
    assert_eq!(run(admin.unban(user)), Err(ErrorCode::NotFound));
    let clear = UserChanges {
        name: Change::Clear,
        email: None,
    };
    assert_eq!(run(admin.change(user, clear)), Ok(()));
    assert_eq!(run(admin.get(user)).unwrap().user.name, None);

    let events = world.admin_events();
    assert!(events.iter().all(|event| event.actor == Actor::System));
    let kinds: Vec<&str> = events
        .iter()
        .map(|event| match event.kind {
            EventKind::GlobalRolesChanged(_) => "roles",
            EventKind::UserChanged(_) => "change",
            EventKind::UserBanned(_) => "ban",
            EventKind::UserUnbanned => "unban",
            _ => "other",
        })
        .collect();
    assert_eq!(kinds, ["roles", "change", "ban", "unban", "change"]);
}

#[test]
fn adm_1_auth_admin_lists_and_counts_with_each_filter_and_validates_the_input() {
    let world = World::new();
    for n in 1..=4 {
        world.user(n);
    }
    let [one, two, three, four] = [1, 2, 3, 4].map(fixtures::user_id);
    world.give(two, &["support"]);
    world.ban(three, None);
    world.delete(four);
    let admin = world.auth.admin();
    let ids = |query: &UserQuery| -> Vec<UserId> {
        let page = run(admin.list(query)).unwrap();
        let count = run(admin.count(query)).unwrap();
        assert_eq!(count, u64::try_from(page.items.len()).unwrap(), "{query:?}");
        page.items.iter().map(|item| item.id).collect()
    };
    let query = UserQuery::default;
    assert_eq!(ids(&query()), [one, two, three]);
    let email = Some(String::from("user3"));
    assert_eq!(ids(&UserQuery { email, ..query() }), [three]);
    let role = Some(String::from("support"));
    assert_eq!(ids(&UserQuery { role, ..query() }), [two]);
    let banned = Some(false);
    assert_eq!(ids(&UserQuery { banned, ..query() }), [one, two]);
    let deleted = Some(true);
    assert_eq!(ids(&UserQuery { deleted, ..query() }), [four]);

    let limit = Some(2);
    let first = run(admin.list(&UserQuery { limit, ..query() })).unwrap();
    assert_eq!(first.items.len(), 2);
    let cursor = first.next_cursor;
    let next = run(admin.list(&UserQuery { cursor, ..query() })).unwrap();
    assert_eq!(next.items[0].id, three);
    assert_eq!(next.next_cursor, None);

    let limit = Some(0);
    let invalid = run(admin.list(&UserQuery { limit, ..query() }));
    assert_eq!(invalid.err(), Some(ErrorCode::ValidationFailed));
    let unknown = run(admin.set_roles(one, &["owner"]));
    assert_eq!(unknown, Err(ErrorCode::ValidationFailed));
    assert_eq!(
        run(admin.ban(one, "", None)),
        Err(ErrorCode::ValidationFailed)
    );
    let nobody = fixtures::user_id(99);
    assert_eq!(run(admin.ban(nobody, "r", None)), Err(ErrorCode::NotFound));
    assert_eq!(run(admin.get(nobody)).err(), Some(ErrorCode::NotFound));
}

#[test]
fn adm_1_auth_admin_without_the_feature_gives_unavailable() {
    let ports = TestPorts::new();
    let auth = pqauth_testkit::builder(&ports).unwrap().build().unwrap();
    let query = UserQuery::default();
    assert_eq!(run(auth.admin().count(&query)), Err(ErrorCode::Unavailable));
}

#[test]
fn adm_2_the_debug_forms_do_not_show_the_reason() {
    let world = World::new();
    let user = world.user(2);
    world.ban(user, None);
    let input = BanUserInput {
        id: user.to_string(),
        reason: REASON.to_owned(),
        expires_at: None,
    };
    let output = BanOutput {
        reason: REASON.to_owned(),
        banned_by: None,
        created_at: world.now(),
        expires_at: None,
    };
    let details = run(world.auth.admin().get(user)).unwrap();
    for text in [
        format!("{input:?}"),
        format!("{output:?}"),
        format!("{details:?}"),
        format!("{:?}", world.stored(user)),
    ] {
        assert!(!text.contains("private note"), "{text}");
        assert!(text.contains("[REDACTED]"), "{text}");
    }
}
