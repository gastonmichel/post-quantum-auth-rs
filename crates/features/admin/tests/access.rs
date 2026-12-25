//! The access to the admin routes (ADM-1, TFA-8, SES-4, SES-5).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod world;

use http::Method;
use pqauth_admin::AccessControl;
use pqauth_core::route::Method as RouteMethod;
use pqauth_core::session::AuthMethod;
use pqauth_testkit::fixtures;
use serde_json::json;
use world::{
    AdminRoute, Answer, Browser, DENIED, Proof, REAUTHENTICATE, World, organization_id, routes,
};

/// The age at which a proof is not fresh (SES-5).
const OLD: u64 = 16 * 60;

/// Sends a correct request for `route`, with the target in the state in which the route operates.
fn send(world: &World, browser: &Browser, route: &AdminRoute) -> Answer {
    let body = world.ready(route);
    browser
        .clone()
        .send(world, &route.method, &route.path, &body)
}

/// Runs `examine` for each admin route in a new world, with the user 2 as the target. The
/// function `send` brings the target into the state in which the route operates.
fn each_route(
    change: impl Fn(&mut pqauth_admin::AdminConfig),
    examine: impl Fn(&World, &AdminRoute),
) {
    let count = routes(fixtures::user_id(2)).len();
    for n in 0..count {
        let world = World::with(&change);
        let target = world.user(2);
        examine(&world, &routes(target)[n]);
    }
}

fn name(route: &AdminRoute) -> String {
    format!("{} {}", route.method, route.path)
}

#[test]
fn adm_1_the_table_of_the_tests_contains_each_admin_route() {
    let world = World::new();
    let method = |method| match method {
        RouteMethod::Get => Method::GET,
        RouteMethod::Post => Method::POST,
        RouteMethod::Put => Method::PUT,
        RouteMethod::Patch => Method::PATCH,
        RouteMethod::Delete => Method::DELETE,
        other => panic!("{other:?}"),
    };
    let user = fixtures::user_id(2);
    let mut expected: Vec<String> = world
        .auth
        .routes()
        .filter(|route| route.path.starts_with("/v1/admin"))
        .map(|route| {
            let id = if route.path.starts_with("/v1/admin/organizations") {
                organization_id().to_string()
            } else {
                user.to_string()
            };
            let path = route.path.replace("{id}", &id);
            format!("{} {path}", method(route.method))
        })
        .collect();
    let mut table: Vec<String> = routes(user).iter().map(name).collect();
    expected.sort();
    table.sort();
    assert_eq!(table, expected);
}

#[test]
fn adm_1_each_route_operates_with_its_permission_and_a_fresh_second_factor() {
    each_route(
        |_| {},
        |world, route| {
            for proof in [Proof::Totp, Proof::Recovery] {
                let user = fixtures::user_id(if proof == Proof::Totp { 1 } else { 3 });
                world.user(if proof == Proof::Totp { 1 } else { 3 });
                world.give(user, &["admin"]);
                let answer = send(world, &world.session(user, proof), route);
                assert_eq!(answer.status, route.status, "{}: {answer:?}", name(route));
            }
        },
    );
}

#[test]
fn adm_1_a_request_with_no_session_gives_unauthenticated() {
    each_route(
        |_| {},
        |world, route| {
            let answer = send(world, &Browser::new(fixtures::user_id(1)), route);
            assert_eq!(answer.code(), (401, "unauthenticated"), "{}", name(route));
        },
    );
}

#[test]
fn adm_1_an_api_key_of_an_administrator_gives_permission_denied() {
    each_route(
        |_| {},
        |world, route| {
            let mut admin = world.administrator(1, &["admin"]);
            let body = json!({"name": "ci", "scopes": ["project:read"]});
            let key = admin.post(world, "/v1/api-keys", &body);
            assert_eq!(key.status, 200, "{key:?}");
            let key = key.body["secret"].as_str().unwrap();
            let answer = world.with_key(&route.method, &route.path, key, &route.body);
            assert_eq!(answer.code(), DENIED, "{}", name(route));
        },
    );
}

#[test]
fn adm_1_a_user_with_no_role_or_without_the_permission_gets_the_same_answer_for_each_target() {
    let unknown = fixtures::user_id(200);
    each_route(
        |_| {},
        |world, route| {
            let nobody = {
                let user = world.user(1);
                world.session(user, Proof::Totp)
            };
            let role = match route.resource {
                "session" => "identity",
                _ => "sessions",
            };
            let other = world.administrator(3, &[role]);
            // A role that is no longer in the configuration gives no permission.
            let past = world.administrator(4, &["past_role"]);
            for browser in [nobody, other, past] {
                let first = send(world, &browser, route);
                assert_eq!(first.code(), DENIED, "{}", name(route));
                assert_eq!(first.body.get("methods"), None);
                let Some(known) = &route.target else {
                    continue;
                };
                for target in [unknown.to_string(), String::from("x")] {
                    let path = route.path.replace(known, &target);
                    let mut browser = browser.clone();
                    // The answer comes before the input. A body that is not valid changes nothing.
                    let second = browser.send(world, &route.method, &path, &json!({"roles": 1}));
                    assert_eq!(second.code(), first.code(), "{}", name(route));
                    assert_eq!(second.body.get("detail"), first.body.get("detail"));
                }
            }
        },
    );
}

#[test]
fn adm_1_each_route_needs_its_own_permission() {
    // A role with each user action but one.
    let all: Vec<(&str, &str)> = {
        let routes = routes(fixtures::user_id(2)).into_iter();
        let mut all: Vec<_> = routes.map(|r| (r.resource, r.permission)).collect();
        all.sort_unstable();
        all.dedup();
        all
    };
    assert_eq!(all.len(), 15);
    let only = |(resource, action)| format!("only_{resource}_{action}");
    let not = |(resource, action)| format!("not_{resource}_{action}");
    each_route(
        |config| {
            let mut access = AccessControl::builder()
                .resources(pqauth_admin::ADMIN_RESOURCES)
                .role("admin", |r| r);
            for pair in all.clone() {
                access = access
                    .role(only(pair).as_str(), |r| r.allow(pair.0, [pair.1]))
                    .role(not(pair).as_str(), |r| {
                        let others = all.iter().filter(|other| **other != pair);
                        others.fold(r, |r, (resource, action)| r.allow(resource, [*action]))
                    });
            }
            config.access = access.build().unwrap();
        },
        |world, route| {
            let pair = (route.resource, route.permission);
            let only = world.administrator(1, &[&only(pair)]);
            let not = world.administrator(3, &[&not(pair)]);
            assert_eq!(send(world, &not, route).code(), DENIED, "{}", name(route));
            let answer = send(world, &only, route);
            assert_eq!(answer.status, route.status, "{}", name(route));
        },
    );
}

#[test]
fn ses_4_a_session_with_a_classical_method_gives_permission_denied_with_a_detail() {
    each_route(
        |_| {},
        |world, route| {
            let user = world.user(1);
            world.give(user, &["admin"]);
            for proof in [Proof::Classical, Proof::ClassicalTotp] {
                let answer = send(world, &world.session(user, proof), route);
                assert_eq!(answer.code(), DENIED, "{}", name(route));
                let detail = answer.body["detail"].as_str().unwrap();
                assert!(detail.contains("classical"), "{detail}");
            }
        },
    );
}

#[test]
fn pky_14_an_administrator_after_a_classical_passkey_step_up_gets_permission_denied() {
    each_route(
        |_| {},
        |world, route| {
            let user = world.user(1);
            world.give(user, &["admin"]);
            let answer = send(world, &world.session(user, Proof::ClassicalPasskey), route);
            assert_eq!(answer.code(), DENIED, "{}", name(route));
            let detail = answer.body["detail"].as_str().unwrap();
            assert!(detail.contains("classical"), "{detail}");
        },
    );
    // With `accept_classical`, the classical passkey is a second factor at assurance 2.
    each_route(
        |config| config.accept_classical = true,
        |world, route| {
            let user = world.user(1);
            world.give(user, &["admin"]);
            let answer = send(world, &world.session(user, Proof::ClassicalPasskey), route);
            assert!(answer.status < 300, "{}: {answer:?}", name(route));
        },
    );
}

#[test]
fn ses_4_accept_classical_removes_only_the_check_of_the_classical_method() {
    each_route(
        |config| config.accept_classical = true,
        |world, route| {
            let user = world.user(1);
            world.give(user, &["admin"]);
            let strong = send(world, &world.session(user, Proof::ClassicalTotp), route);
            assert!(strong.status < 300, "{}: {strong:?}", name(route));
            let weak = send(world, &world.session(user, Proof::Classical), route);
            assert_eq!(weak.code(), REAUTHENTICATE, "{}", name(route));
        },
    );
}

#[test]
fn tfa_8_assurance_1_and_an_email_code_give_reauthentication_required_with_the_accepted_factors() {
    each_route(
        |_| {},
        |world, route| {
            let mut admin = world.administrator(1, &["admin"]);
            let user = admin.user;
            for enrolled in [false, true] {
                if enrolled {
                    enroll(world, &mut admin);
                }
                for proof in [Proof::One, Proof::Email] {
                    let answer = send(world, &world.session(user, proof), route);
                    assert_eq!(answer.code(), REAUTHENTICATE, "{}", name(route));
                    let expected = if enrolled {
                        json!(["totp", "recovery_code"])
                    } else {
                        // The account has only the email code, and the rule does not accept it.
                        json!([])
                    };
                    let methods = answer.body.get("methods").cloned().unwrap_or(json!([]));
                    assert_eq!(methods, expected, "{}", name(route));
                }
            }
        },
    );
}

/// Enrolls TOTP for the user of `browser`.
fn enroll(world: &World, browser: &mut Browser) {
    let start = browser.post(world, "/v1/two-factor/totp/enroll", &json!({}));
    assert_eq!(start.status, 200, "{start:?}");
    let code = code(world, start.body["secret"].as_str().unwrap());
    let done = browser.post(world, "/v1/two-factor/totp/confirm", &json!({"code": code}));
    assert_eq!(done.status, 200, "{done:?}");
}

fn code(world: &World, secret: &str) -> String {
    use pqauth_two_factor::{base32, totp};
    let seconds = u64::try_from(world.now().unix_micros() / 1_000_000).unwrap();
    let key = base32::decode(secret).unwrap();
    let code = totp::code(&key, totp::step_at(seconds), totp::DIGITS).unwrap();
    code.expose_secret().clone()
}

#[test]
fn tfa_8_the_error_never_shows_an_email_code_that_the_rule_does_not_accept() {
    let target = fixtures::user_id(2);
    for route in routes(target) {
        let world = World::with_codes(true, |_| {});
        world.user(2);
        let user = world.administrator(1, &["admin"]).user;
        for proof in [Proof::One, Proof::Email] {
            let answer = send(&world, &world.session(user, proof), &route);
            assert_eq!(answer.code(), REAUTHENTICATE, "{}", name(&route));
            assert_eq!(answer.body["methods"], json!([]), "{}", name(&route));
        }
    }
}

#[test]
fn tfa_8_accept_email_code_accepts_a_session_with_an_email_code() {
    each_route(
        |config| config.accept_email_code = true,
        |world, route| {
            let user = world.administrator(1, &["admin"]).user;
            let answer = send(world, &world.session(user, Proof::Email), route);
            assert!(answer.status < 300, "{}: {answer:?}", name(route));
            let answer = send(world, &world.session(user, Proof::One), route);
            assert_eq!(answer.code(), REAUTHENTICATE, "{}", name(route));
            assert_eq!(answer.body["methods"], json!(["email_code"]));
        },
    );
}

#[test]
fn adm_1_a_route_that_changes_state_needs_a_fresh_second_factor_and_a_read_does_not() {
    each_route(
        |_| {},
        |world, route| {
            let mut admin = world.administrator(1, &["admin"]);
            enroll(world, &mut admin);
            world.advance(OLD);
            let answer = send(world, &admin, route);
            if route.changes {
                assert_eq!(answer.code(), REAUTHENTICATE, "{}", name(route));
                assert_eq!(answer.body["methods"], json!(["totp", "recovery_code"]));
            } else {
                assert_eq!(answer.status, 200, "{}", name(route));
            }
        },
    );
}

/// The session has an old TOTP proof and a fresh password. The password alone does not make the
/// second factor fresh.
#[test]
fn adm_1_a_fresh_first_factor_does_not_replace_a_fresh_second_factor() {
    each_route(
        |_| {},
        |world, route| {
            let mut admin = world.administrator(1, &["admin"]);
            world.advance(OLD);
            let body = json!({"method": "password", "password": world::PASSWORD});
            let again = admin.post(world, "/v1/reauthenticate", &body);
            assert_eq!(again.status, 200, "{again:?}");
            let answer = send(world, &admin, route);
            if route.changes {
                assert_eq!(answer.code(), REAUTHENTICATE, "{}", name(route));
            } else {
                assert_eq!(answer.status, 200, "{}", name(route));
            }
        },
    );
}

/// The session has a fresh email code and an old TOTP code. A route that changes state must have a
/// fresh proof of an accepted factor.
#[test]
fn tfa_8_a_fresh_email_code_does_not_make_an_old_totp_proof_fresh() {
    each_route(
        |_| {},
        |world, route| {
            let user = world.administrator(1, &["admin"]).user;
            let browser = world.session_with(user, Proof::Email, Some(AuthMethod::Totp));
            let answer = send(world, &browser, route);
            if route.changes {
                assert_eq!(answer.code(), REAUTHENTICATE, "{}", name(route));
            } else {
                assert_eq!(answer.status, 200, "{}", name(route));
            }
        },
    );
}

#[test]
fn tfa_8_an_accepted_email_code_must_also_be_fresh_for_a_change() {
    each_route(
        |config| config.accept_email_code = true,
        |world, route| {
            let user = world.administrator(1, &["admin"]).user;
            let browser = world.session(user, Proof::Email);
            world.advance(OLD);
            let answer = send(world, &browser, route);
            if route.changes {
                assert_eq!(answer.code(), REAUTHENTICATE, "{}", name(route));
            } else {
                assert_eq!(answer.status, 200, "{}", name(route));
            }
        },
    );
}

#[test]
fn adm_1_without_the_second_factor_setting_a_change_still_needs_a_fresh_session() {
    each_route(
        |config| config.require_second_factor = false,
        |world, route| {
            let user = world.administrator(1, &["admin"]).user;
            let browser = world.session(user, Proof::One);
            assert!(send(world, &browser, route).status < 300, "{}", name(route));
            world.advance(OLD);
            let answer = send(world, &browser, route);
            if route.changes {
                assert_eq!(answer.code(), REAUTHENTICATE, "{}", name(route));
                assert_eq!(answer.body["methods"], json!(["password"]));
            } else {
                assert_eq!(answer.status, 200, "{}", name(route));
            }
        },
    );
}

#[test]
fn adm_1_a_failed_read_of_the_roles_gives_no_access() {
    each_route(
        |_| {},
        |world, route| {
            let admin = world.administrator(1, &["admin"]);
            world.racing.fail_roles(true);
            let answer = send(world, &admin, route);
            assert!(answer.status >= 500, "{}: {answer:?}", name(route));
        },
    );
}

#[test]
fn adm_1_the_loss_of_the_role_stops_the_access_of_an_open_session() {
    each_route(
        |_| {},
        |world, route| {
            let admin = world.administrator(1, &["admin"]);
            world.give(admin.user, &[]);
            assert_eq!(send(world, &admin, route).code(), DENIED, "{}", name(route));
        },
    );
}

#[test]
fn adm_1_each_route_declares_the_errors_of_the_access() {
    let world = World::new();
    let declared: Vec<_> = world
        .auth
        .routes()
        .filter(|route| route.path.starts_with("/v1/admin"))
        .map(|route| (route.path, (route.describe)()))
        .collect();
    assert_eq!(declared.len(), 19);
    for (path, doc) in declared {
        let text = format!("{doc:?}");
        assert!(text.contains("ReauthenticationRequired"), "{path}: {text}");
    }
}

#[test]
fn pky_10_tfa_8_a_session_with_only_a_user_verified_passkey_uses_each_admin_route() {
    each_route(
        |_| {},
        |world, route| {
            let user = world.administrator(1, &["admin"]).user;
            let answer = send(world, &world.session(user, Proof::Passkey), route);
            assert_eq!(answer.status, route.status, "{}: {answer:?}", name(route));
        },
    );
}

/// A passkey without user verification is one factor (TFA-8).
#[test]
fn pky_10_tfa_8_a_passkey_without_user_verification_alone_is_refused() {
    each_route(
        |_| {},
        |world, route| {
            let user = world.administrator(1, &["admin"]).user;
            let answer = send(
                world,
                &world.session(user, Proof::PasskeyNotVerified),
                route,
            );
            assert_eq!(answer.code(), REAUTHENTICATE, "{}", name(route));
        },
    );
}

/// PKY-12: a session with a passkey at assurance 2 has a proof that is not the mailbox, also
/// with an email code. Thus the strict rule accepts it.
#[test]
fn pky_12_tfa_8_a_passkey_session_at_assurance_2_with_an_email_code_uses_each_admin_route() {
    each_route(
        |_| {},
        |world, route| {
            let user = world.administrator(1, &["admin"]).user;
            let answer = send(world, &world.session(user, Proof::PasskeyEmail), route);
            assert_eq!(answer.status, route.status, "{}: {answer:?}", name(route));
        },
    );
}

#[test]
fn pky_10_tfa_8_a_route_that_changes_state_needs_a_fresh_passkey_proof() {
    each_route(
        |_| {},
        |world, route| {
            let user = world.administrator(1, &["admin"]).user;
            let browser = world.session(user, Proof::Passkey);
            world.advance(OLD);
            let answer = send(world, &browser, route);
            if route.changes {
                assert_eq!(answer.code(), REAUTHENTICATE, "{}", name(route));
            } else {
                assert_eq!(answer.status, 200, "{}", name(route));
            }
        },
    );
}
