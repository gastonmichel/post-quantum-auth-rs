//! The email code as a second factor over HTTP: `POST /v1/challenges/{id}/email-code` and
//! `POST /v1/reauthenticate/email-code` (TFA-6).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod world;

use core::task::{Context, Poll, Waker};
use core::time::Duration;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use http::Response;
use http::header::ORIGIN;
use pqauth_core::challenge::{Challenge, ChallengePurpose, ChallengeStore as _};
use pqauth_core::contracts::{Authenticated, SecondFactorRule, StepUpMethod, has_second_factor};
use pqauth_core::device::{DEVICE_COOKIE, DeviceStore as _, KnownDevice};
use pqauth_core::events::{EventKind, Outcome};
use pqauth_core::limits::{Limit, RateLimits};
use pqauth_core::mail::{OutboundEmail, SecondFactorCode};
use pqauth_core::operation::SessionEffect;
use pqauth_core::route::{RateClass, Requirement};
use pqauth_core::session::{
    AuthMethod, MethodRecord, Session, SessionConfig, SessionRows, SessionStore as _, Strength,
};
use pqauth_core::sessions::require;
use pqauth_core::sign_in::{CHALLENGE_COOKIE, complete_sign_in, sign_in_reply};
use pqauth_core::step_up::step_up_methods;
use pqauth_core::user::{User, UserStore as _};
use pqauth_core::{Auth, Caller, Cx, ErrorCode};
use pqauth_credentials::store::{CredentialStore as _, StoredPassword};
use pqauth_credentials::{Credentials, CredentialsConfig};
use pqauth_crypto::mac::{self, MacPurpose};
use pqauth_crypto::password::{self, Argon2Params};
use pqauth_crypto::token::{self, TokenKind};
use pqauth_http::{AuthService, Buffered, ClientAddressSource};
use pqauth_passwordless::second_factor::{
    RequestSignInCodeInput, request_sign_in_code, request_step_up_code,
};
use pqauth_passwordless::store::{PasswordlessStore as _, StoredCode};
use pqauth_passwordless::{Passwordless, PasswordlessConfig};
use pqauth_testkit::{
    FakeEntropy, MemoryEventSink, MemoryKeyValue, TestPorts, fixtures, now_or_never,
};
use pqauth_two_factor::store::TwoFactorStore as _;
use pqauth_two_factor::{TwoFactor, TwoFactorConfig, base32, totp};
use pqauth_types::{ChallengeId, DeviceId, Email, Secret, SessionId, Timestamp, UserId};
use serde_json::{Value, json};
use world::held::{Gate, Held};
use world::hooked::{Hooked, Steps};
use world::mandatory::Mandatory;
use world::{Browser, Builder, World, assert_declared, declared, json, problem};

/// The route that asks for a step-up code.
const STEP_UP_CODE: &str = "/v1/reauthenticate/email-code";

/// The pattern of the route that asks for a sign-in code.
const SIGN_IN_CODE: &str = "/v1/challenges/{id}/email-code";

/// The name of the session cookie (API-4).
const SESSION: &str = "__Host-pqauth.session";

const PASSWORD: &str = "a correct password, and long";

const MINUTE: Duration = Duration::from_mins(1);

/// The Argon2id parameters of the tests: the smallest that Argon2 accepts.
const SMALL: Argon2Params = Argon2Params {
    memory_kib: 8,
    iterations: 1,
    lanes: 1,
};

/// Adds the password feature and the TOTP feature.
fn with_features(builder: Builder, ports: &TestPorts) -> Builder {
    let mut config = CredentialsConfig::default();
    config.argon2 = SMALL;
    builder
        .no_breach_check()
        .feature(Credentials::new(config, ports.store.clone()))
        .feature(TwoFactor::new(
            TwoFactorConfig::default(),
            ports.store.clone(),
        ))
}

fn enabled(mut config: PasswordlessConfig) -> PasswordlessConfig {
    config.second_factor = true;
    config
}

fn world_with(
    configure: impl FnOnce(PasswordlessConfig) -> PasswordlessConfig,
    auth: impl FnOnce(Builder) -> Builder,
) -> World {
    let ports = TestPorts::new();
    World::on_ports(
        ports.clone(),
        configure,
        |builder| auth(with_features(builder, &ports)),
        |ports| ports.store.clone(),
    )
}

/// A world with the setting `second_factor`.
fn on() -> World {
    world_with(enabled, |builder| builder)
}

/// Sets limits that do not stop the requests of a test. The limits of TFA-7 stay.
fn without_limits(builder: Builder) -> Builder {
    builder.rate_limits(unlimited())
}

/// The limits of [`without_limits`].
fn unlimited() -> RateLimits {
    RateLimits {
        credential: Limit::new(1000, MINUTE),
        send: Limit::new(1000, MINUTE),
        identifier: Limit::new(1000, MINUTE),
        recipient: Limit::new(1000, MINUTE),
        ..RateLimits::default()
    }
}

/// Makes the confirmation link necessary for a provider sign-in too (SES-12).
fn confirm_providers(builder: Builder) -> Builder {
    let mut config = SessionConfig::default();
    config.confirm_provider_sign_in = true;
    builder.sessions(config)
}

/// A world with the setting, whose feature store runs the steps of `steps`.
fn hooked(steps: &Steps) -> World {
    let (ports, steps) = (TestPorts::new(), steps.clone());
    World::on_ports(
        ports.clone(),
        enabled,
        |builder| with_features(builder, &ports),
        |ports| Hooked {
            inner: ports.store.clone(),
            steps,
        },
    )
}

/// A world with the setting and [`without_limits`], whose kernel store has the controls of
/// `gate`.
fn held(gate: &Gate) -> World {
    let ports = TestPorts::new();
    let feature = Passwordless::new(enabled(PasswordlessConfig::default()), ports.store.clone());
    let auth = Auth::builder_unchecked()
        .base_url(fixtures::BASE_URL)
        .unwrap()
        .store(Held {
            inner: ports.store.clone(),
            gate: gate.clone(),
        })
        .keyring(fixtures::keyring())
        .runtime(ports.runtime())
        .entropy(ports.entropy())
        .mailer(ports.outbox.clone())
        .key_value(MemoryKeyValue::new(Arc::new(ports.clock.clone())))
        .rate_limits(unlimited())
        .feature(feature)
        .build()
        .unwrap();
    let service = AuthService::builder(auth.clone())
        .client_address(ClientAddressSource::Socket)
        .build()
        .unwrap();
    World {
        ports,
        auth,
        service,
    }
}

fn later(at: Timestamp, seconds: i64) -> Timestamp {
    Timestamp::from_unix_micros(at.unix_micros() + seconds * 1_000_000).unwrap()
}

fn code(status: u16, code: &str) -> (u16, String) {
    (status, code.to_owned())
}

/// Gives `user` the password [`PASSWORD`].
fn give_password(world: &World, user: UserId) {
    let secret = Secret::new(PASSWORD.to_owned());
    let row = StoredPassword {
        hash: password::hash(&SMALL, &secret, None, &FakeEntropy::with_seed(5)).unwrap(),
        pepper_version: None,
        updated_at: world.now(),
        reset_required_at: None,
    };
    now_or_never(world.ports.store.create_password(user, &row))
        .unwrap()
        .unwrap();
}

/// Gives a browser with a known device of `user` (SES-10).
fn known_browser(world: &World, user: UserId, n: u8) -> Browser {
    let token = token::generate(TokenKind::KnownDevice, &FakeEntropy::with_seed(n.into())).unwrap();
    let now = world.now();
    let device = KnownDevice {
        id: DeviceId::new(now, [n; 10]).unwrap(),
        user_id: user,
        token_digest: token::digest(&token),
        label: None,
        ip: None,
        created_at: now,
        last_used_at: now,
        expires_at: later(now, 30 * 86_400),
        skip_second_factor_until: None,
    };
    now_or_never(world.ports.store.create_device(&device))
        .unwrap()
        .unwrap();
    let mut browser = Browser::default();
    let value = token.expose_secret().to_owned();
    browser.cookies.insert(DEVICE_COOKIE.to_owned(), value);
    browser
}

/// The user 1 with a password, and a known browser of the user.
fn password_user(world: &World) -> (UserId, Browser) {
    let user = world.user(1);
    give_password(world, user);
    (user, known_browser(world, user, 1))
}

/// Signs the user `n` in with the password, and gives the body of the answer.
fn sign_in(world: &World, browser: &mut Browser, n: u8) -> Value {
    let body = json!({ "email": format!("user{n}@example.com"), "password": PASSWORD });
    let response = browser.post(world, "/v1/sign-in/password", &body.to_string());
    assert_eq!(response.status(), 200, "{}", json(&response));
    json(&response)
}

/// Passes the first factor `method` of `user` in `browser`, with no HTTP.
fn first_factor(world: &World, browser: &mut Browser, user: UserId, method: AuthMethod) -> Value {
    let cookie = |name: &str| {
        browser
            .cookie(name)
            .map(|value| Secret::new(value.to_owned()))
    };
    let caller = Caller {
        known_device: cookie(DEVICE_COOKIE),
        ..Caller::default()
    };
    let cx = Cx::new(&world.auth, caller);
    let attempt = Authenticated::new(user).method(method, Strength::Symmetric);
    let outcome = now_or_never(complete_sign_in(&cx, attempt));
    let reply = sign_in_reply(&cx, outcome.unwrap().unwrap()).unwrap();
    for state in reply.effects.client_state {
        match state.value {
            Some(value) => browser.cookies.insert(state.name.to_owned(), value),
            None => browser.cookies.remove(state.name),
        };
    }
    if let SessionEffect::Issue(issued) = reply.effects.session {
        let token = issued.token.expose_secret().to_owned();
        browser.cookies.insert(SESSION.to_owned(), token);
    }
    serde_json::to_value(&reply.body).unwrap()
}

/// Gives the identifier of the challenge of `reply`, which must ask for an email code.
fn challenge_of(reply: &Value) -> String {
    assert_eq!(reply["status"], "challenge_required", "{reply}");
    assert_eq!(reply["challenge"]["methods"], json!(["email_code"]));
    reply["challenge"]["id"].as_str().unwrap().to_owned()
}

/// Asks for a code for the challenge `id`.
fn ask(world: &World, browser: &mut Browser, id: &str) -> Response<Buffered> {
    browser.post(world, &format!("/v1/challenges/{id}/email-code"), "{}")
}

/// Gives each `SecondFactorCode` message.
fn codes(world: &World) -> Vec<SecondFactorCode> {
    let messages = world.messages().into_iter();
    messages
        .filter_map(|message| match message {
            OutboundEmail::SecondFactorCode(message) => Some(message),
            _ => None,
        })
        .collect()
}

/// Asks for a code for the challenge `id`, and gives the code of the message.
fn new_code(world: &World, browser: &mut Browser, id: &str) -> String {
    let response = ask(world, browser, id);
    assert_eq!(response.status(), 202, "{}", json(&response));
    codes(world).pop().unwrap().code
}

fn answer(world: &World, browser: &mut Browser, id: &str, code: &str) -> Response<Buffered> {
    let body = json!({ "method": "email_code", "code": code }).to_string();
    browser.post(world, &format!("/v1/challenges/{id}/verify"), &body)
}

/// Gives six digits that are not `code`.
fn other_than(code: &str) -> String {
    let value: u32 = code.parse().unwrap();
    format!("{:06}", (value + 1) % 1_000_000)
}

/// Gives the name of `method` in the output of the server (SES-4).
fn name(method: AuthMethod) -> &'static str {
    match method {
        AuthMethod::Password => "password",
        AuthMethod::Provider => "provider",
        AuthMethod::EmailLink => "email_link",
        AuthMethod::EmailCode => "email_code",
        _ => panic!("the test does not use {method:?}"),
    }
}

/// Makes sure that `reply` is a complete sign-in with `methods` and `assurance`.
fn assert_complete(reply: &Value, methods: &[&str], assurance: u8) {
    assert_eq!(reply["status"], "complete", "{reply}");
    assert_eq!(reply["session"]["methods"], json!(methods));
    assert_eq!(reply["session"]["assurance"], assurance);
}

/// Opens the confirmation link of the last message in `browser` (SES-10).
fn confirm(world: &World, browser: &mut Browser, reply: &Value) -> Value {
    assert_eq!(
        reply["challenge"]["methods"],
        json!(["device_confirmation"]),
        "{reply}"
    );
    let id = reply["challenge"]["id"].as_str().unwrap();
    let messages = world.messages();
    let Some(OutboundEmail::DeviceConfirmation(message)) = messages.last() else {
        panic!("the outbox has no DeviceConfirmation message: {messages:?}");
    };
    let query = message.link.split_once('?').unwrap().1;
    let token = query
        .split('&')
        .find_map(|pair| pair.strip_prefix("token="));
    let body = json!({ "method": "device_confirmation", "token": token.unwrap() });
    let path = format!("/v1/challenges/{id}/verify");
    let response = browser.post(world, &path, &body.to_string());
    assert_eq!(response.status(), 200, "{}", json(&response));
    json(&response)
}

/// Writes the fresh session `n` of `user` with the one method `method`. Gives its browser.
fn session_with(world: &World, user: UserId, n: u8, method: AuthMethod) -> Browser {
    let now = world.now();
    let seed = 100 + u64::from(n);
    let token = token::generate(TokenKind::Session, &FakeEntropy::with_seed(seed)).unwrap();
    let rows = SessionRows {
        session: Session {
            id: SessionId::new(now, [n; 10]).unwrap(),
            user_id: user,
            created_at: now,
            last_seen_at: now,
            idle_expires_at: later(now, 86_400),
            absolute_expires_at: later(now, 30 * 86_400),
            authenticated_at: now,
            assurance: 1,
            fresh_assurance: 1,
            classical: false,
            persistent: true,
            ip: None,
            user_agent: None,
        },
        token_digest: token::digest(&token),
        methods: vec![MethodRecord {
            method,
            strength: Strength::Symmetric,
            at: now,
        }],
    };
    now_or_never(world.ports.store.create_session(&rows))
        .unwrap()
        .unwrap();
    let mut browser = Browser::default();
    let value = token.expose_secret().to_owned();
    browser.cookies.insert(SESSION.to_owned(), value);
    browser
}

/// Enables TOTP for `user` through the routes of the two-factor feature.
fn enable_totp(world: &World, user: UserId) -> String {
    let mut browser = session_with(world, user, 90, AuthMethod::Password);
    let response = browser.post(world, "/v1/two-factor/totp/enroll", "{}");
    assert_eq!(response.status(), 200, "{}", json(&response));
    let secret = json(&response)["secret"].as_str().unwrap().to_owned();
    let body = json!({ "code": totp_code(world, &secret) }).to_string();
    let response = browser.post(world, "/v1/two-factor/totp/confirm", &body);
    assert_eq!(response.status(), 200, "{}", json(&response));
    world.ports.clock.advance(Duration::from_secs(30));
    secret
}

fn totp_code(world: &World, secret: &str) -> String {
    let key = base32::decode(secret).unwrap();
    let seconds = u64::try_from(world.now().unix_micros() / 1_000_000).unwrap();
    let code = totp::code(&key, totp::step_at(seconds), totp::DIGITS).unwrap();
    code.expose_secret().clone()
}

fn caller(browser: &Browser) -> Caller {
    let cookie = |name: &str| {
        browser
            .cookie(name)
            .map(|value| Secret::new(value.to_owned()))
    };
    Caller {
        credential: cookie(SESSION),
        challenge_binding: cookie(CHALLENGE_COOKIE),
        known_device: cookie(DEVICE_COOKIE),
        ..Caller::default()
    }
}

/// Gives the list of the step-up methods of the session of `browser` (SES-5).
fn methods(world: &World, browser: &Browser, requirement: Requirement) -> Vec<StepUpMethod> {
    let cx = now_or_never(Cx::resolve(&world.auth, caller(browser)));
    let cx = cx.unwrap().unwrap();
    let user = cx.session().unwrap().user.id;
    now_or_never(step_up_methods(&cx, user, requirement))
        .unwrap()
        .unwrap()
}

/// Gives `true` if the session of `browser` satisfies `requirement`.
fn satisfies(world: &World, browser: &Browser, requirement: Requirement) -> bool {
    let cx = now_or_never(Cx::resolve(&world.auth, caller(browser)));
    require(&cx.unwrap().unwrap(), requirement).is_ok()
}

/// Asks for a step-up code, and gives the code of the message.
fn step_up_code(world: &World, browser: &mut Browser) -> String {
    let response = browser.post(world, STEP_UP_CODE, "{}");
    assert_eq!(response.status(), 202, "{}", json(&response));
    codes(world).pop().unwrap().code
}

fn reauthenticate(world: &World, browser: &mut Browser, code: &str) -> Response<Buffered> {
    let body = json!({ "method": "email_code", "code": code }).to_string();
    browser.post(world, "/v1/reauthenticate", &body)
}

#[test]
fn tfa_6_with_the_default_setting_nothing_changes() {
    let world = world_with(|config| config, confirm_providers);
    let (user, mut browser) = password_user(&world);
    assert!(!PasswordlessConfig::default().second_factor);
    assert_complete(&sign_in(&world, &mut browser, 1), &["password"], 1);
    for path in [SIGN_IN_CODE, STEP_UP_CODE] {
        assert!(world.auth.routes().all(|route| route.path != path));
    }
    let id = ChallengeId::new(world.now(), [1; 10]).unwrap().to_string();
    assert_eq!(ask(&world, &mut browser, &id).status(), 404);
    assert_eq!(browser.post(&world, STEP_UP_CODE, "{}").status(), 404);
    let refused = reauthenticate(&world, &mut browser, "000000");
    assert_eq!(problem(&refused), code(422, "validation_failed"));
    assert_eq!(
        methods(&world, &browser, Requirement::FreshSession),
        [StepUpMethod::Password]
    );
    // The link of an unknown browser is not a second factor.
    for method in [AuthMethod::Password, AuthMethod::Provider] {
        let mut unknown = Browser::default();
        let reply = first_factor(&world, &mut unknown, user, method);
        let reply = confirm(&world, &mut unknown, &reply);
        assert_complete(&reply, &[name(method)], 1);
    }
}

#[test]
fn tfa_6_a_password_or_a_provider_sign_in_asks_for_an_email_code() {
    for method in [AuthMethod::Password, AuthMethod::Provider] {
        let world = on();
        let (user, mut browser) = password_user(&world);
        let reply = match method {
            AuthMethod::Password => sign_in(&world, &mut browser, 1),
            _ => first_factor(&world, &mut browser, user, method),
        };
        let id = challenge_of(&reply);
        assert!(browser.cookie(SESSION).is_none());
        // The server sends no code when the challenge starts.
        assert_eq!(world.messages().len(), 0);

        let response = ask(&world, &mut browser, &id);
        assert_eq!(response.status(), 202, "{}", json(&response));
        let sent = codes(&world).pop().unwrap();
        assert_eq!(
            json(&response),
            json!({ "status": "sent", "expires_at": sent.expires_at })
        );
        assert_eq!(sent.to, Email::new("user1@example.com"));
        assert_eq!(sent.display_name.as_deref(), Some("User 1"));
        assert_eq!(sent.expires_at, later(world.now(), 600));
        assert!(sent.code.len() == 6 && sent.code.bytes().all(|b| b.is_ascii_digit()));
        // The reply changes no cookie. Thus the binding of the challenge stays.
        assert!(response.headers().get("set-cookie").is_none());

        let response = answer(&world, &mut browser, &id, &sent.code);
        assert_eq!(response.status(), 200, "{}", json(&response));
        assert_complete(&json(&response), &[name(method), "email_code"], 2);
        assert!(satisfies(&world, &browser, Requirement::FreshSecondFactor));
    }
}

#[test]
fn tfa_6_ses_4_an_email_link_or_an_email_code_asks_for_no_email_code() {
    for method in [AuthMethod::EmailLink, AuthMethod::EmailCode] {
        let world = on();
        let (user, mut browser) = password_user(&world);
        let reply = first_factor(&world, &mut browser, user, method);
        assert_complete(&reply, &[name(method)], 1);
    }
}

#[test]
fn tfa_6_ses_10_the_confirmation_link_is_sufficient() {
    for method in [AuthMethod::Password, AuthMethod::Provider] {
        let world = world_with(enabled, confirm_providers);
        let (user, _) = password_user(&world);
        let mut browser = Browser::default();
        let reply = match method {
            AuthMethod::Password => sign_in(&world, &mut browser, 1),
            _ => first_factor(&world, &mut browser, user, method),
        };
        let reply = confirm(&world, &mut browser, &reply);
        assert_complete(&reply, &[name(method), "email_link"], 2);
        assert_eq!(codes(&world).len(), 0);

        // The browser is now a known device. Thus the next sign-in asks for a code.
        let reply = first_factor(&world, &mut browser, user, method);
        challenge_of(&reply);
    }
}

#[test]
fn tfa_6_a_user_with_totp_gets_only_totp_also_after_the_confirmation_link() {
    let world = world_with(enabled, without_limits);
    let (user, mut known) = password_user(&world);
    let secret = enable_totp(&world, user);
    let reply = sign_in(&world, &mut known, 1);
    let totp = json!(["totp", "recovery_code"]);
    assert_eq!(reply["challenge"]["methods"], totp);
    // The route refuses a challenge that does not accept an email code.
    let id = reply["challenge"]["id"].as_str().unwrap();
    let refused = ask(&world, &mut known, id);
    assert_eq!(problem(&refused), code(422, "validation_failed"));
    let refused = answer(&world, &mut known, id, "000000");
    assert_eq!(problem(&refused), code(422, "validation_failed"));

    let mut unknown = Browser::default();
    let reply = sign_in(&world, &mut unknown, 1);
    let reply = confirm(&world, &mut unknown, &reply);
    assert_eq!(reply["challenge"]["methods"], totp, "{reply}");
    let id = reply["challenge"]["id"].as_str().unwrap();
    let body = json!({ "method": "totp", "code": totp_code(&world, &secret) });
    let path = format!("/v1/challenges/{id}/verify");
    let response = unknown.post(&world, &path, &body.to_string());
    // The link adds no method.
    assert_complete(&json(&response), &["password", "totp"], 2);
    assert_eq!(codes(&world).len(), 0);
}

#[test]
fn tfa_6_a_user_with_no_verified_address_completes_with_assurance_1() {
    let world = on();
    let user = world.unverified_user(2);
    let mut browser = known_browser(&world, user, 2);
    let reply = first_factor(&world, &mut browser, user, AuthMethod::Password);
    assert_complete(&reply, &["password"], 1);
    assert_eq!(
        methods(&world, &browser, Requirement::FreshSecondFactor),
        []
    );
}

#[test]
fn tfa_6_tfa_8_the_email_code_is_not_an_enrolled_second_factor() {
    let world = on();
    let (user, _) = password_user(&world);
    let cx = Cx::new(&world.auth, Caller::default());
    let value = |cx| now_or_never(has_second_factor(cx, user)).unwrap().unwrap();
    assert!(!value(&cx));
    enable_totp(&world, user);
    assert!(value(&cx));
}

#[test]
fn tfa_6_api_7_a_missing_or_wrong_binding_gives_not_found_and_sends_nothing() {
    let world = on();
    let (_, mut browser) = password_user(&world);
    let id = challenge_of(&sign_in(&world, &mut browser, 1));
    let mut missing = Browser::default();
    let mut wrong = Browser::default();
    let other = token::generate(TokenKind::OneTime, &FakeEntropy::with_seed(3)).unwrap();
    let other = other.expose_secret().to_owned();
    wrong.cookies.insert(CHALLENGE_COOKIE.to_owned(), other);
    let unknown = ChallengeId::new(world.now(), [99; 10]).unwrap().to_string();

    let not_found = code(404, "not_found");
    assert_eq!(problem(&ask(&world, &mut missing, &id)), not_found);
    assert_eq!(problem(&ask(&world, &mut wrong, &id)), not_found);
    assert_eq!(problem(&ask(&world, &mut browser, &unknown)), not_found);
    // The limit of the send class is 3 requests in one minute for one address (ARC-7).
    world.ports.clock.advance(MINUTE);
    assert_eq!(problem(&ask(&world, &mut browser, "x")), not_found);
    assert_eq!(world.messages().len(), 0);
    let parsed = id.parse().unwrap();
    let stored = now_or_never(world.ports.store.find_sign_in_code(parsed)).unwrap();
    assert!(stored.unwrap().is_none());
}

#[test]
fn tfa_6_only_an_open_sign_in_challenge_gets_a_code() {
    let world = on();
    let (_, mut browser) = password_user(&world);
    // A device confirmation is a different purpose.
    let mut unknown = Browser::default();
    let reply = sign_in(&world, &mut unknown, 1);
    let id = reply["challenge"]["id"].as_str().unwrap();
    let refused = ask(&world, &mut unknown, id);
    assert_eq!(problem(&refused), code(422, "validation_failed"));

    let id = challenge_of(&sign_in(&world, &mut browser, 1));
    let claimed = world
        .ports
        .store
        .claim_challenge(id.parse().unwrap(), world.now());
    assert_eq!(now_or_never(claimed).unwrap(), Ok(true));
    let refused = ask(&world, &mut browser, &id);
    assert_eq!(problem(&refused), code(410, "challenge_consumed"));

    let id = challenge_of(&sign_in(&world, &mut browser, 1));
    world.ports.clock.advance(Duration::from_mins(15));
    let refused = ask(&world, &mut browser, &id);
    assert_eq!(problem(&refused), code(410, "challenge_expired"));
    assert_eq!(codes(&world).len(), 0);
}

#[test]
fn tfa_6_tfa_1_a_challenge_for_totp_gets_no_code_also_after_the_end_of_totp() {
    let world = on();
    let (user, mut browser) = password_user(&world);
    enable_totp(&world, user);
    let reply = sign_in(&world, &mut browser, 1);
    let id = reply["challenge"]["id"].as_str().unwrap();
    let deleted = now_or_never(world.ports.store.delete_totp(user)).unwrap();
    assert_eq!(deleted, Ok(true));
    let refused = ask(&world, &mut browser, id);
    assert_eq!(problem(&refused), code(422, "validation_failed"));
    assert_eq!(codes(&world).len(), 0);
}

#[test]
fn tfa_6_arc_7_each_request_of_a_code_counts_on_the_limit_of_the_address() {
    let limits = |builder: Builder| {
        builder.rate_limits(RateLimits {
            identifier: Limit::new(2, MINUTE),
            ..RateLimits::default()
        })
    };
    let limited = code(429, "rate_limited");
    // The password sign-in is the first request for the address.
    let world = world_with(enabled, limits);
    let (_, mut browser) = password_user(&world);
    let id = challenge_of(&sign_in(&world, &mut browser, 1));
    new_code(&world, &mut browser, &id);
    assert_eq!(problem(&ask(&world, &mut browser, &id)), limited);

    let world = world_with(enabled, limits);
    let (user, _) = password_user(&world);
    let mut browser = session_with(&world, user, 1, AuthMethod::Password);
    step_up_code(&world, &mut browser);
    step_up_code(&world, &mut browser);
    let refused = browser.post(&world, STEP_UP_CODE, "{}");
    assert_eq!(problem(&refused), limited);
    assert_eq!(codes(&world).len(), 2);
}

#[test]
fn tfa_6_a_new_code_ends_the_earlier_code() {
    let world = on();
    let (_, mut browser) = password_user(&world);
    let id = challenge_of(&sign_in(&world, &mut browser, 1));
    let first = new_code(&world, &mut browser, &id);
    let second = new_code(&world, &mut browser, &id);
    assert_ne!(first, second);
    let refused = answer(&world, &mut browser, &id, &first);
    assert_eq!(problem(&refused), code(401, "invalid_credentials"));
    let reply = answer(&world, &mut browser, &id, &second);
    assert_complete(&json(&reply), &["password", "email_code"], 2);
    // The code is single-use.
    let again = answer(&world, &mut browser, &id, &second);
    assert_eq!(again.status(), 404);
}

#[test]
fn tfa_6_tfa_7_the_fifth_wrong_code_ends_the_challenge_also_with_new_codes() {
    let world = world_with(enabled, without_limits);
    let (user, mut browser) = password_user(&world);
    let id = challenge_of(&sign_in(&world, &mut browser, 1));
    let mut last = String::new();
    for _ in 0..5 {
        last = new_code(&world, &mut browser, &id);
        let refused = answer(&world, &mut browser, &id, &other_than(&last));
        assert_eq!(problem(&refused), code(401, "invalid_credentials"));
    }
    let closed = code(410, "challenge_consumed");
    assert_eq!(problem(&answer(&world, &mut browser, &id, &last)), closed);
    assert_eq!(problem(&ask(&world, &mut browser, &id)), closed);
    assert_eq!(codes(&world).len(), 5);
    assert_eq!(world.ports.store.session_count(user), 0);
}

#[test]
fn tfa_6_tfa_7_ten_wrong_codes_of_a_user_start_the_lock_also_with_new_challenges() {
    let world = world_with(enabled, without_limits);
    let (_, mut browser) = password_user(&world);
    for _ in 0..2 {
        let id = challenge_of(&sign_in(&world, &mut browser, 1));
        let sent = new_code(&world, &mut browser, &id);
        for _ in 0..5 {
            answer(&world, &mut browser, &id, &other_than(&sent));
        }
    }
    let id = challenge_of(&sign_in(&world, &mut browser, 1));
    let sent = new_code(&world, &mut browser, &id);
    let refused = answer(&world, &mut browser, &id, &sent);
    assert_eq!(problem(&refused), code(429, "rate_limited"));
}

#[test]
fn tfa_6_two_answers_at_the_same_time_give_one_session() {
    let steps = Steps::default();
    let world = hooked(&steps);
    let (user, mut browser) = password_user(&world);
    let id = challenge_of(&sign_in(&world, &mut browser, 1));
    let sent = new_code(&world, &mut browser, &id);

    // The second request runs after the first request read the code, and before its claim.
    let body = json!({ "method": "email_code", "code": sent }).to_string();
    let mut request = browser.request(&format!("/v1/challenges/{id}/verify"), &body);
    let peer = pqauth_http::PeerAddress(world::CLIENT.parse().unwrap());
    request.extensions_mut().insert(peer);
    let service = world.service.clone();
    *steps.after_find.lock().unwrap() = Some(Box::new(move || {
        let response = now_or_never(service.handle(request)).unwrap();
        assert_eq!(response.status(), 200);
    }));
    let late = answer(&world, &mut browser, &id, &sent);
    assert_eq!(problem(&late), code(410, "challenge_consumed"));
    assert_eq!(world.ports.store.session_count(user), 1);
}

#[test]
fn tfa_6_cry_7_a_code_is_valid_only_for_its_challenge_and_its_use() {
    let world = world_with(enabled, without_limits);
    let (user, mut first) = password_user(&world);
    let mut second = first.clone();
    let one = challenge_of(&sign_in(&world, &mut first, 1));
    let two = challenge_of(&sign_in(&world, &mut second, 1));
    let sent = new_code(&world, &mut first, &one);
    let other = new_code(&world, &mut second, &two);
    let wrong = code(401, "invalid_credentials");
    assert_eq!(problem(&answer(&world, &mut second, &two, &sent)), wrong);
    assert_eq!(problem(&answer(&world, &mut first, &one, &other)), wrong);

    // A code of a step-up does not complete a sign-in, and a code of a sign-in does not
    // complete a step-up.
    let mut session = session_with(&world, user, 1, AuthMethod::Password);
    let step_up = step_up_code(&world, &mut session);
    assert_eq!(problem(&answer(&world, &mut first, &one, &step_up)), wrong);
    assert_eq!(problem(&reauthenticate(&world, &mut session, &sent)), wrong);

    // A MAC with no label, as a sign-in with email has, is not valid for this use (PWL-1).
    let id: ChallengeId = one.parse().unwrap();
    let hex = one.replace('-', "");
    let mut message: Vec<u8> = (0..16)
        .map(|n| u8::from_str_radix(&hex[2 * n..2 * n + 2], 16).unwrap())
        .collect();
    message.extend_from_slice(b"123456");
    let stored = StoredCode {
        email: Email::new("user1@example.com"),
        code: mac::tag(world.auth.keyring(), MacPurpose::Otp, &message).unwrap(),
        expires_at: later(world.now(), 600),
    };
    let store = &world.ports.store;
    let written = store.replace_sign_in_code(id, user, &stored, world.now());
    assert_eq!(now_or_never(written).unwrap(), Ok(true));
    assert_eq!(problem(&answer(&world, &mut first, &one, "123456")), wrong);
}

#[test]
fn tfa_6_arc_7_over_the_recipient_limit_the_answer_is_the_same_and_the_code_stays() {
    let world = on();
    let (_, mut browser) = password_user(&world);
    let id = challenge_of(&sign_in(&world, &mut browser, 1));
    let mut sent = String::new();
    for _ in 0..3 {
        sent = new_code(&world, &mut browser, &id);
    }
    // The limit of the send class is 3 requests in one minute for one client address.
    world.ports.clock.advance(MINUTE);
    let response = ask(&world, &mut browser, &id);
    assert_eq!(response.status(), 202);
    assert_eq!(
        json(&response),
        json!({ "status": "sent", "expires_at": later(world.now(), 600) })
    );
    assert_eq!(codes(&world).len(), 3);
    let reply = answer(&world, &mut browser, &id, &sent);
    assert_complete(&json(&reply), &["password", "email_code"], 2);
}

#[test]
fn tfa_6_a_user_who_enables_totp_before_the_answer_signs_in_again() {
    let world = on();
    let (user, mut browser) = password_user(&world);
    let id = challenge_of(&sign_in(&world, &mut browser, 1));
    let sent = new_code(&world, &mut browser, &id);
    enable_totp(&world, user);
    let sessions = world.ports.store.session_count(user);
    let refused = answer(&world, &mut browser, &id, &sent);
    assert_eq!(problem(&refused), code(401, "invalid_credentials"));
    let refused = ask(&world, &mut browser, &id);
    assert_eq!(problem(&refused), code(422, "validation_failed"));
    assert_eq!(world.ports.store.session_count(user), sessions);
    let reply = sign_in(&world, &mut browser, 1);
    let totp = json!(["totp", "recovery_code"]);
    assert_eq!(reply["challenge"]["methods"], totp);
}

#[test]
fn tfa_6_a_code_for_an_earlier_address_is_not_valid() {
    // A change through the store ends the pending sign-ins of the user (CRD-6).
    let world = on();
    let (user, mut browser) = password_user(&world);
    let id = challenge_of(&sign_in(&world, &mut browser, 1));
    let sent = new_code(&world, &mut browser, &id);
    let email = Email::new("new@example.com");
    let changed = world.ports.store.set_user_email(user, &email, world.now());
    assert!(now_or_never(changed).unwrap().unwrap().is_some());
    let refused = answer(&world, &mut browser, &id, &sent);
    // The batch also deletes the known device, and the row of the sign-in goes with it (STO-14).
    assert_eq!(problem(&refused), code(404, "not_found"));

    // The verifier also compares the address, and it must be verified.
    for (email, verified) in [("new@example.com", true), ("user1@example.com", false)] {
        let world = on();
        let (user, mut browser) = password_user(&world);
        let id = challenge_of(&sign_in(&world, &mut browser, 1));
        let sent = new_code(&world, &mut browser, &id);
        world.ports.store.insert_user(User {
            id: user,
            email: Some(Email::new(email)),
            email_verified_at: verified.then(|| world.now()),
            name: None,
        });
        let refused = answer(&world, &mut browser, &id, &sent);
        assert_eq!(problem(&refused), code(401, "invalid_credentials"));
        if !verified {
            let refused = ask(&world, &mut browser, &id);
            assert_eq!(problem(&refused), code(403, "email_not_verified"));
        }
    }
}

#[test]
fn tfa_6_a_code_stops_after_its_lifetime_and_not_later_than_its_challenge() {
    let world = on();
    let (_, mut browser) = password_user(&world);
    let start = world.now();
    let id = challenge_of(&sign_in(&world, &mut browser, 1));
    let sent = new_code(&world, &mut browser, &id);
    world.ports.clock.advance(Duration::from_mins(10));
    let refused = answer(&world, &mut browser, &id, &sent);
    assert_eq!(problem(&refused), code(401, "invalid_credentials"));
    // The challenge has a life of 15 minutes. A code has a life of 10 minutes (PWL-1).
    let sent = new_code(&world, &mut browser, &id);
    assert_eq!(
        codes(&world).pop().unwrap().expires_at,
        later(start, 15 * 60)
    );
    let reply = answer(&world, &mut browser, &id, &sent);
    assert_complete(&json(&reply), &["password", "email_code"], 2);
}

#[test]
fn tfa_6_with_no_mailer_the_request_of_a_code_gives_unavailable() {
    let world = on();
    let (user, mut browser) = password_user(&world);
    let id = challenge_of(&sign_in(&world, &mut browser, 1));
    let session = session_with(&world, user, 1, AuthMethod::Password);
    // The builder refuses the feature with no mailer. Thus the test calls the operations.
    let ports = &world.ports;
    let auth = pqauth_core::Auth::builder_unchecked()
        .base_url(fixtures::BASE_URL)
        .unwrap()
        .store(ports.store.clone())
        .keyring(fixtures::keyring())
        .runtime(ports.runtime())
        .entropy(ports.entropy())
        .key_value(pqauth_testkit::MemoryKeyValue::new(std::sync::Arc::new(
            ports.clock.clone(),
        )))
        .build()
        .unwrap();
    let config = enabled(PasswordlessConfig::default());
    let input = RequestSignInCodeInput { id: id.clone() };
    let cx = Cx::new(&auth, caller(&browser));
    let error = now_or_never(request_sign_in_code(&cx, &config, &ports.store, &input)).unwrap();
    assert_eq!(error.unwrap_err().code(), ErrorCode::Unavailable);
    let cx = now_or_never(Cx::resolve(&auth, caller(&session)));
    let cx = cx.unwrap().unwrap();
    let error = now_or_never(request_step_up_code(&cx, &config, &ports.store)).unwrap();
    assert_eq!(error.unwrap_err().code(), ErrorCode::Unavailable);

    // The two requests wrote nothing.
    let stored = now_or_never(ports.store.find_sign_in_code(id.parse().unwrap())).unwrap();
    assert!(stored.unwrap().is_none());
    let purposes = ports.store.challenges().into_iter().map(|row| row.purpose);
    assert!(purposes.into_iter().all(|p| p != ChallengePurpose::StepUp));
}

#[test]
fn tfa_6_api_7_a_bearer_client_sends_the_binding_in_the_header() {
    let world = on();
    let (user, device) = password_user(&world);
    let post = |path: &str, headers: &[(&str, String)], body: Value| {
        let mut request = Browser::default().request(path, &body.to_string());
        request.headers_mut().remove(ORIGIN);
        request.headers_mut().remove("sec-fetch-site");
        for (name, value) in headers {
            let name = http::HeaderName::try_from(*name).unwrap();
            request.headers_mut().insert(name, value.parse().unwrap());
        }
        world.send(request)
    };
    let caller = Caller {
        transport: pqauth_core::Transport::Body,
        known_device: caller(&device).known_device,
        ..Caller::default()
    };
    let cx = Cx::new(&world.auth, caller);
    let outcome = now_or_never(complete_sign_in(&cx, Authenticated::new(user)));
    let reply = sign_in_reply(&cx, outcome.unwrap().unwrap()).unwrap();
    let reply = serde_json::to_value(&reply.body).unwrap();
    let id = challenge_of(&reply);
    let binding = reply["challenge"]["binding"].as_str().unwrap().to_owned();
    let path = format!("/v1/challenges/{id}/email-code");
    let refused = post(&path, &[], json!({}));
    assert_eq!(problem(&refused), code(404, "not_found"));
    let header = [("x-pqauth-challenge", binding)];
    let response = post(&path, &header, json!({}));
    assert_eq!(response.status(), 202, "{}", json(&response));
    let sent = codes(&world).pop().unwrap().code;
    let body = json!({ "method": "email_code", "code": sent, "token_transport": "body" });
    let response = post(&format!("/v1/challenges/{id}/verify"), &header, body);
    assert_eq!(response.status(), 200, "{}", json(&response));
    assert_complete(&json(&response), &["password", "email_code"], 2);
    assert!(json(&response)["session_token"].is_string());
}

/// A second known device of the user 1.
fn password_device(world: &World) -> Browser {
    known_browser(world, fixtures::user_id(1), 2)
}

#[test]
fn tfa_6_tfa_5_the_option_do_not_ask_again_applies_to_the_email_code() {
    let world = world_with(enabled, without_limits);
    let (user, mut browser) = password_user(&world);
    let reply = sign_in(&world, &mut browser, 1);
    assert_eq!(reply["challenge"]["trust_device_available"], true);
    let id = challenge_of(&reply);
    let sent = new_code(&world, &mut browser, &id);
    let body = json!({ "method": "email_code", "code": sent, "trust_device": true });
    let path = format!("/v1/challenges/{id}/verify");
    let response = browser.post(&world, &path, &body.to_string());
    assert_complete(&json(&response), &["password", "email_code"], 2);
    // The next sign-in on this device has only the first factor.
    let reply = sign_in(&world, &mut browser, 1);
    assert_complete(&reply, &["password"], 1);
    // A different device of the user asks for the code.
    challenge_of(&sign_in(&world, &mut password_device(&world), 1));

    // A change of a factor ends the skip. Thus TOTP is necessary on each device.
    enable_totp(&world, user);
    let reply = sign_in(&world, &mut browser, 1);
    let totp = json!(["totp", "recovery_code"]);
    assert_eq!(reply["challenge"]["methods"], totp);
}

#[test]
fn tfa_6_ses_5_the_list_of_the_step_up_methods_for_each_account() {
    let world = on();
    let (user, _) = password_user(&world);
    let list = |browser: &Browser| methods(&world, browser, Requirement::FreshSession);
    let second = |browser: &Browser| methods(&world, browser, Requirement::FreshSecondFactor);

    let password = session_with(&world, user, 1, AuthMethod::Password);
    assert_eq!(
        list(&password),
        [StepUpMethod::Password, StepUpMethod::EmailCode]
    );
    assert_eq!(second(&password), [StepUpMethod::EmailCode]);
    // The code proves the same mailbox again after an email link.
    let link = session_with(&world, user, 2, AuthMethod::EmailLink);
    assert_eq!(list(&link), [StepUpMethod::Password]);
    assert_eq!(second(&link), []);

    let other = world.user(2);
    let provider = session_with(&world, other, 3, AuthMethod::Provider);
    assert_eq!(
        list(&provider),
        [StepUpMethod::EmailCode, StepUpMethod::EmailLink]
    );
    let link = session_with(&world, other, 4, AuthMethod::EmailLink);
    assert_eq!(list(&link), [StepUpMethod::EmailLink]);

    let unverified = world.unverified_user(3);
    let provider = session_with(&world, unverified, 5, AuthMethod::Provider);
    assert_eq!(list(&provider), []);

    enable_totp(&world, user);
    let totp = [StepUpMethod::Totp, StepUpMethod::RecoveryCode];
    assert_eq!(second(&password), totp);
    assert!(!list(&password).contains(&StepUpMethod::EmailCode));
}

#[test]
fn tfa_6_ses_5_a_step_up_with_a_code_is_a_fresh_second_factor() {
    let world = on();
    let (user, _) = password_user(&world);
    let mut browser = session_with(&world, user, 1, AuthMethod::Password);
    let mut other = session_with(&world, user, 2, AuthMethod::Password);
    let old = browser.cookie(SESSION).unwrap().to_owned();
    assert!(!satisfies(&world, &browser, Requirement::FreshSecondFactor));

    let response = browser.post(&world, STEP_UP_CODE, "{}");
    assert_eq!(response.status(), 202, "{}", json(&response));
    let sent = codes(&world).pop().unwrap();
    assert_eq!(
        json(&response),
        json!({ "status": "sent", "expires_at": sent.expires_at })
    );
    assert_eq!(sent.expires_at, later(world.now(), 600));
    // The code belongs to the session that asked for it.
    let wrong = code(401, "invalid_credentials");
    let refused = reauthenticate(&world, &mut other, &sent.code);
    assert_eq!(problem(&refused), wrong);

    let response = reauthenticate(&world, &mut browser, &sent.code);
    assert_eq!(response.status(), 200, "{}", json(&response));
    assert_eq!(json(&response)["session"]["assurance"], 2);
    assert_ne!(browser.cookie(SESSION).unwrap(), old);
    assert!(satisfies(&world, &browser, Requirement::FreshSecondFactor));
    assert!(!satisfies(&world, &other, Requirement::FreshSecondFactor));
    // The code is single-use.
    let again = reauthenticate(&world, &mut browser, &sent.code);
    assert_eq!(problem(&again), wrong);
}

#[test]
fn tfa_6_ses_5_a_new_step_up_code_ends_the_earlier_code_of_the_session() {
    let world = on();
    let (user, _) = password_user(&world);
    let mut browser = session_with(&world, user, 1, AuthMethod::Password);
    let first = step_up_code(&world, &mut browser);
    let second = step_up_code(&world, &mut browser);
    let refused = reauthenticate(&world, &mut browser, &first);
    assert_eq!(problem(&refused), code(401, "invalid_credentials"));
    assert_eq!(reauthenticate(&world, &mut browser, &second).status(), 200);
}

#[test]
fn tfa_6_ses_5_two_step_ups_at_the_same_time_use_a_code_one_time() {
    let steps = Steps::default();
    let world = hooked(&steps);
    let (user, _) = password_user(&world);
    let mut browser = session_with(&world, user, 1, AuthMethod::Password);
    let sent = step_up_code(&world, &mut browser);
    let store = world.ports.store.clone();
    let now = world.now();
    *steps.after_find.lock().unwrap() = Some(Box::new(move || {
        let row = store.challenges().pop().unwrap();
        assert_eq!(row.purpose, ChallengePurpose::StepUp);
        let claimed = now_or_never(store.claim_challenge(row.id, now));
        assert_eq!(claimed.unwrap(), Ok(true));
    }));
    let late = reauthenticate(&world, &mut browser, &sent);
    assert_eq!(problem(&late), code(401, "invalid_credentials"));
    assert!(!satisfies(&world, &browser, Requirement::FreshSecondFactor));
}

#[test]
fn tfa_6_tfa_7_a_step_up_code_uses_the_limits_of_a_step_up() {
    let world = world_with(enabled, without_limits);
    let (user, _) = password_user(&world);
    let mut browser = session_with(&world, user, 1, AuthMethod::Password);
    let wrong = code(401, "invalid_credentials");
    let mut sent = step_up_code(&world, &mut browser);
    for _ in 0..5 {
        let refused = reauthenticate(&world, &mut browser, &other_than(&sent));
        assert_eq!(problem(&refused), wrong);
    }
    // CRY-7: the fifth wrong code ends the code.
    let refused = reauthenticate(&world, &mut browser, &sent);
    assert_eq!(problem(&refused), wrong);
    // TFA-7: the server examines ten answers of one user in 15 minutes, also with new codes.
    sent = step_up_code(&world, &mut browser);
    for _ in 0..4 {
        let refused = reauthenticate(&world, &mut browser, &other_than(&sent));
        assert_eq!(problem(&refused), wrong);
    }
    let refused = reauthenticate(&world, &mut browser, &sent);
    assert_eq!(problem(&refused), code(429, "rate_limited"));
}

/// Sends one step-up for each code of `codes` at the same time. Each request starts before
/// the store counts a wrong answer. Then each request completes. Gives the status of each one.
fn step_ups_at_the_same_time(
    world: &World,
    gate: &Gate,
    browser: &Browser,
    codes: &[String],
) -> Vec<u16> {
    gate.armed.store(true, Ordering::SeqCst);
    let mut requests: Vec<_> = codes
        .iter()
        .map(|code| {
            let body = json!({ "method": "email_code", "code": code }).to_string();
            let mut request = browser.request("/v1/reauthenticate", &body);
            let peer = pqauth_http::PeerAddress(world::CLIENT.parse().unwrap());
            request.extensions_mut().insert(peer);
            Box::pin(world.service.handle(request))
        })
        .collect();
    let mut context = Context::from_waker(Waker::noop());
    let mut results = vec![None; codes.len()];
    for _ in 0..2 {
        for (request, result) in requests.iter_mut().zip(&mut results) {
            if result.is_none()
                && let Poll::Ready(response) = request.as_mut().poll(&mut context)
            {
                *result = Some(response.status().as_u16());
            }
        }
    }
    gate.armed.store(false, Ordering::SeqCst);
    results.into_iter().map(Option::unwrap).collect()
}

#[test]
fn tfa_6_tfa_7_answers_at_the_same_time_examine_at_most_five_answers_of_a_step_up_code() {
    let gate = Gate::default();
    let world = held(&gate);
    let mut browser = session_with(&world, world.user(1), 1, AuthMethod::Password);
    let sent = step_up_code(&world, &mut browser);
    let wrong = vec![other_than(&sent); 9];
    let results = step_ups_at_the_same_time(&world, &gate, &browser, &wrong);
    assert_eq!(results, [401; 9]);
    assert_eq!(gate.failures.load(Ordering::SeqCst), 5);
}

#[test]
fn tfa_6_tfa_7_the_server_refuses_a_correct_sixth_answer_at_the_same_time() {
    let gate = Gate::default();
    let world = held(&gate);
    let mut browser = session_with(&world, world.user(1), 1, AuthMethod::Password);
    let sent = step_up_code(&world, &mut browser);
    let mut answers = vec![other_than(&sent); 5];
    answers.push(sent);
    let results = step_ups_at_the_same_time(&world, &gate, &browser, &answers);
    assert_eq!(results, [401; 6]);
    assert!(!satisfies(&world, &browser, Requirement::FreshSecondFactor));
}

#[test]
fn tfa_6_tfa_7_the_server_accepts_a_correct_fifth_answer_at_the_same_time() {
    let gate = Gate::default();
    let world = held(&gate);
    let mut browser = session_with(&world, world.user(1), 1, AuthMethod::Password);
    let sent = step_up_code(&world, &mut browser);
    let mut answers = vec![other_than(&sent); 4];
    answers.push(sent.clone());
    // The server refuses the sixth answer, and the code stays open for the fifth one.
    answers.push(sent);
    let results = step_ups_at_the_same_time(&world, &gate, &browser, &answers);
    assert_eq!(results, [401, 401, 401, 401, 200, 401]);
}

#[test]
fn tfa_6_tfa_7_a_new_step_up_code_has_its_own_counter_and_the_user_keeps_one_counter() {
    let world = world_with(enabled, without_limits);
    let (user, _) = password_user(&world);
    let mut browser = session_with(&world, user, 1, AuthMethod::Password);
    let wrong = code(401, "invalid_credentials");
    let first = step_up_code(&world, &mut browser);
    for _ in 0..5 {
        let refused = reauthenticate(&world, &mut browser, &other_than(&first));
        assert_eq!(problem(&refused), wrong);
    }
    let second = step_up_code(&world, &mut browser);
    for _ in 0..4 {
        let refused = reauthenticate(&world, &mut browser, &other_than(&second));
        assert_eq!(problem(&refused), wrong);
    }
    // The fifth answer of the new code is the tenth answer of the user.
    let accepted = reauthenticate(&world, &mut browser, &second);
    assert_eq!(accepted.status(), 200);
    let third = step_up_code(&world, &mut browser);
    let refused = reauthenticate(&world, &mut browser, &third);
    assert_eq!(problem(&refused), code(429, "rate_limited"));
}

#[test]
fn tfa_6_tfa_7_an_answer_that_is_not_six_digits_counts_for_a_sign_in_and_for_a_step_up() {
    let malformed = [
        json!({ "method": "email_code", "code": "12345" }),
        json!({ "method": "email_code", "code": "12345a" }),
        json!({ "method": "email_code", "code": "" }),
        json!({ "method": "email_code", "code": 123_456 }),
        json!({ "method": "email_code" }),
    ];
    let wrong = code(401, "invalid_credentials");

    let world = world_with(enabled, without_limits);
    let (_, mut browser) = password_user(&world);
    let id = challenge_of(&sign_in(&world, &mut browser, 1));
    let sent = new_code(&world, &mut browser, &id);
    let path = format!("/v1/challenges/{id}/verify");
    for body in &malformed {
        let refused = browser.post(&world, &path, &body.to_string());
        assert_eq!(problem(&refused), wrong, "{body}");
    }
    let closed = answer(&world, &mut browser, &id, &sent);
    assert_eq!(problem(&closed), code(410, "challenge_consumed"));

    let world = world_with(enabled, without_limits);
    let (user, _) = password_user(&world);
    let mut browser = session_with(&world, user, 1, AuthMethod::Password);
    let sent = step_up_code(&world, &mut browser);
    for body in &malformed {
        let refused = browser.post(&world, "/v1/reauthenticate", &body.to_string());
        assert_eq!(problem(&refused), wrong, "{body}");
    }
    let closed = reauthenticate(&world, &mut browser, &sent);
    assert_eq!(problem(&closed), wrong);
}

#[test]
fn tfa_6_tfa_7_a_server_error_uses_an_answer_of_a_step_up_code_and_is_not_a_wrong_answer() {
    let gate = Gate::default();
    let world = held(&gate);
    let mut browser = session_with(&world, world.user(1), 1, AuthMethod::Password);
    let sent = step_up_code(&world, &mut browser);
    gate.down.store(true, Ordering::SeqCst);
    for _ in 0..5 {
        let failed = reauthenticate(&world, &mut browser, &sent);
        assert!(failed.status().is_server_error(), "{}", json(&failed));
    }
    gate.down.store(false, Ordering::SeqCst);
    assert_eq!(gate.failures.load(Ordering::SeqCst), 0);
    let refused = reauthenticate(&world, &mut browser, &sent);
    assert_eq!(problem(&refused), code(401, "invalid_credentials"));
}

#[test]
fn tfa_6_ses_5_the_route_refuses_each_other_account_and_gives_the_list() {
    let world = world_with(enabled, without_limits);
    let (user, _) = password_user(&world);
    let refused = |browser: &mut Browser, list: Value| {
        let response = browser.post(&world, STEP_UP_CODE, "{}");
        let expected = code(403, "reauthentication_required");
        assert_eq!(problem(&response), expected, "{}", json(&response));
        assert_eq!(json(&response)["methods"], list);
    };
    let mut anonymous = Browser::default();
    let response = anonymous.post(&world, STEP_UP_CODE, "{}");
    assert_eq!(problem(&response), code(401, "unauthenticated"));
    let mut link = session_with(&world, user, 1, AuthMethod::EmailLink);
    refused(&mut link, json!(["password"]));

    let unverified = world.unverified_user(3);
    let mut browser = session_with(&world, unverified, 3, AuthMethod::Provider);
    let response = browser.post(&world, STEP_UP_CODE, "{}");
    assert_eq!(problem(&response), code(403, "email_not_verified"));

    // The user enables TOTP after the request of the code.
    let mut browser = session_with(&world, user, 2, AuthMethod::Password);
    let sent = step_up_code(&world, &mut browser);
    enable_totp(&world, user);
    let response = reauthenticate(&world, &mut browser, &sent);
    assert_eq!(problem(&response), code(401, "invalid_credentials"));
    refused(&mut browser, json!(["password", "totp", "recovery_code"]));
    assert_eq!(codes(&world).len(), 1);
}

#[test]
fn tfa_6_ses_11_a_deny_and_a_change_of_the_address_end_the_step_up_code() {
    let world = on();
    let (user, _) = password_user(&world);
    let wrong = code(401, "invalid_credentials");
    let mut browser = session_with(&world, user, 1, AuthMethod::Password);
    let sent = step_up_code(&world, &mut browser);
    let denied = world.ports.store.deny_sign_ins(user, world.now());
    now_or_never(denied).unwrap().unwrap();
    let refused = reauthenticate(&world, &mut browser, &sent);
    assert_eq!(problem(&refused), wrong);

    // The verifier also compares the address.
    let sent = step_up_code(&world, &mut browser);
    world.ports.store.insert_user(User {
        id: user,
        email: Some(Email::new("new@example.com")),
        email_verified_at: Some(world.now()),
        name: None,
    });
    let refused = reauthenticate(&world, &mut browser, &sent);
    assert_eq!(problem(&refused), wrong);
}

#[test]
fn tfa_6_arc_7_over_the_recipient_limit_a_step_up_request_gives_the_same_answer() {
    let world = on();
    let (user, _) = password_user(&world);
    let mut browser = session_with(&world, user, 1, AuthMethod::Password);
    let mut sent = String::new();
    for _ in 0..3 {
        sent = step_up_code(&world, &mut browser);
    }
    world.ports.clock.advance(MINUTE);
    let response = browser.post(&world, STEP_UP_CODE, "{}");
    assert_eq!(response.status(), 202);
    assert_eq!(
        json(&response),
        json!({ "status": "sent", "expires_at": later(world.now(), 600) })
    );
    assert_eq!(codes(&world).len(), 3);
    assert_eq!(reauthenticate(&world, &mut browser, &sent).status(), 200);
}

#[test]
fn tfa_6_crd_6_an_address_change_during_the_request_sends_no_code() {
    // The store refuses the write, because the address is not the address of the user.
    let world = on();
    let (user, mut browser) = password_user(&world);
    let id = challenge_of(&sign_in(&world, &mut browser, 1));
    let stored = StoredCode {
        email: Email::new("old@example.com"),
        code: mac::tag(world.auth.keyring(), MacPurpose::Otp, b"x").unwrap(),
        expires_at: later(world.now(), 600),
    };
    let id = id.parse().unwrap();
    let store = &world.ports.store;
    let written = store.replace_sign_in_code(id, user, &stored, world.now());
    assert_eq!(now_or_never(written).unwrap(), Ok(false));
}

#[test]
fn api_10_arc_7_tfa_6_the_two_routes_have_the_class_send_and_declare_their_errors() {
    let world = on();
    for path in [SIGN_IN_CODE, STEP_UP_CODE] {
        let mut routes = world.auth.routes();
        let route = routes.find(|route| route.path == path).unwrap();
        assert_eq!(route.rate_class, RateClass::Send);
        assert!(!(route.describe)().issues_session);
        assert!(declared(&world, path).contains(&"rate_limited"));
    }
    assert_declared(
        &world,
        SIGN_IN_CODE,
        &[
            code(404, "not_found"),
            code(422, "validation_failed"),
            code(410, "challenge_consumed"),
            code(410, "challenge_expired"),
            code(403, "email_not_verified"),
            code(503, "unavailable"),
        ],
    );
    assert_declared(
        &world,
        STEP_UP_CODE,
        &[
            code(401, "unauthenticated"),
            code(403, "reauthentication_required"),
            code(403, "email_not_verified"),
            code(503, "unavailable"),
        ],
    );
}

#[test]
fn plt_2_tfa_6_no_event_debug_text_or_answer_shows_the_code() {
    let sink = MemoryEventSink::default();
    let events = sink.clone();
    let world = world_with(enabled, |builder| builder.event_sink(events));
    let (user, mut browser) = password_user(&world);
    let id = challenge_of(&sign_in(&world, &mut browser, 1));
    let response = ask(&world, &mut browser, &id);
    let sent = codes(&world).pop().unwrap();
    assert!(!json(&response).to_string().contains(&sent.code));
    assert!(!format!("{sent:?}").contains(&sent.code));
    let stored = world.ports.store.find_sign_in_code(id.parse().unwrap());
    let stored = now_or_never(stored).unwrap().unwrap().unwrap();
    assert!(!format!("{stored:?}").contains(&sent.code));
    answer(&world, &mut browser, &id, &sent.code);

    let step_up = step_up_code(&world, &mut browser);
    let row: Challenge = world.ports.store.challenges().pop().unwrap();
    assert!(sink.events().iter().any(|event| {
        event.kind == EventKind::ChallengeIssued(row.id)
            && event.outcome == Outcome::Success
            && event.subject == Some(user.into())
            && event.method == Some(AuthMethod::EmailCode)
    }));
    reauthenticate(&world, &mut browser, &step_up);
    let text = format!("{:?}", sink.events());
    assert!(!text.contains(&sent.code) && !text.contains(&step_up));
}

/// A world with the email code, in which `rule` applies to each user (TFA-8).
fn mandatory(rule: SecondFactorRule) -> World {
    world_with(enabled, |builder| builder.feature(Mandatory(rule)))
}

/// Makes sure that `reply` has no session, and that its challenge asks only for `method`.
fn assert_asks(world: &World, user: UserId, reply: &Value, method: &str) {
    assert_eq!(reply["status"], "challenge_required", "{reply}");
    assert_eq!(reply["challenge"]["methods"], json!([method]), "{reply}");
    assert_eq!(world.ports.store.session_count(user), 0, "{reply}");
}

#[test]
fn tfa_8_tfa_6_the_strict_rule_never_offers_the_email_code() {
    let world = mandatory(SecondFactorRule::NecessaryNotMailbox);
    let (user, mut browser) = password_user(&world);
    let reply = sign_in(&world, &mut browser, 1);
    assert_asks(&world, user, &reply, "totp_enrollment");
    let id = reply["challenge"]["id"].as_str().unwrap();
    let refused = ask(&world, &mut browser, id);
    assert_eq!(problem(&refused), code(422, "validation_failed"));
    assert_eq!(codes(&world).len(), 0);
}

#[test]
fn tfa_8_tfa_6_the_email_code_satisfies_the_rule_that_accepts_the_mailbox() {
    let world = mandatory(SecondFactorRule::Necessary);
    let (user, mut browser) = password_user(&world);
    let reply = sign_in(&world, &mut browser, 1);
    assert_asks(&world, user, &reply, "email_code");
    let id = challenge_of(&reply);
    let sent = new_code(&world, &mut browser, &id);
    let reply = answer(&world, &mut browser, &id, &sent);
    assert_complete(&json(&reply), &["password", "email_code"], 2);
}

#[test]
fn tfa_8_ses_10_the_confirmation_link_is_sufficient_only_if_the_rule_accepts_the_mailbox() {
    for (rule, complete) in [
        (SecondFactorRule::Necessary, true),
        (SecondFactorRule::NecessaryNotMailbox, false),
    ] {
        let world = mandatory(rule);
        let user = world.user(1);
        give_password(&world, user);
        let mut browser = Browser::default();
        let reply = sign_in(&world, &mut browser, 1);
        assert_asks(&world, user, &reply, "device_confirmation");
        let reply = confirm(&world, &mut browser, &reply);
        if complete {
            assert_eq!(reply["status"], "complete", "{reply}");
            assert_eq!(reply["session"]["assurance"], 2);
        } else {
            assert_asks(&world, user, &reply, "totp_enrollment");
        }
    }
}

#[test]
fn tfa_8_ses_4_an_email_sign_in_must_enroll_also_if_the_rule_accepts_the_mailbox() {
    for rule in [
        SecondFactorRule::Necessary,
        SecondFactorRule::NecessaryNotMailbox,
    ] {
        let world = mandatory(rule);
        let user = world.user(1);
        let mut browser = Browser::default();
        browser.ask(&world, "user1@example.com");
        let response = browser.open_link(&world, &world.link_token());
        assert_eq!(response.status(), 200, "{}", json(&response));
        assert_asks(&world, user, &json(&response), "totp_enrollment");
        assert!(browser.cookie(SESSION).is_none());
    }
}

#[test]
fn tfa_8_a_provider_sign_in_obeys_the_rule() {
    for (rule, method) in [
        (SecondFactorRule::Necessary, "email_code"),
        (SecondFactorRule::NecessaryNotMailbox, "totp_enrollment"),
    ] {
        let world = mandatory(rule);
        let (user, mut browser) = password_user(&world);
        let reply = first_factor(&world, &mut browser, user, AuthMethod::Provider);
        assert_asks(&world, user, &reply, method);
    }
}

/// Gives the `challenge_failed` events of `sink`.
fn failures(sink: &MemoryEventSink) -> Vec<pqauth_core::events::AuditEvent> {
    sink.events()
        .into_iter()
        .filter(|event| matches!(event.kind, EventKind::ChallengeFailed(_)))
        .collect()
}

#[test]
fn plt_2_tfa_6_a_wrong_step_up_code_records_no_challenge_failed() {
    let sink = MemoryEventSink::new();
    let events = sink.clone();
    let world = world_with(enabled, |builder| builder.event_sink(events));
    let (user, _) = password_user(&world);
    let mut browser = session_with(&world, user, 1, AuthMethod::Password);
    let sent = step_up_code(&world, &mut browser);
    let refused = reauthenticate(&world, &mut browser, &other_than(&sent));
    assert_eq!(problem(&refused), code(401, "invalid_credentials"));
    assert_eq!(failures(&sink), []);
}

/// An event sink that, while it is silent, never answers for a `challenge_failed` event. It
/// keeps each other event (PLT-2).
#[derive(Clone, Default)]
struct SilentForChallengeFailed(MemoryEventSink, Arc<std::sync::atomic::AtomicBool>);

impl pqauth_core::events::EventSink for SilentForChallengeFailed {
    fn record<'a>(
        &'a self,
        event: &'a pqauth_core::events::AuditEvent,
    ) -> pqauth_core::ports::BoxFuture<'a, Result<(), pqauth_core::events::SinkError>> {
        if matches!(event.kind, EventKind::ChallengeFailed(_)) && self.1.load(Ordering::SeqCst) {
            return Box::pin(core::future::pending());
        }
        self.0.record(event)
    }
}

#[test]
fn plt_2_tfa_7_ten_wrong_step_up_codes_with_a_silent_sink_start_the_lock() {
    let sink = SilentForChallengeFailed::default();
    let events = sink.clone();
    let world = world_with(enabled, |builder| {
        without_limits(builder).event_sink(events)
    });
    let (user, _) = password_user(&world);
    let mut browser = session_with(&world, user, 1, AuthMethod::Password);
    sink.1.store(true, Ordering::SeqCst);
    for _ in 0..2 {
        let sent = step_up_code(&world, &mut browser);
        let body = json!({ "method": "email_code", "code": other_than(&sent) }).to_string();
        for _ in 0..5 {
            // The test drops each request that waits for the sink.
            let mut request = browser.request("/v1/reauthenticate", &body);
            let peer = pqauth_http::PeerAddress(world::CLIENT.parse().unwrap());
            request.extensions_mut().insert(peer);
            drop(now_or_never(world.service.handle(request)));
        }
    }
    let locked: Vec<_> = sink
        .0
        .events()
        .into_iter()
        .filter(|event| event.kind == EventKind::SecondFactorLocked)
        .map(|event| event.subject)
        .collect();
    assert_eq!(locked, [Some(user.into())]);
}

#[test]
fn plt_2_tfa_6_a_step_up_code_with_no_open_code_records_no_event() {
    let sink = MemoryEventSink::new();
    let events = sink.clone();
    let world = world_with(enabled, |builder| builder.event_sink(events));
    let (user, _) = password_user(&world);
    let mut browser = session_with(&world, user, 1, AuthMethod::Password);
    let mut other = session_with(&world, user, 2, AuthMethod::Password);
    let sent = step_up_code(&world, &mut browser);
    // The other session has no code.
    let refused = reauthenticate(&world, &mut other, &sent);
    assert_eq!(problem(&refused), code(401, "invalid_credentials"));
    // A used code.
    assert_eq!(reauthenticate(&world, &mut browser, &sent).status(), 200);
    let refused = reauthenticate(&world, &mut browser, &other_than(&sent));
    assert_eq!(problem(&refused), code(401, "invalid_credentials"));
    // An expired code.
    let sent = step_up_code(&world, &mut browser);
    world.ports.clock.advance(Duration::from_mins(10));
    let refused = reauthenticate(&world, &mut browser, &other_than(&sent));
    assert_eq!(problem(&refused), code(401, "invalid_credentials"));
    assert_eq!(failures(&sink), []);
}
