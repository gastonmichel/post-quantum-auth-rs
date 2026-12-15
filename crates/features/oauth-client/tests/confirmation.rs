//! The optional device confirmation of a sign-in through a provider, with the setting
//! `confirm_provider_sign_in` (SES-12, OAC-1, API-4). The browser of the tests obeys the
//! `SameSite` value of each cookie.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod world;

use core::time::Duration;
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use http::header::SET_COOKIE;
use http::{Method, Response};
use pqauth_codec::cookie::SameSite;
use pqauth_core::challenge::ChallengeStore as _;
use pqauth_core::contracts::FactorKind;
use pqauth_core::device::DeviceStore as _;
use pqauth_core::hooks::{HookDecision, HookError, Hooks, SignInCompleting};
use pqauth_core::limits::{Limit, RateLimits};
use pqauth_core::mail::OutboundEmail;
use pqauth_core::ports::{BoxFuture, Clock as _, Counted, KeyValue, KvError};
use pqauth_core::session::SessionStore as _;
use pqauth_core::session::{AuthMethod, SessionConfig};
use pqauth_credentials::{Credentials, CredentialsConfig};
use pqauth_crypto::password::Argon2Params;
use pqauth_http::Buffered;
use pqauth_oauth_client::OAuthClientConfig;
use pqauth_oauth_client::store::{Identity, OAuthClientStore as _};
use pqauth_testkit::{MemoryKeyValue, TestPorts, fixtures};
use pqauth_two_factor::{TwoFactor, TwoFactorConfig, base32, totp};
use pqauth_types::{ChallengeId, IdentityId, UserId};
use serde_json::{Value, json};
use world::{Browser, WELCOME, World, json, location, oops, problem, provider, run};

const SESSION: &str = "__Host-pqauth.session";
const DEVICE: &str = "__Host-pqauth.device";
const CHALLENGE: &str = "__Host-pqauth.challenge";

const GITHUB_EMAIL: &str = "octo@example.com";
const FORMS_EMAIL: &str = "f@example.com";

type Step = Box<dyn FnOnce() + Send>;

/// The steps that a test runs one time at a point in a request, as a second request does.
#[derive(Clone, Default)]
struct Steps(Arc<Mutex<BTreeMap<&'static str, Step>>>);

impl Steps {
    fn at(&self, point: &'static str, step: impl FnOnce() + Send + 'static) {
        self.0.lock().unwrap().insert(point, Box::new(step));
    }

    fn enter(&self, point: &'static str) {
        let step = self.0.lock().unwrap().remove(point);
        if let Some(step) = step {
            step();
        }
    }

    fn is_empty(&self) -> bool {
        self.0.lock().unwrap().is_empty()
    }
}

/// The point after the claim of a challenge and before the write of the session.
const BEFORE_SESSION: &str = "before_session";
/// The point after the checks of a challenge and before its claim: the identifier limit.
const BEFORE_CLAIM: &str = "before_claim";

impl Hooks for Steps {
    fn sign_in_completing<'a>(
        &'a self,
        _sign_in: &'a SignInCompleting,
    ) -> BoxFuture<'a, Result<HookDecision, HookError>> {
        self.enter(BEFORE_SESSION);
        Box::pin(async { Ok(HookDecision::Continue(())) })
    }
}

struct SteppedKeyValue {
    inner: MemoryKeyValue,
    steps: Steps,
}

impl KeyValue for SteppedKeyValue {
    fn get<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<Option<Vec<u8>>, KvError>> {
        self.inner.get(key)
    }

    fn set<'a>(
        &'a self,
        key: &'a str,
        value: &'a [u8],
        ttl: Duration,
    ) -> BoxFuture<'a, Result<(), KvError>> {
        self.inner.set(key, value, ttl)
    }

    fn delete<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<(), KvError>> {
        self.inner.delete(key)
    }

    fn increment<'a>(
        &'a self,
        key: &'a str,
        window: Duration,
    ) -> BoxFuture<'a, Result<Counted, KvError>> {
        if key.starts_with("pqauth:rate:identifier:") {
            self.steps.enter(BEFORE_CLAIM);
        }
        self.inner.increment(key, window)
    }
}

struct Test {
    world: World,
    steps: Steps,
}

impl Test {
    /// A world with the setting, the password feature and the two-factor feature.
    fn new() -> Self {
        Self::with(true, |_| {})
    }

    fn with(confirm: bool, configure: impl FnOnce(&mut OAuthClientConfig)) -> Self {
        Self::on_ports(TestPorts::new(), confirm, configure)
    }

    fn on_ports(
        ports: TestPorts,
        confirm: bool,
        configure: impl FnOnce(&mut OAuthClientConfig),
    ) -> Self {
        let steps = Steps::default();
        let world = World::on_ports(ports, configure, |builder, ports| {
            let mut sessions = SessionConfig::default();
            sessions.confirm_provider_sign_in = confirm;
            let mut credentials = CredentialsConfig::default();
            credentials.argon2 = Argon2Params {
                memory_kib: 8,
                iterations: 1,
                lanes: 1,
            };
            let store = &ports.store;
            builder
                .sessions(sessions)
                .rate_limits(RateLimits {
                    credential: Limit::new(1_000, Duration::from_mins(1)),
                    ..RateLimits::default()
                })
                .key_value(SteppedKeyValue {
                    inner: MemoryKeyValue::new(Arc::new(ports.clock.clone())),
                    steps: steps.clone(),
                })
                .hooks(steps.clone())
                .no_breach_check()
                .feature(Credentials::new(credentials, store.clone()))
                .feature(TwoFactor::new(TwoFactorConfig::default(), store.clone()))
        });
        world.github_with(5, GITHUB_EMAIL, true);
        world.generic_with("forms", "sub-1", FORMS_EMAIL, &json!(true));
        Self { world, steps }
    }

    /// Creates the account of the provider, and gives its browser and its user.
    fn account(&self, id: &str) -> (Browser, UserId) {
        let mut browser = Browser::default();
        assert_eq!(self.sign_in(&mut browser, id), WELCOME);
        let user = self.world.signed_in(&browser).unwrap();
        (browser, user)
    }

    /// Does the round trip to the provider, and gives the target of the redirect.
    fn sign_in(&self, browser: &mut Browser, id: &str) -> String {
        location(&self.round_trip(browser, id))
    }

    fn round_trip(&self, browser: &mut Browser, id: &str) -> Response<Buffered> {
        let sent = browser.start(&self.world, id);
        if id == "forms" {
            let form = format!("code=the-code&state={}", sent.get("state"));
            let path = "/v1/oauth/callback/forms";
            browser.post_form(&self.world, path, "https://forms.example", &form)
        } else {
            let state = sent.get("state").to_owned();
            browser.come_back(&self.world, id, &state)
        }
    }

    /// Does the round trip to the `form_post` provider, and gives the challenge.
    fn form_challenge(&self, browser: &mut Browser) -> ChallengeId {
        let (id, methods) = challenge(&self.sign_in(browser, "forms"));
        assert_eq!(methods, "provider_sign_in");
        id
    }

    fn verify(&self, browser: &mut Browser, id: ChallengeId, answer: &Value) -> Response<Buffered> {
        let path = format!("/v1/challenges/{id}/verify");
        browser.call(&self.world, Method::POST, &path, &answer.to_string())
    }

    /// Sends the same-site request of the page of the application.
    fn complete(&self, browser: &mut Browser, id: ChallengeId) -> Response<Buffered> {
        self.verify(browser, id, &json!({ "method": "provider_sign_in" }))
    }

    fn messages(&self) -> Vec<OutboundEmail> {
        // A task can start a task, for example the mail of a reset request (CRD-5).
        while self.world.ports.spawner.run_until_idle() > 0 {}
        self.world.ports.outbox.messages()
    }

    /// Gives the challenge and the token of each confirmation link.
    fn links(&self) -> Vec<(ChallengeId, String)> {
        let links = self.messages().into_iter().filter_map(|mail| match mail {
            OutboundEmail::DeviceConfirmation(message) => Some(message.link),
            _ => None,
        });
        let read = |link: String| {
            let query = link.split_once("?challenge=").unwrap().1;
            let (id, token) = query.split_once("&token=").unwrap();
            (id.parse().unwrap(), token.to_owned())
        };
        links.map(read).collect()
    }

    /// Opens the newest confirmation link in `browser`.
    fn confirm(&self, browser: &mut Browser) -> Response<Buffered> {
        let (id, token) = self.links().pop().unwrap();
        let answer = json!({ "method": "device_confirmation", "token": token });
        self.verify(browser, id, &answer)
    }

    fn advance(&self, time: Duration) {
        self.world.ports.clock.advance(time);
    }

    fn sessions(&self, user: UserId) -> usize {
        self.world.ports.store.session_count(user)
    }

    /// Gives the number of known devices of `user`.
    fn devices(&self, user: UserId) -> usize {
        self.world.ports.store.devices(user).len()
    }

    /// Adds a TOTP factor from the session of `browser`, and gives its secret.
    fn enroll(&self, browser: &mut Browser) -> String {
        let path = "/v1/two-factor/totp/enroll";
        let enrolled = json(&browser.call(&self.world, Method::POST, path, "{}"));
        let secret = enrolled["secret"].as_str().unwrap().to_owned();
        let answer = json!({ "code": self.code(&secret) }).to_string();
        let path = "/v1/two-factor/totp/confirm";
        let response = browser.call(&self.world, Method::POST, path, &answer);
        assert!(response.status().is_success(), "{:?}", json(&response));
        // The next code is the code of a new step (TFA-3).
        self.advance(Duration::from_mins(1));
        secret
    }

    fn code(&self, secret: &str) -> String {
        let key = base32::decode(secret).unwrap();
        let step = totp::step_at(self.world.ports.clock.now().as_secs());
        let code = totp::code(&key, step, totp::DIGITS).unwrap();
        code.expose_secret().clone()
    }
}

/// Reads the challenge and the methods in the redirect to the challenge page.
fn challenge(target: &str) -> (ChallengeId, String) {
    let query = target
        .strip_prefix("https://app.example/sign-in/challenge?challenge=")
        .unwrap_or_else(|| panic!("{target}"));
    let (id, methods) = query.split_once("&methods=").unwrap();
    (id.parse().unwrap(), methods.to_owned())
}

/// Gives the status of a sign-in result, and the methods and the identifier of its challenge.
fn asked(response: &Response<Buffered>) -> (ChallengeId, Value) {
    let body = json(response);
    assert_eq!(body["status"], "challenge_required", "{body}");
    let id = body["challenge"]["id"].as_str().unwrap().parse().unwrap();
    (id, body["challenge"]["methods"].clone())
}

fn is_complete(response: &Response<Buffered>) -> bool {
    json(response)["status"] == "complete"
}

/// Gives the `Set-Cookie` header of `name`, if `response` has one.
fn set_cookie(response: &Response<Buffered>, name: &str) -> Option<String> {
    let headers = response.headers().get_all(SET_COOKIE).iter();
    let mut headers = headers.map(|value| value.to_str().unwrap().to_owned());
    headers.find(|text| text.starts_with(&format!("{name}=")))
}

fn same_site(browser: &Browser, name: &str) -> SameSite {
    browser.cookies[name].1
}

fn refused(status: u16, code: &str) -> (u16, String) {
    (status, code.to_owned())
}

#[test]
fn ses_12_by_default_a_provider_sign_in_on_an_unknown_browser_gives_a_session() {
    let test = Test::with(false, |_| {});
    for id in ["github", "forms"] {
        let (_, user) = test.account(id);
        let mut unknown = Browser::default();
        assert_eq!(test.sign_in(&mut unknown, id), WELCOME);
        assert_eq!(test.world.signed_in(&unknown), Some(user));
        assert_eq!(same_site(&unknown, DEVICE), SameSite::Strict);
    }
    assert_eq!(test.messages(), []);
}

#[test]
fn ses_12_a_provider_sign_in_on_a_known_browser_gives_a_session() {
    let test = Test::new();
    let (mut browser, user) = test.account("github");
    browser.cookies.remove(SESSION);
    assert_eq!(test.sign_in(&mut browser, "github"), WELCOME);
    assert_eq!(test.world.signed_in(&browser), Some(user));
    assert_eq!(test.devices(user), 1);
    assert_eq!(test.messages(), []);
}

#[test]
fn ses_12_a_provider_sign_in_on_an_unknown_browser_must_have_a_confirmation() {
    let test = Test::new();
    let (_, user) = test.account("github");
    let mut browser = Browser::default();
    let (id, methods) = challenge(&test.sign_in(&mut browser, "github"));
    assert_eq!(methods, "device_confirmation");
    assert_eq!(test.world.signed_in(&browser), None);
    assert_eq!(browser.cookie(SESSION), None);
    assert_eq!(browser.cookie(DEVICE), None);
    assert_eq!((test.sessions(user), test.devices(user)), (1, 1));
    let links = test.links();
    assert_eq!(links.len(), 1);
    assert_eq!(links[0].0, id);
    // The link does not operate in a different browser (SES-10).
    let wrong = test.confirm(&mut Browser::default());
    assert_eq!(problem(&wrong), refused(403, "wrong_browser"));

    let response = test.confirm(&mut browser);
    let body = json(&response);
    assert_eq!(body["status"], "complete", "{body}");
    assert_eq!(body["session"]["methods"], json!(["provider"]));
    assert_eq!(body["session"]["assurance"], 1);
    assert_eq!(test.world.signed_in(&browser), Some(user));
    assert_eq!(test.devices(user), 2);
    // The browser is known now.
    assert_eq!(test.sign_in(&mut browser, "github"), WELCOME);
    assert_eq!(test.links().len(), 1);
}

#[test]
fn ses_12_the_second_factor_follows_the_confirmation_of_a_provider_sign_in() {
    let test = Test::new();
    let (mut first, user) = test.account("github");
    let secret = test.enroll(&mut first);
    let sessions = test.sessions(user);
    let mut browser = Browser::default();
    let (_, methods) = challenge(&test.sign_in(&mut browser, "github"));
    assert_eq!(methods, "device_confirmation");
    let (id, methods) = asked(&test.confirm(&mut browser));
    assert_eq!(methods, json!(["totp", "recovery_code"]));
    assert_eq!(test.sessions(user), sessions);
    let answer = json!({ "method": "totp", "code": test.code(&secret) });
    let body = json(&test.verify(&mut browser, id, &answer));
    assert_eq!(body["session"]["assurance"], 2, "{body}");
}

#[test]
fn ses_12_ses_11_an_account_with_no_verified_address_cannot_confirm_a_provider_sign_in() {
    let test = Test::with(true, |config| {
        provider(config, "github").require_email = false;
        provider(config, "forms").require_email = false;
    });
    test.world.github_with(5, GITHUB_EMAIL, false);
    let unverified = json!(false);
    test.world
        .generic_with("forms", "sub-1", FORMS_EMAIL, &unverified);
    let (_, user) = test.account("github");
    let mut browser = Browser::default();
    let target = test.sign_in(&mut browser, "github");
    assert_eq!(target, oops("email_not_verified"));
    assert_eq!(test.world.signed_in(&browser), None);
    assert_eq!(test.sessions(user), 1);

    test.account("forms");
    let mut browser = Browser::default();
    let id = test.form_challenge(&mut browser);
    let response = test.complete(&mut browser, id);
    assert_eq!(problem(&response), refused(403, "email_not_verified"));
    assert_eq!(test.world.signed_in(&browser), None);
    assert_eq!(test.messages(), []);
}

#[test]
fn ses_12_a_sign_in_that_creates_the_account_is_exempt() {
    let test = Test::new();
    for id in ["github", "forms"] {
        let (mut browser, user) = test.account(id);
        assert_eq!((test.sessions(user), test.devices(user)), (1, 1));
        assert_eq!(same_site(&browser, DEVICE), SameSite::Lax);
        // The browser is known now.
        browser.cookies.remove(SESSION);
        if id == "github" {
            assert_eq!(test.sign_in(&mut browser, id), WELCOME);
        }
    }
    assert_eq!(test.messages(), []);
}

#[test]
fn ses_12_a_link_by_the_address_is_not_exempt() {
    for (id, email, wanted) in [
        ("github", "user1@example.com", "device_confirmation"),
        ("forms", "user2@example.com", "provider_sign_in"),
    ] {
        let test = Test::with(true, |config| provider(config, id).trusted = true);
        test.world.github_with(5, email, true);
        test.world
            .generic_with("forms", "sub-1", email, &json!(true));
        let user = test.world.user(if id == "github" { 1 } else { 2 }, true);
        let mut browser = Browser::default();
        let (_, methods) = challenge(&test.sign_in(&mut browser, id));
        assert_eq!(methods, wanted);
        assert_eq!(test.world.identities(user).len(), 1);
        assert_eq!((test.sessions(user), test.devices(user)), (0, 0));
    }
}

#[test]
fn ses_12_an_account_that_a_different_request_created_is_not_exempt() {
    for (id, subject, wanted) in [
        ("github", "5", "device_confirmation"),
        ("forms", "sub-1", "provider_sign_in"),
    ] {
        let test = Test::new();
        let user = pqauth_core::user::User {
            id: fixtures::user_id(9),
            email: Some(pqauth_types::Email::new("other@example.com")),
            email_verified_at: Some(test.world.now()),
            name: None,
        };
        let at = test.world.now();
        let row = Identity {
            id: IdentityId::new(at, [9; 10]).unwrap(),
            user_id: user.id,
            provider: id.into(),
            subject: subject.into(),
            email: None,
            email_verified: false,
            tokens: None,
            created_at: at,
            updated_at: at,
        };
        let owner = user.id;
        test.world
            .double
            .before("create_user_with_identity", move |store| {
                run(store.create_user_with_identity(&user, &row, &[], at)).unwrap();
            });
        let mut browser = Browser::default();
        let (_, methods) = challenge(&test.sign_in(&mut browser, id));
        assert_eq!(methods, wanted);
        assert_eq!((test.sessions(owner), test.devices(owner)), (0, 0));
    }
}

#[test]
fn ses_12_api_4_the_known_device_cookie_is_lax_with_the_setting() {
    let test = Test::new();
    let (mut browser, _) = test.account("github");
    assert_eq!(same_site(&browser, DEVICE), SameSite::Lax);
    assert_eq!(same_site(&browser, SESSION), SameSite::Strict);
    // The server extends the life of the cookie at the next sign-in.
    let before = browser.cookie(DEVICE).unwrap().to_owned();
    let response = test.round_trip(&mut browser, "github");
    let header = set_cookie(&response, DEVICE).unwrap();
    let rest = "Path=/; Max-Age=7776000; Secure; HttpOnly; SameSite=Lax";
    assert_eq!(header, format!("{DEVICE}={before}; {rest}"));
    let mut unknown = Browser::default();
    test.sign_in(&mut unknown, "github");
    assert_eq!(same_site(&unknown, CHALLENGE), SameSite::Strict);
    test.confirm(&mut unknown);
    assert_eq!(same_site(&unknown, DEVICE), SameSite::Lax);
}

#[test]
fn ses_12_arc_7_the_confirmations_of_a_provider_sign_in_count_on_the_limit_of_the_account() {
    let test = Test::new();
    let (mut known, _) = test.account("github");
    for _ in 0..10 {
        let (_, methods) = challenge(&test.sign_in(&mut Browser::default(), "github"));
        assert_eq!(methods, "device_confirmation");
    }
    let target = test.sign_in(&mut Browser::default(), "github");
    assert_eq!(target, oops("rate_limited"));
    assert_eq!(test.links().len(), 10);
    // A known browser sends no message, thus the limit does not stop it.
    assert_eq!(test.sign_in(&mut known, "github"), WELCOME);
}

#[test]
fn ses_12_a_link_and_a_step_up_do_not_use_the_confirmation() {
    let test = Test::new();
    let (mut browser, user) = test.account("github");
    browser.cookies.remove(DEVICE);
    let sent = browser.start_link(&test.world, "forms");
    let form = format!("code=the-code&state={}", sent.get("state"));
    let path = "/v1/oauth/callback/forms";
    let response = browser.post_form(&test.world, path, "https://forms.example", &form);
    assert_eq!(location(&response), WELCOME);
    assert_eq!(test.world.identities(user).len(), 2);
    test.advance(Duration::from_mins(20));
    let body = json!({ "redirect_to": "/welcome", "error_redirect_to": "/oops" });
    let path = "/v1/reauthenticate/oauth/github";
    let response = browser.call(&test.world, Method::POST, path, &body.to_string());
    let state = world::sent(&response).get("state").to_owned();
    let response = browser.come_back(&test.world, "github", &state);
    assert_eq!(location(&response), WELCOME);
    assert_eq!(test.world.signed_in(&browser), Some(user));
}

#[test]
fn ses_12_the_callback_of_a_form_provider_gives_a_challenge_and_no_session() {
    let test = Test::new();
    let (mut browser, user) = test.account("forms");
    for known in [true, false] {
        browser.cookies.remove(SESSION);
        if !known {
            browser.cookies.remove(DEVICE);
        }
        let response = test.round_trip(&mut browser, "forms");
        assert_eq!(set_cookie(&response, SESSION), None);
        assert_eq!(set_cookie(&response, DEVICE), None);
        let (id, methods) = challenge(&location(&response));
        assert_eq!(methods, "provider_sign_in");
        assert_eq!(test.world.signed_in(&browser), None);
        assert_eq!(same_site(&browser, CHALLENGE), SameSite::Strict);
        let store = &test.world.ports.store;
        let (_, pending) = run(store.find_pending_sign_in(id)).unwrap().unwrap();
        assert_eq!(pending.factors, [FactorKind::ProviderSignIn]);
        assert_eq!(pending.known_device, None);
        // A cross-site request does not complete the sign-in, because it has no `Strict` cookie.
        let path = format!("/v1/oauth/callback/forms?challenge={id}");
        browser.navigate(&test.world, &path);
        assert_eq!(test.world.signed_in(&browser), None);
    }
    assert_eq!((test.sessions(user), test.devices(user)), (1, 1));
    assert_eq!(test.messages(), []);
}

#[test]
fn ses_12_the_completion_on_a_known_browser_gives_a_session() {
    let test = Test::new();
    let (mut browser, user) = test.account("forms");
    browser.cookies.remove(SESSION);
    let callback = test.world.now();
    let id = test.form_challenge(&mut browser);
    test.advance(Duration::from_mins(5));
    let response = test.complete(&mut browser, id);
    let body = json(&response);
    assert_eq!(body["status"], "complete", "{body}");
    assert_eq!(body["user"]["id"], user.to_string());
    // SES-12: the method is not a second factor.
    assert_eq!(body["session"]["methods"], json!(["provider"]));
    assert_eq!(body["session"]["assurance"], 1);
    assert_eq!(test.world.signed_in(&browser), Some(user));
    assert_eq!(browser.cookie(CHALLENGE), None);
    assert!(
        set_cookie(&response, DEVICE)
            .unwrap()
            .ends_with("SameSite=Lax")
    );
    assert_eq!(test.devices(user), 1);
    assert_eq!(test.messages(), []);
    let session = body["session"]["id"].as_str().unwrap().parse().unwrap();
    let methods = test.world.ports.store.session_methods(session);
    assert_eq!(methods.len(), 1);
    assert_eq!(methods[0].method, AuthMethod::Provider);
    assert_eq!(methods[0].at, callback);
}

#[test]
fn ses_12_the_completion_on_an_unknown_browser_gives_a_device_confirmation() {
    let test = Test::new();
    let (_, user) = test.account("forms");
    let mut browser = Browser::default();
    let first = test.form_challenge(&mut browser);
    let (id, methods) = asked(&test.complete(&mut browser, first));
    assert_eq!(methods, json!(["device_confirmation"]));
    assert_ne!(id, first);
    assert_eq!((test.sessions(user), test.devices(user)), (1, 1));
    assert_eq!(test.links().len(), 1);
    assert!(is_complete(&test.confirm(&mut browser)));
    assert_eq!(test.world.signed_in(&browser), Some(user));
    assert_eq!(test.devices(user), 2);
    // The browser is known now.
    let id = test.form_challenge(&mut browser);
    assert!(is_complete(&test.complete(&mut browser, id)));
    assert_eq!(test.links().len(), 1);
}

#[test]
fn ses_12_tfa_5_the_skip_of_the_second_factor_operates_only_after_the_completion() {
    let test = Test::new();
    let (mut browser, _) = test.account("forms");
    let secret = test.enroll(&mut browser);
    let id = test.form_challenge(&mut browser);
    let response = test.complete(&mut browser, id);
    assert_eq!(
        json(&response)["challenge"]["trust_device_available"],
        json!(true)
    );
    let (id, methods) = asked(&response);
    assert_eq!(methods, json!(["totp", "recovery_code"]));
    let answer = json!({ "method": "totp", "code": test.code(&secret), "trust_device": true });
    let response = test.verify(&mut browser, id, &answer);
    assert!(is_complete(&response), "{:?}", json(&response));
    assert_eq!(json(&response)["session"]["assurance"], 2);
    // The device has the skip now. The callback still gives no session.
    browser.cookies.remove(SESSION);
    let id = test.form_challenge(&mut browser);
    assert_eq!(test.world.signed_in(&browser), None);
    let response = test.complete(&mut browser, id);
    assert!(is_complete(&response), "{:?}", json(&response));
    assert_eq!(json(&response)["session"]["assurance"], 1);
}

#[test]
fn ses_12_tfa_5_the_completion_ignores_trust_device() {
    let test = Test::new();
    let (mut browser, user) = test.account("forms");
    let id = test.form_challenge(&mut browser);
    let answer = json!({ "method": "provider_sign_in", "trust_device": true });
    assert!(is_complete(&test.verify(&mut browser, id, &answer)));
    let devices = test.world.ports.store.devices(user);
    assert_eq!(devices.len(), 1);
    assert_eq!(devices[0].skip_second_factor_until, None);
}

#[test]
fn ses_12_api_7_a_completion_without_the_challenge_cookie_changes_nothing() {
    let test = Test::new();
    let (mut browser, user) = test.account("forms");
    let id = test.form_challenge(&mut browser);
    let mut missing = browser.clone();
    missing.cookies.remove(CHALLENGE);
    let mut wrong = browser.clone();
    test.form_challenge(&mut wrong);
    let state = |id| {
        let row = test.world.ports.store.challenge(id).unwrap();
        (row.consumed_at, row.attempts, row.expires_at)
    };
    let before = state(id);
    for other in [&mut missing, &mut wrong] {
        let response = test.complete(other, id);
        assert_eq!(problem(&response), refused(404, "not_found"));
    }
    assert_eq!(state(id), before);
    assert_eq!(test.sessions(user), 1);
    assert_eq!(test.messages(), []);
    assert!(is_complete(&test.complete(&mut browser, id)));
}

#[test]
fn ses_12_arc_6_a_challenge_of_a_form_provider_operates_one_time() {
    let test = Test::new();
    let (mut browser, user) = test.account("forms");
    let id = test.form_challenge(&mut browser);
    let mut copy = browser.clone();
    assert!(is_complete(&test.complete(&mut browser, id)));
    let response = test.complete(&mut copy, id);
    assert_eq!(problem(&response), refused(410, "challenge_consumed"));
    assert_eq!(test.sessions(user), 2);
}

#[test]
fn ses_12_arc_6_two_completions_at_the_same_time_give_one_session() {
    let test = Test::new();
    let (mut browser, user) = test.account("forms");
    let id = test.form_challenge(&mut browser);
    // The second request runs after the first request read the open challenge.
    let path = format!("/v1/challenges/{id}/verify");
    let body = json!({ "method": "provider_sign_in" }).to_string();
    let mut second = browser.request(Method::POST, &path, &body);
    second
        .extensions_mut()
        .insert(pqauth_http::PeerAddress(world::CLIENT.parse().unwrap()));
    let service = test.world.service.clone();
    let other = Arc::new(Mutex::new(None));
    let result = Arc::clone(&other);
    test.steps.at(BEFORE_CLAIM, move || {
        *result.lock().unwrap() = Some(run(service.handle(second)));
    });
    let response = test.complete(&mut browser, id);
    assert!(is_complete(other.lock().unwrap().as_ref().unwrap()));
    assert_eq!(problem(&response), refused(410, "challenge_consumed"));
    assert_eq!(test.sessions(user), 2);
}

#[test]
fn ses_12_a_challenge_of_a_form_provider_expires() {
    let test = Test::new();
    let (mut browser, user) = test.account("forms");
    let id = test.form_challenge(&mut browser);
    test.advance(Duration::from_mins(15));
    let response = test.complete(&mut browser, id);
    assert_eq!(problem(&response), refused(410, "challenge_expired"));
    assert_eq!(test.sessions(user), 1);
}

/// Denies the sign-in of the newest confirmation link.
fn deny(test: &Test) {
    let (id, token) = test.links().pop().unwrap();
    let path = format!("/v1/challenges/{id}/deny");
    let body = json!({ "token": token }).to_string();
    let response = Browser::default().call(&test.world, Method::POST, &path, &body);
    assert!(response.status().is_success(), "{:?}", json(&response));
}

#[test]
fn ses_12_ses_11_a_deny_ends_the_pending_sign_in_of_a_form_provider() {
    for completed in [false, true] {
        let test = Test::new();
        let (mut browser, user) = test.account("forms");
        let mut unknown = Browser::default();
        let id = test.form_challenge(&mut unknown);
        asked(&test.complete(&mut unknown, id));
        if completed {
            assert!(is_complete(&test.confirm(&mut unknown)));
        }
        let id = test.form_challenge(&mut browser);
        deny(&test);
        let sessions = test.sessions(user);
        let response = test.complete(&mut browser, id);
        assert_eq!(problem(&response), refused(410, "challenge_consumed"));
        assert_eq!(test.sessions(user), sessions);
    }
}

#[test]
fn ses_12_crd_5_a_password_reset_ends_the_pending_sign_in_of_a_form_provider() {
    let test = Test::new();
    let (mut browser, user) = test.account("forms");
    let body = json!({ "password": "the first password of the user" }).to_string();
    let response = browser.call(&test.world, Method::POST, "/v1/password/set", &body);
    assert!(response.status().is_success(), "{:?}", json(&response));
    let id = test.form_challenge(&mut browser);
    let mut other = Browser::default();
    let body = json!({ "email": FORMS_EMAIL }).to_string();
    let path = "/v1/password/reset-request";
    let response = other.call(&test.world, Method::POST, path, &body);
    assert_eq!(response.status().as_u16(), 202, "{:?}", json(&response));
    let messages = test.messages();
    let Some(OutboundEmail::PasswordReset(message)) = messages.last() else {
        panic!("no reset link: {messages:?}");
    };
    let token = message.link.split_once("token=").unwrap().1;
    let body = json!({ "token": token, "password": "correct horse battery staple" });
    let path = "/v1/password/reset";
    let response = other.call(&test.world, Method::POST, path, &body.to_string());
    assert!(response.status().is_success(), "{:?}", json(&response));
    let response = test.complete(&mut browser, id);
    assert_eq!(problem(&response), refused(410, "challenge_consumed"));
    assert_eq!(test.sessions(user), 0);
}

#[test]
fn ses_12_sto_19_a_deletion_of_the_user_ends_the_pending_sign_in_of_a_form_provider() {
    let test = Test::new();
    let (mut browser, user) = test.account("forms");
    let id = test.form_challenge(&mut browser);
    run(test.world.auth.users().delete(user)).unwrap();
    let response = test.complete(&mut browser, id);
    assert_eq!(problem(&response), refused(404, "not_found"));
    // A restore does not open the challenge again.
    run(test.world.auth.users().restore(user)).unwrap();
    let response = test.complete(&mut browser, id);
    assert_eq!(problem(&response), refused(410, "challenge_consumed"));
    assert_eq!(test.sessions(user), 0);
}

#[test]
fn ses_12_ses_11_a_deny_during_the_completion_leaves_no_session() {
    let test = Test::new();
    let (mut browser, user) = test.account("forms");
    let id = test.form_challenge(&mut browser);
    let store = test.world.ports.store.clone();
    let at = test.world.now();
    test.steps.at(BEFORE_SESSION, move || {
        run(store.deny_email_sign_ins(user, at)).unwrap();
    });
    let response = test.complete(&mut browser, id);
    assert!(test.steps.is_empty());
    assert_eq!(problem(&response), refused(410, "challenge_consumed"));
    assert_eq!(test.sessions(user), 1);
}

#[test]
fn ses_12_ses_11_a_reset_during_the_completion_leaves_no_session() {
    let test = Test::new();
    let (mut browser, user) = test.account("forms");
    let id = test.form_challenge(&mut browser);
    let store = test.world.ports.store.clone();
    let at = test.world.now();
    test.steps.at(BEFORE_SESSION, move || {
        run(store.deny_sign_ins(user, at)).unwrap();
        run(store.delete_sessions(user, None)).unwrap();
        run(store.delete_devices(user)).unwrap();
    });
    let response = test.complete(&mut browser, id);
    assert!(test.steps.is_empty());
    assert!(!response.status().is_success(), "{:?}", json(&response));
    assert_eq!((test.sessions(user), test.devices(user)), (0, 0));
}

#[test]
fn ses_12_ses_11_a_deny_during_the_completion_on_an_unknown_browser_ends_the_next_challenge() {
    let test = Test::new();
    let (_, user) = test.account("forms");
    let mut browser = Browser::default();
    let id = test.form_challenge(&mut browser);
    // The confirmation message goes out after the claim. The deny comes at this time.
    let store = test.world.ports.store.clone();
    let at = test.world.now();
    let response = {
        let spy = store.clone();
        test.steps.at(BEFORE_CLAIM, move || {
            run(spy.deny_email_sign_ins(user, at)).unwrap();
        });
        test.complete(&mut browser, id)
    };
    assert_eq!(problem(&response), refused(410, "challenge_consumed"));
    let open = |row: &pqauth_core::challenge::Challenge| {
        row.user_id == Some(user) && row.consumed_at.is_none()
    };
    assert_eq!(store.challenges().iter().filter(|row| open(row)).count(), 0);
    assert_eq!(test.links(), []);
}

#[test]
fn ses_12_ses_10_a_device_that_is_revoked_before_the_completion_is_unknown() {
    let test = Test::new();
    let (mut browser, user) = test.account("forms");
    let id = test.form_challenge(&mut browser);
    run(test.world.ports.store.delete_devices(user)).unwrap();
    let (_, methods) = asked(&test.complete(&mut browser, id));
    assert_eq!(methods, json!(["device_confirmation"]));
    assert_eq!((test.sessions(user), test.devices(user)), (1, 0));
}

#[test]
fn ses_12_ses_5_a_step_up_refuses_the_method_of_a_form_provider() {
    let test = Test::new();
    let (mut browser, _) = test.account("forms");
    let body = json!({ "method": "provider_sign_in" }).to_string();
    for enrolled in [false, true] {
        if enrolled {
            test.enroll(&mut browser);
        }
        test.form_challenge(&mut browser);
        let path = "/v1/reauthenticate";
        let response = browser.call(&test.world, Method::POST, path, &body);
        assert_eq!(problem(&response), refused(422, "validation_failed"));
        test.advance(Duration::from_mins(20));
        let response = browser.call(&test.world, Method::GET, "/v1/sessions", "");
        let body = json(&response);
        assert_eq!(body["code"], "reauthentication_required");
        assert!(!body["methods"].to_string().contains("provider_sign_in"));
        if !enrolled {
            browser.cookies.remove(SESSION);
            let id = test.form_challenge(&mut browser);
            assert!(is_complete(&test.complete(&mut browser, id)));
        }
    }
}

#[test]
fn ses_12_tfa_1_the_method_of_a_form_provider_is_not_an_answer_to_a_second_factor_challenge() {
    let test = Test::new();
    let (mut browser, user) = test.account("forms");
    let secret = test.enroll(&mut browser);
    let first = test.form_challenge(&mut browser);
    // A TOTP code is not an answer to the challenge of the provider.
    let code = json!({ "method": "totp", "code": test.code(&secret) });
    let response = test.verify(&mut browser, first, &code);
    assert_eq!(problem(&response), refused(422, "validation_failed"));
    let (id, _) = asked(&test.complete(&mut browser, first));
    let response = test.complete(&mut browser, id);
    assert_eq!(problem(&response), refused(422, "validation_failed"));
    let row = test.world.ports.store.challenge(id).unwrap();
    assert_eq!((row.attempts, row.consumed_at), (0, None));
    assert_eq!(test.sessions(user), 1);
    assert!(is_complete(&test.verify(&mut browser, id, &code)));
}

#[test]
fn ses_12_the_method_of_a_form_provider_is_not_an_answer_to_a_device_confirmation() {
    let test = Test::new();
    test.account("github");
    let mut browser = Browser::default();
    let (id, _) = challenge(&test.sign_in(&mut browser, "github"));
    let response = test.complete(&mut browser, id);
    assert_eq!(problem(&response), refused(422, "validation_failed"));
    assert!(is_complete(&test.confirm(&mut browser)));
}

#[test]
fn ses_12_tfa_7_the_completion_does_not_use_the_counters_of_the_second_factor() {
    let test = Test::new();
    let (mut browser, _) = test.account("forms");
    let secret = test.enroll(&mut browser);
    // TFA-7 permits 10 examined answers in 15 minutes.
    for _ in 0..11 {
        let id = test.form_challenge(&mut browser);
        asked(&test.complete(&mut browser, id));
        test.advance(Duration::from_secs(20));
    }
    let id = test.form_challenge(&mut browser);
    let (id, _) = asked(&test.complete(&mut browser, id));
    let answer = json!({ "method": "totp", "code": test.code(&secret) });
    let response = test.verify(&mut browser, id, &answer);
    assert!(is_complete(&response), "{:?}", json(&response));
}

#[test]
fn ses_12_arc_7_the_completion_counts_on_the_limit_of_the_account() {
    let test = Test::new();
    let (mut browser, _) = test.account("forms");
    for _ in 0..10 {
        let id = test.form_challenge(&mut browser);
        assert!(is_complete(&test.complete(&mut browser, id)));
    }
    let id = test.form_challenge(&mut browser);
    let response = test.complete(&mut browser, id);
    assert_eq!(problem(&response), refused(429, "rate_limited"));
    // The request over the limit does not consume the challenge.
    test.advance(Duration::from_mins(1));
    assert!(is_complete(&test.complete(&mut browser, id)));
}
