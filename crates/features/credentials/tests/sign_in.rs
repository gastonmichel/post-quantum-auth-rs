//! The scenarios of password sign-in (SES-10, SES-11, CRY-9, ARC-7, CRD-2, CRD-4, ARC-5).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod world;

use core::time::Duration;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use http::Response;
use pqauth_core::ErrorCode;
use pqauth_core::Runtime;
use pqauth_core::hooks::{
    HOOK_ERRORS, HookDecision, HookError, Hooks, Refusal, SignInCompleting, UserCreating,
    UserCreatingChanges,
};
use pqauth_core::mail::OutboundEmail;
use pqauth_core::ports::{Blocking, BlockingJob, BoxFuture, Clock, Entropy, Spawner, Timer};
use pqauth_credentials::store::CredentialStore as _;
use pqauth_crypto::password::{self, Argon2Params, Verdict};
use pqauth_http::{Buffered, PeerAddress};
use pqauth_testkit::{FakeRuntime, now_or_never};
use pqauth_types::Secret;
use world::{Browser, World, json, problem};

const SIGN_IN: &str = "/v1/sign-in/password";
const SESSION: &str = "__Host-pqauth.session";
const GOOD: &str = "correct horse battery staple";

fn body(email: &str, password: &str) -> String {
    serde_json::json!({"email": email, "password": password}).to_string()
}

/// Hooks that refuse each new user and each sign-in (ARC-8).
struct Refuses;

impl Hooks for Refuses {
    fn user_creating<'a>(
        &'a self,
        _: &'a UserCreating,
    ) -> BoxFuture<'a, Result<HookDecision<UserCreatingChanges>, HookError>> {
        let refusal = Refusal::SignUpNotPermitted("No account for this domain.".into());
        Box::pin(async move { Ok(HookDecision::Refuse(refusal)) })
    }

    fn sign_in_completing<'a>(
        &'a self,
        _: &'a SignInCompleting,
    ) -> BoxFuture<'a, Result<HookDecision, HookError>> {
        let refusal = Refusal::AccountDisabled("The application blocks the account.".into());
        Box::pin(async move { Ok(HookDecision::Refuse(refusal)) })
    }
}

/// `true` if the POST route `path` declares the code of a hook `code` (API-10).
fn declares_hook_code(world: &World, path: &str, code: ErrorCode) -> bool {
    let route = world
        .auth
        .routes()
        .find(|route| route.path == path)
        .unwrap();
    (route.describe)().runs_hooks && HOOK_ERRORS.contains(&code)
}

#[test]
fn arc_8_api_10_a_hook_that_refuses_a_sign_in_gives_its_problem_document_and_no_session() {
    let world = World::with(|config| config, |builder| builder.hooks(Refuses));
    let user = world.password_user(1, GOOD);
    let mut browser = world.known_browser(user, 1);
    let response = browser.post(&world, SIGN_IN, &body("user1@example.com", GOOD));
    assert_eq!(problem(&response), (403, String::from("account_disabled")));
    assert_eq!(
        json(&response)["detail"],
        "The application blocks the account."
    );
    assert!(declares_hook_code(
        &world,
        SIGN_IN,
        ErrorCode::AccountDisabled
    ));
    assert_eq!(world.ports.store.session_count(user), 0);
    assert!(browser.cookie(SESSION).is_none());
}

#[test]
fn ses_10_a_correct_password_on_a_known_browser_signs_in() {
    let world = World::new();
    let user = world.password_user(1, GOOD);
    let mut browser = world.known_browser(user, 1);
    let response = browser.post(&world, SIGN_IN, &body("user1@example.com", GOOD));
    assert_eq!(response.status(), 200, "{}", world::text(&response));
    let output = json(&response);
    assert_eq!(output["status"], "complete");
    assert_eq!(output["user"]["email"], "user1@example.com");
    assert_eq!(output["session"]["methods"][0], "password");
    assert!(browser.cookie(SESSION).is_some());
}

/// Gives the challenge identifier and the token of the last `DeviceConfirmation` link.
fn confirmation_link(world: &World) -> (String, String) {
    let messages = world.messages();
    let Some(OutboundEmail::DeviceConfirmation(message)) = messages.last() else {
        panic!("the outbox has no DeviceConfirmation message");
    };
    let query = message.link.split_once('?').unwrap().1;
    let value = |name: &str| {
        query
            .split('&')
            .find_map(|pair| pair.strip_prefix(&format!("{name}=")))
            .unwrap()
            .to_owned()
    };
    (value("challenge"), value("token"))
}

/// Sends a sign-in request from the client address `192.0.2.{n}`.
fn sign_in_from(world: &World, n: u8, email: &str, password: &str) -> Response<Buffered> {
    let mut request = Browser::default().request(SIGN_IN, &body(email, password));
    request
        .extensions_mut()
        .insert(PeerAddress(format!("192.0.2.{n}").parse().unwrap()));
    now_or_never(world.service.handle(request)).unwrap()
}

#[test]
fn ses_11_a_correct_password_on_an_unknown_browser_must_confirm_the_device() {
    let world = World::new();
    world.password_user(1, GOOD);
    let mut browser = Browser::default();
    let response = browser.post(&world, SIGN_IN, &body("user1@example.com", GOOD));
    assert_eq!(response.status(), 200, "{}", world::text(&response));
    let output = json(&response);
    assert_eq!(output["status"], "challenge_required");
    assert_eq!(
        output["challenge"]["methods"],
        serde_json::json!(["device_confirmation"])
    );
    assert!(browser.cookie(SESSION).is_none());
    let (challenge, _) = confirmation_link(&world);
    assert_eq!(output["challenge"]["id"], challenge);
}

#[test]
fn cry_9_an_unknown_user_gets_the_response_of_a_wrong_password() {
    let world = World::new();
    world.password_user(1, GOOD);
    let wrong = sign_in_from(&world, 1, "user1@example.com", "a wrong password, but long");
    let unknown = sign_in_from(&world, 2, "nobody@example.com", GOOD);
    assert_eq!(problem(&wrong), (401, String::from("invalid_credentials")));
    let strip = |response: &Response<Buffered>| {
        let mut value = json(response);
        value.as_object_mut().unwrap().remove("request_id");
        value
    };
    assert_eq!(strip(&wrong), strip(&unknown));
    let headers = |response: &Response<Buffered>| {
        let mut headers = response.headers().clone();
        headers.remove("x-request-id");
        headers
    };
    assert_eq!(headers(&wrong), headers(&unknown));
}

/// A blocking port that counts its jobs.
#[derive(Clone, Default)]
struct CountingBlocking(Arc<AtomicUsize>);

impl Blocking for CountingBlocking {
    fn run(&self, job: BlockingJob) -> BoxFuture<'_, ()> {
        self.0.fetch_add(1, Ordering::SeqCst);
        job();
        Box::pin(async {})
    }
}

struct CountingRuntime {
    inner: FakeRuntime,
    blocking: CountingBlocking,
}

impl Runtime for CountingRuntime {
    fn clock(&self) -> Arc<dyn Clock> {
        self.inner.clock()
    }
    fn timer(&self) -> Arc<dyn Timer> {
        self.inner.timer()
    }
    fn spawner(&self) -> Arc<dyn Spawner> {
        self.inner.spawner()
    }
    fn blocking(&self) -> Arc<dyn Blocking> {
        Arc::new(self.blocking.clone())
    }
    fn entropy(&self) -> Arc<dyn Entropy> {
        self.inner.entropy()
    }
}

#[test]
fn cry_9_an_unknown_user_costs_one_password_hash_as_a_known_user_does() {
    let blocking = CountingBlocking::default();
    let counted = blocking.clone();
    let world = World::with_runtime(move |ports| CountingRuntime {
        inner: ports.runtime(),
        blocking: counted,
    });
    world.password_user(1, GOOD);
    sign_in_from(&world, 1, "user1@example.com", "a wrong password, but long");
    let known = blocking.0.swap(0, Ordering::SeqCst);
    sign_in_from(&world, 2, "nobody@example.com", GOOD);
    let unknown = blocking.0.load(Ordering::SeqCst);
    assert_eq!(known, 1);
    assert_eq!(unknown, known);
}

#[test]
fn arc_7_sign_in_counts_the_limit_of_the_identifier() {
    let world = World::new();
    world.password_user(1, GOOD);
    for n in 1..=10 {
        let response = sign_in_from(&world, n, "USER1@example.com", "a wrong password, but long");
        assert_eq!(
            problem(&response),
            (401, String::from("invalid_credentials"))
        );
    }
    let response = sign_in_from(&world, 11, "user1@example.com", GOOD);
    assert_eq!(problem(&response), (429, String::from("rate_limited")));
    let response = sign_in_from(&world, 12, "nobody@example.com", GOOD);
    assert_eq!(
        problem(&response),
        (401, String::from("invalid_credentials"))
    );
}

#[test]
fn arc_7_ten_wrong_passwords_lock_an_unknown_browser_but_not_a_known_browser() {
    let world = World::new();
    let user = world.password_user(1, GOOD);
    for n in 1..=10 {
        sign_in_from(&world, n, "user1@example.com", "a wrong password, but long");
    }
    // ARC-7: the window of the identifier limit ends, and the lock stays.
    world.ports.clock.advance(Duration::from_mins(2));
    let response = sign_in_from(&world, 20, "user1@example.com", GOOD);
    assert_eq!(problem(&response), (429, String::from("rate_limited")));
    let mut known = world.known_browser(user, 1);
    let response = known.post(&world, SIGN_IN, &body("user1@example.com", GOOD));
    assert_eq!(response.status(), 200, "{}", world::text(&response));
    assert_eq!(json(&response)["status"], "complete");
    let messages = world.messages();
    assert!(
        messages
            .iter()
            .any(|message| matches!(message, OutboundEmail::SignInLocked(_)))
    );
}

#[test]
fn arc_7_an_identifier_with_no_account_gets_the_same_lock() {
    let world = World::new();
    for n in 1..=10 {
        sign_in_from(&world, n, "nobody@example.com", GOOD);
    }
    world.ports.clock.advance(Duration::from_mins(2));
    let response = sign_in_from(&world, 20, "nobody@example.com", GOOD);
    assert_eq!(problem(&response), (429, String::from("rate_limited")));
    assert_eq!(world.messages(), []);
}

#[test]
fn arc_5_after_a_deny_the_password_gets_invalid_credentials_until_a_reset() {
    let world = World::new();
    let user = world.password_user(1, GOOD);
    let mut attacker = Browser::default();
    attacker.post(&world, SIGN_IN, &body("user1@example.com", GOOD));
    let (challenge, token) = confirmation_link(&world);
    let mut other = Browser::default();
    let path = format!("/v1/challenges/{challenge}/deny");
    let body_of_deny = serde_json::json!({"token": token}).to_string();
    let response = other.post(&world, &path, &body_of_deny);
    assert_eq!(response.status(), 204, "{}", world::text(&response));
    let stored = now_or_never(world.ports.store.find_password(user))
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(stored.reset_required_at.is_some());
    let mut known = world.known_browser(user, 1);
    let response = known.post(&world, SIGN_IN, &body("user1@example.com", GOOD));
    assert_eq!(
        problem(&response),
        (401, String::from("invalid_credentials"))
    );
    let messages = world.messages();
    assert!(matches!(
        messages.last(),
        Some(OutboundEmail::ForcedPasswordReset(_))
    ));
}

#[test]
fn crd_2_sign_in_hashes_the_password_again_when_the_parameters_increase() {
    let world = World::with(
        |mut config| {
            config.argon2 = Argon2Params {
                memory_kib: 16,
                iterations: 1,
                lanes: 1,
            };
            config
        },
        |builder| builder,
    );
    let user = world.password_user(1, GOOD);
    let before = now_or_never(world.ports.store.find_password(user))
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(before.hash.as_str().contains("m=8,"));
    let mut browser = world.known_browser(user, 1);
    let response = browser.post(&world, SIGN_IN, &body("user1@example.com", GOOD));
    assert_eq!(response.status(), 200, "{}", world::text(&response));
    let after = now_or_never(world.ports.store.find_password(user))
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(
        after.hash.as_str().contains("m=16,"),
        "{}",
        after.hash.as_str()
    );
    let verdict = password::verify(
        &after.hash,
        &Secret::new(GOOD.to_owned()),
        None,
        &Argon2Params {
            memory_kib: 16,
            iterations: 1,
            lanes: 1,
        },
    );
    assert_eq!(
        verdict,
        Verdict::Match {
            needs_rehash: false
        }
    );
}

/// Gives the `Set-Cookie` text of the session cookie of `response`.
fn session_cookie(response: &Response<Buffered>) -> String {
    response
        .headers()
        .get_all("set-cookie")
        .iter()
        .map(|value| value.to_str().unwrap().to_owned())
        .find(|value| value.starts_with(SESSION))
        .unwrap()
}

#[test]
fn ses_2_remember_me_false_gives_a_session_cookie_with_no_max_age() {
    let world = World::new();
    let user = world.password_user(1, GOOD);
    let mut browser = world.known_browser(user, 1);
    let response = browser.post(&world, SIGN_IN, &body("user1@example.com", GOOD));
    assert!(session_cookie(&response).contains("Max-Age="));
    let mut browser = world.known_browser(user, 2);
    let request = serde_json::json!({
        "email": "user1@example.com",
        "password": GOOD,
        "remember_me": false,
    });
    let response = browser.post(&world, SIGN_IN, &request.to_string());
    assert_eq!(response.status(), 200, "{}", world::text(&response));
    assert!(!session_cookie(&response).contains("Max-Age="));
}

#[test]
fn ses_11_a_correct_password_for_an_unverified_address_sends_the_verification_link_again() {
    let world = World::new();
    world.unverified_password_user(1, GOOD);
    let mut browser = Browser::default();
    let response = browser.post(
        &world,
        SIGN_IN,
        &body("user1@example.com", "a wrong password, but long"),
    );
    assert_eq!(
        problem(&response),
        (401, String::from("invalid_credentials"))
    );
    assert_eq!(world.messages(), []);
    let response = browser.post(&world, SIGN_IN, &body("user1@example.com", GOOD));
    assert_eq!(
        problem(&response),
        (403, String::from("email_not_verified"))
    );
    let messages = world.messages();
    let [OutboundEmail::VerifyEmail(message)] = messages.as_slice() else {
        panic!("the outbox does not have one VerifyEmail message: {messages:?}");
    };
    assert_eq!(message.to.as_str(), "user1@example.com");
    assert!(
        message
            .link
            .starts_with("https://app.example/verify-email?token=pqc_")
    );
}

#[test]
fn ses_11_the_verification_link_verifies_the_address_and_the_browser_becomes_known() {
    let world = World::new();
    let user = world.unverified_password_user(1, GOOD);
    let mut browser = Browser::default();
    browser.post(&world, SIGN_IN, &body("user1@example.com", GOOD));
    let token = world.verify_token();
    let verify = serde_json::json!({"token": token}).to_string();
    let response = browser.post(&world, "/v1/email/verify", &verify);
    assert_eq!(response.status(), 200, "{}", world::text(&response));
    assert_eq!(json(&response), serde_json::json!({"status": "verified"}));
    assert!(browser.cookie(SESSION).is_none());
    assert!(browser.cookie("__Host-pqauth.device").is_some());
    let found = now_or_never(
        world
            .ports
            .store
            .find_user_by_email(&pqauth_types::Email::new("user1@example.com")),
    )
    .unwrap()
    .unwrap()
    .unwrap();
    assert_eq!(found.id, user);
    assert!(found.email_verified_at.is_some());
    let response = browser.post(&world, SIGN_IN, &body("user1@example.com", GOOD));
    assert_eq!(response.status(), 200, "{}", world::text(&response));
    assert_eq!(json(&response)["status"], "complete");
    let response = Browser::default().post(&world, "/v1/email/verify", &verify);
    assert_eq!(problem(&response).1, "challenge_consumed");
}

#[test]
fn crd_4_a_new_link_for_an_existing_account_ends_the_earlier_link() {
    let world = World::new();
    world.unverified_password_user(1, GOOD);
    let mut browser = Browser::default();
    browser.post(&world, SIGN_IN, &body("user1@example.com", GOOD));
    let first = world.verify_token();
    browser.post(&world, SIGN_IN, &body("user1@example.com", GOOD));
    let second = world.verify_token();
    assert_ne!(first, second);
    let verify = |token: &str| serde_json::json!({"token": token}).to_string();
    let response = Browser::default().post(&world, "/v1/email/verify", &verify(&first));
    assert_eq!(problem(&response), (410, String::from("challenge_expired")));
    let response = Browser::default().post(&world, "/v1/email/verify", &verify(&second));
    assert_eq!(response.status(), 200, "{}", world::text(&response));
}

#[test]
fn ses_11_a_verified_user_that_must_hand_off_gets_no_verification_link() {
    let world = World::new();
    world.password_user(1, GOOD);
    let request = serde_json::json!({
        "email": "user1@example.com",
        "password": GOOD,
        "token_transport": "body",
    });
    // A client that is not a browser: no `Origin` and no known-device cookie (SES-12).
    let request = http::Request::builder()
        .method(http::Method::POST)
        .uri(SIGN_IN)
        .header(http::header::CONTENT_TYPE, "application/json")
        .body(Buffered::from(request.to_string().into_bytes()))
        .unwrap();
    let response = world.send(request);
    assert_eq!(
        problem(&response).1,
        "handoff_required",
        "{}",
        world::text(&response)
    );
    assert_eq!(world.messages(), []);
}

#[test]
fn arc_7_the_verification_link_at_sign_in_stays_in_the_limit_of_the_recipient() {
    let world = World::new();
    world.unverified_password_user(1, GOOD);
    // Each request comes from a different address. Thus only the limit of the recipient applies.
    for n in 1..=4 {
        let response = sign_in_from(&world, n, "user1@example.com", GOOD);
        assert_eq!(
            problem(&response),
            (403, String::from("email_not_verified"))
        );
    }
    let messages = world.messages();
    let sent = messages
        .iter()
        .filter(|message| matches!(message, OutboundEmail::VerifyEmail(_)))
        .count();
    assert_eq!(sent, 3, "{messages:?}");
}

#[test]
fn oac_5_a_password_is_a_first_factor_only_when_the_user_can_sign_in_with_it() {
    use pqauth_core::contracts::has_first_factor_outside;
    use pqauth_core::feature::FeatureId;
    use pqauth_core::{Caller, Cx};
    use pqauth_credentials::store::CredentialStore as _;

    let world = World::new();
    let ask = |user| {
        let cx = Cx::new(&world.auth, Caller::default());
        now_or_never(has_first_factor_outside(&cx, user, FeatureId::OAuthClient))
            .unwrap()
            .unwrap()
    };
    let user = world.password_user(1, "a long test password");
    assert!(ask(user));
    assert!(!ask(world.user(2)));
    assert!(!ask(
        world.unverified_password_user(3, "a long test password")
    ));
    // SES-11: a deny locked the password.
    let lock = world.ports.store.require_password_reset(user, world.now());
    now_or_never(lock).unwrap().unwrap();
    assert!(!ask(user));
}

#[test]
fn ses_5_a_password_is_a_step_up_method_also_with_an_address_that_is_not_verified() {
    use pqauth_core::contracts::StepUpMethod;
    use pqauth_core::route::Requirement;
    use pqauth_core::step_up::{check_weak_step_up, step_up_methods};
    use pqauth_core::{Caller, Cx};
    use pqauth_credentials::store::CredentialStore as _;

    let world = World::new();
    let cx = Cx::new(&world.auth, Caller::default());
    let list = |user| {
        now_or_never(step_up_methods(&cx, user, Requirement::FreshSession))
            .unwrap()
            .unwrap()
    };
    let weak = |user| now_or_never(check_weak_step_up(&cx, user)).unwrap().is_ok();
    let user = world.unverified_password_user(1, "a long test password");
    assert_eq!(list(user), [StepUpMethod::Password]);
    assert!(!weak(user));
    let without = world.user(2);
    assert_eq!(list(without), []);
    assert!(weak(without));
    // SES-11: a deny locked the password. It is not in the list, and it still stops the two
    // weak methods.
    let lock = world.ports.store.require_password_reset(user, world.now());
    now_or_never(lock).unwrap().unwrap();
    assert_eq!(list(user), []);
    assert!(!weak(user));
}

#[test]
fn crd_4_a_sign_in_sends_no_link_after_the_address_of_the_user_changed() {
    for address in [None, Some("new@example.com")] {
        let second = world::SecondRequest::default();
        let request = second.clone();
        let world = World::with_store(move |memory| world::Hooked::racing(memory, request));
        let user = world.unverified_password_user(1, GOOD);
        second.set(world::address_changes(user, address, world.now()));
        let response = Browser::default().post(&world, SIGN_IN, &body("user1@example.com", GOOD));
        assert_eq!(
            problem(&response),
            (403, String::from("email_not_verified"))
        );
        assert_eq!(world.messages(), []);
        assert!(second.ran());
        assert!(world.ports.store.challenges().is_empty());
    }
}

/// A hook that changes the password of a user, as a concurrent password change does
/// (CRD-6). It runs one time, after the sign-in verified the password and before the kernel
/// writes the session.
#[derive(Clone, Default)]
struct ChangeInHook(
    std::sync::Arc<std::sync::Mutex<Option<(pqauth_testkit::MemoryStore, pqauth_types::UserId)>>>,
);

impl pqauth_core::hooks::Hooks for ChangeInHook {
    fn sign_in_completing<'a>(
        &'a self,
        _sign_in: &'a pqauth_core::hooks::SignInCompleting,
    ) -> BoxFuture<'a, Result<pqauth_core::hooks::HookDecision, pqauth_core::hooks::HookError>>
    {
        if let Some((store, user)) = self.0.lock().unwrap().take() {
            change_password_in_store(&store, user);
        }
        Box::pin(async { Ok(pqauth_core::hooks::HookDecision::Continue(())) })
    }
}

/// Writes a new password for `user` with the batch of a password change (CRD-6).
fn change_password_in_store(store: &pqauth_testkit::MemoryStore, user: pqauth_types::UserId) {
    let old = now_or_never(store.find_password(user))
        .unwrap()
        .unwrap()
        .unwrap();
    let hash = password::hash(
        &world::SMALL,
        &Secret::new(String::from("a new password of the user")),
        None,
        &pqauth_testkit::FakeEntropy::with_seed(77),
    )
    .unwrap();
    let new = pqauth_credentials::store::StoredPassword {
        hash,
        pepper_version: None,
        reset_required_at: None,
        updated_at: old.updated_at,
    };
    let changed = now_or_never(store.complete_password_change(user, &old.hash, &new, None))
        .unwrap()
        .unwrap();
    assert!(changed.is_some());
}

#[test]
fn crd_6_ses_11_a_sign_in_with_the_old_password_during_a_change_keeps_no_session() {
    let hook = ChangeInHook::default();
    let world = World::with(|config| config, {
        let hook = hook.clone();
        move |builder| builder.hooks(hook)
    });
    let user = world.password_user(1, GOOD);
    let mut browser = world.known_browser(user, 1);
    *hook.0.lock().unwrap() = Some((world.ports.store.clone(), user));
    let response = browser.post(&world, SIGN_IN, &body("user1@example.com", GOOD));
    assert!(hook.0.lock().unwrap().is_none());
    assert_eq!(
        problem(&response),
        (401, String::from("invalid_credentials"))
    );
    assert_eq!(world.ports.store.session_count(user), 0);
    // CRD-6: a password change keeps the known devices.
    assert_eq!(world.ports.store.devices(user).len(), 1);
}

#[test]
fn crd_6_crd_2_a_rehash_in_the_same_request_is_not_a_password_change() {
    let world = World::with(
        |mut config| {
            config.argon2 = Argon2Params {
                memory_kib: 16,
                iterations: 1,
                lanes: 1,
            };
            config
        },
        |builder| builder,
    );
    let user = world.password_user(1, GOOD);
    let mut browser = world.known_browser(user, 1);
    let response = browser.post(&world, SIGN_IN, &body("user1@example.com", GOOD));
    assert_eq!(response.status(), 200, "{}", world::text(&response));
    let after = now_or_never(world.ports.store.find_password(user))
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(after.hash.as_str().contains("m=16,"));
    assert_eq!(world.ports.store.session_count(user), 1);
}

#[test]
fn crd_6_ses_11_a_confirmation_that_starts_during_a_change_gives_no_session() {
    let done = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let world = World::with_store({
        let done = Arc::clone(&done);
        move |memory| {
            // The change comes after the first read of the password, one time.
            world::Hooked::new(memory, move |store, user| {
                if !done.swap(true, Ordering::SeqCst) {
                    change_password_in_store(store, user);
                }
            })
        }
    });
    let user = world.password_user(1, GOOD);
    let mut browser = Browser::default();
    let response = browser.post(&world, SIGN_IN, &body("user1@example.com", GOOD));
    assert!(done.load(Ordering::SeqCst));
    assert_eq!(
        problem(&response),
        (401, String::from("invalid_credentials"))
    );
    // SES-11: the sign-in denied the challenge of the confirmation that it sent.
    let confirmations: Vec<_> = world
        .ports
        .store
        .challenges()
        .into_iter()
        .filter(|c| c.purpose == pqauth_core::challenge::ChallengePurpose::DeviceConfirmation)
        .collect();
    let [confirmation] = confirmations.as_slice() else {
        panic!("the store does not have one device confirmation: {confirmations:?}");
    };
    assert!(confirmation.denied_after_sign_in.is_some());
    // The link of the confirmation that the sign-in sent gives no session.
    let (challenge, token) = world::confirmation_link(&world);
    let confirmed = world::confirm_device(&world, &mut browser, &challenge, &token);
    assert_ne!(confirmed.status(), 200, "{}", world::text(&confirmed));
    assert_eq!(world.ports.store.session_count(user), 0);
}

#[test]
fn crd_6_ses_11_a_failed_read_after_a_change_keeps_no_session() {
    let world = World::with_store(|memory| {
        let mut store = world::Hooked::new(memory, |_, _| {});
        let fail_reads = Arc::clone(&store.fail_password_reads);
        let done = std::sync::atomic::AtomicBool::new(false);
        // The change comes after the first read of the password, one time. Then the second
        // read of the password fails.
        store.after_find_password = Box::new(move |store, user| {
            if !done.swap(true, Ordering::SeqCst) {
                change_password_in_store(store, user);
                fail_reads.store(true, Ordering::SeqCst);
            }
        });
        store
    });
    let user = world.password_user(1, GOOD);
    let mut browser = world.known_browser(user, 1);
    let response = browser.post(&world, SIGN_IN, &body("user1@example.com", GOOD));
    // CRD-6: the server gives the error of the store. `StoreError::Unavailable` is internal.
    assert_eq!(problem(&response), (500, String::from("internal")));
    assert_eq!(world.ports.store.session_count(user), 0);
}

#[test]
fn crd_6_ses_11_a_failed_read_after_a_change_denies_the_challenge_of_the_confirmation() {
    let world = World::with_store(|memory| {
        let mut store = world::Hooked::new(memory, |_, _| {});
        let fail_reads = Arc::clone(&store.fail_password_reads);
        let done = std::sync::atomic::AtomicBool::new(false);
        // The change comes after the first read of the password, one time. Then the second
        // read of the password fails.
        store.after_find_password = Box::new(move |store, user| {
            if !done.swap(true, Ordering::SeqCst) {
                change_password_in_store(store, user);
                fail_reads.store(true, Ordering::SeqCst);
            }
        });
        store
    });
    let user = world.password_user(1, GOOD);
    let mut browser = Browser::default();
    let response = browser.post(&world, SIGN_IN, &body("user1@example.com", GOOD));
    assert_eq!(problem(&response), (500, String::from("internal")));
    // SES-11: the sign-in denied the challenge of the confirmation that it sent.
    let confirmations = other_confirmations(&world, "");
    let [confirmation] = confirmations.as_slice() else {
        panic!("the store does not have one device confirmation: {confirmations:?}");
    };
    assert!(confirmation.denied_after_sign_in.is_some());
    assert_eq!(world.ports.store.session_count(user), 0);
}

/// The Argon2id parameters of the rehash tests: stronger than [`world::SMALL`].
const STRONGER: Argon2Params = Argon2Params {
    memory_kib: 16,
    iterations: 1,
    lanes: 1,
};

/// Writes a new hash of [`GOOD`] for `user` with the conditional rehash, as a concurrent
/// correct sign-in does (CRY-9, CRD-2).
fn rehash_in_store(store: &pqauth_testkit::MemoryStore, user: pqauth_types::UserId) {
    let old = now_or_never(store.find_password(user))
        .unwrap()
        .unwrap()
        .unwrap();
    let hash = password::hash(
        &STRONGER,
        &Secret::new(String::from(GOOD)),
        None,
        &pqauth_testkit::FakeEntropy::with_seed(78),
    )
    .unwrap();
    let new = pqauth_credentials::store::StoredPassword {
        hash,
        pepper_version: None,
        reset_required_at: None,
        updated_at: old.updated_at,
    };
    assert!(
        now_or_never(store.rehash_password(user, &old.hash, &new))
            .unwrap()
            .unwrap()
    );
}

#[test]
fn crd_6_crd_2_a_rehash_by_a_concurrent_sign_in_keeps_the_session() {
    let done = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let world = World::with_config_and_store(
        |mut config| {
            config.argon2 = STRONGER;
            config
        },
        {
            let done = Arc::clone(&done);
            move |memory| {
                // Sign-in A rehashes the weak hash after sign-in B read it, one time. Thus
                // the conditional rehash of B changes no row.
                world::Hooked::new(memory, move |store, user| {
                    if !done.swap(true, Ordering::SeqCst) {
                        rehash_in_store(store, user);
                    }
                })
            }
        },
    );
    let user = world.password_user(1, GOOD);
    let mut browser = world.known_browser(user, 1);
    let response = browser.post(&world, SIGN_IN, &body("user1@example.com", GOOD));
    assert!(done.load(Ordering::SeqCst));
    assert_eq!(response.status(), 200, "{}", world::text(&response));
    assert_eq!(world.ports.store.session_count(user), 1);
}

#[test]
fn crd_6_plt_2_a_sign_in_that_a_change_refuses_records_a_failed_sign_in() {
    use pqauth_core::events::{EventKind, Outcome};
    use pqauth_core::session::AuthMethod;
    let hook = ChangeInHook::default();
    let sink = pqauth_testkit::MemoryEventSink::new();
    let world = World::with(|config| config, {
        let hook = hook.clone();
        let sink = sink.clone();
        move |builder| builder.hooks(hook).event_sink(sink)
    });
    let user = world.password_user(1, GOOD);
    let mut browser = world.known_browser(user, 1);
    *hook.0.lock().unwrap() = Some((world.ports.store.clone(), user));
    let response = browser.post(&world, SIGN_IN, &body("user1@example.com", GOOD));
    assert_eq!(
        problem(&response),
        (401, String::from("invalid_credentials"))
    );
    // PLT-2: the last sign_in event of the request is a failure of the password method.
    let sign_ins: Vec<_> = sink
        .events()
        .into_iter()
        .filter(|event| event.kind == EventKind::SignIn)
        .map(|event| (event.outcome, event.subject, event.method))
        .collect();
    assert_eq!(
        sign_ins.last(),
        Some(&(
            Outcome::Failure,
            Some(user.into()),
            Some(AuthMethod::Password)
        )),
        "{sign_ins:?}"
    );
}

/// A deny of a different device confirmation (SES-11) that a store hook sends one time, after
/// the first read of the password. Before the deny, the hook can rehash the password, as a
/// concurrent correct sign-in does (CRD-2).
#[derive(Clone, Default)]
struct DenyAfterRead(Arc<std::sync::Mutex<Option<(pqauth_http::AuthService, String, bool)>>>);

impl DenyAfterRead {
    /// The store of the feature, with the hook.
    fn store(&self, memory: pqauth_testkit::MemoryStore) -> world::Hooked {
        let slot = self.clone();
        world::Hooked::new(memory, move |store, user| {
            let job = slot.0.lock().unwrap().take();
            let Some((service, challenge_and_token, rehash)) = job else {
                return;
            };
            if rehash {
                rehash_in_store(store, user);
            }
            let (challenge, token) = challenge_and_token.split_once(' ').unwrap();
            let body = serde_json::json!({"token": token}).to_string();
            let path = format!("/v1/challenges/{challenge}/deny");
            let mut request = Browser::default().request(&path, &body);
            request
                .extensions_mut()
                .insert(pqauth_http::PeerAddress("192.0.2.30".parse().unwrap()));
            let response = now_or_never(service.handle(request)).unwrap();
            assert_eq!(response.status(), 204, "{}", world::text(&response));
        })
    }

    /// Starts a different sign-in that stops at a device confirmation, and arms the hook with
    /// the deny of its link. Gives the identifier of the denied challenge.
    fn arm(&self, world: &World, rehash: bool) -> String {
        let response = Browser::default().post(world, SIGN_IN, &body("user1@example.com", GOOD));
        assert_eq!(response.status(), 200, "{}", world::text(&response));
        let (challenge, token) = confirmation_link(world);
        *self.0.lock().unwrap() = Some((
            world.service.clone(),
            format!("{challenge} {token}"),
            rehash,
        ));
        challenge
    }

    fn ran(&self) -> bool {
        self.0.lock().unwrap().is_none()
    }
}

/// Examines that the password row of `user` has the mark of a forced reset (SES-11).
fn assert_reset_required(world: &World, user: pqauth_types::UserId) {
    let stored = now_or_never(world.ports.store.find_password(user))
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(stored.reset_required_at.is_some());
}

#[test]
fn crd_6_ses_11_a_deny_during_a_sign_in_on_a_known_device_keeps_no_session() {
    let deny = DenyAfterRead::default();
    let world = World::with_store({
        let deny = deny.clone();
        move |memory| deny.store(memory)
    });
    let user = world.password_user(1, GOOD);
    deny.arm(&world, false);
    let mut browser = world.known_browser(user, 1);
    let response = browser.post(&world, SIGN_IN, &body("user1@example.com", GOOD));
    assert!(deny.ran());
    assert_reset_required(&world, user);
    assert_eq!(
        problem(&response),
        (401, String::from("invalid_credentials"))
    );
    assert_eq!(world.ports.store.session_count(user), 0);
}

#[test]
fn crd_6_ses_11_a_deny_after_a_concurrent_rehash_keeps_no_session() {
    let deny = DenyAfterRead::default();
    let world = World::with_config_and_store(
        |mut config| {
            config.argon2 = STRONGER;
            config
        },
        {
            let deny = deny.clone();
            move |memory| deny.store(memory)
        },
    );
    let user = world.password_user(1, GOOD);
    deny.arm(&world, true);
    let mut browser = world.known_browser(user, 1);
    let response = browser.post(&world, SIGN_IN, &body("user1@example.com", GOOD));
    assert!(deny.ran());
    assert_reset_required(&world, user);
    let stored = now_or_never(world.ports.store.find_password(user))
        .unwrap()
        .unwrap()
        .unwrap();
    // CRD-2: the concurrent rehash wrote the row, and it kept the mark.
    assert!(stored.hash.as_str().contains("m=16,"));
    assert_eq!(
        problem(&response),
        (401, String::from("invalid_credentials"))
    );
    assert_eq!(world.ports.store.session_count(user), 0);
}

/// Gives the device confirmations of the store, other than `except`.
fn other_confirmations(world: &World, except: &str) -> Vec<pqauth_core::challenge::Challenge> {
    world
        .ports
        .store
        .challenges()
        .into_iter()
        .filter(|c| c.purpose == pqauth_core::challenge::ChallengePurpose::DeviceConfirmation)
        .filter(|c| c.id.to_string() != except)
        .collect()
}

#[test]
fn crd_6_ses_11_a_deny_during_a_sign_in_that_must_confirm_the_device_denies_its_challenge() {
    let deny = DenyAfterRead::default();
    let world = World::with_store({
        let deny = deny.clone();
        move |memory| deny.store(memory)
    });
    let user = world.password_user(1, GOOD);
    let denied = deny.arm(&world, false);
    let mut browser = Browser::default();
    let response = browser.post(&world, SIGN_IN, &body("user1@example.com", GOOD));
    assert!(deny.ran());
    assert_reset_required(&world, user);
    assert_eq!(
        problem(&response),
        (401, String::from("invalid_credentials"))
    );
    let confirmations = other_confirmations(&world, &denied);
    let [confirmation] = confirmations.as_slice() else {
        panic!("the store does not have one other device confirmation: {confirmations:?}");
    };
    assert!(confirmation.denied_after_sign_in.is_some());
    assert_eq!(world.ports.store.session_count(user), 0);
}

/// A world with a memory event sink (PLT-2).
fn world_with_sink() -> (World, pqauth_testkit::MemoryEventSink) {
    let sink = pqauth_testkit::MemoryEventSink::new();
    let world = World::with(|config| config, {
        let sink = sink.clone();
        move |builder| builder.event_sink(sink)
    });
    (world, sink)
}

/// The `sign_in` events after the first `from` events of `sink`, as (outcome, subject, method).
fn sign_ins_after(
    sink: &pqauth_testkit::MemoryEventSink,
    from: usize,
) -> Vec<(
    pqauth_core::events::Outcome,
    Option<pqauth_core::events::Principal>,
    Option<pqauth_core::session::AuthMethod>,
)> {
    sink.events()
        .into_iter()
        .skip(from)
        .filter(|event| event.kind == pqauth_core::events::EventKind::SignIn)
        .map(|event| (event.outcome, event.subject, event.method))
        .collect()
}

/// Examines that the events after the first `from` events contain exactly one failed
/// password sign-in about `subject`, and no address or password of the request (PLT-2).
fn assert_one_failed_sign_in(
    sink: &pqauth_testkit::MemoryEventSink,
    from: usize,
    subject: Option<pqauth_types::UserId>,
    email: &str,
    password: &str,
) {
    use pqauth_core::events::Outcome;
    use pqauth_core::session::AuthMethod;
    let sign_ins = sign_ins_after(sink, from);
    assert_eq!(
        sign_ins,
        [(
            Outcome::Failure,
            subject.map(Into::into),
            Some(AuthMethod::Password)
        )],
        "{sign_ins:?}"
    );
    let text = format!("{:?}", sink.events());
    assert!(!text.contains(email), "{text}");
    assert!(!text.contains(password), "{text}");
}

const WRONG: &str = "a wrong password, but long";

#[test]
fn plt_2_a_wrong_password_records_one_failed_sign_in() {
    let (world, sink) = world_with_sink();
    let user = world.password_user(1, GOOD);
    let response = sign_in_from(&world, 1, "user1@example.com", WRONG);
    assert_eq!(
        problem(&response),
        (401, String::from("invalid_credentials"))
    );
    assert_one_failed_sign_in(&sink, 0, Some(user), "user1@example.com", WRONG);
}

#[test]
fn plt_2_an_unknown_address_records_one_failed_sign_in_with_no_subject() {
    let (world, sink) = world_with_sink();
    let response = sign_in_from(&world, 1, "nobody@example.com", GOOD);
    assert_eq!(
        problem(&response),
        (401, String::from("invalid_credentials"))
    );
    assert_one_failed_sign_in(&sink, 0, None, "nobody@example.com", GOOD);
}

#[test]
fn plt_2_an_account_with_no_password_records_one_failed_sign_in() {
    let (world, sink) = world_with_sink();
    let user = world.user(1);
    let response = sign_in_from(&world, 1, "user1@example.com", GOOD);
    assert_eq!(
        problem(&response),
        (401, String::from("invalid_credentials"))
    );
    assert_one_failed_sign_in(&sink, 0, Some(user), "user1@example.com", GOOD);
}

#[test]
fn plt_2_a_locked_account_records_one_failed_sign_in() {
    let (world, sink) = world_with_sink();
    let user = world.password_user(1, GOOD);
    for n in 1..=10 {
        sign_in_from(&world, n, "user1@example.com", WRONG);
    }
    world.ports.clock.advance(Duration::from_mins(2));
    let from = sink.events().len();
    let response = sign_in_from(&world, 20, "user1@example.com", GOOD);
    assert_eq!(problem(&response), (429, String::from("rate_limited")));
    assert_one_failed_sign_in(&sink, from, Some(user), "user1@example.com", GOOD);
}

#[test]
fn plt_2_a_password_with_the_forced_reset_mark_records_one_failed_sign_in() {
    let (world, sink) = world_with_sink();
    let user = world.user(1);
    let row = pqauth_credentials::store::StoredPassword {
        hash: password::hash(
            &world::SMALL,
            &Secret::new(String::from(GOOD)),
            None,
            &world.ports.entropy(),
        )
        .unwrap(),
        pepper_version: None,
        reset_required_at: Some(world.now()),
        updated_at: world.now(),
    };
    now_or_never(world.ports.store.create_password(user, &row))
        .unwrap()
        .unwrap();
    let mut known = world.known_browser(user, 1);
    let response = known.post(&world, SIGN_IN, &body("user1@example.com", GOOD));
    assert_eq!(
        problem(&response),
        (401, String::from("invalid_credentials"))
    );
    assert_one_failed_sign_in(&sink, 0, Some(user), "user1@example.com", GOOD);
}

#[test]
fn plt_2_a_hook_refusal_records_exactly_one_failed_sign_in() {
    let sink = pqauth_testkit::MemoryEventSink::new();
    let world = World::with(|config| config, {
        let sink = sink.clone();
        move |builder| builder.hooks(Refuses).event_sink(sink)
    });
    let user = world.password_user(1, GOOD);
    let mut browser = world.known_browser(user, 1);
    let response = browser.post(&world, SIGN_IN, &body("user1@example.com", GOOD));
    assert_eq!(problem(&response), (403, String::from("account_disabled")));
    assert_one_failed_sign_in(&sink, 0, Some(user), "user1@example.com", GOOD);
}

#[test]
fn crd_6_plt_2_a_sign_in_that_a_change_refuses_records_exactly_one_failed_sign_in() {
    use pqauth_core::events::Outcome;
    let hook = ChangeInHook::default();
    let sink = pqauth_testkit::MemoryEventSink::new();
    let world = World::with(|config| config, {
        let hook = hook.clone();
        let sink = sink.clone();
        move |builder| builder.hooks(hook).event_sink(sink)
    });
    let user = world.password_user(1, GOOD);
    let mut browser = world.known_browser(user, 1);
    *hook.0.lock().unwrap() = Some((world.ports.store.clone(), user));
    let response = browser.post(&world, SIGN_IN, &body("user1@example.com", GOOD));
    assert_eq!(
        problem(&response),
        (401, String::from("invalid_credentials"))
    );
    let failures: Vec<_> = sign_ins_after(&sink, 0)
        .into_iter()
        .filter(|(outcome, _, _)| *outcome == Outcome::Failure)
        .collect();
    assert_eq!(
        failures,
        [(
            Outcome::Failure,
            Some(user.into()),
            Some(pqauth_core::session::AuthMethod::Password)
        )]
    );
}

/// An event sink that, while it is silent, never answers for a `sign_in` event. It keeps
/// each other event (PLT-2).
#[derive(Clone, Default)]
struct SilentForSignIn(
    pqauth_testkit::MemoryEventSink,
    Arc<std::sync::atomic::AtomicBool>,
);

impl pqauth_core::events::EventSink for SilentForSignIn {
    fn record<'a>(
        &'a self,
        event: &'a pqauth_core::events::AuditEvent,
    ) -> BoxFuture<'a, Result<(), pqauth_core::events::SinkError>> {
        if event.kind == pqauth_core::events::EventKind::SignIn && self.1.load(Ordering::SeqCst) {
            return Box::pin(core::future::pending());
        }
        self.0.record(event)
    }
}

fn world_with_silent_sink() -> (World, SilentForSignIn) {
    let sink = SilentForSignIn::default();
    let world = World::with(|config| config, {
        let sink = sink.clone();
        move |builder| builder.event_sink(sink)
    });
    (world, sink)
}

/// Sends 10 sign-ins for `email` with `password`. The sink does not answer, and the test
/// drops each request in the call of the sink. Then the lock must refuse the next sign-in
/// (ARC-7, QA-7, PLT-2).
fn assert_failures_in_a_silent_sink_start_the_lock(
    (world, sink): &(World, SilentForSignIn),
    email: &str,
    password: &str,
) {
    sink.1.store(true, Ordering::SeqCst);
    for n in 1..=10 {
        let mut request = Browser::default().request(SIGN_IN, &body(email, password));
        request
            .extensions_mut()
            .insert(PeerAddress(format!("192.0.2.{n}").parse().unwrap()));
        assert!(now_or_never(world.service.handle(request)).is_none());
    }
    sink.1.store(false, Ordering::SeqCst);
    world.ports.clock.advance(Duration::from_mins(2));
    let response = sign_in_from(world, 20, email, GOOD);
    assert_eq!(problem(&response), (429, String::from("rate_limited")));
}

#[test]
fn arc_7_plt_2_a_wrong_password_is_counted_before_a_silent_sink() {
    let world = world_with_silent_sink();
    world.0.password_user(1, GOOD);
    assert_failures_in_a_silent_sink_start_the_lock(&world, "user1@example.com", WRONG);
}

#[test]
fn arc_7_plt_2_an_unknown_address_is_counted_before_a_silent_sink() {
    let world = world_with_silent_sink();
    assert_failures_in_a_silent_sink_start_the_lock(&world, "nobody@example.com", GOOD);
}

#[test]
fn arc_7_plt_2_an_account_with_no_password_is_counted_before_a_silent_sink() {
    let world = world_with_silent_sink();
    world.0.user(1);
    assert_failures_in_a_silent_sink_start_the_lock(&world, "user1@example.com", GOOD);
}

#[test]
fn plt_2_a_correct_password_for_an_unverified_address_records_one_failed_sign_in() {
    let (world, sink) = world_with_sink();
    let user = world.unverified_password_user(1, GOOD);
    let response = Browser::default().post(&world, SIGN_IN, &body("user1@example.com", GOOD));
    assert_eq!(
        problem(&response),
        (403, String::from("email_not_verified"))
    );
    assert_one_failed_sign_in(&sink, 0, Some(user), "user1@example.com", GOOD);
}
