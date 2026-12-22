//! The scenarios of email verification at sign-up (CRD-4, CRD-2, CRD-3, CRD-7).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod world;

use std::sync::{Arc, Mutex};

use pqauth_core::contracts::{
    Contracts, KernelEvent, Listener, SecondFactorRequirement, SecondFactorRule,
};
use pqauth_core::feature::{Feature, FeatureId, RawInput, RawReply};
use pqauth_core::hooks::{
    HOOK_ERRORS, HookDecision, HookError, Hooks, Refusal, SignInCompleting, UserCreating,
    UserCreatingChanges,
};
use pqauth_core::operation::OperationId;
use pqauth_core::ports::BoxFuture;
use pqauth_core::route::Route;
use pqauth_core::{AuthError, Cx, ErrorCode};
use pqauth_credentials::store::CredentialStore;
use pqauth_crypto::password::{self, Verdict};
use pqauth_testkit::{FakeBreachChecker, now_or_never};
use pqauth_types::{Email, Secret, UserId};
use world::{Browser, SMALL, World, declared, json, problem};

const SIGN_UP: &str = "/v1/sign-up/password";
const VERIFY: &str = "/v1/email/verify";
const SESSION: &str = "__Host-pqauth.session";
const GOOD: &str = "correct horse battery staple";

/// Signs up `ada@example.com` in a new browser, and gives the browser and the token of the link.
fn signed_up(world: &World) -> (Browser, String) {
    let mut browser = Browser::default();
    let response = browser.post(
        world,
        SIGN_UP,
        r#"{"email":"ada@example.com","name":"Ada"}"#,
    );
    assert_eq!(response.status(), 202);
    (browser, world.verify_token())
}

fn body(token: &str, password: &str) -> String {
    serde_json::json!({"token": token, "password": password}).to_string()
}

fn find_user(world: &World) -> Option<pqauth_core::user::User> {
    now_or_never(
        world
            .ports
            .store
            .find_user_by_email(&Email::new("ada@example.com")),
    )
    .unwrap()
    .unwrap()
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
fn arc_8_api_10_a_hook_that_refuses_a_sign_up_gives_its_problem_document_and_no_user() {
    let world = World::with(|config| config, |builder| builder.hooks(Refuses));
    let (mut browser, token) = signed_up(&world);
    let response = browser.post(&world, VERIFY, &body(&token, GOOD));
    assert_eq!(
        problem(&response),
        (403, String::from("sign_up_not_permitted"))
    );
    assert_eq!(json(&response)["detail"], "No account for this domain.");
    assert!(declares_hook_code(
        &world,
        VERIFY,
        ErrorCode::SignUpNotPermitted
    ));
    assert!(find_user(&world).is_none());
    assert!(browser.cookie(SESSION).is_none());
}

#[test]
fn crd_4_verification_in_the_same_browser_creates_the_user_and_signs_in() {
    let world = World::new();
    let (mut browser, token) = signed_up(&world);
    let response = browser.post(&world, VERIFY, &body(&token, GOOD));
    assert_eq!(response.status(), 200, "{}", world::text(&response));
    let output = json(&response);
    assert_eq!(output["status"], "complete");
    assert_eq!(output["user"]["email"], "ada@example.com");
    assert_eq!(output["user"]["email_verified"], true);
    assert_eq!(output["user"]["name"], "Ada");
    assert!(browser.cookie(SESSION).is_some());
    assert!(browser.cookie("__Host-pqauth.challenge").is_none());
    let user = find_user(&world).unwrap();
    assert!(user.email_verified_at.is_some());
    let stored = now_or_never(world.ports.store.find_password(user.id))
        .unwrap()
        .unwrap()
        .unwrap();
    let verdict = password::verify(&stored.hash, &Secret::new(GOOD.to_owned()), None, &SMALL);
    assert_eq!(
        verdict,
        Verdict::Match {
            needs_rehash: false
        }
    );
}

#[test]
fn crd_4_verification_in_a_different_browser_sets_the_password_and_gives_no_session() {
    let world = World::new();
    let (_, token) = signed_up(&world);
    let mut other = Browser::default();
    let response = other.post(&world, VERIFY, &body(&token, GOOD));
    assert_eq!(response.status(), 200, "{}", world::text(&response));
    assert_eq!(json(&response), serde_json::json!({"status": "verified"}));
    assert!(other.cookie(SESSION).is_none());
    let user = find_user(&world).unwrap();
    assert!(
        now_or_never(world.ports.store.find_password(user.id))
            .unwrap()
            .unwrap()
            .is_some()
    );
}

#[test]
fn crd_4_with_auto_sign_in_off_the_same_browser_gets_no_session() {
    let world = World::with(
        |mut config| {
            config.auto_sign_in = false;
            config
        },
        |builder| builder,
    );
    let (mut browser, token) = signed_up(&world);
    let response = browser.post(&world, VERIFY, &body(&token, GOOD));
    assert_eq!(json(&response), serde_json::json!({"status": "verified"}));
    assert!(browser.cookie(SESSION).is_none());
}

#[test]
fn crd_4_a_password_that_the_policy_rejects_keeps_the_token_valid() {
    let world = World::new();
    let (mut browser, token) = signed_up(&world);
    let response = browser.post(&world, VERIFY, &body(&token, "too short"));
    assert_eq!(problem(&response), (422, String::from("validation_failed")));
    assert_eq!(
        json(&response)["errors"][0]["code"],
        "too_short",
        "{}",
        world::text(&response)
    );
    assert!(find_user(&world).is_none());
    let response = browser.post(&world, VERIFY, &body(&token, GOOD));
    assert_eq!(response.status(), 200, "{}", world::text(&response));
}

#[test]
fn crd_2_the_address_of_the_user_is_not_a_valid_password() {
    let world = World::new();
    let (mut browser, token) = signed_up(&world);
    let response = browser.post(&world, VERIFY, &body(&token, "ADA@example.com"));
    assert_eq!(problem(&response), (422, String::from("validation_failed")));
    assert_eq!(json(&response)["errors"][0]["code"], "same_as_email");
}

#[test]
fn crd_7_a_password_that_the_checker_finds_is_rejected() {
    let world = World::with(
        |config| config,
        |builder| builder.breach_checker(FakeBreachChecker::new([GOOD])),
    );
    let (mut browser, token) = signed_up(&world);
    let response = browser.post(&world, VERIFY, &body(&token, GOOD));
    assert_eq!(problem(&response), (422, String::from("validation_failed")));
    assert_eq!(json(&response)["errors"][0]["code"], "breached");
    assert!(find_user(&world).is_none());
}

#[test]
fn crd_7_a_failure_of_the_checker_does_not_reject_the_password() {
    let world = World::with(
        |config| config,
        |builder| builder.breach_checker(FakeBreachChecker::failing()),
    );
    let (mut browser, token) = signed_up(&world);
    let response = browser.post(&world, VERIFY, &body(&token, GOOD));
    assert_eq!(response.status(), 200, "{}", world::text(&response));
}

#[test]
fn crd_7_a_failure_of_the_checker_rejects_the_password_when_configured() {
    let world = World::with(
        |mut config| {
            config.reject_on_breach_check_failure = true;
            config
        },
        |builder| builder.breach_checker(FakeBreachChecker::failing()),
    );
    let (mut browser, token) = signed_up(&world);
    let response = browser.post(&world, VERIFY, &body(&token, GOOD));
    assert_eq!(problem(&response), (503, String::from("unavailable")));
    assert!(find_user(&world).is_none());
}

#[test]
fn crd_7_the_verify_route_declares_the_503_of_a_failed_breach_check() {
    assert!(declared(&World::new(), VERIFY).contains(&"unavailable"));
}

#[test]
fn crd_3_the_password_is_normalized_with_nfc_before_the_hash() {
    let world = World::new();
    let (mut browser, token) = signed_up(&world);
    // The decomposed form: "e" and the combining acute accent.
    let decomposed = "caf\u{65}\u{301} au lait, s'il vous pla\u{69}\u{302}t";
    let response = browser.post(&world, VERIFY, &body(&token, decomposed));
    assert_eq!(response.status(), 200, "{}", world::text(&response));
    let user = find_user(&world).unwrap();
    let stored = now_or_never(world.ports.store.find_password(user.id))
        .unwrap()
        .unwrap()
        .unwrap();
    let composed = Secret::new(String::from("caf\u{e9} au lait, s'il vous pla\u{ee}t"));
    let verdict = password::verify(&stored.hash, &composed, None, &SMALL);
    assert_eq!(
        verdict,
        Verdict::Match {
            needs_rehash: false
        }
    );
}

#[test]
fn crd_4_a_token_works_one_time_only() {
    let world = World::new();
    let (mut browser, token) = signed_up(&world);
    let response = browser.post(&world, VERIFY, &body(&token, GOOD));
    assert_eq!(response.status(), 200);
    let response = Browser::default().post(&world, VERIFY, &body(&token, GOOD));
    assert_eq!(problem(&response).1, "challenge_consumed");
}

#[test]
fn crd_4_a_token_is_valid_for_one_hour() {
    let world = World::new();
    let (mut browser, token) = signed_up(&world);
    world
        .ports
        .clock
        .advance(core::time::Duration::from_secs(3600));
    let response = browser.post(&world, VERIFY, &body(&token, GOOD));
    assert_eq!(problem(&response).1, "challenge_expired");
    assert!(find_user(&world).is_none());
}

#[test]
fn crd_4_a_new_sign_up_makes_the_earlier_token_invalid() {
    let world = World::new();
    let (mut browser, first) = signed_up(&world);
    let (_, second) = signed_up(&world);
    assert_ne!(first, second);
    let response = browser.post(&world, VERIFY, &body(&first, GOOD));
    assert_eq!(problem(&response).1, "challenge_expired");
    let response = browser.post(&world, VERIFY, &body(&second, GOOD));
    assert_eq!(response.status(), 200, "{}", world::text(&response));
}

#[test]
fn crd_4_an_unknown_token_gives_invalid_token() {
    let world = World::new();
    let (mut browser, _) = signed_up(&world);
    for token in [
        "pqc_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        "not a token",
    ] {
        let response = browser.post(&world, VERIFY, &body(token, GOOD));
        assert_eq!(problem(&response).1, "invalid_token");
    }
}

#[test]
fn crd_1_the_token_of_an_account_exists_message_never_verifies() {
    let world = World::new();
    world.user(1);
    Browser::default().post(&world, SIGN_UP, r#"{"email":"user1@example.com"}"#);
    let messages = world.messages();
    assert!(
        messages
            .iter()
            .all(|message| !format!("{message:?}").contains("pqc_"))
    );
}

/// A feature that keeps each kernel event.
struct Listening(Arc<Mutex<Vec<KernelEvent>>>);

impl Listener for Listening {
    fn on<'a>(
        &'a self,
        _cx: &'a Cx<'a>,
        event: &'a KernelEvent,
    ) -> BoxFuture<'a, Result<(), AuthError>> {
        self.0.lock().unwrap().push(event.clone());
        Box::pin(async { Ok(()) })
    }
}

impl Feature for Listening {
    fn id(&self) -> FeatureId {
        FeatureId::Admin
    }

    fn routes(&self) -> &'static [Route] {
        &[]
    }

    fn contracts(&self, reg: &mut Contracts) {
        reg.listener(Arc::new(Listening(self.0.clone())));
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
fn crd_4_the_verification_emits_user_created_and_email_verified() {
    let events = Arc::new(Mutex::new(Vec::new()));
    let log = events.clone();
    let world = World::with(
        |config| config,
        move |builder| builder.feature(Listening(log)),
    );
    let (mut browser, token) = signed_up(&world);
    browser.post(&world, VERIFY, &body(&token, GOOD));
    let user = find_user(&world).unwrap();
    let events = events.lock().unwrap().clone();
    assert_eq!(
        events[..2],
        [
            KernelEvent::UserCreated(user.id),
            KernelEvent::EmailVerified(user.id)
        ]
    );
}

#[test]
fn pol_8_the_debug_form_of_the_verification_input_hides_the_secrets() {
    let input: pqauth_credentials::verify::VerifyEmailInput =
        serde_json::from_str(&body("pqc_secret-token", GOOD)).unwrap();
    let text = format!("{input:?}");
    assert!(!text.contains("secret-token"), "{text}");
    assert!(!text.contains(GOOD), "{text}");
}

/// The action that [`Waiting`] runs during the breach check.
type Action = Arc<Mutex<Option<Box<dyn Fn() + Send + Sync>>>>;

/// A breach checker that runs an action during the check, as a slow checker lets other
/// requests and the clock move on. It finds no password.
struct Waiting(Action);

impl pqauth_core::breach::BreachChecker for Waiting {
    fn is_breached<'a>(
        &'a self,
        _password: &'a Secret<String>,
    ) -> BoxFuture<'a, Result<bool, pqauth_core::breach::BreachCheckError>> {
        if let Some(action) = self.0.lock().unwrap().as_ref() {
            action();
        }
        Box::pin(async { Ok(false) })
    }
}

/// A world with the checker [`Waiting`], and the slot of its action.
fn waiting_world() -> (World, Action) {
    let action: Action = Arc::new(Mutex::new(None));
    let slot = action.clone();
    let world = World::with(
        |config| config,
        move |builder| builder.breach_checker(Waiting(slot)),
    );
    (world, action)
}

#[test]
fn crd_4_a_token_that_expires_during_the_breach_check_creates_no_user() {
    let (world, action) = waiting_world();
    let (mut browser, token) = signed_up(&world);
    world
        .ports
        .clock
        .advance(core::time::Duration::from_mins(59));
    let clock = world.ports.clock.clone();
    *action.lock().unwrap() = Some(Box::new(move || {
        clock.advance(core::time::Duration::from_mins(2));
    }));
    let response = browser.post(&world, VERIFY, &body(&token, GOOD));
    assert_eq!(problem(&response), (410, String::from("challenge_expired")));
    assert!(find_user(&world).is_none());
}

#[test]
fn crd_4_a_new_sign_up_during_the_breach_check_ends_the_token() {
    let (world, action) = waiting_world();
    let (mut browser, token) = signed_up(&world);
    let clock = world.ports.clock.clone();
    let store = world.ports.store.clone();
    *action.lock().unwrap() = Some(Box::new(move || {
        // A second sign-up for the address ends the token one second later.
        clock.advance(core::time::Duration::from_secs(1));
        let micros = i64::try_from(pqauth_core::ports::Clock::now(&clock).as_micros()).unwrap();
        let now = pqauth_types::Timestamp::from_unix_micros(micros).unwrap();
        now_or_never(store.expire_pending_sign_ups(&Email::new("ada@example.com"), now))
            .unwrap()
            .unwrap();
    }));
    let response = browser.post(&world, VERIFY, &body(&token, GOOD));
    assert_eq!(problem(&response), (410, String::from("challenge_expired")));
    assert!(find_user(&world).is_none());
}

#[test]
fn ses_11_a_browser_with_the_binding_of_a_different_sign_up_gets_no_session() {
    let world = World::new();
    let (_, token) = signed_up(&world);
    // The other browser has a well-formed binding, but of its own sign-up.
    let mut other = Browser::default();
    let response = other.post(
        &world,
        SIGN_UP,
        r#"{"email":"bob@example.com","name":"Bob"}"#,
    );
    assert_eq!(response.status(), 202);
    assert!(other.cookie("__Host-pqauth.challenge").is_some());
    let response = other.post(&world, VERIFY, &body(&token, GOOD));
    assert_eq!(response.status(), 200, "{}", world::text(&response));
    assert_eq!(json(&response), serde_json::json!({"status": "verified"}));
    assert!(other.cookie(SESSION).is_none());
}

#[test]
fn pol_8_the_debug_form_of_a_secret_text_is_the_redacted_marker() {
    let text = pqauth_credentials::SecretText(Secret::new(String::from("hidden")));
    assert_eq!(format!("{text:?}"), "[REDACTED]");
}

/// A feature that makes a second factor necessary for each user (TFA-8).
struct Mandatory;

impl SecondFactorRequirement for Mandatory {
    fn rule<'a>(
        &'a self,
        _cx: &'a Cx<'a>,
        _user: UserId,
    ) -> BoxFuture<'a, Result<SecondFactorRule, AuthError>> {
        Box::pin(async { Ok(SecondFactorRule::Necessary) })
    }
}

impl Feature for Mandatory {
    fn id(&self) -> FeatureId {
        FeatureId::Admin
    }

    fn routes(&self) -> &'static [Route] {
        &[]
    }

    fn contracts(&self, reg: &mut Contracts) {
        reg.second_factor_requirement(Arc::new(Mandatory));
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
fn tfa_8_a_sign_up_with_a_session_must_enroll_before_the_session() {
    let world = World::with(|config| config, |builder| builder.feature(Mandatory));
    let (mut browser, token) = signed_up(&world);
    let response = browser.post(&world, VERIFY, &body(&token, GOOD));
    assert_eq!(response.status(), 200, "{}", world::text(&response));
    let output = json(&response);
    assert_eq!(output["status"], "challenge_required", "{output}");
    let methods = serde_json::json!(["totp_enrollment"]);
    assert_eq!(output["challenge"]["methods"], methods);
    assert!(browser.cookie(SESSION).is_none());
    let user = find_user(&world).unwrap();
    assert_eq!(world.ports.store.session_count(user.id), 0);
}
