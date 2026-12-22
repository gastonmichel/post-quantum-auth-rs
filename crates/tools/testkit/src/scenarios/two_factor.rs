//! The flows of the two-factor feature with a password: enrollment, sign-in with a TOTP
//! code or a recovery code, and the end of a pending second-factor challenge (TFA-1,
//! TFA-3, TFA-4, SES-11).

use core::time::Duration;
use std::sync::Arc;

use pqauth_core::contracts::FactorKind;
use pqauth_core::devices::{DenySignInInput, deny_sign_in};
use pqauth_core::feature::{FeatureId, RawInput};
use pqauth_core::mail::OutboundEmail;
use pqauth_core::operation::{Operation as _, OperationId};
use pqauth_core::ports::Clock as _;
use pqauth_core::sessions::require;
use pqauth_core::sign_in::{VerifyChallengeInput, verify_challenge};
use pqauth_core::{Auth, Cx, ErrorCode, Store};
use pqauth_credentials::email_change::{ConfirmEmailChange, RequestEmailChange};
use pqauth_credentials::reset::{RequestReset, ResetPassword};
use pqauth_credentials::sign_in::SignIn;
use pqauth_credentials::sign_up::SignUp;
use pqauth_credentials::store::CredentialStore;
use pqauth_credentials::verify::VerifyEmailAddress;
use pqauth_credentials::{Credentials, CredentialsConfig};
use pqauth_crypto::password::Argon2Params;
use pqauth_two_factor::manage::{ConfirmTotp, EnrollTotp};
use pqauth_two_factor::store::TwoFactorStore;
use pqauth_two_factor::{TwoFactor, TwoFactorConfig, base32, totp};
use pqauth_types::{ChallengeId, Timestamp, UserId};

use super::credentials::{Browser, GOOD, YieldNow, last_link, query};
use crate::MemoryKeyValue;
use crate::builder::{TestPorts, fixtures};

/// The Argon2id parameters of the scenarios: the smallest that Argon2 accepts.
const SMALL: Argon2Params = Argon2Params {
    memory_kib: 8,
    iterations: 1,
    lanes: 1,
};

/// The world of one scenario: the credentials feature and the two-factor feature on one
/// store.
struct World<S> {
    ports: TestPorts,
    auth: Auth,
    store: S,
}

/// A user with an active TOTP factor, and a browser of that user with no session.
struct Enrolled {
    user: UserId,
    secret: String,
    codes: Vec<String>,
    browser: Browser,
}

impl<S: Store + CredentialStore + TwoFactorStore + Clone> World<S> {
    fn new(store: S) -> Self {
        let ports = TestPorts::new();
        let mut config = CredentialsConfig::default();
        config.argon2 = SMALL;
        let auth = Auth::builder()
            .base_url(fixtures::BASE_URL)
            .unwrap()
            .store(store.clone())
            .keyring(fixtures::keyring())
            .runtime(ports.runtime())
            .entropy(ports.entropy())
            .mailer(ports.outbox.clone())
            .no_breach_check()
            .key_value(MemoryKeyValue::new(Arc::new(ports.clock.clone())))
            .feature(Credentials::new(config, store.clone()))
            .feature(TwoFactor::new(TwoFactorConfig::default(), store.clone()))
            .build()
            .unwrap();
        Self { ports, auth, store }
    }

    /// Calls the operation `op` of the feature `feature` from `browser`, after the
    /// requirement of its route. Gives the body of the reply, or the code of the error.
    async fn call(
        &self,
        browser: &mut Browser,
        feature: FeatureId,
        op: OperationId,
        body: &str,
    ) -> Result<serde_json::Value, ErrorCode> {
        let cx = Cx::resolve(&self.auth, browser.caller()).await.unwrap();
        let route = self
            .auth
            .routes()
            .find(|route| route.operation == op)
            .unwrap();
        require(&cx, route.requires).map_err(|error| error.code())?;
        let feature = self
            .auth
            .features()
            .find(|found| found.id() == feature)
            .unwrap();
        let input = RawInput {
            body: body.as_bytes(),
        };
        match feature.call(&cx, op, input).await {
            Ok(reply) => {
                browser.apply(reply.effects);
                Ok(serde_json::from_slice(&reply.body).unwrap())
            }
            Err(error) => Err(error.code()),
        }
    }

    async fn credentials(
        &self,
        browser: &mut Browser,
        op: OperationId,
        body: &str,
    ) -> Result<serde_json::Value, ErrorCode> {
        self.call(browser, FeatureId::Credentials, op, body).await
    }

    async fn two_factor(
        &self,
        browser: &mut Browser,
        op: OperationId,
        body: &str,
    ) -> Result<serde_json::Value, ErrorCode> {
        self.call(browser, FeatureId::TwoFactor, op, body).await
    }

    /// Runs the spawned tasks, and gives the messages of the outbox.
    async fn messages(&self) -> Vec<OutboundEmail> {
        loop {
            self.ports.spawner.run_until_idle();
            if self.ports.spawner.pending() == 0 {
                break;
            }
            YieldNow(false).await;
        }
        self.ports.outbox.messages()
    }

    /// Gives the time of the fake clock.
    fn now(&self) -> Timestamp {
        let micros = i64::try_from(self.ports.clock.now().as_micros()).unwrap();
        Timestamp::from_unix_micros(micros).unwrap()
    }

    /// Gives the TOTP code of `secret` (base32) at the time of the fake clock.
    fn code(&self, secret: &str) -> String {
        let key = base32::decode(secret).unwrap();
        let seconds = self.ports.clock.now().as_secs();
        let code = totp::code(&key, totp::step_at(seconds), totp::DIGITS).unwrap();
        code.expose_secret().clone()
    }

    /// Signs up `ada@example.com` with a password, enrolls TOTP and confirms it, then signs
    /// out. The browser keeps its known-device token (SES-10). The clock then moves to the
    /// next time step, thus the code of the confirmation is not the current code.
    async fn enrolled(&self) -> Enrolled {
        let mut browser = Browser::default();
        let body = r#"{"email":"ada@example.com","name":"Ada"}"#;
        self.credentials(&mut browser, SignUp::ID, body)
            .await
            .unwrap();
        let link = last_link(&self.messages().await, "VerifyEmail");
        let body = format!(
            r#"{{"token":"{}","password":"{GOOD}"}}"#,
            query(&link, "token")
        );
        let reply = self
            .credentials(&mut browser, VerifyEmailAddress::ID, &body)
            .await
            .unwrap();
        assert_eq!(reply["status"], "complete", "{reply}");
        let user: UserId = reply["user"]["id"].as_str().unwrap().parse().unwrap();
        let reply = self
            .two_factor(&mut browser, EnrollTotp::ID, "{}")
            .await
            .unwrap();
        let secret = reply["secret"].as_str().unwrap().to_owned();
        let body = format!(r#"{{"code":"{}"}}"#, self.code(&secret));
        let reply = self
            .two_factor(&mut browser, ConfirmTotp::ID, &body)
            .await
            .unwrap();
        let codes: Vec<String> = reply["recovery_codes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|code| code.as_str().unwrap().to_owned())
            .collect();
        assert_eq!(codes.len(), 10);
        // Sign out: the browser drops the session cookie (SES-6).
        browser.session = None;
        self.ports
            .clock
            .advance(Duration::from_secs(totp::STEP_SECONDS));
        Enrolled {
            user,
            secret,
            codes,
            browser,
        }
    }

    /// Signs in `browser` with the password. The sign-in must ask for the second factor.
    /// Gives the challenge.
    async fn pending(&self, browser: &mut Browser) -> ChallengeId {
        let body = format!(r#"{{"email":"ada@example.com","password":"{GOOD}"}}"#);
        let reply = self.credentials(browser, SignIn::ID, &body).await.unwrap();
        assert_eq!(reply["status"], "challenge_required", "{reply}");
        assert_eq!(
            reply["challenge"]["methods"],
            serde_json::json!(["totp", "recovery_code"])
        );
        reply["challenge"]["id"].as_str().unwrap().parse().unwrap()
    }

    /// Answers the challenge `id` from `browser` with `method` and `code`.
    async fn answer(
        &self,
        browser: &mut Browser,
        id: ChallengeId,
        method: FactorKind,
        code: &str,
    ) -> Result<serde_json::Value, ErrorCode> {
        let input = VerifyChallengeInput {
            method,
            token: None,
            trust_device: false,
        };
        let body = serde_json::json!({"method": method, "code": code}).to_string();
        let cx = Cx::resolve(&self.auth, browser.caller()).await.unwrap();
        let answer = RawInput {
            body: body.as_bytes(),
        };
        match verify_challenge(&cx, id, &input, answer).await {
            Ok(reply) => {
                browser.apply(reply.effects);
                Ok(serde_json::to_value(&reply.body).unwrap())
            }
            Err(error) => Err(error.code()),
        }
    }
}

/// TFA-1, TFA-3: sign-up with a password, TOTP enrollment in two calls, sign-out, then a
/// password sign-in that asks for the second factor. A TOTP code gives a session at
/// assurance 2.
pub async fn tfa_3_scenario_sign_in_with_a_password_and_a_totp_code<
    S: Store + CredentialStore + TwoFactorStore + Clone,
>(
    store: S,
) {
    let world = World::new(store);
    let mut enrolled = world.enrolled().await;
    let id = world.pending(&mut enrolled.browser).await;
    assert!(enrolled.browser.session.is_none());
    let code = world.code(&enrolled.secret);
    let reply = world
        .answer(&mut enrolled.browser, id, FactorKind::Totp, &code)
        .await
        .unwrap();
    assert_eq!(reply["status"], "complete", "{reply}");
    assert_eq!(reply["session"]["assurance"], 2);
    assert!(enrolled.browser.session.is_some());
    // TFA-3: the same code does not answer a second challenge.
    let mut again = enrolled.browser.clone();
    again.session = None;
    let id = world.pending(&mut again).await;
    assert_eq!(
        world.answer(&mut again, id, FactorKind::Totp, &code).await,
        Err(ErrorCode::InvalidCredentials)
    );
}

/// TFA-1, TFA-4: the same flow with a recovery code. The session has assurance 2, and the
/// user gets a notice with the count of the codes that remain.
pub async fn tfa_4_scenario_sign_in_with_a_password_and_a_recovery_code<
    S: Store + CredentialStore + TwoFactorStore + Clone,
>(
    store: S,
) {
    let world = World::new(store);
    let mut enrolled = world.enrolled().await;
    let id = world.pending(&mut enrolled.browser).await;
    let code = enrolled.codes[0].clone();
    let reply = world
        .answer(&mut enrolled.browser, id, FactorKind::RecoveryCode, &code)
        .await
        .unwrap();
    assert_eq!(reply["status"], "complete", "{reply}");
    assert_eq!(reply["session"]["assurance"], 2);
    let remaining: Vec<u32> = world
        .messages()
        .await
        .iter()
        .filter_map(|message| match message {
            OutboundEmail::RecoveryCodeUsed(used) => Some(used.remaining),
            _ => None,
        })
        .collect();
    assert_eq!(remaining, [9]);
    assert_eq!(world.store.count_recovery_codes(enrolled.user).await, Ok(9));
}

/// TFA-1, CRD-5: a password reset ends the pending second-factor challenge. A valid code
/// then gives no session.
pub async fn tfa_1_scenario_a_password_reset_ends_the_pending_challenge<
    S: Store + CredentialStore + TwoFactorStore + Clone,
>(
    store: S,
) {
    let world = World::new(store);
    let mut enrolled = world.enrolled().await;
    let id = world.pending(&mut enrolled.browser).await;
    let mut other = Browser::default();
    let body = r#"{"email":"ada@example.com"}"#;
    world
        .credentials(&mut other, RequestReset::ID, body)
        .await
        .unwrap();
    let link = last_link(&world.messages().await, "PasswordReset");
    let new = "a new and long enough password";
    let body = format!(
        r#"{{"token":"{}","password":"{new}"}}"#,
        query(&link, "token")
    );
    world
        .credentials(&mut other, ResetPassword::ID, &body)
        .await
        .unwrap();
    let code = world.code(&enrolled.secret);
    let result = world
        .answer(&mut enrolled.browser, id, FactorKind::Totp, &code)
        .await;
    assert!(result.is_err(), "{result:?}");
    assert!(enrolled.browser.session.is_none());
}

/// TFA-1, SES-11: a person with the password and the mailbox confirms an unknown browser,
/// and gets the second-factor challenge. The "this was not me" link of that sign-in then
/// ends the challenge. A valid code gives no session.
pub async fn tfa_1_scenario_a_deny_ends_the_pending_challenge<
    S: Store + CredentialStore + TwoFactorStore + Clone,
>(
    store: S,
) {
    let world = World::new(store);
    let enrolled = world.enrolled().await;
    let mut attacker = Browser::default();
    let body = format!(r#"{{"email":"ada@example.com","password":"{GOOD}"}}"#);
    world
        .credentials(&mut attacker, SignIn::ID, &body)
        .await
        .unwrap();
    let link = last_link(&world.messages().await, "DeviceConfirmation");
    let confirmation: ChallengeId = query(&link, "challenge").parse().unwrap();
    let input = VerifyChallengeInput {
        method: FactorKind::DeviceConfirmation,
        token: Some(query(&link, "token")),
        trust_device: false,
    };
    let cx = Cx::resolve(&world.auth, attacker.caller()).await.unwrap();
    let reply = verify_challenge(&cx, confirmation, &input, RawInput { body: b"{}" })
        .await
        .unwrap();
    attacker.apply(reply.effects);
    let reply = serde_json::to_value(&reply.body).unwrap();
    assert_eq!(reply["status"], "challenge_required", "{reply}");
    let id: ChallengeId = reply["challenge"]["id"].as_str().unwrap().parse().unwrap();
    let cx = Cx::resolve(&world.auth, Browser::default().caller())
        .await
        .unwrap();
    let input = DenySignInInput {
        token: query(&link, "token"),
    };
    deny_sign_in(&cx, confirmation, &input).await.unwrap();
    let code = world.code(&enrolled.secret);
    let result = world
        .answer(&mut attacker, id, FactorKind::Totp, &code)
        .await;
    assert!(result.is_err(), "{result:?}");
    assert!(attacker.session.is_none());
    let now = world.now();
    assert_eq!(
        world
            .store
            .list_sessions(enrolled.user, now)
            .await
            .unwrap()
            .len(),
        0
    );
}

/// TFA-7, SES-11: the user has a pending second-factor challenge on a known device. A
/// different person with the password starts a sign-in in an unknown browser. The deny of
/// that pending device confirmation also ends the challenge of the user, because the two
/// sign-ins possibly used the same password. A valid code in the browser of the challenge
/// gives no session.
pub async fn tfa_7_scenario_a_deny_of_a_pending_password_sign_in_ends_a_different_challenge<
    S: Store + CredentialStore + TwoFactorStore + Clone,
>(
    store: S,
) {
    let world = World::new(store);
    let mut enrolled = world.enrolled().await;
    let id = world.pending(&mut enrolled.browser).await;
    let mut attacker = Browser::default();
    let body = format!(r#"{{"email":"ada@example.com","password":"{GOOD}"}}"#);
    world
        .credentials(&mut attacker, SignIn::ID, &body)
        .await
        .unwrap();
    let link = last_link(&world.messages().await, "DeviceConfirmation");
    let confirmation: ChallengeId = query(&link, "challenge").parse().unwrap();
    let cx = Cx::resolve(&world.auth, Browser::default().caller())
        .await
        .unwrap();
    let input = DenySignInInput {
        token: query(&link, "token"),
    };
    deny_sign_in(&cx, confirmation, &input).await.unwrap();
    let code = world.code(&enrolled.secret);
    let result = world
        .answer(&mut enrolled.browser, id, FactorKind::Totp, &code)
        .await;
    assert_eq!(result, Err(ErrorCode::ChallengeConsumed));
    assert!(enrolled.browser.session.is_none());
}

/// TFA-1, STO-19: the deletion of the user ends the pending second-factor challenge.
pub async fn tfa_1_scenario_a_deletion_ends_the_pending_challenge<
    S: Store + CredentialStore + TwoFactorStore + Clone,
>(
    store: S,
) {
    let world = World::new(store);
    let mut enrolled = world.enrolled().await;
    let id = world.pending(&mut enrolled.browser).await;
    world.auth.users().delete(enrolled.user).await.unwrap();
    let code = world.code(&enrolled.secret);
    let result = world
        .answer(&mut enrolled.browser, id, FactorKind::Totp, &code)
        .await;
    assert!(result.is_err(), "{result:?}");
    assert!(enrolled.browser.session.is_none());
    let recovery = enrolled.codes[0].clone();
    let result = world
        .answer(
            &mut enrolled.browser,
            id,
            FactorKind::RecoveryCode,
            &recovery,
        )
        .await;
    assert!(result.is_err(), "{result:?}");
}

/// TFA-1, CRD-6: an email change ends the pending second-factor challenge.
pub async fn tfa_1_scenario_an_email_change_ends_the_pending_challenge<
    S: Store + CredentialStore + TwoFactorStore + Clone,
>(
    store: S,
) {
    let world = World::new(store);
    let mut enrolled = world.enrolled().await;
    // A session of the user asks for the change. It answers the challenge first.
    let mut owner = enrolled.browser.clone();
    let id = world.pending(&mut owner).await;
    let code = world.code(&enrolled.secret);
    world
        .answer(&mut owner, id, FactorKind::Totp, &code)
        .await
        .unwrap();
    let id = world.pending(&mut enrolled.browser).await;
    let body = r#"{"email":"ada.new@example.com"}"#;
    world
        .credentials(&mut owner, RequestEmailChange::ID, body)
        .await
        .unwrap();
    let messages = world.messages().await;
    let mut anywhere = Browser::default();
    for kind in ["EmailChangeVerify", "EmailChangeApprove"] {
        let index = messages
            .iter()
            .rposition(|message| message.type_name() == kind)
            .unwrap();
        let link = last_link(&messages[..=index], kind);
        let body = format!(r#"{{"token":"{}"}}"#, query(&link, "token"));
        world
            .credentials(&mut anywhere, ConfirmEmailChange::ID, &body)
            .await
            .unwrap();
    }
    world
        .ports
        .clock
        .advance(Duration::from_secs(totp::STEP_SECONDS));
    let code = world.code(&enrolled.secret);
    let result = world
        .answer(&mut enrolled.browser, id, FactorKind::Totp, &code)
        .await;
    assert!(result.is_err(), "{result:?}");
    assert!(enrolled.browser.session.is_none());
}
