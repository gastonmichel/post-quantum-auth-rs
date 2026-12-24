//! The flow of an ML-DSA passkey as a second factor and for a step-up (PKY-12): the
//! credentials feature, the two-factor feature and the passkeys feature on one store.

use std::sync::Arc;

use pqauth_core::contracts::FactorKind;
use pqauth_core::feature::{FeatureId, RawInput};
use pqauth_core::mail::OutboundEmail;
use pqauth_core::operation::{Operation as _, OperationId};
use pqauth_core::sessions::{ReauthenticateInput, reauthenticate, require};
use pqauth_core::sign_in::{VerifyChallengeInput, verify_challenge};
use pqauth_core::{Auth, Cx, ErrorCode, Store};
use pqauth_credentials::sign_in::SignIn;
use pqauth_credentials::sign_up::SignUp;
use pqauth_credentials::store::CredentialStore;
use pqauth_credentials::verify::VerifyEmailAddress;
use pqauth_credentials::{Credentials, CredentialsConfig};
use pqauth_crypto::password::Argon2Params;
use pqauth_passkeys::store::PasskeyStore;
use pqauth_passkeys::{
    PasskeyFactorOptions, PasskeyStepUpOptions, PasskeysConfig, PasskeysFeature,
    RegistrationOptions, RegistrationVerify,
};
use pqauth_two_factor::manage::EnablePasskey;
use pqauth_two_factor::store::TwoFactorStore;
use pqauth_two_factor::{TwoFactor, TwoFactorConfig};
use pqauth_types::{ChallengeId, UserId};
use serde_json::{Value, json};

use super::credentials::{Browser, GOOD, YieldNow, last_link, query};
use super::passkeys::{assertion, cose_key, response};
use crate::MemoryKeyValue;
use crate::builder::{TestPorts, fixtures};

/// The Argon2id parameters of the scenario: the smallest that Argon2 accepts.
const SMALL: Argon2Params = Argon2Params {
    memory_kib: 8,
    iterations: 1,
    lanes: 1,
};

/// The world of the scenario: the three features on one store.
struct World<S> {
    ports: TestPorts,
    auth: Auth,
    store: S,
}

impl<S: Store + CredentialStore + TwoFactorStore + PasskeyStore + Clone> World<S> {
    fn new(store: S) -> Self {
        let ports = TestPorts::new();
        let mut credentials = CredentialsConfig::default();
        credentials.argon2 = SMALL;
        let builder = Auth::builder()
            .base_url(fixtures::BASE_URL)
            .unwrap()
            .store(store.clone())
            .keyring(fixtures::keyring())
            .runtime(ports.runtime())
            .entropy(ports.entropy())
            .mailer(ports.outbox.clone())
            .no_breach_check()
            .key_value(MemoryKeyValue::new(Arc::new(ports.clock.clone())));
        let passkeys = PasskeysFeature::new(
            PasskeysConfig::new("Example"),
            builder.base_url_value(),
            store.clone(),
        );
        let auth = builder
            .feature(Credentials::new(credentials, store.clone()))
            .feature(TwoFactor::new(TwoFactorConfig::default(), store.clone()))
            .feature(passkeys)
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
        body: &Value,
    ) -> Result<Value, ErrorCode> {
        let cx = Cx::resolve(&self.auth, browser.caller()).await.unwrap();
        let route = self.auth.routes().find(|route| route.operation == op);
        require(&cx, route.unwrap().requires).map_err(|error| error.code())?;
        let feature = self.auth.features().find(|found| found.id() == feature);
        let body = body.to_string();
        let input = RawInput {
            body: body.as_bytes(),
        };
        match feature.unwrap().call(&cx, op, input).await {
            Ok(reply) => {
                browser.apply(reply.effects);
                Ok(serde_json::from_slice(&reply.body).unwrap())
            }
            Err(error) => Err(error.code()),
        }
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

    /// Signs up `ada@example.com` with a password. Gives the user and a browser with a
    /// fresh session.
    async fn signed_up(&self) -> (UserId, Browser) {
        let mut browser = Browser::default();
        let body = json!({"email": "ada@example.com", "name": "Ada"});
        self.call(&mut browser, FeatureId::Credentials, SignUp::ID, &body)
            .await
            .unwrap();
        let link = last_link(&self.messages().await, "VerifyEmail");
        let body = json!({"token": query(&link, "token"), "password": GOOD});
        let reply = self
            .call(
                &mut browser,
                FeatureId::Credentials,
                VerifyEmailAddress::ID,
                &body,
            )
            .await
            .unwrap();
        assert_eq!(reply["status"], "complete", "{reply}");
        let user = reply["user"]["id"].as_str().unwrap().parse().unwrap();
        (user, browser)
    }

    /// Answers the challenge `id` from `browser` with the assertion `credential`.
    async fn answer(
        &self,
        browser: &mut Browser,
        id: ChallengeId,
        credential: &Value,
    ) -> Result<Value, ErrorCode> {
        let input = VerifyChallengeInput {
            method: FactorKind::Passkey,
            token: None,
            trust_device: false,
        };
        let body = json!({"method": "passkey", "credential": credential}).to_string();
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

    /// Does a step-up of the session of `browser` with the assertion `credential` (SES-5).
    async fn step_up(&self, browser: &mut Browser, credential: &Value) -> Result<Value, ErrorCode> {
        let input = ReauthenticateInput {
            method: FactorKind::Passkey,
        };
        let body = json!({"method": "passkey", "credential": credential}).to_string();
        let cx = Cx::resolve(&self.auth, browser.caller()).await.unwrap();
        let answer = RawInput {
            body: body.as_bytes(),
        };
        match reauthenticate(&cx, &input, answer).await {
            Ok(reply) => {
                browser.apply(reply.effects);
                Ok(serde_json::to_value(&reply.body).unwrap())
            }
            Err(error) => Err(error.code()),
        }
    }
}

/// PKY-12, SES-5: a user signs up with a password, registers an ML-DSA passkey, and selects
/// it as the second factor. A password sign-in then asks for the passkey, and the answer of
/// the software authenticator gives assurance 2. A replay of the answer fails. Then the same
/// passkey does a step-up of the session.
pub async fn pky_12_scenario_a_passkey_is_the_second_factor_and_does_a_step_up<S>(store: S)
where
    S: Store + CredentialStore + TwoFactorStore + PasskeyStore + Clone,
{
    let world = World::new(store);
    let (user, mut browser) = world.signed_up().await;
    let passkeys = FeatureId::Passkeys;
    let options = world
        .call(&mut browser, passkeys, RegistrationOptions::ID, &json!({}))
        .await
        .unwrap();
    let body = json!({"credential": response(&options, &cose_key())});
    world
        .call(&mut browser, passkeys, RegistrationVerify::ID, &body)
        .await
        .unwrap();
    let codes = world
        .call(
            &mut browser,
            FeatureId::TwoFactor,
            EnablePasskey::ID,
            &Value::Null,
        )
        .await
        .unwrap();
    assert_eq!(codes["recovery_codes"].as_array().unwrap().len(), 10);

    // Sign out: the browser drops the session cookie and keeps its known device (SES-10).
    browser.session = None;
    let body = json!({"email": "ada@example.com", "password": GOOD});
    let reply = world
        .call(&mut browser, FeatureId::Credentials, SignIn::ID, &body)
        .await
        .unwrap();
    assert_eq!(reply["status"], "challenge_required", "{reply}");
    let methods = &reply["challenge"]["methods"];
    assert_eq!(methods, &json!(["passkey", "recovery_code"]));
    let id: ChallengeId = reply["challenge"]["id"].as_str().unwrap().parse().unwrap();
    let body = json!({"id": id.to_string()});
    let options = world
        .call(&mut browser, passkeys, PasskeyFactorOptions::ID, &body)
        .await
        .unwrap();
    let credential = assertion(&options, user, 2);
    let mut replay = browser.clone();
    let reply = world.answer(&mut browser, id, &credential).await.unwrap();
    assert_eq!(reply["status"], "complete", "{reply}");
    assert_eq!(reply["session"]["assurance"], 2);
    assert_eq!(reply["session"]["methods"], json!(["password", "passkey"]));
    let again = world.answer(&mut replay, id, &credential).await;
    assert!(again.is_err(), "{again:?}");
    let stored = world.store.list_passkeys(user).await.unwrap();
    assert_eq!(stored[0].sign_count, 2);

    let options = world
        .call(
            &mut browser,
            passkeys,
            PasskeyStepUpOptions::ID,
            &Value::Null,
        )
        .await
        .unwrap();
    let credential = assertion(&options, user, 3);
    let reply = world.step_up(&mut browser, &credential).await.unwrap();
    assert_eq!(reply["session"]["assurance"], 2, "{reply}");
    let again = world.step_up(&mut browser, &credential).await;
    assert_eq!(again.err(), Some(ErrorCode::InvalidCredentials));
    let stored = world.store.list_passkeys(user).await.unwrap();
    assert_eq!(stored[0].sign_count, 3);
}
