//! The flow of an ML-DSA passkey as a second factor and for a step-up (PKY-12): the
//! credentials feature, the two-factor feature and the passkeys feature on one store.
//!
//! The same world also runs the sign-up with a passkey (PKY-13), the deny of a completed
//! sign-in (PKY-11) and the classical passkey (PKY-14).

use std::sync::Arc;

use pqauth_core::contracts::FactorKind;
use pqauth_core::devices::{DenySignInInput, deny_sign_in};
use pqauth_core::feature::{FeatureId, RawInput};
use pqauth_core::mail::OutboundEmail;
use pqauth_core::operation::{Operation as _, OperationId};
use pqauth_core::ports::Clock as _;
use pqauth_core::sessions::{ReauthenticateInput, reauthenticate, require};
use pqauth_core::sign_in::{VerifyChallengeInput, verify_challenge};
use pqauth_core::{Auth, Caller, Cx, ErrorCode, Store};
use pqauth_credentials::sign_in::SignIn;
use pqauth_credentials::sign_up::SignUp;
use pqauth_credentials::store::CredentialStore;
use pqauth_credentials::verify::VerifyEmailAddress;
use pqauth_credentials::{Credentials, CredentialsConfig};
use pqauth_crypto::password::Argon2Params;
use pqauth_passkeys::store::PasskeyStore;
use pqauth_passkeys::{
    ListPasskeys, PasskeyFactorOptions, PasskeySignInOptions, PasskeySignInVerify,
    PasskeyStepUpOptions, PasskeysConfig, PasskeysFeature, RegistrationOptions, RegistrationVerify,
    SignUpOptions, SignUpVerify,
};
use pqauth_two_factor::manage::EnablePasskey;
use pqauth_two_factor::store::TwoFactorStore;
use pqauth_two_factor::{TwoFactor, TwoFactorConfig};
use pqauth_types::{ChallengeId, Timestamp, UserId};
use serde_json::{Value, json};

use super::credentials::{Browser, GOOD, YieldNow, last_link, query};
use super::passkeys::{
    assertion, cose_key, es256_assertion, es256_cose_key, response, response_with_id,
};
use crate::builder::{TestPorts, fixtures};
use crate::{FakeForeignVerifier, MemoryKeyValue};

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
        Self::with(store, |_| {})
    }

    /// Makes the world with a change of the configuration of the passkeys.
    fn with(store: S, change: impl FnOnce(&mut PasskeysConfig)) -> Self {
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
        let mut config = PasskeysConfig::new("Example");
        change(&mut config);
        let passkeys = PasskeysFeature::new(config, builder.base_url_value(), store.clone());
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

    /// Gives the time of the fake clock.
    fn now(&self) -> Timestamp {
        let micros = i64::try_from(self.ports.clock.now().as_micros()).unwrap();
        Timestamp::from_unix_micros(micros).unwrap()
    }

    /// Registers a passkey with the COSE key `cose` and the credential `id` from `browser`.
    /// Gives the passkey record.
    async fn register(&self, browser: &mut Browser, cose: &[u8], id: [u8; 16]) -> Value {
        let passkeys = FeatureId::Passkeys;
        let options = self
            .call(browser, passkeys, RegistrationOptions::ID, &json!({}))
            .await
            .unwrap();
        let body = json!({"credential": response_with_id(&options, cose, id)});
        let created = self
            .call(browser, passkeys, RegistrationVerify::ID, &body)
            .await;
        created.unwrap()
    }

    /// Answers the device confirmation of the link `link` from `browser` (SES-10).
    async fn confirm_device(&self, browser: &mut Browser, link: &str) -> Value {
        let id: ChallengeId = query(link, "challenge").parse().unwrap();
        let token = query(link, "token");
        let input = VerifyChallengeInput {
            method: FactorKind::DeviceConfirmation,
            token: Some(token.clone()),
            trust_device: false,
        };
        let body = json!({"method": "device_confirmation", "token": token}).to_string();
        let cx = Cx::resolve(&self.auth, browser.caller()).await.unwrap();
        let answer = RawInput {
            body: body.as_bytes(),
        };
        let reply = verify_challenge(&cx, id, &input, answer).await.unwrap();
        browser.apply(reply.effects);
        serde_json::to_value(&reply.body).unwrap()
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
    let mut second = browser.clone();
    let reply = world.answer(&mut browser, id, &credential).await.unwrap();
    assert_eq!(reply["status"], "complete", "{reply}");
    assert_eq!(reply["session"]["assurance"], 2);
    assert_eq!(reply["session"]["methods"], json!(["password", "passkey"]));
    let again = world.answer(&mut second, id, &credential).await;
    assert!(again.is_err(), "{again:?}");
    let stored = world.store.list_passkeys(user).await.unwrap();
    assert_eq!(stored[0].sign_count, 2);

    // A step-up later than the sign-in: it writes the time of the fresh proof and rotates the
    // token, and the old token stops (SES-3, SES-5).
    world
        .ports
        .clock
        .advance(core::time::Duration::from_mins(1));
    let session = reply["session"]["id"].as_str().unwrap().to_owned();
    let mut old = browser.clone();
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
    let list = ListPasskeys::ID;
    let stopped = world.call(&mut old, passkeys, list, &Value::Null).await;
    assert_eq!(stopped.err(), Some(ErrorCode::Unauthenticated));
    assert_ne!(browser.session, old.session);
    let sessions = world.store.list_sessions(user, world.now()).await.unwrap();
    let found = sessions.iter().find(|(s, _)| s.id.to_string() == session);
    let found = &found.unwrap().0;
    assert_eq!(found.authenticated_at, world.now());
    assert_eq!(found.fresh_assurance, 2);
    let listed = world.call(&mut browser, passkeys, list, &Value::Null).await;
    assert!(listed.is_ok(), "{listed:?}");
    let again = world.step_up(&mut browser, &credential).await;
    assert_eq!(again.err(), Some(ErrorCode::InvalidCredentials));
    let stored = world.store.list_passkeys(user).await.unwrap();
    assert_eq!(stored[0].sign_count, 3);
}

/// PKY-13, CRD-4: a person starts the sign-up with the address, gets the link, and registers an
/// ML-DSA passkey in place of a password. The browser that signed up gets a session with the
/// method `passkey`. The link of a second person, used in a different browser, creates the user
/// with no session.
pub async fn pky_13_scenario_a_passkey_signs_up_and_only_the_same_browser_gets_a_session<S>(
    store: S,
) where
    S: Store + CredentialStore + TwoFactorStore + PasskeyStore + Clone,
{
    let world = World::with(store, |config| config.sign_up_with_passkey = true);
    let passkeys = FeatureId::Passkeys;
    for (n, same_browser) in [(1_u8, true), (2, false)] {
        let mut browser = Browser::default();
        let email = format!("user{n}@example.com");
        let body = json!({"email": email, "name": format!("User {n}")});
        let reply = world
            .call(&mut browser, FeatureId::Credentials, SignUp::ID, &body)
            .await
            .unwrap();
        assert_eq!(reply["status"], "verification_required", "{reply}");
        let link = last_link(&world.messages().await, "VerifyEmail");
        let token = query(&link, "token");
        let body = json!({"token": token});
        let options = world
            .call(&mut browser, passkeys, SignUpOptions::ID, &body)
            .await
            .unwrap();
        let credential = response_with_id(&options, &cose_key(), [n; 16]);
        let mut verifier = if same_browser {
            browser.clone()
        } else {
            Browser::default()
        };
        let body = json!({"token": token, "credential": credential});
        let reply = world
            .call(&mut verifier, passkeys, SignUpVerify::ID, &body)
            .await
            .unwrap();
        assert_eq!(reply["user"]["email"], email.as_str(), "{reply}");
        assert_eq!(reply["user"]["email_verified"], true);
        let user: UserId = reply["user"]["id"].as_str().unwrap().parse().unwrap();
        if same_browser {
            assert_eq!(reply["status"], "complete", "{reply}");
            assert_eq!(reply["session"]["methods"], json!(["passkey"]));
            assert_eq!(reply["session"]["assurance"], 2);
            assert!(verifier.session.is_some());
        } else {
            assert_eq!(reply["status"], "verified", "{reply}");
            assert_eq!(reply.get("session"), None, "{reply}");
            assert_eq!(verifier.session, None);
        }
        let stored = world.store.list_passkeys(user).await.unwrap();
        assert_eq!(stored.len(), 1);
        assert_eq!(stored[0].credential_id, [n; 16]);
        assert_eq!(world.store.find_password(user).await.unwrap(), None);
        // The link is single-use.
        let again = world
            .call(
                &mut Browser::default(),
                passkeys,
                SignUpOptions::ID,
                &json!({"token": token}),
            )
            .await;
        assert!(again.is_err(), "{again:?}");
    }
}

/// PKY-11, SES-11: an attacker with the password confirms a new browser and registers a passkey.
/// The "this was not me" link of that completed sign-in deletes the new passkey and the sessions.
/// The passkey from before the sign-in stays.
pub async fn pky_11_scenario_a_deny_after_a_completed_sign_in_deletes_the_new_passkey<S>(store: S)
where
    S: Store + CredentialStore + TwoFactorStore + PasskeyStore + Clone,
{
    let world = World::new(store);
    let (user, mut owner) = world.signed_up().await;
    world.register(&mut owner, &cose_key(), [1; 16]).await;
    world
        .ports
        .clock
        .advance(core::time::Duration::from_mins(1));

    let mut attacker = Browser::default();
    let body = json!({"email": "ada@example.com", "password": GOOD});
    let reply = world
        .call(&mut attacker, FeatureId::Credentials, SignIn::ID, &body)
        .await
        .unwrap();
    assert_eq!(reply["status"], "challenge_required", "{reply}");
    let link = last_link(&world.messages().await, "DeviceConfirmation");
    let reply = world.confirm_device(&mut attacker, &link).await;
    assert_eq!(reply["status"], "complete", "{reply}");
    world.register(&mut attacker, &cose_key(), [2; 16]).await;
    let stored = world.store.list_passkeys(user).await.unwrap();
    assert_eq!(stored.len(), 2);

    let id: ChallengeId = query(&link, "challenge").parse().unwrap();
    let cx = Cx::resolve(&world.auth, Caller::default()).await.unwrap();
    let input = DenySignInInput {
        token: query(&link, "token"),
    };
    deny_sign_in(&cx, id, &input).await.unwrap();
    let stored = world.store.list_passkeys(user).await.unwrap();
    let kept: Vec<_> = stored.iter().map(|p| p.credential_id.clone()).collect();
    assert_eq!(kept, [vec![1; 16]]);
    let list = world
        .call(
            &mut attacker,
            FeatureId::Passkeys,
            ListPasskeys::ID,
            &json!({}),
        )
        .await;
    assert_eq!(list.err(), Some(ErrorCode::Unauthenticated));
    let sessions = world.store.list_sessions(user, world.now()).await.unwrap();
    assert_eq!(sessions.len(), 0);
}

/// PKY-14, PKY-8, SES-4: a user registers an ES256 passkey and turns it on as the second
/// factor. The passkey cannot sign in alone: the answer gives `second_factor_only`. After the
/// password, the passkey completes the sign-in, and the session has the classical mark.
pub async fn pky_14_scenario_a_classical_passkey_is_only_a_second_factor<S>(store: S)
where
    S: Store + CredentialStore + TwoFactorStore + PasskeyStore + Clone,
{
    let verifier = FakeForeignVerifier::new();
    let world = World::with(store, |config| {
        config.classical_verifier = Some(Arc::new(verifier.clone()));
    });
    let (user, mut browser) = world.signed_up().await;
    let passkeys = FeatureId::Passkeys;
    let options = world
        .call(&mut browser, passkeys, RegistrationOptions::ID, &json!({}))
        .await
        .unwrap();
    let algorithms: Vec<_> = options["pubKeyCredParams"]
        .as_array()
        .unwrap()
        .iter()
        .map(|parameter| parameter["alg"].as_i64().unwrap())
        .collect();
    assert_eq!(algorithms, [-49, -50, -48, -8, -7]);
    let body = json!({"credential": response(&options, &es256_cose_key())});
    let created = world
        .call(&mut browser, passkeys, RegistrationVerify::ID, &body)
        .await
        .unwrap();
    assert_eq!(created["strength"], "classical", "{created}");
    world
        .call(
            &mut browser,
            FeatureId::TwoFactor,
            EnablePasskey::ID,
            &Value::Null,
        )
        .await
        .unwrap();

    // PKY-8: the classical passkey does not sign in alone.
    let mut other = Browser::default();
    let options = world
        .call(&mut other, passkeys, PasskeySignInOptions::ID, &json!({}))
        .await
        .unwrap();
    assert!(other.passkey.is_some());
    let body = json!({"credential": es256_assertion(&options, user, 2, [0xc7; 16])});
    let alone = world
        .call(&mut other, passkeys, PasskeySignInVerify::ID, &body)
        .await;
    assert_eq!(alone.err(), Some(ErrorCode::SecondFactorOnly));
    assert_eq!(other.session, None);

    browser.session = None;
    let body = json!({"email": "ada@example.com", "password": GOOD});
    let reply = world
        .call(&mut browser, FeatureId::Credentials, SignIn::ID, &body)
        .await
        .unwrap();
    assert_eq!(reply["status"], "challenge_required", "{reply}");
    let id: ChallengeId = reply["challenge"]["id"].as_str().unwrap().parse().unwrap();
    let body = json!({"id": id.to_string()});
    let options = world
        .call(&mut browser, passkeys, PasskeyFactorOptions::ID, &body)
        .await
        .unwrap();
    let credential = es256_assertion(&options, user, 3, [0xc7; 16]);
    let reply = world.answer(&mut browser, id, &credential).await.unwrap();
    assert_eq!(reply["status"], "complete", "{reply}");
    assert_eq!(reply["session"]["methods"], json!(["password", "passkey"]));
    let session = reply["session"]["id"].as_str().unwrap();
    let sessions = world.store.list_sessions(user, world.now()).await.unwrap();
    let found = sessions.iter().find(|(s, _)| s.id.to_string() == session);
    assert!(found.unwrap().0.classical);
    assert!(verifier.verifications() >= 2);
}
