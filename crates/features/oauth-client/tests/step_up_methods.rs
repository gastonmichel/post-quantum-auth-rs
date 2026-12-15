//! Each method in the member `methods` of `reauthentication_required` completes a step-up
//! (SES-5). The world has each feature that gives a step-up method.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod world;

use core::time::Duration;
use std::collections::BTreeSet;

use http::Method;
use pqauth_core::mail::OutboundEmail;
use pqauth_core::ports::Clock as _;
use pqauth_credentials::store::{CredentialStore as _, StoredPassword};
use pqauth_credentials::{Credentials, CredentialsConfig};
use pqauth_crypto::password::{self, Argon2Params};
use pqauth_passwordless::{Passwordless, PasswordlessConfig};
use pqauth_two_factor::{TwoFactor, TwoFactorConfig, base32, totp};
use pqauth_types::Secret;
use serde_json::{Value, json};
use world::{Browser, WELCOME, World, location, problem, run, sent};

const PASSWORD: &str = "correct horse battery staple";

const ARGON2: Argon2Params = Argon2Params {
    memory_kib: 8,
    iterations: 1,
    lanes: 1,
};

/// A world with each feature that gives a step-up method.
fn complete_world() -> World {
    World::with(
        |_| {},
        |builder, ports| {
            let mut config = CredentialsConfig::default();
            config.argon2 = ARGON2;
            let store = &ports.store;
            builder
                .no_breach_check()
                .feature(Credentials::new(config, store.clone()))
                .feature(Passwordless::new(
                    PasswordlessConfig::default(),
                    store.clone(),
                ))
                .feature(TwoFactor::new(TwoFactorConfig::default(), store.clone()))
        },
    )
}

/// A person with a session that is not fresh, and the secrets of the person.
struct Person {
    world: World,
    browser: Browser,
    totp_secret: String,
    recovery_code: String,
}

impl Person {
    /// A person with only the provider GitHub and a verified address.
    fn with_a_provider() -> Self {
        let world = complete_world();
        world.github_with(5, "octo@example.com", true);
        let mut browser = Browser::default();
        assert_eq!(browser.sign_in(&world, "github"), WELCOME);
        world.ports.clock.advance(Duration::from_mins(20));
        Self {
            world,
            browser,
            totp_secret: String::new(),
            recovery_code: String::new(),
        }
    }

    /// A person with a password and a second factor.
    fn with_a_password_and_a_second_factor() -> Self {
        let world = complete_world();
        let user = world.user(1, true);
        let secret = Secret::new(PASSWORD.to_owned());
        let stored = StoredPassword {
            hash: password::hash(&ARGON2, &secret, None, &world.ports.entropy()).unwrap(),
            pepper_version: None,
            reset_required_at: None,
            updated_at: world.now(),
        };
        run(world.ports.store.create_password(user, &stored)).unwrap();
        let browser = world.session_browser(user, 1);
        let mut person = Self {
            world,
            browser,
            totp_secret: String::new(),
            recovery_code: String::new(),
        };
        let enrolled = person.post("/v1/two-factor/totp/enroll", &json!({}));
        person.totp_secret = enrolled["secret"].as_str().unwrap().to_owned();
        let code = json!({ "code": person.code() });
        let confirmed = person.post("/v1/two-factor/totp/confirm", &code);
        let first = confirmed["recovery_codes"][0].as_str().unwrap();
        person.recovery_code = first.to_owned();
        person.world.ports.clock.advance(Duration::from_mins(20));
        person
    }

    fn code(&self) -> String {
        let key = base32::decode(&self.totp_secret).unwrap();
        let step = totp::step_at(self.world.ports.clock.now().as_secs());
        let code = totp::code(&key, step, totp::DIGITS).unwrap();
        code.expose_secret().clone()
    }

    /// Sends a POST request that must succeed, and gives the body of the response.
    fn post(&mut self, path: &str, body: &Value) -> Value {
        let body = body.to_string();
        let response = self.browser.call(&self.world, Method::POST, path, &body);
        let body = world::json(&response);
        assert!(response.status().is_success(), "{path}: {body}");
        body
    }

    /// Gives the list of the refusal of a route that must have a fresh session.
    fn methods(&mut self) -> Vec<String> {
        let path = "/v1/sessions";
        let response = self.browser.call(&self.world, Method::GET, path, "");
        assert_eq!(
            problem(&response),
            (403, "reauthentication_required".into())
        );
        serde_json::from_value(world::json(&response)["methods"].clone()).unwrap()
    }

    /// Does the complete step-up with `method`.
    fn step_up(&mut self, method: &str) {
        match method {
            "password" => {
                let body = json!({ "method": method, "password": PASSWORD });
                self.post("/v1/reauthenticate", &body);
            }
            "totp" => {
                let body = json!({ "method": method, "code": self.code() });
                self.post("/v1/reauthenticate", &body);
            }
            "recovery_code" => {
                let body = json!({ "method": method, "code": self.recovery_code });
                self.post("/v1/reauthenticate", &body);
            }
            "email_link" => {
                self.post("/v1/reauthenticate/email", &json!({}));
                while self.world.ports.spawner.run_until_idle() > 0 {}
                let messages = self.world.ports.outbox.messages();
                let Some(OutboundEmail::ReauthenticationLink(message)) = messages.last() else {
                    panic!("no ReauthenticationLink message: {messages:?}");
                };
                let token = message.link.split_once("?token=").unwrap().1;
                let body = json!({ "token": token });
                self.post("/v1/reauthenticate/email/complete", &body);
            }
            "provider" => {
                let path = "/v1/reauthenticate/oauth/github";
                let body = json!({ "redirect_to": "/welcome", "error_redirect_to": "/oops" });
                let body = body.to_string();
                let response = self.browser.call(&self.world, Method::POST, path, &body);
                let sent = sent(&response);
                let state = sent.get("state");
                let response = self.browser.come_back(&self.world, "github", state);
                assert_eq!(location(&response), WELCOME);
            }
            // Add the step-up of each new method here.
            _ => panic!("the list has the method {method}, and this test does not know it"),
        }
    }
}

#[test]
fn ses_5_the_server_accepts_each_method_in_the_list_of_the_methods() {
    let mut accepted = BTreeSet::new();
    for person in [
        Person::with_a_provider,
        Person::with_a_password_and_a_second_factor,
    ] {
        for method in person().methods() {
            let mut person = person();
            person.step_up(&method);
            let path = "/v1/sessions";
            let response = person.browser.call(&person.world, Method::GET, path, "");
            assert_eq!(response.status(), 200, "{method}");
            accepted.insert(method);
        }
    }
    let all = [
        "email_link",
        "password",
        "provider",
        "recovery_code",
        "totp",
    ];
    assert!(accepted.iter().eq(all), "{accepted:?}");
}
