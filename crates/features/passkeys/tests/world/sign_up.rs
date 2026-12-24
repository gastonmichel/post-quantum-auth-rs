//! The world of a sign-up with a passkey (PKY-13). The real credentials feature sends the link
//! of the sign-up.

use core::sync::atomic::AtomicBool;
use std::sync::Arc;

use pqauth_codec::origin::TrustedOrigins;
use pqauth_core::challenge::{Challenge, ChallengePurpose};
use pqauth_core::mail::OutboundEmail;
use pqauth_core::user::User;
use pqauth_credentials::store::PendingSignUp;
use pqauth_credentials::store::{CredentialStore as _, StoredPassword};
use pqauth_credentials::{Credentials, CredentialsConfig};
use pqauth_crypto::password::Argon2Params;
use pqauth_crypto::token::{self, TokenKind};
use pqauth_http::{AuthService, ClientAddressSource};
use pqauth_passkeys::{PasskeysConfig, PasskeysFeature};
use pqauth_testkit::{FakeEntropy, MemoryEventSink, MemoryStore, TestPorts, now_or_never};
use pqauth_types::{ChallengeId, Email, Secret, UserId};
use serde_json::{Value, json};

use super::hooks::{HookedStore, Hooks};
use super::{Anonymous, Builder, PasskeyFactor, World};

/// Small Argon2id parameters, thus a test with a password is fast.
const SMALL: Argon2Params = Argon2Params {
    memory_kib: 8,
    iterations: 1,
    lanes: 1,
};

/// The cookie that binds a sign-up to its browser (CRD-4).
pub const BINDING: &str = "__Host-pqauth.challenge";

/// The browser of a sign-up: the binding cookie and the token of the link.
#[derive(Debug, Clone)]
pub struct Link {
    /// The value of the binding cookie, or `None` for a different browser.
    pub binding: Option<String>,
    /// The token of the link in the message.
    pub token: String,
}

impl Link {
    /// The same link in a different browser.
    pub fn elsewhere(&self) -> Self {
        Self {
            binding: None,
            token: self.token.clone(),
        }
    }
}

impl World {
    /// Makes a world with the credentials feature and the setting `sign_up_with_passkey` on.
    pub fn sign_up() -> Self {
        Self::sign_up_with(|_| {}, |_| {}, |builder, _| builder)
    }

    /// Makes a world of a sign-up with a change of the configuration of the passkeys, of the
    /// credentials and of the builder. `configure` also gets the store.
    pub fn sign_up_with(
        passkeys: impl FnOnce(&mut PasskeysConfig),
        credentials: impl FnOnce(&mut CredentialsConfig),
        configure: impl FnOnce(Builder, &MemoryStore) -> Builder,
    ) -> Self {
        let ports = TestPorts::new();
        let mut config = PasskeysConfig::new("Example");
        config.sign_up_with_passkey = true;
        passkeys(&mut config);
        let events = MemoryEventSink::new();
        let builder = pqauth_testkit::builder(&ports)
            .unwrap()
            .entropy(FakeEntropy::with_seed(1))
            .event_sink(events.clone())
            .no_breach_check();
        let hooks = Hooks::default();
        let store = HookedStore {
            inner: ports.store.clone(),
            hooks: hooks.clone(),
        };
        let feature = PasskeysFeature::new(config, builder.base_url_value(), store);
        let mut settings = CredentialsConfig::default();
        settings.argon2 = SMALL;
        credentials(&mut settings);
        let builder = builder
            .feature(feature)
            .feature(Credentials::new(settings, ports.store.clone()));
        let auth = configure(builder, &ports.store).build().unwrap();
        let service = AuthService::builder(auth.clone())
            .client_address(ClientAddressSource::Socket)
            .bearer_transport(TrustedOrigins::default())
            .mount("/auth")
            .build()
            .unwrap();
        Self {
            other_method: Arc::new(AtomicBool::new(false)),
            ports,
            auth,
            service,
            events,
            hooks,
            factor: PasskeyFactor::default(),
        }
    }

    /// Starts the sign-up of `email` in a new browser, and gives the link of the message.
    pub fn start_sign_up(&self, email: &str, name: Option<&str>) -> Link {
        self.start_invited_sign_up(email, name, None)
    }

    /// Starts the sign-up of `email` with the invitation `invitation` in a new browser, and gives
    /// the link of the message (ORG-3).
    pub fn start_invited_sign_up(
        &self,
        email: &str,
        name: Option<&str>,
        invitation: Option<&str>,
    ) -> Link {
        let mut body = json!({"email": email});
        if let Some(name) = name {
            body["name"] = json!(name);
        }
        if let Some(invitation) = invitation {
            body["invitation"] = json!(invitation);
        }
        let started = self.anonymous("/v1/sign-up/password", &body, None);
        assert_eq!(started.answer.status, 202, "{:?}", started.answer.body);
        Link {
            binding: started.cookie(BINDING),
            token: self.link_token(),
        }
    }

    /// Writes the user `n` with the address `user{n}@example.com`, which is not verified, and the
    /// password `password` (CRD-4).
    pub fn unverified_password_user(&self, n: u8, password: &str) -> UserId {
        let id = pqauth_testkit::fixtures::user_id(n);
        self.ports.store.insert_user(User {
            id,
            email: Some(Email::new(format!("user{n}@example.com"))),
            email_verified_at: None,
            name: Some(format!("User {n}")),
        });
        let secret = Secret::new(password.to_owned());
        let hash = pqauth_crypto::password::hash(&SMALL, &secret, None, &self.ports.entropy());
        let row = StoredPassword {
            hash: hash.unwrap(),
            pepper_version: None,
            reset_required_at: None,
            updated_at: self.now(),
        };
        now_or_never(self.ports.store.create_password(id, &row))
            .unwrap()
            .unwrap();
        id
    }

    /// Writes the link `n` of a sign-up of `email` in the store, with no request, and gives it
    /// (CRD-4). Thus a test can have a link in the closed mode.
    pub fn stored_link(&self, n: u8, email: &str) -> Link {
        let entropy = FakeEntropy::with_seed(0x11_00 + u64::from(n));
        let link = token::generate(TokenKind::OneTime, &entropy).unwrap();
        let binding = token::generate(TokenKind::OneTime, &entropy).unwrap();
        let now = self.now();
        let challenge = Challenge {
            id: ChallengeId::new(now, [n; 10]).unwrap(),
            purpose: ChallengePurpose::EmailVerification,
            user_id: None,
            secret_digest: Some(token::digest(&link)),
            attempts: 0,
            max_attempts: 5,
            created_at: now,
            expires_at: pqauth_types::Timestamp::from_unix_micros(
                now.unix_micros() + 3_600_000_000,
            )
            .unwrap(),
            consumed_at: None,
            denied_after_sign_in: None,
        };
        let pending = PendingSignUp {
            email: Email::new(email),
            name: None,
            invitation_digest: None,
            binding_digest: token::digest(&binding),
        };
        now_or_never(
            self.ports
                .store
                .replace_pending_sign_up(&challenge, &pending),
        )
        .unwrap()
        .unwrap();
        Link {
            binding: Some(binding.expose_secret().to_owned()),
            token: link.expose_secret().to_owned(),
        }
    }

    /// Gives the token of the last `VerifyEmail` message.
    pub fn link_token(&self) -> String {
        let messages = self.messages();
        let Some(OutboundEmail::VerifyEmail(message)) = messages.last() else {
            panic!("the outbox has no VerifyEmail message");
        };
        let query = message.link.split_once('?').unwrap().1;
        let token = query
            .split('&')
            .find_map(|pair| pair.strip_prefix("token="));
        token.unwrap().to_owned()
    }

    /// Sends a POST request of the browser of `link` to `path` with `body`.
    pub fn link_request(&self, link: &Link, path: &str, body: &Value) -> Anonymous {
        let cookie = link
            .binding
            .as_ref()
            .map(|value| format!("{BINDING}={value}"));
        self.anonymous(path, body, cookie.as_deref())
    }

    /// Asks for the creation options of a sign-up with the token of `link` (PKY-13).
    pub fn sign_up_options(&self, link: &Link) -> Anonymous {
        let body = json!({"token": link.token});
        self.link_request(link, "/v1/sign-up/passkey/options", &body)
    }

    /// Sends the response `credential` of a sign-up with the token of `link` (PKY-13).
    pub fn sign_up_verify(&self, link: &Link, credential: &Value, name: Option<&str>) -> Anonymous {
        let mut body = json!({"token": link.token, "credential": credential});
        if let Some(name) = name {
            body["name"] = json!(name);
        }
        self.link_request(link, "/v1/sign-up/passkey/verify", &body)
    }
}
