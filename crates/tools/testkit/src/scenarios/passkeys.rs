//! The flows of the passkeys feature: the registration in the account, the list, the new
//! name and the deletion (PKY-9), and the sign-in (PKY-10).

use std::sync::Arc;

use pqauth_codec::base64url;
use pqauth_core::contracts::{Contracts, FirstFactorStatus};
use pqauth_core::feature::{Feature, FeatureId, RawInput, RawReply};
use pqauth_core::operation::{Operation as _, OperationId};
use pqauth_core::ports::{BoxFuture, Clock as _, ForeignAlg, ForeignKey};
use pqauth_core::route::Route;
use pqauth_core::session::{AuthMethod, MethodRecord, Session, SessionRows, Strength};
use pqauth_core::user::User;
use pqauth_core::{Auth, AuthError, Caller, Cx, ErrorCode, Store};
use pqauth_crypto::digest::sha256;
use pqauth_crypto::sig;
use pqauth_crypto::token::{self, TokenKind};
use pqauth_passkeys::store::PasskeyStore;
use pqauth_passkeys::{
    DeletePasskey, ListPasskeys, PasskeySignInOptions, PasskeySignInVerify, PasskeysConfig,
    PasskeysFeature, RegistrationOptions, RegistrationVerify, RenamePasskey,
};
use pqauth_types::{Email, Secret, SessionId, Timestamp, UserId};
use serde_json::{Value, json};

use crate::builder::{TestPorts, fixtures};
use crate::{FakeEntropy, FakeForeignVerifier, MemoryKeyValue};

/// The world of one scenario: the fake ports, the store and the `Auth` value.
struct World<S> {
    ports: TestPorts,
    store: S,
    auth: Auth,
}

/// A feature that gives each user a sign-in method outside the passkeys: a password. The
/// sessions of the scenarios have the method `password`.
struct Password;

impl FirstFactorStatus for Password {
    fn feature(&self) -> FeatureId {
        FeatureId::Credentials
    }

    fn has_first_factor<'a>(
        &'a self,
        _cx: &'a Cx<'a>,
        _user: UserId,
    ) -> BoxFuture<'a, Result<bool, AuthError>> {
        Box::pin(async { Ok(true) })
    }
}

impl Feature for Password {
    fn id(&self) -> FeatureId {
        FeatureId::Credentials
    }

    fn routes(&self) -> &'static [Route] {
        &[]
    }

    fn contracts(&self, reg: &mut Contracts) {
        reg.first_factor_status(Arc::new(Self));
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

impl<S: Store + PasskeyStore + Clone> World<S> {
    /// Makes a world where each user also has a password.
    fn new(store: S) -> Self {
        Self::with(store, true)
    }

    /// Makes a world where `password` tells if each user also has a password.
    fn with(store: S, password: bool) -> Self {
        let ports = TestPorts::new();
        let builder = Auth::builder_unchecked()
            .base_url(fixtures::BASE_URL)
            .unwrap()
            .store(store.clone())
            .keyring(fixtures::keyring())
            .runtime(ports.runtime())
            .entropy(ports.entropy())
            .mailer(ports.outbox.clone())
            .key_value(MemoryKeyValue::new(Arc::new(ports.clock.clone())));
        let config = PasskeysConfig::new("Example");
        let feature = PasskeysFeature::new(config, builder.base_url_value(), store.clone());
        let mut builder = builder.feature(feature);
        if password {
            builder = builder.feature(Password);
        }
        let auth = builder.build().unwrap();
        Self { ports, store, auth }
    }

    fn now(&self) -> Timestamp {
        let micros = i64::try_from(self.ports.clock.now().as_micros()).unwrap();
        Timestamp::from_unix_micros(micros).unwrap()
    }

    /// Writes the user `n` and a fresh session, and gives the user and the session token.
    async fn user_with_session(&self, n: u8) -> (UserId, String) {
        let now = self.now();
        let user = User {
            id: fixtures::user_id(n),
            email: Some(Email::new(format!("user{n}@example.com"))),
            email_verified_at: Some(now),
            name: Some(format!("User {n}")),
        };
        self.store.create_user(&user, now).await.unwrap();
        let secret = token::generate(TokenKind::Session, &FakeEntropy::with_seed(u64::from(n)));
        let secret = secret.unwrap();
        let later = Timestamp::from_unix_micros(now.unix_micros() + 3_600_000_000).unwrap();
        let session = Session {
            id: SessionId::new(now, [n; 10]).unwrap(),
            user_id: user.id,
            created_at: now,
            last_seen_at: now,
            idle_expires_at: later,
            absolute_expires_at: later,
            authenticated_at: now,
            assurance: 1,
            fresh_assurance: 1,
            classical: false,
            persistent: true,
            ip: None,
            user_agent: None,
        };
        let rows = SessionRows {
            token_digest: token::digest(&secret),
            methods: vec![MethodRecord {
                method: AuthMethod::Password,
                strength: Strength::Symmetric,
                at: now,
            }],
            session,
        };
        self.store.create_session(&rows).await.unwrap();
        (user.id, secret.expose_secret().to_owned())
    }

    /// Calls the operation `op` with the session token `token`. Gives the body of the reply,
    /// or the code of the error.
    async fn call(&self, token: &str, op: OperationId, body: &Value) -> Result<Value, ErrorCode> {
        let caller = Caller {
            credential: Some(Secret::new(token.to_owned())),
            ..Caller::default()
        };
        self.call_as(caller, op, body).await
    }

    /// Calls the operation `op` as `caller`. Gives the body of the reply, or the code of the
    /// error.
    async fn call_as(
        &self,
        caller: Caller,
        op: OperationId,
        body: &Value,
    ) -> Result<Value, ErrorCode> {
        let cx = Cx::resolve(&self.auth, caller).await.unwrap();
        let mut feature = self.auth.features();
        let feature = feature.find(|f| f.id() == FeatureId::Passkeys).unwrap();
        let body = body.to_string();
        let input = RawInput {
            body: body.as_bytes(),
        };
        match feature.call(&cx, op, input).await {
            Ok(reply) if reply.body == b"null" => Ok(Value::Null),
            Ok(reply) => Ok(serde_json::from_slice(&reply.body).unwrap()),
            Err(error) => Err(error.code()),
        }
    }
}

/// The ML-DSA-65 key of the test authenticator, from a fixed seed.
fn signing_key() -> sig::SigningKey {
    sig::generate(&FakeEntropy::with_seed(0x5eed)).unwrap()
}

/// The COSE key `{1: 7, 3: -49, -1: pub}` of an ML-DSA-65 key from a fixed seed.
pub(crate) fn cose_key() -> Vec<u8> {
    let key = signing_key();
    let mut cose = vec![0xa3, 0x01, 0x07, 0x03, 0x38, 0x30, 0x20, 0x59, 0x07, 0xa0];
    cose.extend(key.verifying_key().as_bytes());
    cose
}

/// The response of a test authenticator to the options `options` (PKY-1).
pub(crate) fn response(options: &Value, cose: &[u8]) -> Value {
    response_with_id(options, cose, [0xc7; 16])
}

/// The response of the test authenticator with the credential identifier `credential_id`
/// (PKY-1). A classical key makes a short authenticator data, with a short CBOR head.
pub(crate) fn response_with_id(options: &Value, cose: &[u8], credential_id: [u8; 16]) -> Value {
    let mut auth_data = sha256(b"app.example").to_vec();
    // The flags UP, UV, BE and AT, and the counter 1.
    auth_data.push(0x4d);
    auth_data.extend(1_u32.to_be_bytes());
    auth_data.extend([0x1a; 16]);
    auth_data.extend(16_u16.to_be_bytes());
    auth_data.extend(credential_id);
    auth_data.extend(cose);
    let mut object = vec![0xa3, 0x63];
    object.extend(b"fmt");
    object.push(0x64);
    object.extend(b"none");
    object.push(0x67);
    object.extend(b"attStmt");
    object.push(0xa0);
    object.push(0x68);
    object.extend(b"authData");
    if let Ok(short) = u8::try_from(auth_data.len()) {
        object.extend([0x58, short]);
    } else {
        object.push(0x59);
        object.extend(u16::try_from(auth_data.len()).unwrap().to_be_bytes());
    }
    object.extend(auth_data);
    let challenge = options["challenge"].as_str().unwrap();
    let client_data = format!(
        r#"{{"type":"webauthn.create","challenge":"{challenge}","origin":"{}"}}"#,
        fixtures::BASE_URL
    );
    let id = base64url::encode(&credential_id);
    json!({
        "id": id,
        "rawId": id,
        "type": "public-key",
        "response": {
            "clientDataJSON": base64url::encode(client_data.as_bytes()),
            "attestationObject": base64url::encode(&object),
            "transports": ["internal", "usb", "internal"],
        },
        "clientExtensionResults": {"credProps": {"rk": true}},
    })
}

/// PKY-9: a user registers a passkey, lists it, changes its name and deletes it. The store
/// keeps the exact COSE bytes, and one challenge creates one passkey.
pub async fn pky_9_scenario_a_passkey_is_registered_listed_renamed_and_deleted<S>(store: S)
where
    S: Store + PasskeyStore + Clone,
{
    let world = World::new(store);
    let (user, token) = world.user_with_session(1).await;
    let options = world
        .call(&token, RegistrationOptions::ID, &json!({}))
        .await;
    let options = options.unwrap();
    let cose = cose_key();
    let credential = response(&options, &cose);
    let body = json!({"credential": credential, "name": "Laptop"});
    let created = world.call(&token, RegistrationVerify::ID, &body).await;
    let created = created.unwrap();
    assert_eq!(created["name"], "Laptop");
    assert_eq!(created["strength"], "post_quantum");
    let again = world.call(&token, RegistrationVerify::ID, &body).await;
    assert_eq!(again.err(), Some(ErrorCode::InvalidToken));

    let stored = world.store.list_passkeys(user).await.unwrap();
    assert_eq!(stored.len(), 1);
    assert_eq!(stored[0].public_key, cose);
    assert_eq!(stored[0].credential_id, [0xc7; 16]);
    let transports: Vec<&str> = stored[0].transports.iter().map(String::as_str).collect();
    assert_eq!(transports, ["internal", "usb"]);

    let list = world.call(&token, ListPasskeys::ID, &json!({})).await;
    assert_eq!(list.unwrap(), json!({"passkeys": [created.clone()]}));
    let id = created["id"].as_str().unwrap();
    let body = json!({"id": id, "name": "Phone"});
    let renamed = world.call(&token, RenamePasskey::ID, &body).await;
    assert_eq!(renamed.unwrap()["name"], "Phone");
    let deleted = world
        .call(&token, DeletePasskey::ID, &json!({"id": id}))
        .await;
    assert_eq!(deleted, Ok(Value::Null));
    assert_eq!(world.store.list_passkeys(user).await.unwrap(), []);
}

/// The assertion of the test authenticator for the options `options`, with the counter `count`
/// and the flags UP and UV (PKY-10).
pub(crate) fn assertion(options: &Value, user: UserId, count: u32) -> Value {
    let sign = |message: &[u8]| {
        let key = signing_key();
        let signature = sig::sign(
            &key,
            sig::SigContext::WebAuthn,
            message,
            &FakeEntropy::with_seed(9),
        );
        signature.unwrap().as_bytes().to_vec()
    };
    assertion_by(options, user, count, [0xc7; 16], &sign)
}

/// The coordinates x and y of the ES256 key of the classical test authenticator (PKY-14).
const ES256_KEY: ([u8; 32], [u8; 32]) = ([0x21; 32], [0x41; 32]);

/// The COSE key `{1: 2, 3: -7, -1: 1, -2: x, -3: y}` of the classical test authenticator
/// (PKY-14).
pub(crate) fn es256_cose_key() -> Vec<u8> {
    let (x, y) = ES256_KEY;
    let mut cose = vec![0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20];
    cose.extend(x);
    cose.extend([0x22, 0x58, 0x20]);
    cose.extend(y);
    cose
}

/// The assertion of the classical test authenticator with the credential identifier
/// `credential_id` (PKY-14). pqauth has no classical signing code (POL-5). Thus the signature
/// is the signature of [`FakeForeignVerifier`], and only that fake accepts it.
pub(crate) fn es256_assertion(
    options: &Value,
    user: UserId,
    count: u32,
    credential_id: [u8; 16],
) -> Value {
    let (x, y) = ES256_KEY;
    let key = ForeignKey::P256 { x: &x, y: &y };
    let sign = |message: &[u8]| FakeForeignVerifier::signature(ForeignAlg::Es256, &key, message);
    assertion_by(options, user, count, credential_id, &sign)
}

/// The assertion of a test authenticator: the credential `credential_id`, the counter `count`,
/// the flags UP and UV, and the signature of `sign` (PKY-10).
fn assertion_by(
    options: &Value,
    user: UserId,
    count: u32,
    credential_id: [u8; 16],
    sign: &dyn Fn(&[u8]) -> Vec<u8>,
) -> Value {
    let mut auth_data = sha256(b"app.example").to_vec();
    auth_data.push(0x05);
    auth_data.extend(count.to_be_bytes());
    let challenge = options["challenge"].as_str().unwrap();
    let client_data = format!(
        r#"{{"type":"webauthn.get","challenge":"{challenge}","origin":"{}"}}"#,
        fixtures::BASE_URL
    );
    let message = [auth_data.as_slice(), &sha256(client_data.as_bytes())].concat();
    let signature = sign(&message);
    let hex = user.to_string().replace('-', "");
    let handle: Vec<u8> = (0..16)
        .map(|n| u8::from_str_radix(hex.get(2 * n..2 * n + 2).unwrap(), 16).unwrap())
        .collect();
    let id = base64url::encode(&credential_id);
    json!({
        "id": id,
        "rawId": id,
        "type": "public-key",
        "response": {
            "clientDataJSON": base64url::encode(client_data.as_bytes()),
            "authenticatorData": base64url::encode(&auth_data),
            "signature": base64url::encode(&signature),
            "userHandle": base64url::encode(&handle),
        },
    })
}

/// PKY-10: a user with only a passkey signs in with it at assurance 2. The store records the
/// use, a replay of the assertion fails, and the last passkey stays as the sign-in method.
pub async fn pky_10_scenario_a_passkey_signs_in_and_the_last_passkey_stays<S>(store: S)
where
    S: Store + PasskeyStore + Clone,
{
    let world = World::with(store, false);
    let (user, token) = world.user_with_session(1).await;
    let options = world
        .call(&token, RegistrationOptions::ID, &json!({}))
        .await;
    let credential = response(&options.unwrap(), &cose_key());
    let body = json!({"credential": credential});
    let created = world.call(&token, RegistrationVerify::ID, &body).await;
    let created = created.unwrap();

    let options = world
        .call_as(Caller::default(), PasskeySignInOptions::ID, &json!({}))
        .await;
    let options = options.unwrap();
    let challenge = options["challenge"].as_str().unwrap().to_owned();
    let browser = || Caller {
        passkey_challenge: Some(Secret::new(challenge.clone())),
        ..Caller::default()
    };
    let body = json!({"credential": assertion(&options, user, 2)});
    let signed_in = world
        .call_as(browser(), PasskeySignInVerify::ID, &body)
        .await;
    let signed_in = signed_in.unwrap();
    assert_eq!(signed_in["status"], "complete");
    assert_eq!(signed_in["session"]["methods"], json!(["passkey"]));
    assert_eq!(signed_in["session"]["assurance"], 2);
    let sessions = world.store.list_sessions(user, world.now()).await.unwrap();
    assert_eq!(sessions.len(), 2);
    let stored = world.store.list_passkeys(user).await.unwrap();
    assert_eq!(stored[0].sign_count, 2);
    assert_eq!(stored[0].last_used_at, Some(world.now()));
    let replay = world
        .call_as(browser(), PasskeySignInVerify::ID, &body)
        .await;
    assert_eq!(replay.err(), Some(ErrorCode::InvalidToken));

    let id = created["id"].as_str().unwrap();
    let deleted = world
        .call(&token, DeletePasskey::ID, &json!({"id": id}))
        .await;
    assert_eq!(deleted.err(), Some(ErrorCode::LastSignInMethod));
    assert_eq!(world.store.list_passkeys(user).await.unwrap().len(), 1);
}

/// PKY-10: the cookie `__Host-pqauth.passkey` binds the sign-in to the browser. A browser with
/// no cookie or with the cookie of a different challenge gets `wrong_browser`, and the challenge
/// stays open. Then the browser with the correct cookie signs in.
pub async fn pky_10_scenario_a_different_browser_gets_wrong_browser_and_the_challenge_stays<S>(
    store: S,
) where
    S: Store + PasskeyStore + Clone,
{
    let world = World::with(store, false);
    let (user, token) = world.user_with_session(1).await;
    let options = world
        .call(&token, RegistrationOptions::ID, &json!({}))
        .await;
    let credential = response(&options.unwrap(), &cose_key());
    let body = json!({"credential": credential});
    world
        .call(&token, RegistrationVerify::ID, &body)
        .await
        .unwrap();

    let empty = json!({});
    let sign_in_options = || world.call_as(Caller::default(), PasskeySignInOptions::ID, &empty);
    let options = sign_in_options().await.unwrap();
    // The cookie of a different browser has the challenge of its own options.
    let other = sign_in_options().await.unwrap();
    let body = json!({"credential": assertion(&options, user, 2)});
    let cookie = |value: Option<&Value>| Caller {
        passkey_challenge: value.map(|v| Secret::new(v.as_str().unwrap().to_owned())),
        ..Caller::default()
    };
    for wrong in [None, Some(&other["challenge"])] {
        let reply = world
            .call_as(cookie(wrong), PasskeySignInVerify::ID, &body)
            .await;
        assert_eq!(reply.err(), Some(ErrorCode::WrongBrowser));
    }
    let stored = world.store.list_passkeys(user).await.unwrap();
    assert_eq!(stored[0].sign_count, 1);

    let signed_in = world
        .call_as(
            cookie(Some(&options["challenge"])),
            PasskeySignInVerify::ID,
            &body,
        )
        .await;
    let signed_in = signed_in.unwrap();
    assert_eq!(signed_in["status"], "complete");
    assert_eq!(signed_in["session"]["assurance"], 2);
    let sessions = world.store.list_sessions(user, world.now()).await.unwrap();
    assert_eq!(sessions.len(), 2);
}
