//! A client at the token endpoint, and the verification of the tokens (OAP-12).

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use http::header::{AUTHORIZATION, CONTENT_TYPE};
use http::{HeaderMap, Method, Request};
use pqauth_admin::store::{AdminStore as _, StoredBan, Target, Written};
use pqauth_codec::base64;
use pqauth_codec::form::encode_form;
use pqauth_core::Cx;
use pqauth_core::contracts::KernelEvent;
use pqauth_core::events::AuditEvent;
use pqauth_core::ports::BoxFuture;
use pqauth_core::session::{SessionRows, SessionStore as _};
use pqauth_core::sessions::emit;
use pqauth_core::signer::{SignInput, Signer, SignerError, SignerKey};
use pqauth_core::store::TokenDigest;
use pqauth_crypto::sig::{self, Signature, SigningKey, VerifyingKey};
use pqauth_crypto::token::{self, SecretToken, TokenKind};
use pqauth_http::{AuthService, Buffered, PeerAddress};
use pqauth_oauth_provider::store::{
    LiveAccessToken, OAuthProviderStore as _, StoredGrant, StoredRefreshToken,
};
use pqauth_testkit::{FakeEntropy, now_or_never};
use pqauth_tokens::AuthTokens as _;
use pqauth_tokens::jose::{Claims, JoseError, KeySet, Verifier};
use pqauth_types::UserId;
use serde_json::{Map, Value};

use super::flow::{API, CALLBACK, Client, Params, Visitor};
use super::{ISSUER, World};

pub const TOKEN: &str = "/oauth2/token";
/// The verifier of RFC 7636, appendix B.
pub const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
/// The challenge of RFC 7636, appendix B.
pub const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
/// The scopes of a request with each kind of token, and with a session.
pub const SCOPES: &str = "openid email project:read";
/// The same scopes with `offline_access`.
pub const OFFLINE: &str = "openid email project:read offline_access";

pub const INVALID_REQUEST: (u16, &str) = (400, "invalid_request");
pub const INVALID_CLIENT: (u16, &str) = (401, "invalid_client");
pub const INVALID_GRANT: (u16, &str) = (400, "invalid_grant");
pub const INVALID_SCOPE: (u16, &str) = (400, "invalid_scope");
pub const INVALID_TARGET: (u16, &str) = (400, "invalid_target");
pub const UNAUTHORIZED_CLIENT: (u16, &str) = (400, "unauthorized_client");
pub const UNSUPPORTED_GRANT_TYPE: (u16, &str) = (400, "unsupported_grant_type");
pub const TEMPORARILY_UNAVAILABLE: (u16, &str) = (503, "temporarily_unavailable");
pub const SERVER_ERROR: (u16, &str) = (500, "server_error");

/// A response of the token endpoint.
#[derive(Debug, Clone)]
pub struct Tokens {
    pub status: u16,
    pub headers: HeaderMap,
    pub body: Value,
    /// The text of the body.
    pub text: Vec<u8>,
}

impl Tokens {
    /// Gives the status and the code of an error. An error has no token.
    pub fn error(&self) -> (u16, &str) {
        assert!(self.body.get("access_token").is_none(), "{self:?}");
        (self.status, self.body["error"].as_str().unwrap_or_default())
    }

    /// Makes sure that the response has tokens.
    pub fn ok(self) -> Self {
        assert_eq!(self.status, 200, "{self:?}");
        self
    }

    pub fn text(&self, name: &str) -> &str {
        let value = self.body[name].as_str();
        value.unwrap_or_else(|| panic!("no {name}: {self:?}"))
    }

    pub fn access(&self) -> &str {
        self.text("access_token")
    }

    pub fn refresh(&self) -> &str {
        self.text("refresh_token")
    }

    pub fn id(&self) -> &str {
        self.text("id_token")
    }

    pub fn scope(&self) -> &str {
        self.text("scope")
    }

    pub fn has(&self, name: &str) -> bool {
        self.body.get(name).is_some()
    }
}

/// The value of the header of a client with `client_secret_basic`.
pub fn basic(id: &str, secret: &str) -> String {
    let encode = |text: &str| encode_form([("", text)])[1..].to_owned();
    let pair = format!("{}:{}", encode(id), encode(secret));
    format!("Basic {}", base64::encode(pair.as_bytes()))
}

/// A form with these fields.
pub fn form(fields: &[(&str, &str)]) -> Params {
    let owned = |(name, value): &(&str, &str)| ((*name).to_owned(), (*value).to_owned());
    Params(fields.iter().map(owned).collect())
}

/// The form that exchanges a code, with each necessary value.
pub fn code_form(code: &str) -> Params {
    form(&[
        ("grant_type", "authorization_code"),
        ("code", code),
        ("code_verifier", VERIFIER),
        ("redirect_uri", CALLBACK),
    ])
}

pub fn refresh_form(token: &str) -> Params {
    form(&[("grant_type", "refresh_token"), ("refresh_token", token)])
}

pub fn credentials_form() -> Params {
    form(&[("grant_type", "client_credentials")])
}

fn digest(kind: TokenKind, text: &str) -> TokenDigest {
    token::digest(&SecretToken::parse(kind, text).unwrap())
}

fn token_request(params: &Params, authorization: Option<&str>) -> Request<Buffered> {
    let mut request = Request::builder()
        .method(Method::POST)
        .uri(TOKEN)
        .header(CONTENT_TYPE, "application/x-www-form-urlencoded");
    if let Some(value) = authorization {
        request = request.header(AUTHORIZATION, value);
    }
    let body = Buffered::from(params.encode().into_bytes());
    request.body(body).unwrap()
}

fn handle(service: &AuthService, mut request: Request<Buffered>) -> Tokens {
    let address = PeerAddress("192.0.2.10".parse().unwrap());
    request.extensions_mut().insert(address);
    let response = now_or_never(service.handle(request)).expect("the request waits for nothing");
    Tokens {
        status: response.status().as_u16(),
        headers: response.headers().clone(),
        body: serde_json::from_slice(response.body().bytes()).unwrap_or_default(),
        text: response.body().bytes().to_vec(),
    }
}

/// Sends the form to `service`, for a request that comes during a different one.
pub fn send(service: &AuthService, params: &Params, authorization: &str) -> Tokens {
    handle(service, token_request(params, Some(authorization)))
}

impl World {
    /// Sends the form with the header `Authorization`.
    pub fn token_with(&self, params: &Params, authorization: Option<&str>) -> Tokens {
        self.send_token(token_request(params, authorization))
    }

    pub fn send_token(&self, request: Request<Buffered>) -> Tokens {
        handle(&self.service, request)
    }

    /// Sends the form as `client` does: with its secret, or with its `client_id`.
    pub fn token(&self, client: &Client, params: &Params) -> Tokens {
        if client.secret.is_empty() {
            return self.token_with(&params.clone().set("client_id", &client.id), None);
        }
        self.token_with(params, Some(&basic(&client.id, &client.secret)))
    }

    /// Gives a code of a new session of `user` for the resource [`API`], with `scope`.
    pub fn new_code(&self, client: &Client, user: UserId, scope: &str) -> String {
        self.visitor(user).code(self, &request(client, scope))
    }

    /// Gives the tokens of a new session of the user 2 for the resource [`API`].
    pub fn tokens(&self, client: &Client, scope: &str) -> Tokens {
        let user = self.user(2, &[]);
        let code = self.new_code(client, user, scope);
        self.token(client, &code_form(&code)).ok()
    }

    pub fn refresh(&self, client: &Client, token: &str) -> Tokens {
        self.token(client, &refresh_form(token))
    }

    pub fn verify(&self, token: &str, typ: &str, audience: &str) -> Result<Value, JoseError> {
        let request = Request::builder().uri("/v1/jwks");
        let keys = Visitor::new().send(self, request.body(Buffered::empty()).unwrap());
        let keys = String::from_utf8(keys.body().bytes().to_vec()).unwrap();
        let verifier = Verifier::builder()
            .issuer(ISSUER)
            .audience(audience)
            .token_type(typ)
            .keys(KeySet::from_json(&keys).unwrap())
            .clock(Arc::new(self.ports.clock.clone()))
            .build()
            .unwrap();
        // The verifier examines the claims, and the payload gives each claim.
        let _: Claims<Map<String, Value>> = verifier.verify(token)?;
        let payload = token.split('.').nth(1).unwrap();
        let payload = pqauth_codec::base64url::decode(payload).unwrap();
        Ok(serde_json::from_slice(&payload).unwrap())
    }

    /// Gives the claims of a JWT access token for `audience`.
    pub fn access_claims(&self, token: &str, audience: &str) -> Value {
        self.verify(token, "at+jwt", audience).unwrap()
    }

    pub fn id_claims(&self, client: &Client, token: &str) -> Value {
        self.verify(token, "JWT", &client.id).unwrap()
    }

    /// Finds the rows of a refresh token.
    pub fn stored(&self, refresh: &str) -> Option<(StoredRefreshToken, StoredGrant)> {
        let digest = digest(TokenKind::OAuthRefresh, refresh);
        now_or_never(self.ports.store.find_refresh_token(&digest))
            .unwrap()
            .unwrap()
    }

    pub fn is_revoked(&self, refresh: &str) -> bool {
        let found = self.stored(refresh);
        found.is_none_or(|(_, grant)| grant.revoked_at.is_some())
    }

    /// Finds an opaque access token that operates now.
    pub fn live(&self, access: &str) -> Option<LiveAccessToken> {
        let digest = digest(TokenKind::OAuthAccess, access);
        now_or_never(self.ports.store.find_access_token(&digest, self.at(0)))
            .unwrap()
            .unwrap()
    }

    /// Gives a browser with a session that has two factors.
    pub fn visitor_with_second_factor(&self, user: UserId) -> Visitor {
        let visitor = Visitor::new();
        *visitor.session.borrow_mut() = self.session(user, true).cookie;
        visitor
    }

    /// Writes a ban of `seconds`, with no event. The sessions of the user stay.
    pub fn ban_with_sessions(&self, user: UserId, seconds: i64) {
        let store = &self.ports.store;
        let sessions = now_or_never(store.list_sessions(user, self.at(0))).unwrap();
        let ban = StoredBan {
            reason: String::from("x"),
            banned_by: None,
            created_at: self.at(0),
            expires_at: Some(self.at(seconds)),
        };
        let target = Target {
            user,
            roles: &[],
            authority: None,
            seen: None,
        };
        let written = now_or_never(store.ban_user(target, &ban)).unwrap();
        assert!(matches!(written, Ok(Written::Done(_))), "{written:?}");
        for (session, methods) in sessions.unwrap() {
            let rows = SessionRows {
                token_digest: TokenDigest::from_bytes([200; 32]),
                session,
                methods,
            };
            now_or_never(store.create_session(&rows)).unwrap().unwrap();
        }
    }

    /// Emits a kernel event, as the kernel or a feature does.
    pub fn emit(&self, event: &KernelEvent) {
        let cx = Cx::system(&self.auth);
        now_or_never(emit(&cx, event)).expect("the listeners wait for nothing");
    }

    /// Gives the events of a reused refresh token.
    pub fn reuse_events(&self) -> Vec<AuditEvent> {
        let mut events = self.events.events();
        events.retain(|event| {
            let kind = serde_json::to_value(&event.kind).unwrap();
            kind.get("refresh_token_reused").is_some()
        });
        events
    }
}

/// The authorization request for the resource [`API`], with the challenge of [`VERIFIER`].
pub fn request(client: &Client, scope: &str) -> Params {
    Params::new(client)
        .set("code_challenge", CHALLENGE)
        .set("scope", scope)
        .set("resource", API)
        .set("nonce", "n-1")
}

type Hook = Box<dyn FnMut() + Send>;

/// An external signer with one key (CRY-13). It can fail, and a test can change a row while it
/// signs.
#[derive(Clone, Default)]
pub struct FakeSigner {
    pub is_down: Arc<AtomicBool>,
    hook: Arc<Mutex<Option<Hook>>>,
}

impl FakeSigner {
    fn key() -> SigningKey {
        sig::generate(&FakeEntropy::with_seed(77)).unwrap()
    }

    pub fn set_down(&self, down: bool) {
        self.is_down.store(down, Ordering::Relaxed);
    }

    /// Runs `hook` at the next signature.
    pub fn at_next_signature(&self, hook: impl FnMut() + Send + 'static) {
        *self.hook.lock().unwrap() = Some(Box::new(hook));
    }

    /// Makes a world whose tokens feature uses this signer.
    pub fn world(&self) -> World {
        let signer = self.clone();
        let world = World::with(|parts| parts.tokens.signer = Some(Arc::new(signer)));
        now_or_never(world.auth.tokens().register_key("key"))
            .unwrap()
            .unwrap();
        world
    }
}

impl Signer for FakeSigner {
    fn public_key<'a>(
        &'a self,
        _key: SignerKey<'a>,
    ) -> BoxFuture<'a, Result<VerifyingKey, SignerError>> {
        Box::pin(async { Ok(Self::key().verifying_key()) })
    }

    fn sign<'a>(
        &'a self,
        _key: SignerKey<'a>,
        input: SignInput<'a>,
    ) -> BoxFuture<'a, Result<Signature, SignerError>> {
        Box::pin(async move {
            let hook = self.hook.lock().unwrap().take();
            if let Some(mut hook) = hook {
                hook();
            }
            if self.is_down.load(Ordering::Relaxed) {
                return Err(SignerError::Unavailable);
            }
            let entropy = FakeEntropy::with_seed(78);
            let signature = sig::sign(&Self::key(), input.context(), input.message(), &entropy);
            signature.map_err(|_| SignerError::Unavailable)
        })
    }
}
