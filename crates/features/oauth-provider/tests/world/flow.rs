//! A browser that goes through an authorization: the endpoint of the client, the routes of the
//! page, and the cookie that binds them (OAP-7).

use core::cell::RefCell;
use core::time::Duration;
use std::collections::BTreeMap;

use http::header::{AUTHORIZATION, CONTENT_TYPE, COOKIE, LOCATION, ORIGIN, SET_COOKIE};
use http::{Method, Request, Response};
use pqauth_codec::base64url;
use pqauth_codec::form::encode_form;
use pqauth_core::session::{Rotation, SESSION_COOKIE, SessionStore as _};
use pqauth_core::sign_in::OAUTH_AUTHORIZE_COOKIE;
use pqauth_core::store::TokenDigest;
use pqauth_crypto::token::{self, SecretToken, TokenKind};
use pqauth_http::{Buffered, PeerAddress};
use pqauth_oauth_provider::store::{AuthorizationCode, OAuthProviderStore as _, StoredConsent};
use pqauth_testkit::{FakeEntropy, fixtures, now_or_never};
use pqauth_types::{OAuthClientId, OAuthResourceId, UserId};
use serde_json::{Value, json};

use super::{Answer, Browser, World, confidential, with};

pub const AUTHORIZE: &str = "/oauth2/authorize";
pub const REQUESTS: &str = "/v1/oauth/requests";
/// The URL of the authorization page.
pub const PAGE: &str = "https://app.example/authorize";
pub const CALLBACK: &str = "https://app.example.com/callback";
pub const API: &str = "https://api.example.com";
pub const STATE: &str = "state value&x=%2F+~";

/// The PKCE challenge of the tests: 32 bytes.
pub fn pkce() -> String {
    base64url::encode(&[7; 32])
}

/// A client with the scopes of the provider and of the resource [`API`].
pub struct Client {
    pub id: String,
    pub path: String,
    pub resource: String,
    pub resource_path: String,
    /// The secret. It is empty for a public client.
    pub secret: String,
    pub admin: Browser,
}

impl World {
    /// Writes the administrator 1, the resource [`API`] and a client.
    pub fn client(&self) -> Client {
        self.client_with(|body| body)
    }

    /// Writes the administrator 1, the resource [`API`] and a client from the changed body.
    pub fn client_with(&self, change: impl FnOnce(Value) -> Value) -> Client {
        let admin = self.administrator(1, &["admin"]);
        let (resource_path, resource) = admin.resource(self, API);
        let scopes = json!({"scopes": ["project:read", "project:write"]});
        assert_eq!(admin.patch(self, &resource_path, &scopes).status, 200);
        let body = with(confidential(), "resources", json!([resource]));
        let scopes = json!(["openid", "email", "offline_access", "project:read", "other"]);
        let body = change(with(body, "scopes", scopes));
        let (path, created) = admin.client(self, &body);
        Client {
            id: created["client"]["client_id"].as_str().unwrap().to_owned(),
            secret: created["client_secret"]
                .as_str()
                .unwrap_or_default()
                .to_owned(),
            path,
            resource,
            resource_path,
            admin,
        }
    }

    /// Writes a session of the user `user`, and gives a browser with it.
    pub fn visitor(&self, user: UserId) -> Visitor {
        let visitor = Visitor::new();
        visitor.sign_in(self, user);
        visitor
    }

    /// Finds the row of a code.
    pub fn code(&self, text: &str) -> Option<(UserId, AuthorizationCode)> {
        let parsed = SecretToken::parse(TokenKind::OneTime, text).unwrap();
        let digest = token::digest(&parsed);
        let found = now_or_never(self.ports.store.find_authorization_code(&digest)).unwrap();
        found.unwrap().map(|(challenge, code)| {
            assert_eq!(challenge.created_at, self.at(0));
            assert_eq!(challenge.expires_at, self.at(60));
            assert!(challenge.consumed_at.is_none());
            (challenge.user_id.unwrap(), code)
        })
    }

    pub fn consent(
        &self,
        user: UserId,
        client: &Client,
        resource: Option<&str>,
    ) -> Option<StoredConsent> {
        let resource = resource.map(|id| id.parse::<OAuthResourceId>().unwrap());
        let client: OAuthClientId = client.id.parse().unwrap();
        let found = self.ports.store.find_consent(user, client, resource);
        now_or_never(found).unwrap().unwrap()
    }

    /// Gives the name of each consent event, with its payload.
    pub fn consent_events(&self) -> Vec<(String, Value)> {
        let events = self.events.events().into_iter();
        let events = events.filter_map(|event| {
            let kind = serde_json::to_value(&event.kind).unwrap();
            let (name, payload) = kind.as_object()?.iter().next()?;
            name.starts_with("consent_")
                .then(|| (name.clone(), payload.clone()))
        });
        events.collect()
    }
}

/// The parameters of a request. A test changes, removes and adds them.
#[derive(Clone)]
pub struct Params(pub Vec<(String, String)>);

impl Params {
    /// A correct request with each necessary parameter and with a state.
    pub fn new(client: &Client) -> Self {
        Self::with_redirect(client, CALLBACK)
    }

    pub fn with_redirect(client: &Client, redirect_uri: &str) -> Self {
        let fields = [
            ("client_id", client.id.as_str()),
            ("redirect_uri", redirect_uri),
            ("response_type", "code"),
            ("code_challenge", &pkce()),
            ("code_challenge_method", "S256"),
            ("scope", "openid"),
            ("state", STATE),
        ];
        let owned = |(name, value): (&str, &str)| (name.to_owned(), value.to_owned());
        Self(fields.map(owned).to_vec())
    }

    pub fn without(mut self, name: &str) -> Self {
        self.0.retain(|(other, _)| other != name);
        self
    }

    pub fn set(self, name: &str, value: &str) -> Self {
        self.without(name).add(name, value)
    }

    pub fn add(mut self, name: &str, value: &str) -> Self {
        self.0.push((name.to_owned(), value.to_owned()));
        self
    }

    pub fn encode(&self) -> String {
        encode_form(
            self.0
                .iter()
                .map(|(name, value)| (name.as_str(), value.as_str())),
        )
    }
}

/// The answer of the authorization endpoint.
#[derive(Debug, Clone)]
pub struct Redirect {
    pub status: u16,
    pub location: String,
    pub cookies: Vec<String>,
    pub body: Vec<u8>,
}

impl Redirect {
    /// The target without its query.
    pub fn target(&self) -> &str {
        target(&self.location)
    }

    pub fn query(&self) -> BTreeMap<String, String> {
        query(&self.location)
    }

    /// Gives the identifier of the request. The redirect must go to the page with no error.
    pub fn request(&self) -> String {
        assert_eq!((self.status, self.target()), (303, PAGE), "{self:?}");
        let query = self.query();
        assert_eq!(query.len(), 1, "{self:?}");
        query["request_id"].clone()
    }
}

pub fn target(location: &str) -> &str {
    location.split('?').next().unwrap()
}

/// Reads the query of a URL. No name can occur two times.
pub fn query(location: &str) -> BTreeMap<String, String> {
    let (_, text) = location.split_once('?').unwrap_or((location, ""));
    let mut found = BTreeMap::new();
    for pair in text.split('&').filter(|pair| !pair.is_empty()) {
        let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
        let decode =
            |text: &str| pqauth_codec::percent::percent_decode(&text.replace('+', " ")).unwrap();
        assert_eq!(
            found.insert(decode(name), decode(value)),
            None,
            "{location}"
        );
    }
    found
}

/// Gives the query as text pairs, to compare it.
pub fn pairs(location: &str) -> Vec<(String, String)> {
    query(location).into_iter().collect()
}

/// A browser: its session and its cookie of the authorization requests.
#[derive(Default)]
pub struct Visitor {
    pub session: RefCell<Option<String>>,
    pub cookie: RefCell<Option<String>>,
    pub key: RefCell<Option<String>>,
}

impl Visitor {
    pub fn new() -> Self {
        Self::default()
    }

    /// Writes an API key of `user`, and gives a script that sends it.
    pub fn with_key(world: &World, user: UserId) -> Self {
        let visitor = Self::new();
        *visitor.key.borrow_mut() = world.script(user).key;
        visitor
    }

    /// Writes a new session of `user`. The time of the authentication is now.
    pub fn sign_in(&self, world: &World, user: UserId) {
        *self.session.borrow_mut() = world.session(user, false).cookie;
    }

    fn session_digest(&self) -> TokenDigest {
        let session = self.session.borrow();
        let parsed = SecretToken::parse(TokenKind::Session, session.as_deref().unwrap());
        token::digest(&parsed.unwrap())
    }

    /// Does the write of a step-up (SES-5): the same session, a new token, and the time of the
    /// authentication is now.
    pub fn step_up(&self, world: &World) {
        let store = &world.ports.store;
        let old = self.session_digest();
        let found = now_or_never(store.find_session(&old, world.at(0))).unwrap();
        let (session, _) = found.unwrap().unwrap();
        let seed = 9_000 + u64::from(world.next_row());
        let secret = token::generate(TokenKind::Session, &FakeEntropy::with_seed(seed)).unwrap();
        let rotation = Rotation {
            new_digest: token::digest(&secret),
            method: None,
            authenticated_at: world.at(0),
            assurance: session.assurance,
            fresh_assurance: session.fresh_assurance,
            classical: false,
        };
        let rotated = now_or_never(store.rotate_session(session.id, &old, &rotation));
        assert_eq!(rotated, Some(Ok(true)));
        *self.session.borrow_mut() = Some(secret.expose_secret().to_owned());
    }

    pub fn send(&self, world: &World, mut request: Request<Buffered>) -> Response<Buffered> {
        let mut jar = Vec::new();
        if let Some(token) = &*self.session.borrow() {
            jar.push(format!("{SESSION_COOKIE}={token}"));
        }
        if let Some(value) = &*self.cookie.borrow() {
            jar.push(format!("{OAUTH_AUTHORIZE_COOKIE}={value}"));
        }
        if !jar.is_empty() {
            let value = jar.join("; ").parse().unwrap();
            request.headers_mut().insert(COOKIE, value);
        }
        if let Some(key) = &*self.key.borrow() {
            let value = format!("Bearer {key}").parse().unwrap();
            request.headers_mut().insert(AUTHORIZATION, value);
        }
        let address = PeerAddress("192.0.2.10".parse().unwrap());
        request.extensions_mut().insert(address);
        now_or_never(world.service.handle(request)).expect("the request waits for nothing")
    }

    pub fn redirect(&self, response: &Response<Buffered>) -> Redirect {
        let cookies = response.headers().get_all(SET_COOKIE).iter();
        let cookies: Vec<String> = cookies
            .map(|value| value.to_str().unwrap().to_owned())
            .collect();
        for cookie in &cookies {
            let (name, value) = cookie.split(';').next().unwrap().split_once('=').unwrap();
            if name == OAUTH_AUTHORIZE_COOKIE {
                *self.cookie.borrow_mut() = Some(value.to_owned());
            }
        }
        let location = response.headers().get(LOCATION);
        Redirect {
            status: response.status().as_u16(),
            location: location.map_or_else(String::new, |v| v.to_str().unwrap().to_owned()),
            cookies,
            body: response.body().bytes().to_vec(),
        }
    }

    /// Sends the request with `GET`, with this query.
    pub fn authorize_query(&self, world: &World, query: &str) -> Redirect {
        let request = Request::builder().uri(format!("{AUTHORIZE}?{query}"));
        let request = request.header("sec-fetch-site", "cross-site");
        self.redirect(&self.send(world, request.body(Buffered::empty()).unwrap()))
    }

    pub fn authorize(&self, world: &World, params: &Params) -> Redirect {
        self.authorize_query(world, &params.encode())
    }

    /// Sends the request with a form of the site of the client.
    pub fn authorize_form(&self, world: &World, params: &Params) -> Redirect {
        let request = Request::builder()
            .method(Method::POST)
            .uri(AUTHORIZE)
            .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header(ORIGIN, "https://app.example.com")
            .header("sec-fetch-site", "cross-site");
        let body = Buffered::from(params.encode().into_bytes());
        self.redirect(&self.send(world, request.body(body).unwrap()))
    }

    /// Starts a request, and gives its identifier.
    pub fn start(&self, world: &World, params: &Params) -> String {
        self.authorize(world, params).request()
    }

    pub fn call(&self, world: &World, method: &Method, path: &str, body: &Value) -> Answer {
        let request = Request::builder()
            .method(method)
            .uri(path)
            .header(CONTENT_TYPE, "application/json")
            .header(ORIGIN, fixtures::BASE_URL)
            .header("sec-fetch-site", "same-origin");
        let body = Buffered::from(body.to_string().into_bytes());
        let response = self.send(world, request.body(body).unwrap());
        Answer {
            status: response.status().as_u16(),
            body: serde_json::from_slice(response.body().bytes()).unwrap_or_default(),
        }
    }

    pub fn details(&self, world: &World, id: &str) -> Answer {
        let path = format!("{REQUESTS}/{id}");
        self.call(world, &Method::GET, &path, &json!({}))
    }

    pub fn resume(&self, world: &World, id: &str) -> Answer {
        let path = format!("{REQUESTS}/{id}/continue");
        self.call(world, &Method::POST, &path, &json!({}))
    }

    pub fn decide(&self, world: &World, id: &str, approve: bool) -> Answer {
        let path = format!("{REQUESTS}/{id}/decision");
        self.call(world, &Method::POST, &path, &json!({"approve": approve}))
    }

    /// Goes through a request with the approval of the user, and gives the code.
    pub fn code(&self, world: &World, params: &Params) -> String {
        let id = self.start(world, params);
        let answer = self.resume(world, &id);
        assert_eq!(answer.status_text(), "consent_required", "{answer:?}");
        self.decide(world, &id, true).code_of_redirect()
    }
}

impl Answer {
    /// Gives the field `status` of an answer of `continue` or `decision`.
    pub fn status_text(&self) -> &str {
        assert_eq!(self.status, 200, "{self:?}");
        self.body["status"].as_str().unwrap()
    }

    /// Gives the URL of the answer `redirect`.
    pub fn redirect_to(&self) -> &str {
        assert_eq!(self.status_text(), "redirect", "{self:?}");
        self.body["redirect_to"].as_str().unwrap()
    }

    /// Gives the error code of the answer `redirect`, or an empty text.
    pub fn redirect_error(&self) -> String {
        let query = query(self.redirect_to());
        query.get("error").cloned().unwrap_or_default()
    }

    pub fn code_of_redirect(&self) -> String {
        query(self.redirect_to())["code"].clone()
    }
}

/// The life of a request.
pub const LIFE: Duration = Duration::from_mins(30);
