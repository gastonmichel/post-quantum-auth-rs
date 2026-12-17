//! The helper for a resource server, for example an MCP server (OAP-15, RFC 9728, RFC 6750).
//!
//! The helper gives and gets text. Thus it operates with each web framework. It has no HTTP
//! client: the application fetches the key set of pqauth from `/v1/jwks`.
//!
//! A server does these three steps:
//!
//! 1. It serves the document of [`ResourceMetadata::to_json`] at [`ResourceMetadata::path`], at
//!    the root of its host. The route has no authentication.
//! 2. It verifies each other request with [`ResourceServer::verify`]. For a [`Refusal`], it sends
//!    the status and the header `WWW-Authenticate`.
//! 3. It fetches the key set again in these two cases:
//!    - Before a verification, if the cache time of the key set is over. `/v1/jwks` gives this time
//!      in `max-age=300`. Thus a key that the operator revoked stops after five minutes.
//!    - After [`RefusalCause::UnknownKey`]. Then it verifies the request one more time.
//!
//! Do not fetch the key set more than one time in each minute. An attacker can send many tokens
//! with an unknown key. Do not start a fetch before the last fetch ends. An old answer can then
//! replace a newer key set. Set a time limit for the fetch, because other requests wait for it.
//!
//! ```
//! use std::sync::{Arc, Mutex};
//! use std::time::Duration;
//!
//! use pqauth_jose::resource::{AccessClaims, Refusal, RefusalCause, ResourceMetadata, ResourceServer};
//! use pqauth_jose::{Clock, JoseError, KeySet};
//!
//! /// The cache time of `/v1/jwks`.
//! const CACHE_TIME: Duration = Duration::from_secs(300);
//! /// The minimum time between two fetches.
//! const INTERVAL: Duration = Duration::from_secs(60);
//!
//! /// The times of the last fetch and of the last fetch that gave a key set.
//! struct Fetches {
//!     last: Duration,
//!     last_success: Duration,
//! }
//!
//! /// The state of the application. `fetch` gets the body of `/v1/jwks` with the HTTP client of
//! /// the application.
//! struct App<F> {
//!     server: Mutex<ResourceServer>,
//!     clock: Arc<dyn Clock>,
//!     fetches: Mutex<Fetches>,
//!     fetch: F,
//! }
//!
//! impl<F: Fn() -> String> App<F> {
//!     fn new(clock: Arc<dyn Clock>, fetch: F) -> Result<Self, JoseError> {
//!         let metadata = ResourceMetadata::new(
//!             "https://mcp.example.com/mcp",
//!             "https://app.example.com/auth",
//!             "Notes",
//!         )?
//!         .scopes(["notes:read", "notes:write"])?;
//!         let now = clock.now();
//!         let keys = KeySet::from_json(&fetch())?;
//!         Ok(Self {
//!             server: Mutex::new(ResourceServer::new(metadata, keys, Arc::clone(&clock))?),
//!             fetches: Mutex::new(Fetches { last: now, last_success: now }),
//!             clock,
//!             fetch,
//!         })
//!     }
//!
//!     /// Answers a `GET` request, and gives the status, the header `WWW-Authenticate` and the body.
//!     fn get(&self, path: &str, authorization: Option<&str>) -> (u16, Option<String>, String) {
//!         // Step 1: the document.
//!         let metadata = self.server.lock().unwrap().metadata().clone();
//!         if path == metadata.path() {
//!             return (200, None, metadata.to_json());
//!         }
//!         // Step 2: the verification.
//!         match self.verify(authorization, &["notes:read"]) {
//!             Ok(claims) => (200, None, format!("The notes of {}", claims.subject)),
//!             Err(refusal) => {
//!                 eprintln!("refused: {:?}", refusal.cause());
//!                 let challenge = refusal.www_authenticate().to_owned();
//!                 (refusal.status(), Some(challenge), String::new())
//!             }
//!         }
//!     }
//!
//!     fn verify(&self, header: Option<&str>, scopes: &[&str]) -> Result<AccessClaims, Refusal> {
//!         // Step 3: the cache time is possibly over.
//!         self.refresh(false);
//!         let verify = || self.server.lock().unwrap().verify(header, scopes);
//!         match verify() {
//!             // Step 3: the key is not in the set. The issuer possibly rotated its key.
//!             Err(refusal) if refusal.cause() == RefusalCause::UnknownKey => {
//!                 self.refresh(true);
//!                 verify()
//!             }
//!             result => result,
//!         }
//!     }
//!
//!     /// Fetches the key set again, if its cache time is over or if a key is unknown.
//!     fn refresh(&self, unknown_key: bool) {
//!         // The lock stays closed during the fetch. Thus two fetches never overlap.
//!         let mut fetches = self.fetches.lock().unwrap();
//!         let now = self.clock.now();
//!         let is_necessary = unknown_key || now >= fetches.last_success + CACHE_TIME;
//!         if !is_necessary || now < fetches.last + INTERVAL {
//!             return;
//!         }
//!         fetches.last = now;
//!         // If the fetch fails, the old key set stays, and the next fetch is one minute later.
//!         if let Ok(keys) = KeySet::from_json(&(self.fetch)()) {
//!             self.server.lock().unwrap().set_keys(keys);
//!             fetches.last_success = now;
//!         }
//!     }
//! }
//! # use std::cell::{OnceCell, RefCell};
//! # use std::rc::Rc;
//! # use std::sync::atomic::{AtomicU64, Ordering};
//! # struct TestClock(AtomicU64);
//! # impl Clock for TestClock {
//! #     fn now(&self) -> Duration {
//! #         Duration::from_secs(self.0.load(Ordering::Relaxed))
//! #     }
//! # }
//! # struct TestEntropy(u8);
//! # impl pqauth_rt::Entropy for TestEntropy {
//! #     fn fill(&self, dest: &mut [u8]) -> Result<(), pqauth_rt::EntropyError> {
//! #         dest.fill(self.0);
//! #         Ok(())
//! #     }
//! # }
//! # let clock = Arc::new(TestClock(AtomicU64::new(1_000)));
//! # let key = pqauth_crypto::sig::generate(&TestEntropy(1)).unwrap();
//! # let jwk = pqauth_jose::PublicJwk::new("k1", key.verifying_key()).unwrap();
//! # let claims = r#"{"iss":"https://app.example.com/auth","aud":"https://mcp.example.com/mcp",
//! #     "sub":"ada","client_id":"c1","scope":"notes:read","auth_time":900,"iat":1000,"exp":2000,
//! #     "jti":"j1"}"#;
//! # let token = pqauth_jose::jws::sign_compact(
//! #     &key, "k1", Some("at+jwt"), claims.as_bytes(), &TestEntropy(2),
//! # ).unwrap();
//! # let header = format!("Bearer {token}");
//! # // The answers of `/v1/jwks`, the last one first. The operator revokes the key after the second
//! # // answer, and the third fetch fails.
//! # let without_key = KeySet::new(vec![]).unwrap().to_json();
//! # let with_key = KeySet::new(vec![jwk]).unwrap().to_json();
//! # let answers = vec![without_key.clone(), String::new(), with_key, without_key];
//! # let answers = Rc::new(RefCell::new(answers));
//! # let app: Rc<OnceCell<App<Box<dyn Fn() -> String>>>> = Rc::default();
//! # let (next, running) = (Rc::clone(&answers), Rc::clone(&app));
//! # let fetch = move || {
//! #     // Two fetches never overlap: the lock is closed during the fetch.
//! #     assert!(running.get().is_none_or(|app| app.fetches.try_lock().is_err()));
//! #     next.borrow_mut().pop().unwrap()
//! # };
//! # let new = App::new(Arc::<TestClock>::clone(&clock), Box::new(fetch) as Box<_>).unwrap();
//! # assert!(app.set(new).is_ok());
//! # let app = app.get().unwrap();
//! # let document = app.get("/.well-known/oauth-protected-resource/mcp", None);
//! # assert_eq!(document.0, 200);
//! # assert!(document.2.contains("notes:write"));
//! # assert_eq!(app.get("/mcp", None).0, 401);
//! # for (now, status, answers_left) in [
//! #     // An unknown key: a maximum of one fetch in each minute.
//! #     (1_059, 401, 3),
//! #     (1_060, 200, 2),
//! #     // The cache time is over after 300 seconds. After a failure, the next fetch is one minute
//! #     // later. Then the revoked key does not operate.
//! #     (1_359, 200, 2),
//! #     (1_360, 200, 1),
//! #     (1_419, 200, 1),
//! #     (1_420, 401, 0),
//! #     (1_479, 401, 0),
//! # ] {
//! #     clock.0.store(now, Ordering::Relaxed);
//! #     let answer = app.get("/mcp", Some(&header));
//! #     assert_eq!((answer.0, answers.borrow().len()), (status, answers_left), "{now}");
//! #     assert_eq!(answer.2, if status == 200 { "The notes of ada" } else { "" });
//! # }
//! ```
//!
//! # Opaque tokens
//!
//! The helper does not verify an opaque token. Send the token to the introspection endpoint of
//! pqauth (OAP-13), and make each refusal with [`ResourceMetadata::refusal`].

use std::sync::Arc;

use pqauth_codec::origin::Origin;
use pqauth_rt::Clock;
use serde_json::{Map, Value};

use crate::jwt::{string_claim, time_claim};
use crate::{Claims, JoseError, KeySet, Verifier};

/// The maximum count of bytes of an identifier (OAP-11).
const MAX_IDENTIFIER_LEN: usize = 2_048;

/// The maximum count of characters of a name (OAP-11).
const MAX_NAME_LEN: usize = 100;
/// The maximum count of scopes of a resource (OAP-11).
const MAX_SCOPES: usize = 100;
/// The maximum count of bytes of a scope (OAP-11).
const MAX_SCOPE_LEN: usize = 128;
/// The scopes of the provider. A resource cannot define them (OAP-11).
const PROVIDER_SCOPES: [&str; 4] = ["openid", "profile", "email", "offline_access"];

/// The hosts for which an `http` URI is permitted (OAP-11).
const LOOPBACK: [&str; 3] = ["127.0.0.1", "[::1]", "localhost"];

/// The path of the metadata document of a resource with no path (RFC 9728, section 3).
pub const WELL_KNOWN_PATH: &str = "/.well-known/oauth-protected-resource";

/// The metadata of one protected resource (RFC 9728, OAP-15).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResourceMetadata {
    identifier: String,
    issuer: String,
    name: String,
    scopes: Vec<String>,
    /// The path of the document.
    path: String,
    /// The URL of the document.
    url: String,
}

impl ResourceMetadata {
    /// Makes the metadata of a resource with no scope.
    ///
    /// `identifier` and `name` are the values of the resource in pqauth. `issuer` is the base URL
    /// of pqauth with its mount point, for example `https://app.example.com/auth`.
    ///
    /// # Errors
    ///
    /// Returns `JoseError::InvalidConfig` if a value does not obey the rules of OAP-11:
    ///
    /// - The identifier is an `https` URI in its canonical form with no fragment. An `http` URI
    ///   is possible only for `127.0.0.1`, `[::1]` and `localhost`. It is not the issuer.
    /// - The issuer obeys the same rules, and it has no query.
    /// - The name has 1 to 100 characters and no control character.
    pub fn new(identifier: &str, issuer: &str, name: &str) -> Result<Self, JoseError> {
        // The issuer is a resource of the provider. Only the provider reads its tokens (OAP-11).
        let is_issuer = split(issuer).is_some_and(|(_, _, query)| query.is_empty());
        let is_name = !name.trim().is_empty()
            && name.chars().count() <= MAX_NAME_LEN
            && !name.chars().any(char::is_control);
        if identifier == issuer || !is_issuer || !is_name {
            return Err(JoseError::InvalidConfig);
        }
        let (origin, path, query) = split(identifier).ok_or(JoseError::InvalidConfig)?;
        // RFC 9728, section 3.1: a slash that is the full path goes away.
        let path = format!("{WELL_KNOWN_PATH}{}", if path == "/" { "" } else { path });
        Ok(Self {
            identifier: identifier.to_owned(),
            issuer: issuer.to_owned(),
            name: name.to_owned(),
            scopes: Vec::new(),
            url: format!("{origin}{path}{query}"),
            path,
        })
    }

    /// Sets the scopes that the resource defines. The document has them sorted and with no
    /// duplicate, as the document of pqauth.
    ///
    /// # Errors
    ///
    /// Returns `JoseError::InvalidConfig` for more than 100 scopes, for a scope of the provider,
    /// for example `openid`, and for a scope that is longer than 128 bytes or that has a
    /// character that RFC 6749 does not permit.
    pub fn scopes<S: Into<String>>(
        mut self,
        scopes: impl IntoIterator<Item = S>,
    ) -> Result<Self, JoseError> {
        self.scopes = scopes.into_iter().map(Into::into).collect();
        let is_own = |scope: &String| is_scope(scope) && !PROVIDER_SCOPES.contains(&&**scope);
        if self.scopes.len() > MAX_SCOPES || !self.scopes.iter().all(is_own) {
            return Err(JoseError::InvalidConfig);
        }
        self.scopes.sort_unstable();
        self.scopes.dedup();
        Ok(self)
    }

    /// Gives the document as a JSON object. Send it with the media type `application/json`.
    #[must_use]
    pub fn to_json(&self) -> String {
        let mut document = Map::new();
        let mut add = |name: &str, value: Value| document.insert(name.to_owned(), value);
        add("resource", self.identifier.as_str().into());
        add("authorization_servers", vec![self.issuer.as_str()].into());
        if !self.scopes.is_empty() {
            add("scopes_supported", self.scopes.clone().into());
        }
        add("bearer_methods_supported", vec!["header"].into());
        add("resource_name", self.name.as_str().into());
        Value::Object(document).to_string()
    }

    /// Gives the path of the document, for the route of the server. It has no query.
    #[must_use]
    pub fn path(&self) -> &str {
        &self.path
    }

    /// Gives the URL of the document.
    #[must_use]
    pub fn url(&self) -> &str {
        &self.url
    }

    /// Makes the refusal of a request that must have `scopes`.
    ///
    /// [`ResourceServer::verify`] uses this function. Use it directly for opaque tokens, after
    /// the introspection. The header does not have a scope that RFC 6749 does not permit.
    #[must_use]
    pub fn refusal(&self, cause: RefusalCause, scopes: &[&str]) -> Refusal {
        let scopes: Vec<&str> = scopes.iter().copied().filter(|s| is_scope(s)).collect();
        let gives_scopes = cause != RefusalCause::MalformedHeader && !scopes.is_empty();
        let parameters = [
            cause.code().map(|code| format!("error=\"{code}\"")),
            gives_scopes.then(|| format!("scope=\"{}\"", scopes.join(" "))),
            Some(format!("resource_metadata=\"{}\"", self.url)),
        ];
        let parameters: Vec<String> = parameters.into_iter().flatten().collect();
        let challenge = format!("Bearer {}", parameters.join(", "));
        Refusal { cause, challenge }
    }
}

/// Why a resource server refuses a request (OAP-15).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum RefusalCause {
    /// The request has no `Authorization` header, or the header has a different scheme.
    NoToken,
    /// The header has the scheme `Bearer`, but it has no token or an incorrect form.
    MalformedHeader,
    /// The key set has no key for the token. Fetch the key set again.
    UnknownKey,
    /// The token does not operate. The value is the check that failed.
    InvalidToken(JoseError),
    /// Introspection told that the opaque token is not active.
    InactiveToken,
    /// The token does not have one of the scopes of the request.
    InsufficientScope,
}

impl RefusalCause {
    /// Gives the error code of RFC 6750, section 3.1. A request with no token has no code.
    fn code(self) -> Option<&'static str> {
        match self {
            Self::NoToken => None,
            Self::MalformedHeader => Some("invalid_request"),
            Self::UnknownKey | Self::InvalidToken(_) | Self::InactiveToken => Some("invalid_token"),
            Self::InsufficientScope => Some("insufficient_scope"),
        }
    }
}

/// The answer to a request that the resource server refuses (RFC 6750, RFC 9728, OAP-15).
///
/// It never contains the token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    cause: RefusalCause,
    challenge: String,
}

impl Refusal {
    /// Gives the status of the answer: 400, 401 or 403.
    #[must_use]
    pub fn status(&self) -> u16 {
        match self.cause {
            RefusalCause::MalformedHeader => 400,
            RefusalCause::InsufficientScope => 403,
            _ => 401,
        }
    }

    /// Gives the value of the header `WWW-Authenticate`. It is visible ASCII with spaces.
    #[must_use]
    pub fn www_authenticate(&self) -> &str {
        &self.challenge
    }

    /// Gives the cause, for the log of the application. The header does not tell the exact cause
    /// of an incorrect token.
    #[must_use]
    pub fn cause(&self) -> RefusalCause {
        self.cause
    }
}

/// The claims of an access token that the server verified (OAP-15).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct AccessClaims {
    /// The user, or the client for a machine client.
    pub subject: String,
    /// The client that got the token.
    pub client_id: String,
    /// The scopes of the token.
    pub scopes: Vec<String>,
    /// The time of the authentication of the user, in seconds since the Unix epoch. A token of a
    /// machine client has no value.
    pub authenticated_at: Option<u64>,
}

/// The claims that only a token of a session has. Each such token has the three claims, also if the
/// application added the claims of a client (TOK-1, OAP-13).
const SESSION_CLAIMS: [&str; 3] = ["sid", "amr", "acr"];

impl AccessClaims {
    fn read(claims: Claims<Map<String, Value>>) -> Result<Self, JoseError> {
        let Claims {
            subject,
            issued_at,
            jwt_id,
            custom,
            ..
        } = claims;
        // RFC 9068, section 2.2. The general verifier accepts a token without these claims.
        if issued_at.is_none() || jwt_id.is_none() {
            return Err(JoseError::InvalidClaims);
        }
        let necessary = |claim: Option<String>| claim.ok_or(JoseError::InvalidClaims);
        let subject = necessary(subject)?;
        let client_id = necessary(string_claim(&custom, "client_id")?)?;
        let scope = necessary(string_claim(&custom, "scope")?)?;
        let authenticated_at = time_claim(&custom, "auth_time")?;
        let of_session = SESSION_CLAIMS.iter().any(|name| custom.contains_key(*name));
        // OAP-12: a token with no user has the client as its subject.
        if of_session || (authenticated_at.is_none() && subject != client_id) {
            return Err(JoseError::InvalidClaims);
        }
        // An empty text is a token with no scope.
        let scopes: Vec<&str> = match &*scope {
            "" => Vec::new(),
            scope => scope.split(' ').collect(),
        };
        if !scopes.iter().all(|scope| is_scope(scope)) {
            return Err(JoseError::InvalidClaims);
        }
        Ok(Self {
            subject,
            client_id,
            scopes: scopes.into_iter().map(str::to_owned).collect(),
            authenticated_at,
        })
    }
}

/// The verifier of the requests to one protected resource (OAP-15).
#[derive(Debug)]
pub struct ResourceServer {
    metadata: ResourceMetadata,
    verifier: Verifier,
}

impl ResourceServer {
    /// Makes the server from its metadata, the key set of the issuer and the clock.
    ///
    /// The clock skew is [`DEFAULT_CLOCK_SKEW`](crate::DEFAULT_CLOCK_SKEW).
    ///
    /// # Errors
    ///
    /// Returns `JoseError::InvalidConfig` if the configuration of the verifier is not correct.
    pub fn new(
        metadata: ResourceMetadata,
        keys: KeySet,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, JoseError> {
        let verifier = Verifier::builder()
            .issuer(metadata.issuer.as_str())
            .audience(metadata.identifier.as_str())
            .token_type("at+jwt")
            .keys(keys)
            .clock(clock)
            .build()?;
        Ok(Self { metadata, verifier })
    }

    /// Gives the metadata, for the route of the document.
    #[must_use]
    pub fn metadata(&self) -> &ResourceMetadata {
        &self.metadata
    }

    /// Replaces the key set, after the application fetched it again. The server does not know the
    /// cache time of the key set: the application must fetch it again when that time is over.
    pub fn set_keys(&mut self, keys: KeySet) {
        self.verifier.set_keys(keys);
    }

    /// Verifies a request, and gives the claims of its token.
    ///
    /// `authorization` is the value of the `Authorization` header, and `scopes` are the scopes
    /// that the request must have. A scope that RFC 6749 does not permit refuses each request.
    ///
    /// If the request has two `Authorization` headers, do not select one of them. Make a
    /// [`refusal`](ResourceMetadata::refusal) with [`RefusalCause::MalformedHeader`].
    ///
    /// # Errors
    ///
    /// Returns the [`Refusal`] of the request. After [`RefusalCause::UnknownKey`], fetch the key
    /// set, call [`set_keys`](Self::set_keys) and verify the request one more time.
    /// [`RefusalCause::InvalidToken`] with `InvalidClaims` is also the answer for a token without
    /// `iat`, `jti`, `client_id` or `scope`, and for a token with an incorrect scope.
    pub fn verify(
        &self,
        authorization: Option<&str>,
        scopes: &[&str],
    ) -> Result<AccessClaims, Refusal> {
        let refuse = |cause| self.metadata.refusal(cause, scopes);
        let token = bearer_token(authorization).map_err(refuse)?;
        let claims = self.claims(token).map_err(|error| {
            refuse(match error {
                JoseError::UnknownKid => RefusalCause::UnknownKey,
                error => RefusalCause::InvalidToken(error),
            })
        })?;
        let has_scope =
            |scope: &&str| is_scope(scope) && claims.scopes.iter().any(|own| own == scope);
        if !scopes.iter().all(has_scope) {
            return Err(refuse(RefusalCause::InsufficientScope));
        }
        Ok(claims)
    }

    fn claims(&self, token: &str) -> Result<AccessClaims, JoseError> {
        let claims = self.verifier.verify::<Map<String, Value>>(token)?;
        // The verifier also accepts a list that contains the identifier.
        if claims.audience.len() != 1 {
            return Err(JoseError::WrongAudience);
        }
        AccessClaims::read(claims)
    }
}

/// Reads the token of an `Authorization` header: the scheme `Bearer` in each letter case, one or
/// more spaces, and one `b64token` (RFC 6750, section 2.1).
fn bearer_token(authorization: Option<&str>) -> Result<&str, RefusalCause> {
    let header = authorization.unwrap_or_default();
    // The scheme is a `token` of RFC 9110. Each different character ends it.
    let is_scheme = |c: char| c.is_ascii_alphanumeric() || "!#$%&'*+-.^_`|~".contains(c);
    let end = header.find(|c| !is_scheme(c)).unwrap_or(header.len());
    let (scheme, rest) = header.split_at(end);
    if !scheme.eq_ignore_ascii_case("bearer") {
        return Err(RefusalCause::NoToken);
    }
    let token = rest.trim_start_matches(' ');
    let text = token.trim_end_matches('=');
    let is_token = |byte: u8| byte.is_ascii_alphanumeric() || b"-._~+/".contains(&byte);
    if token.len() == rest.len() || text.is_empty() || !text.bytes().all(is_token) {
        return Err(RefusalCause::MalformedHeader);
    }
    Ok(token)
}

/// Gives `true` for a scope of 1 to 128 bytes with the characters of RFC 6749, section 3.3. Thus
/// the text has no quotation mark, no backslash and no space.
fn is_scope(scope: &str) -> bool {
    (1..=MAX_SCOPE_LEN).contains(&scope.len())
        && scope
            .bytes()
            .all(|byte| byte.is_ascii_graphic() && !matches!(byte, b'"' | b'\\'))
}

/// Splits a URI that obeys the rules of OAP-11 for the identifier of a resource in its origin, its
/// path and its query. The query has its question mark.
fn split(uri: &str) -> Option<(&str, &str, &str)> {
    if uri.len() > MAX_IDENTIFIER_LEN {
        return None;
    }
    let start = uri.find("://")?.checked_add(3)?;
    let rest = uri.get(start..)?;
    let authority = rest.get(..rest.find(['/', '?']).unwrap_or(rest.len()))?;
    let (origin, rest) = uri.split_at_checked(start.checked_add(authority.len())?)?;
    let is_origin = match origin.strip_suffix(authority)? {
        "https://" => Origin::parse(origin).is_ok() && is_host(authority),
        "http://" => LOOPBACK.iter().any(|host| {
            let port = authority.strip_prefix(host);
            port.is_some_and(|port| port.is_empty() || port.strip_prefix(':').is_some_and(is_port))
        }),
        _ => false,
    };
    if !is_origin || !is_path_and_query(rest) {
        return None;
    }
    let (path, query) = rest.split_at(rest.find('?').unwrap_or(rest.len()));
    Some((origin, path, query))
}

/// Gives `true` for an IPv6 address, or for a name with labels that are not empty. `Origin`
/// examined the port and the brackets. It accepts more characters in a name, for example `*`.
fn is_host(authority: &str) -> bool {
    let is_name_byte =
        |byte: u8| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-';
    let name = authority.split(':').next().unwrap_or_default();
    authority.starts_with('[')
        || name
            .split('.')
            .all(|label| !label.is_empty() && label.bytes().all(is_name_byte))
}

/// Gives `true` for a port from 1 to 65535 in its canonical form.
fn is_port(text: &str) -> bool {
    text.parse::<u16>()
        .is_ok_and(|port| port > 0 && port.to_string() == text)
}

/// Gives `true` if each character is a character of a path or of a query in RFC 3986, but not an
/// asterisk (OAP-11). Thus the text has no quotation mark, no backslash and no space.
fn is_path_and_query(text: &str) -> bool {
    let mut bytes = text.bytes();
    while let Some(byte) = bytes.next() {
        let mut is_hex = || bytes.next().is_some_and(|byte| byte.is_ascii_hexdigit());
        let permitted = match byte {
            b'%' => is_hex() && is_hex(),
            _ => byte.is_ascii_alphanumeric() || b"-._~!$&'()+,;=:@/?".contains(&byte),
        };
        if !permitted {
            return false;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::PublicJwk;
    use crate::jws::sign_compact;
    use crate::test_support::{FakeEntropy, FixedClock, signing_key};
    use serde_json::json;

    const NOW: u64 = 1_797_465_600;
    const MCP: &str = "https://mcp.example.com/mcp";
    const DOCUMENT: &str =
        "resource_metadata=\"https://mcp.example.com/.well-known/oauth-protected-resource/mcp\"";

    const ISSUER: &str = "https://app.example.com/auth";

    fn metadata(identifier: &str) -> Result<ResourceMetadata, JoseError> {
        ResourceMetadata::new(identifier, ISSUER, "Notes")
    }

    #[test]
    fn oap_15_the_well_known_path_comes_between_the_host_and_the_path_of_the_resource() {
        const PATH: &str = "/.well-known/oauth-protected-resource";
        for (identifier, origin, path, query) in [
            ("https://mcp.example.com", "https://mcp.example.com", "", ""),
            // RFC 9728, section 3.1: a slash that is the full path goes away.
            (
                "https://mcp.example.com/",
                "https://mcp.example.com",
                "",
                "",
            ),
            (
                "https://mcp.example.com/mcp",
                "https://mcp.example.com",
                "/mcp",
                "",
            ),
            (
                "https://mcp.example.com/mcp/",
                "https://mcp.example.com",
                "/mcp/",
                "",
            ),
            (
                "https://mcp.example.com//",
                "https://mcp.example.com",
                "//",
                "",
            ),
            (
                "https://mcp.example.com:8443/a/b",
                "https://mcp.example.com:8443",
                "/a/b",
                "",
            ),
            (
                "https://mcp.example.com/mcp?t=1",
                "https://mcp.example.com",
                "/mcp",
                "?t=1",
            ),
            (
                "https://mcp.example.com/?t=/",
                "https://mcp.example.com",
                "",
                "?t=/",
            ),
            (
                "https://mcp.example.com?t=1",
                "https://mcp.example.com",
                "",
                "?t=1",
            ),
            (
                "http://localhost:3000/mcp",
                "http://localhost:3000",
                "/mcp",
                "",
            ),
            ("http://[::1]:3000/", "http://[::1]:3000", "", ""),
        ] {
            let metadata = metadata(identifier).unwrap();
            assert_eq!(metadata.path(), format!("{PATH}{path}"), "{identifier}");
            let url = format!("{origin}{PATH}{path}{query}");
            assert_eq!(metadata.url(), url, "{identifier}");
        }
    }

    #[test]
    fn oap_15_an_incorrect_identifier_is_an_error_at_the_start() {
        let long = |len: usize| format!("https://a.example/{}", "a".repeat(len - 18));
        assert!(metadata(&long(2_048)).is_ok());
        for identifier in [
            "",
            "mcp",
            "/mcp",
            "https://",
            "https:///mcp",
            "http://mcp.example.com",
            "http://localhost.example.com",
            "http://localhost:0/mcp",
            "http://localhost:/mcp",
            "https://mcp.example.com:443/mcp",
            "https://MCP.example.com/mcp",
            "https://mcp..example.com/mcp",
            "https://mcp.example.com./mcp",
            "https://*.example.com/mcp",
            "https://user@mcp.example.com/mcp",
            "https://mcp.example.com/mcp#x",
            "https://mcp.example.com#x",
            // A character that can end the quoted text of the header.
            "https://mcp.example.com/a\"b",
            "https://mcp.example.com/a\\b",
            "https://mcp.example.com/a b",
            "https://mcp.example.com/a\r\nb",
            "https://mcp.example.com/\u{e9}",
            "https://mcp.example.com/%zz",
            "com.example.app:/mcp",
            "urn:example:mcp",
            // The issuer is always a resource of the provider (OAP-11).
            ISSUER,
            &long(2_049),
        ] {
            let error = metadata(identifier).unwrap_err();
            assert_eq!(error, JoseError::InvalidConfig, "{identifier:?}");
        }
    }

    #[test]
    fn oap_15_an_incorrect_issuer_name_or_scope_is_an_error_at_the_start() {
        let resource = "https://mcp.example.com/mcp";
        for issuer in [
            "",
            "app",
            "http://app.example.com",
            "https://a.example/?x",
            "https://a.example#x",
        ] {
            let error = ResourceMetadata::new(resource, issuer, "Notes").unwrap_err();
            assert_eq!(error, JoseError::InvalidConfig, "{issuer:?}");
        }
        for issuer in [
            "https://a.example",
            "https://a.example/auth",
            "http://localhost:3000/auth",
        ] {
            assert!(
                ResourceMetadata::new(resource, issuer, "Notes").is_ok(),
                "{issuer}"
            );
        }
        let long = "é".repeat(101);
        for name in ["", "  ", "a\nb", &long] {
            let error = ResourceMetadata::new(resource, ISSUER, name).unwrap_err();
            assert_eq!(error, JoseError::InvalidConfig, "{name:?}");
        }
        assert!(ResourceMetadata::new(resource, ISSUER, &long[2..]).is_ok());
        let long = "a".repeat(129);
        for scope in [
            "",
            "a b",
            "a\"b",
            "a\\b",
            "a\r\nb",
            "\u{e9}",
            "openid",
            "offline_access",
            &long,
        ] {
            let error = metadata(resource)
                .unwrap()
                .scopes(["notes:read", scope])
                .unwrap_err();
            assert_eq!(error, JoseError::InvalidConfig, "{scope:?}");
        }
        assert!(
            metadata(resource)
                .unwrap()
                .scopes(["a", &long[1..]])
                .is_ok()
        );
        let many = (0..101).map(|n| format!("s{n}"));
        assert!(
            metadata(resource)
                .unwrap()
                .scopes(many.clone().skip(1))
                .is_ok()
        );
        assert!(metadata(resource).unwrap().scopes(many).is_err());
    }

    #[test]
    fn oap_15_the_document_has_the_members_of_the_record() {
        // The document has the identifier with no change.
        for identifier in [
            "https://mcp.example.com/",
            "https://mcp.example.com/mcp?t=1",
        ] {
            let metadata = metadata(identifier).unwrap();
            let document: Value = serde_json::from_str(&metadata.to_json()).unwrap();
            let mut expected = json!({
                "resource": identifier,
                "authorization_servers": [ISSUER],
                "bearer_methods_supported": ["header"],
                "resource_name": "Notes",
            });
            assert_eq!(document, expected);
            let metadata = metadata.scopes(["notes:read", "notes:write"]).unwrap();
            let document: Value = serde_json::from_str(&metadata.to_json()).unwrap();
            expected["scopes_supported"] = json!(["notes:read", "notes:write"]);
            assert_eq!(document, expected);
        }
        // The encoder escapes the name.
        let metadata = ResourceMetadata::new("https://a.example", ISSUER, "a\"b</é").unwrap();
        let document: Value = serde_json::from_str(&metadata.to_json()).unwrap();
        assert_eq!(document["resource_name"], "a\"b</é");
    }

    fn keys(seed: u8) -> KeySet {
        let key = PublicJwk::new(format!("k{seed}"), signing_key(seed).verifying_key());
        KeySet::new(vec![key.unwrap()]).unwrap()
    }

    fn server() -> ResourceServer {
        let metadata = metadata(MCP).unwrap();
        ResourceServer::new(metadata, keys(1), Arc::new(FixedClock(NOW))).unwrap()
    }

    /// Gives the cause, the status and the header of the refusal.
    fn refused(header: Option<&str>, scopes: &[&str]) -> (RefusalCause, u16, String) {
        let refusal = server().verify(header, scopes).unwrap_err();
        let challenge = refusal.www_authenticate().to_owned();
        (refusal.cause(), refusal.status(), challenge)
    }

    #[test]
    fn oap_15_each_cause_has_the_status_and_the_header_of_the_table() {
        let metadata = metadata(MCP).unwrap();
        let both = ["notes:read", "notes:write"];
        let scope = "scope=\"notes:read notes:write\", ";
        for (cause, status, error, gives_scope) in [
            (RefusalCause::NoToken, 401, "", true),
            (
                RefusalCause::MalformedHeader,
                400,
                "error=\"invalid_request\", ",
                false,
            ),
            (
                RefusalCause::UnknownKey,
                401,
                "error=\"invalid_token\", ",
                true,
            ),
            (
                RefusalCause::InvalidToken(JoseError::Expired),
                401,
                "error=\"invalid_token\", ",
                true,
            ),
            (
                RefusalCause::InactiveToken,
                401,
                "error=\"invalid_token\", ",
                true,
            ),
            (
                RefusalCause::InsufficientScope,
                403,
                "error=\"insufficient_scope\", ",
                true,
            ),
        ] {
            let refusal = metadata.refusal(cause, &both);
            assert_eq!(refusal.cause(), cause);
            assert_eq!(refusal.status(), status, "{cause:?}");
            let scope = if gives_scope { scope } else { "" };
            let expected = format!("Bearer {error}{scope}{DOCUMENT}");
            assert_eq!(refusal.www_authenticate(), expected);
            // With no scope, the header has no empty list.
            let expected = format!("Bearer {error}{DOCUMENT}");
            assert_eq!(metadata.refusal(cause, &[]).www_authenticate(), expected);
        }
    }

    #[test]
    fn oap_15_a_scope_cannot_break_the_quoted_text_of_the_header() {
        let metadata = metadata(MCP).unwrap();
        let scopes = ["a\"b", "ok", "a\\b", "a\r\nX: y", "", "a b", "\u{e9}"];
        let refusal = metadata.refusal(RefusalCause::InsufficientScope, &scopes);
        let expected = format!("Bearer error=\"insufficient_scope\", scope=\"ok\", {DOCUMENT}");
        assert_eq!(refusal.www_authenticate(), expected);
    }

    #[test]
    fn oap_15_a_request_with_no_bearer_header_gets_a_challenge_with_no_code() {
        for header in [
            None,
            Some(""),
            Some("Basic YTpi"),
            Some("Bearerx a"),
            Some("DPoP a"),
            Some("a"),
        ] {
            let expected = format!("Bearer scope=\"notes:read\", {DOCUMENT}");
            let expected = (RefusalCause::NoToken, 401, expected);
            assert_eq!(refused(header, &["notes:read"]), expected, "{header:?}");
        }
    }

    #[test]
    fn oap_15_a_bearer_header_with_an_incorrect_form_is_an_incorrect_request() {
        for header in [
            "Bearer",
            "bearer",
            "Bearer ",
            "Bearer   ",
            "Bearer a b",
            "Bearer a, Bearer b",
            "Bearer a ",
            "Bearer\ta",
            "Bearer \ta",
            "Bearer,a",
            "Bearer=a",
            "Bearer/a",
            "Bearer a=b",
            "Bearer =",
            "Bearer \"a\"",
            "Bearer \u{e9}",
            "Bearer token=\"a\"",
        ] {
            let expected = format!("Bearer error=\"invalid_request\", {DOCUMENT}");
            let expected = (RefusalCause::MalformedHeader, 400, expected);
            assert_eq!(
                refused(Some(header), &["notes:read"]),
                expected,
                "{header:?}"
            );
        }
    }

    fn user() -> Value {
        json!({
            "iss": ISSUER, "sub": "user-1", "aud": MCP, "client_id": "client-1",
            "scope": "notes:read notes:write", "iat": NOW, "exp": NOW + 300, "jti": "j1",
            "auth_time": NOW - 60,
        })
    }

    /// Gives the claims of a token of a client with no user.
    fn machine() -> Value {
        without(with(user(), "sub", json!("client-1")), "auth_time")
    }

    fn with(mut claims: Value, name: &str, value: Value) -> Value {
        claims[name] = value;
        claims
    }

    fn without(mut claims: Value, name: &str) -> Value {
        claims.as_object_mut().unwrap().remove(name).unwrap();
        claims
    }

    fn sign(seed: u8, typ: &str, claims: &Value) -> String {
        let (key, kid) = (signing_key(seed), format!("k{seed}"));
        let claims = claims.to_string();
        sign_compact(
            &key,
            &kid,
            Some(typ),
            claims.as_bytes(),
            &FakeEntropy::new(3),
        )
        .unwrap()
    }

    fn token(claims: &Value) -> String {
        format!("Bearer {}", sign(1, "at+jwt", claims))
    }

    /// Gives the cause of the refusal of a token.
    fn cause(header: &str, scopes: &[&str]) -> RefusalCause {
        refused(Some(header), scopes).0
    }

    #[test]
    fn oap_15_a_correct_token_gives_the_subject_the_client_the_scopes_and_the_time() {
        let claims = server()
            .verify(Some(&token(&user())), &["notes:read"])
            .unwrap();
        let expected = AccessClaims {
            subject: String::from("user-1"),
            client_id: String::from("client-1"),
            scopes: vec![String::from("notes:read"), String::from("notes:write")],
            authenticated_at: Some(NOW - 60),
        };
        assert_eq!(claims, expected);
        // For a machine client, the subject is the client.
        let claims = server().verify(Some(&token(&machine())), &[]).unwrap();
        assert_eq!(claims.subject, "client-1");
        assert_eq!(claims.authenticated_at, None);
    }

    #[test]
    fn oap_15_the_scheme_has_each_letter_case_and_one_or_more_spaces() {
        let token = sign(1, "at+jwt", &user());
        for scheme in ["Bearer ", "bearer ", "BEARER ", "bEaReR ", "Bearer  "] {
            let header = format!("{scheme}{token}");
            assert!(server().verify(Some(&header), &[]).is_ok(), "{scheme:?}");
        }
    }

    #[test]
    fn oap_15_the_token_must_have_each_scope_of_the_request() {
        let header = token(&user());
        assert!(
            server()
                .verify(Some(&header), &["notes:write", "notes:read"])
                .is_ok()
        );
        let refusal = refused(Some(&header), &["notes:read", "notes:delete"]);
        let expected = format!(
            "Bearer error=\"insufficient_scope\", scope=\"notes:read notes:delete\", {DOCUMENT}"
        );
        assert_eq!(refusal, (RefusalCause::InsufficientScope, 403, expected));
        // The comparison is exact. A text that is not one scope is never in the token.
        for scope in [
            "notes",
            "Notes:read",
            "notes:read ",
            "notes:read notes:write",
            "",
        ] {
            assert_eq!(
                cause(&header, &[scope]),
                RefusalCause::InsufficientScope,
                "{scope:?}"
            );
        }
        let empty = token(&with(user(), "scope", json!("")));
        let claims = server().verify(Some(&empty), &[]).unwrap();
        assert_eq!(claims.scopes, Vec::<String>::new());
        assert_eq!(cause(&empty, &[""]), RefusalCause::InsufficientScope);
    }

    #[test]
    fn oap_15_an_incorrect_scope_of_the_request_refuses_each_request() {
        // The issuer signed a token with the same incorrect text.
        for scope in ["a\"b", "a\\b", "a\tb", "\u{e9}", &"a".repeat(129)] {
            let header = token(&with(user(), "scope", json!(scope)));
            assert!(
                server().verify(Some(&header), &[scope]).is_err(),
                "{scope:?}"
            );
        }
    }

    #[test]
    fn oap_15_a_token_with_an_incorrect_scope_does_not_operate() {
        let long = "a".repeat(129);
        // One space separates two scopes.
        let incorrect = ["a\"b", "a\\b", "a\tb", "\u{e9}", " ", " ok", "ok ", "ok  b"];
        for scope in incorrect.into_iter().chain([&*long]) {
            // A correct scope of the same token also does not operate.
            for scope in [scope, &format!("notes:read {scope}")] {
                let header = token(&with(user(), "scope", json!(scope)));
                let expected = RefusalCause::InvalidToken(JoseError::InvalidClaims);
                assert_eq!(cause(&header, &["notes:read"]), expected, "{scope:?}");
            }
        }
        let header = token(&with(user(), "scope", json!(&long[1..])));
        assert!(server().verify(Some(&header), &[&long[1..]]).is_ok());
    }

    #[test]
    fn oap_15_a_token_without_iat_or_jti_does_not_operate() {
        for name in ["iat", "jti"] {
            let header = token(&without(user(), name));
            // The claim is optional for the general verifier.
            let text = header.strip_prefix("Bearer ").unwrap();
            assert!(server().verifier.verify::<Value>(text).is_ok(), "{name}");
            let result = server().verify(Some(&header), &[]);
            let result = result.map_err(|refusal| (refusal.cause(), refusal.status()));
            let expected = RefusalCause::InvalidToken(JoseError::InvalidClaims);
            assert_eq!(result, Err((expected, 401)), "{name}");
        }
    }

    #[test]
    fn oap_15_the_scopes_of_the_document_are_sorted_with_no_duplicate() {
        let scopes = ["b", "a", "b", "B"];
        let document = metadata(MCP).unwrap().scopes(scopes).unwrap().to_json();
        let document: Value = serde_json::from_str(&document).unwrap();
        assert_eq!(document["scopes_supported"], json!(["B", "a", "b"]));
        // The maximum count includes each duplicate (OAP-11).
        assert!(metadata(MCP).unwrap().scopes(["a"; 101]).is_err());
    }

    #[test]
    fn oap_15_the_header_does_not_tell_the_cause_of_an_incorrect_token() {
        let signed = token(&user());
        let expected = format!("Bearer error=\"invalid_token\", scope=\"a\", {DOCUMENT}");
        for (header, error) in [
            (String::from("Bearer pqa_opaque"), JoseError::Malformed),
            (
                format!("Bearer {}", "a".repeat(1_000_000)),
                JoseError::TooLarge,
            ),
            (format!("{signed}AAAA"), JoseError::InvalidSignature),
            (format!("{signed}="), JoseError::Malformed),
            (
                format!("Bearer {}", sign(1, "JWT", &user())),
                JoseError::WrongType,
            ),
            (
                token(&with(user(), "iss", json!("https://app.example.com"))),
                JoseError::WrongIssuer,
            ),
            (
                token(&with(user(), "aud", json!("https://mcp.example.com/mcp/"))),
                JoseError::WrongAudience,
            ),
            (
                token(&with(user(), "aud", json!("https://mcp.example.com"))),
                JoseError::WrongAudience,
            ),
            // Only one audience is permitted.
            (
                token(&with(user(), "aud", json!([MCP, "https://b.example"]))),
                JoseError::WrongAudience,
            ),
            (
                token(&with(user(), "exp", json!(NOW - 60))),
                JoseError::Expired,
            ),
            (token(&without(user(), "exp")), JoseError::InvalidClaims),
            (token(&without(user(), "sub")), JoseError::InvalidClaims),
            (
                token(&without(user(), "client_id")),
                JoseError::InvalidClaims,
            ),
            (token(&without(user(), "scope")), JoseError::InvalidClaims),
            (
                token(&with(user(), "scope", json!(["notes:read"]))),
                JoseError::InvalidClaims,
            ),
            (
                token(&with(user(), "auth_time", json!("1"))),
                JoseError::InvalidClaims,
            ),
            // A token with no user has the client as its subject.
            (
                token(&without(user(), "auth_time")),
                JoseError::InvalidClaims,
            ),
        ] {
            let refusal = refused(Some(&header), &["a"]);
            let start = header.get(..60).unwrap_or(&header);
            let expected = (RefusalCause::InvalidToken(error), 401, expected.clone());
            assert_eq!(refusal, expected, "{start}");
        }
    }

    #[test]
    fn oap_15_a_token_for_a_session_does_not_operate_also_with_the_claims_of_a_client() {
        // The application can add a claim to a token of a session (TOK-1).
        for name in ["sid", "amr", "acr"] {
            for value in [json!("x"), Value::Null] {
                let header = token(&with(user(), name, value));
                let expected = RefusalCause::InvalidToken(JoseError::InvalidClaims);
                assert_eq!(cause(&header, &[]), expected, "{name}");
            }
        }
    }

    #[test]
    fn oap_15_after_an_unknown_key_the_server_gets_a_new_key_set() {
        let header = format!("Bearer {}", sign(2, "at+jwt", &user()));
        let mut server = server();
        let refusal = server.verify(Some(&header), &[]).unwrap_err();
        assert_eq!(refusal.cause(), RefusalCause::UnknownKey);
        let expected = format!("Bearer error=\"invalid_token\", {DOCUMENT}");
        assert_eq!(
            (refusal.status(), refusal.www_authenticate()),
            (401, &*expected)
        );
        server.set_keys(keys(2));
        assert!(server.verify(Some(&header), &[]).is_ok());
        // The old key is not in the new set.
        let old = server.verify(Some(&token(&user())), &[]).unwrap_err();
        assert_eq!(old.cause(), RefusalCause::UnknownKey);
    }

    #[test]
    fn oap_15_a_refusal_never_contains_the_token() {
        for claims in [with(user(), "exp", json!(1)), user()] {
            let header = token(&claims);
            let refusal = server().verify(Some(&header), &["a"]).unwrap_err();
            let text = format!("{refusal:?}");
            let secret = header.rsplit('.').next().unwrap();
            assert!(!text.contains(&secret[..20]), "{text}");
            assert!(!text.contains("user-1"), "{text}");
        }
    }
}
