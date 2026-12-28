//! The discovery document of an `OpenID` Connect provider, the fetch of its key set, and the
//! cache of the two (OAC-11).
//!
//! [`ProviderMetadata::from_json`] reads a discovery document. [`ProviderCache`] keeps the
//! document and the key set of each issuer for one hour. The cache holds only public data. No
//! error and no `Debug` form of this module shows a text of the provider.

use core::fmt;
use core::time::Duration;
use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use pqauth_core::ports::{ForeignVerifier, OutboundMethod, OutboundRequest};
use pqauth_core::{Auth, AuthError};
use pqauth_types::Timestamp;

use pqauth_codec::origin::Origin;
use pqauth_core::ports::UrlSource;
use pqauth_jose::parse_object;
use serde_json::{Map, Value};

use crate::client::{headers, send, unavailable};
use crate::id_token::{self, Expected, IdTokenError, ProviderKeys, VerifiedIdToken};
use crate::provider::{document_issuer, is_endpoint, origin_of};
use crate::support::{self, now};

/// The maximum length of a discovery document, in bytes (OAC-11).
pub const MAX_DOCUMENT_LEN: usize = 256 * 1024;

/// The path of the discovery document after the issuer (`OpenID` Connect Discovery, section 4).
const WELL_KNOWN: &str = "/.well-known/openid-configuration";

/// Gives `true` for an issuer that pqauth accepts: an HTTPS URL with no query, no fragment and
/// no dot segment that also obeys the rules for an endpoint (OAC-11).
pub(crate) fn is_issuer(issuer: &str) -> bool {
    is_endpoint(issuer) && !issuer.contains('?') && !has_dot_segment(issuer)
}

/// Gives `true` if the path of `url` has a segment `.` or `..`, also percent-encoded (OAC-11).
/// An HTTP client changes such a path. Then the address is not the address of the
/// configuration.
fn has_dot_segment(url: &str) -> bool {
    let path = url
        .strip_prefix("https://")
        .and_then(|rest| rest.split_once('/'))
        .map_or("", |(_, path)| path);
    path.split('/').any(|segment| {
        let decoded = segment.replace("%2e", ".").replace("%2E", ".");
        decoded == "." || decoded == ".."
    })
}

/// Gives the address of the discovery document of `issuer` (OAC-11).
pub(crate) fn document_url(issuer: &str) -> String {
    let base = issuer.strip_suffix('/').unwrap_or(issuer);
    format!("{base}{WELL_KNOWN}")
}

/// An address of a discovery document, with the source of the address (OAC-11, ADP-7).
///
/// The `Debug` form does not show the address.
#[derive(Clone, PartialEq, Eq)]
pub struct Endpoint {
    url: String,
    source: UrlSource,
    origin: Origin,
}

/// Gives the source of an address on `origin` for a configuration with the issuer on
/// `issuer_origin` and with the named origins `origins` (OAC-11, ADP-7).
fn source_of(origin: &Origin, issuer_origin: &Origin, origins: &[Origin]) -> UrlSource {
    if origin == issuer_origin || origins.contains(origin) {
        UrlSource::Configuration
    } else {
        UrlSource::Outside
    }
}

impl Endpoint {
    /// Gives the address with the source for a different configuration.
    fn for_origins(&self, issuer_origin: &Origin, origins: &[Origin]) -> Self {
        Self {
            source: source_of(&self.origin, issuer_origin, origins),
            ..self.clone()
        }
    }
}

impl Endpoint {
    /// Gives the address.
    #[must_use]
    pub fn url(&self) -> &str {
        &self.url
    }

    /// Gives the source of the address. It is [`UrlSource::Configuration`] only for the origin
    /// of the issuer and for the origins that the provider definition names.
    #[must_use]
    pub fn source(&self) -> UrlSource {
        self.source
    }
}

impl fmt::Debug for Endpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Endpoint")
            .field("source", &self.source)
            .finish_non_exhaustive()
    }
}

/// The values of a discovery document that pqauth reads (OAC-11).
///
/// The document does not change the algorithms of the provider definition, and it cannot
/// turn off PKCE or the nonce. Thus pqauth reads no other member. The `Debug` form shows no
/// address.
#[derive(Clone, PartialEq, Eq)]
pub struct ProviderMetadata {
    authorization_endpoint: Endpoint,
    token_endpoint: Endpoint,
    jwks_uri: Endpoint,
    userinfo_endpoint: Option<Endpoint>,
    iss_parameter_supported: bool,
}

impl ProviderMetadata {
    /// Reads a discovery document of `issuer` (OAC-11).
    ///
    /// `origins` are the origins that the provider definition names in addition to the origin
    /// of the issuer.
    ///
    /// # Errors
    ///
    /// [`DocumentError`] for a document that is too large, that is not correct JSON, that has
    /// a different issuer, that does not have a necessary member, or that has an address that
    /// is not correct.
    pub fn from_json(
        bytes: &[u8],
        issuer: &str,
        origins: &[Origin],
    ) -> Result<Self, DocumentError> {
        if bytes.len() > MAX_DOCUMENT_LEN {
            return Err(DocumentError::TooLarge);
        }
        let issuer_origin = is_issuer(issuer)
            .then(|| origin_of(issuer))
            .flatten()
            .ok_or(DocumentError::Issuer)?;
        let object = parse_object(bytes).map_err(|_| DocumentError::Malformed)?;
        if text(&object, "issuer")? != Some(issuer) {
            return Err(DocumentError::Issuer);
        }
        let address = |name: &str| -> Result<Option<Endpoint>, DocumentError> {
            let Some(url) = text(&object, name)? else {
                return Ok(None);
            };
            let origin = is_endpoint(url)
                .then(|| origin_of(url))
                .flatten()
                .ok_or(DocumentError::Endpoint)?;
            Ok(Some(Endpoint {
                url: url.to_owned(),
                source: source_of(&origin, &issuer_origin, origins),
                origin,
            }))
        };
        let necessary =
            |name: &str| address(name).and_then(|value| value.ok_or(DocumentError::MissingMember));
        let iss_parameter_supported =
            match object.get("authorization_response_iss_parameter_supported") {
                None => false,
                Some(Value::Bool(value)) => *value,
                Some(_) => return Err(DocumentError::Malformed),
            };
        Ok(Self {
            authorization_endpoint: necessary("authorization_endpoint")?,
            token_endpoint: necessary("token_endpoint")?,
            jwks_uri: necessary("jwks_uri")?,
            userinfo_endpoint: address("userinfo_endpoint")?,
            iss_parameter_supported,
        })
    }

    /// Gives `authorization_endpoint`.
    #[must_use]
    pub fn authorization_endpoint(&self) -> &Endpoint {
        &self.authorization_endpoint
    }

    /// Gives `token_endpoint`.
    #[must_use]
    pub fn token_endpoint(&self) -> &Endpoint {
        &self.token_endpoint
    }

    /// Gives `jwks_uri`.
    #[must_use]
    pub fn jwks_uri(&self) -> &Endpoint {
        &self.jwks_uri
    }

    /// Gives `userinfo_endpoint`, if the document has it.
    #[must_use]
    pub fn userinfo_endpoint(&self) -> Option<&Endpoint> {
        self.userinfo_endpoint.as_ref()
    }

    /// Gives `authorization_response_iss_parameter_supported`. It is `false` when the document
    /// does not have it.
    #[must_use]
    pub fn iss_parameter_supported(&self) -> bool {
        self.iss_parameter_supported
    }
}

impl ProviderMetadata {
    /// Gives the values with the sources for the configuration of `provider`. The cache keeps
    /// no source, because two configurations can name different origins (OAC-11).
    fn for_provider(&self, provider: Discovery<'_>) -> Result<Self, AuthError> {
        let issuer_origin = origin_of(provider.issuer).ok_or_else(unavailable)?;
        let endpoint = |endpoint: &Endpoint| endpoint.for_origins(&issuer_origin, provider.origins);
        Ok(Self {
            authorization_endpoint: endpoint(&self.authorization_endpoint),
            token_endpoint: endpoint(&self.token_endpoint),
            jwks_uri: endpoint(&self.jwks_uri),
            userinfo_endpoint: self.userinfo_endpoint.as_ref().map(endpoint),
            iss_parameter_supported: self.iss_parameter_supported,
        })
    }
}

impl fmt::Debug for ProviderMetadata {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProviderMetadata")
            .field("iss_parameter_supported", &self.iss_parameter_supported)
            .finish_non_exhaustive()
    }
}

/// Gives the text member `name`, or `None` if the member is absent. A member of a different
/// type, also `null`, is an error.
fn text<'a>(object: &'a Map<String, Value>, name: &str) -> Result<Option<&'a str>, DocumentError> {
    match object.get(name) {
        None => Ok(None),
        Some(Value::String(text)) => Ok(Some(text)),
        Some(_) => Err(DocumentError::Malformed),
    }
}

/// Why [`ProviderMetadata::from_json`] refused a document.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum DocumentError {
    /// The document is longer than 256 KiB.
    TooLarge,
    /// The text is not a JSON object with no duplicate member name, or a member has a
    /// different type.
    Malformed,
    /// The `issuer` is not exactly the issuer of the configuration, or the issuer of the
    /// configuration is not correct.
    Issuer,
    /// A necessary member is missing.
    MissingMember,
    /// An address is not an HTTPS URL with no fragment and with a correct authority.
    Endpoint,
}

impl fmt::Display for DocumentError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::TooLarge => "the discovery document is longer than 256 KiB",
            Self::Malformed => "the discovery document is not a JSON object",
            Self::Issuer => "the issuer of the discovery document is not the issuer",
            Self::MissingMember => "the discovery document does not have a necessary member",
            Self::Endpoint => "an address of the discovery document is not correct",
        })
    }
}

impl std::error::Error for DocumentError {}

/// The time that a document and a key set are valid after the fetch: one hour (OAC-11).
pub const LIFETIME: Duration = Duration::from_hours(1);

/// The shortest time between two second fetches of the key set of one issuer: one minute
/// (OAC-11).
pub const SECOND_FETCH_INTERVAL: Duration = Duration::from_mins(1);

/// A value of the cache with the time of its fetch.
#[derive(Clone)]
struct Fetched<T> {
    value: Arc<T>,
    at: Timestamp,
}

impl<T> Fetched<T> {
    /// Puts `new` in `slot`, but not over a value with a later time that is valid at `now`
    /// (OAC-11). A value with a time in the future is not valid. Thus it does not stop the
    /// store.
    fn store(slot: &mut Option<Self>, new: Self, now: Timestamp) {
        let newer = slot
            .as_ref()
            .is_some_and(|old| old.at > new.at && old.valid_at(now).is_some());
        if !newer {
            *slot = Some(new);
        }
    }

    /// Gives the value if it is valid at `now`. At exactly one hour after the fetch, the value
    /// is not valid. A fetch in the future is not valid (OAC-11).
    fn valid_at(&self, now: Timestamp) -> Option<Arc<T>> {
        let age = now.unix_micros().checked_sub(self.at.unix_micros())?;
        let lifetime = i64::try_from(LIFETIME.as_micros()).ok()?;
        (0..lifetime)
            .contains(&age)
            .then(|| Arc::clone(&self.value))
    }
}

/// A key set with the `jwks_uri` that gave it (OAC-11).
struct KeySet {
    uri: String,
    keys: Arc<ProviderKeys>,
}

/// The values of one issuer.
#[derive(Default)]
struct Entry {
    document: Option<Fetched<ProviderMetadata>>,
    keys: Option<Fetched<KeySet>>,
    /// The start of the last second fetch of the key set.
    second_fetch: Option<Timestamp>,
}

impl Entry {
    /// Gives `true` if the minute limit of the last second fetch is in effect at `now`. A
    /// time in the future is not valid. Thus it does not stop a second fetch (OAC-11).
    fn limited_at(&self, now: Timestamp) -> bool {
        self.second_fetch.is_some_and(|at| {
            let age = now.unix_micros().checked_sub(at.unix_micros());
            let interval = i64::try_from(SECOND_FETCH_INTERVAL.as_micros()).ok();
            age.zip(interval)
                .is_some_and(|(age, interval)| (0..interval).contains(&age))
        })
    }

    /// Gives `true` if the entry has a valid value or a minute limit in effect at `now`.
    fn is_live(&self, now: Timestamp) -> bool {
        self.document
            .as_ref()
            .is_some_and(|value| value.valid_at(now).is_some())
            || self
                .keys
                .as_ref()
                .is_some_and(|value| value.valid_at(now).is_some())
            || self.limited_at(now)
    }
}

/// Deletes the entries with no valid value and with no minute limit in effect at `now`. Thus
/// issuers that no configuration uses do not fill the memory (OAC-11).
fn delete_old(entries: &mut HashMap<String, Entry>, now: Timestamp) {
    entries.retain(|_, entry| entry.is_live(now));
}

/// The cache of the discovery documents and of the key sets (OAC-11).
///
/// The cache is in memory and holds only public data. It has one entry for each issuer. A
/// clone shares the entries with the original. Thus an application that makes `Auth` again
/// for each request, as on Workers, can keep one cache and give it to each configuration.
#[derive(Clone, Default)]
pub struct ProviderCache {
    entries: Arc<Mutex<HashMap<String, Entry>>>,
}

impl ProviderCache {
    /// Makes an empty cache. It sends no request.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Locks the entries. A poisoned lock gives the entries: each change of an entry is
    /// complete before the lock ends.
    fn lock(&self) -> MutexGuard<'_, HashMap<String, Entry>> {
        self.entries.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Gives the discovery document of `provider`. The cache fetches it if it has no valid
    /// document (OAC-11). No lock is held during the request.
    ///
    /// # Errors
    ///
    /// `unavailable` for each failure of the fetch.
    pub(crate) async fn document(
        &self,
        auth: &Auth,
        provider: Discovery<'_>,
    ) -> Result<ProviderMetadata, AuthError> {
        // The clock is read while the lock is held (OAC-11).
        let (now, cached) = {
            let entries = self.lock();
            let now = now(auth)?;
            let cached = entries
                .get(provider.issuer)
                .and_then(|entry| entry.document.as_ref()?.valid_at(now));
            (now, cached)
        };
        if let Some(document) = cached {
            return document.for_provider(provider);
        }
        // The builder refuses such an issuer. This check sends no request for it.
        if !is_issuer(provider.issuer) {
            return Err(unavailable());
        }
        let body = get(
            auth,
            &document_url(provider.issuer),
            UrlSource::Configuration,
        )
        .await?;
        let document =
            ProviderMetadata::from_json(&body, document_issuer(provider.issuer), provider.origins)
                .map_err(|_| unavailable())?;
        let value = Arc::new(document);
        let fetched = Fetched {
            value: Arc::clone(&value),
            at: now,
        };
        let mut entries = self.lock();
        let present = support::now(auth)?;
        let entry = entries.entry(provider.issuer.to_owned()).or_default();
        Fetched::store(&mut entry.document, fetched, present);
        delete_old(&mut entries, present);
        Ok(Arc::unwrap_or_clone(value))
    }

    /// Gives the key set of `provider`. The cache fetches it if it has no valid key set
    /// (OAC-11). No lock is held during the request.
    ///
    /// # Errors
    ///
    /// `unavailable` for each failure of a fetch.
    pub(crate) async fn keys(
        &self,
        auth: &Auth,
        provider: Discovery<'_>,
    ) -> Result<Arc<ProviderKeys>, AuthError> {
        // A key set belongs to the `jwks_uri` of the valid document (OAC-11).
        let document = self.document(auth, provider).await?;
        let (now, cached) = {
            let entries = self.lock();
            let now = now(auth)?;
            let cached = entries
                .get(provider.issuer)
                .and_then(|entry| entry.keys.as_ref()?.valid_at(now))
                .filter(|set| set.uri == document.jwks_uri().url());
            (now, cached)
        };
        match cached {
            Some(set) => Ok(Arc::clone(&set.keys)),
            None => self.fetch_keys(auth, provider, &document, now).await,
        }
    }

    /// Verifies an ID token with the key set of `provider` (OAC-10, OAC-11).
    ///
    /// If no key fits the token, the cache fetches the key set again one time. For one
    /// issuer, this second fetch starts at most one time in each minute.
    ///
    /// # Errors
    ///
    /// `invalid_token` for a token that is not correct, also when no key fits during the
    /// minute. `unavailable` for each failure of a fetch.
    pub(crate) async fn verify(
        &self,
        auth: &Auth,
        provider: Discovery<'_>,
        token: &str,
        classical: Option<&dyn ForeignVerifier>,
        expected: &Expected<'_>,
    ) -> Result<VerifiedIdToken, AuthError> {
        let keys = self.keys(auth, provider).await?;
        match id_token::verify(token, &keys, classical, expected) {
            Err(IdTokenError::NoKeyFits) => {}
            result => return result.map_err(AuthError::from),
        }
        // No key fits: fetch the key set again one time, at most one time in each minute for
        // one issuer (OAC-3, OAC-11). The minute starts immediately before the request for the
        // key set, thus after the request for the document.
        let document = self.document(auth, provider).await?;
        let (now, permitted) = {
            let mut entries = self.lock();
            let now = now(auth)?;
            let entry = entries.entry(provider.issuer.to_owned()).or_default();
            let permitted = !entry.limited_at(now);
            if permitted {
                entry.second_fetch = Some(now);
            }
            (now, permitted)
        };
        if !permitted {
            return Err(IdTokenError::NoKeyFits.into());
        }
        let keys = self.fetch_keys(auth, provider, &document, now).await?;
        id_token::verify(token, &keys, classical, expected).map_err(AuthError::from)
    }

    /// Fetches the key set at the `jwks_uri` of `document` and keeps it with the time `now`.
    /// The caller reads `now` with the lock held, immediately before this call. A failure does not change the
    /// cache.
    async fn fetch_keys(
        &self,
        auth: &Auth,
        provider: Discovery<'_>,
        document: &ProviderMetadata,
        now: Timestamp,
    ) -> Result<Arc<ProviderKeys>, AuthError> {
        let jwks = document.jwks_uri();
        let body = get(auth, jwks.url(), jwks.source()).await?;
        let value = Arc::new(ProviderKeys::from_json(&body).map_err(|_| unavailable())?);
        let fetched = Fetched {
            value: Arc::new(KeySet {
                uri: jwks.url().to_owned(),
                keys: Arc::clone(&value),
            }),
            at: now,
        };
        let mut entries = self.lock();
        let present = support::now(auth)?;
        let entry = entries.entry(provider.issuer.to_owned()).or_default();
        Fetched::store(&mut entry.keys, fetched, present);
        delete_old(&mut entries, present);
        Ok(value)
    }
}

/// Sends a `GET` request to `url`, and gives the body of an answer with the status 200.
async fn get(auth: &Auth, url: &str, url_source: UrlSource) -> Result<Vec<u8>, AuthError> {
    let request = OutboundRequest {
        method: OutboundMethod::Get,
        url: url.to_owned(),
        headers: headers(None),
        body: Vec::new(),
        url_source,
    };
    // `send` refuses a body of more than 256 KiB.
    let response = send(auth, request).await?;
    if response.status != 200 {
        return Err(unavailable());
    }
    Ok(response.body)
}

impl fmt::Debug for ProviderCache {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProviderCache")
            .field("entries", &self.lock().len())
            .finish()
    }
}

/// The provider of a request to the cache: the issuer and the origins that the provider
/// definition names in addition to the origin of the issuer (OAC-11).
#[derive(Debug, Clone, Copy)]
pub(crate) struct Discovery<'a> {
    /// The issuer of the configuration. The address of the document and the key of the entry
    /// come from it. For a Microsoft group, it is the address of the group, and the document
    /// has the template (OAC-13).
    pub(crate) issuer: &'a str,
    pub(crate) origins: &'a [Origin],
}

#[cfg(test)]
mod tests;
