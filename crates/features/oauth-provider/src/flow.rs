//! The rows of an authorization: the request, the code and the consent (OAP-7, STO-12). Also
//! the logout request (OAP-14).

use core::fmt;

use pqauth_core::challenge::Challenge;
use pqauth_core::store::TokenDigest;
use pqauth_types::{
    ChallengeId, OAuthClientId, OAuthConsentId, OAuthResourceId, SessionId, Timestamp, UserId,
};

use crate::store::{RequestPrompt, StoredClient, StoredResource};

/// The flow row of an authorization request (OAP-7). The challenge of the row has no user and no
/// token.
#[derive(Clone)]
pub struct AuthorizationRequest {
    /// The client.
    pub client_id: OAuthClientId,
    /// The redirect URI of the request. The client registered it.
    pub redirect_uri: String,
    /// The resource, or `None` for the issuer (OAP-11).
    pub resource_id: Option<OAuthResourceId>,
    /// The scopes, in the sequence of their bytes.
    pub scopes: Vec<String>,
    /// The `state` of the client. The server gives it back without a change.
    pub state: Option<String>,
    /// The PKCE challenge: a SHA-256 value.
    pub code_challenge: [u8; 32],
    /// The `nonce` of the client. The ID token has it.
    pub nonce: Option<String>,
    /// The prompt of the client.
    pub prompt: Option<RequestPrompt>,
    /// The maximum age of the authentication in seconds.
    pub max_age: Option<u32>,
    /// The `sub` of the ID token that the client sent as a hint (OAP-14).
    pub hint_subject: Option<String>,
    /// The digest of the cookie that binds the request to the browser.
    pub binding_digest: TokenDigest,
}

/// The `Debug` form does not show the values of the client, because `state` and `nonce` can be
/// secrets of the client (POL-8).
impl fmt::Debug for AuthorizationRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthorizationRequest")
            .field("client_id", &self.client_id)
            .field("resource_id", &self.resource_id)
            .field("scopes", &self.scopes)
            .field("prompt", &self.prompt)
            .field("max_age", &self.max_age)
            .finish_non_exhaustive()
    }
}

/// The flow row of an authorization code (OAP-7). The challenge of the row has the digest of the
/// code and the user.
#[derive(Clone, PartialEq, Eq)]
pub struct AuthorizationCode {
    /// The client.
    pub client_id: OAuthClientId,
    /// The session of the user. The code stops with it.
    pub session_id: SessionId,
    /// The redirect URI of the request.
    pub redirect_uri: String,
    /// The resource, or `None` for the issuer (OAP-11).
    pub resource_id: Option<OAuthResourceId>,
    /// The scopes, in the sequence of their bytes.
    pub scopes: Vec<String>,
    /// The PKCE challenge: a SHA-256 value.
    pub code_challenge: [u8; 32],
    /// The `nonce` of the client.
    pub nonce: Option<String>,
    /// The time of the authentication of the session.
    pub authenticated_at: Timestamp,
}

/// The `Debug` form does not show the values of the client (POL-8).
impl fmt::Debug for AuthorizationCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthorizationCode")
            .field("client_id", &self.client_id)
            .field("session_id", &self.session_id)
            .field("resource_id", &self.resource_id)
            .field("scopes", &self.scopes)
            .field("authenticated_at", &self.authenticated_at)
            .finish_non_exhaustive()
    }
}

/// The consent of one user for one client and one resource (OAP-7).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredConsent {
    /// The identifier.
    pub id: OAuthConsentId,
    /// The user.
    pub user_id: UserId,
    /// The client.
    pub client_id: OAuthClientId,
    /// The resource, or `None` for the issuer (OAP-11).
    pub resource_id: Option<OAuthResourceId>,
    /// The scopes, in the sequence of their bytes.
    pub scopes: Vec<String>,
    /// The time of the first decision.
    pub created_at: Timestamp,
    /// The time of the last decision that added a scope.
    pub updated_at: Timestamp,
}

impl StoredConsent {
    /// Gives `true` if the user accepted each scope of `scopes`.
    #[must_use]
    pub fn has_scopes(&self, scopes: &[String]) -> bool {
        scopes.iter().all(|scope| self.scopes.contains(scope))
    }
}

/// A consent with the names that the list shows (OAP-7).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListedConsent {
    /// The consent.
    pub consent: StoredConsent,
    /// The name of the client.
    pub client_name: String,
    /// The identifier and the name of the resource, or `None` for the issuer.
    pub resource: Option<(String, String)>,
}

/// What the batch of an approval does with the consent (OAP-7).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConsentStep {
    /// No consent is necessary: a first-party client.
    Ignore,
    /// The consent must exist with each scope of the request.
    Examine,
    /// The batch writes the consent, or it adds the scopes to the consent that exists. The
    /// identifier is for a new row.
    Write(OAuthConsentId),
}

/// The data of the batch that gives a code for a request (OAP-7).
#[derive(Debug, Clone, Copy)]
pub struct Approval<'a> {
    /// The request.
    pub request: ChallengeId,
    /// The client, as the feature read it.
    pub client: &'a StoredClient,
    /// The resource, as the feature read it. `None` for the issuer.
    pub resource: Option<&'a StoredResource>,
    /// What the batch does with the consent.
    pub consent: ConsentStep,
    /// The challenge of the code. It must have the user and the digest of the code. Its time of
    /// creation is the time of the batch.
    pub challenge: &'a Challenge,
    /// The row of the code.
    pub code: &'a AuthorizationCode,
}

/// The result of [`approve_request`](crate::store::OAuthProviderStore::approve_request).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Approved {
    /// The batch wrote the code.
    Done {
        /// `true` if the batch wrote a new consent or added a scope to a consent.
        consent_changed: bool,
    },
    /// A caller consumed the request, the request expired, or the session of the user ended. The
    /// store wrote nothing.
    Gone,
    /// The client, the resource or the consent is not the one that the feature read. The store
    /// wrote nothing.
    Stale,
}

/// The flow row of a logout request (OAP-14). The challenge of the row has no user and no token.
#[derive(Clone)]
pub struct LogoutRequest {
    /// `true` if the client sent an ID token as a hint.
    pub has_hint: bool,
    /// The session that the hint names. It is `None` if the hint names no session, or if the
    /// session ended.
    pub session_id: Option<SessionId>,
    /// The client, if the request names one.
    pub client_id: Option<OAuthClientId>,
    /// The post-logout URI of the request. The client registered it.
    pub post_logout_redirect_uri: Option<String>,
    /// The `state` of the client. The server gives it back without a change.
    pub state: Option<String>,
    /// The digest of the cookie that binds the request to the browser.
    pub binding_digest: TokenDigest,
}

/// The `Debug` form does not show the values of the client (POL-8).
impl fmt::Debug for LogoutRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LogoutRequest")
            .field("has_hint", &self.has_hint)
            .field("session_id", &self.session_id)
            .field("client_id", &self.client_id)
            .finish_non_exhaustive()
    }
}

/// The result of
/// [`confirm_logout_request`](crate::store::OAuthProviderStore::confirm_logout_request).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogoutConfirmed {
    /// The batch consumed the request.
    Done {
        /// `true` if the batch deleted the session.
        session_ended: bool,
    },
    /// A caller consumed the request, it expired, or it does not exist. The store wrote nothing.
    Gone,
}
