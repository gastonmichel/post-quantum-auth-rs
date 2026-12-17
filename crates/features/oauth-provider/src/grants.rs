//! The rows of the token endpoint: the grants and their tokens (OAP-12, STO-11).

use core::time::Duration;

use pqauth_core::store::TokenDigest;
use pqauth_types::{
    ChallengeId, Email, OAuthClientId, OAuthGrantId, OAuthResourceId, SessionId, Timestamp, UserId,
};

use crate::store::{StoredClient, StoredResource};

/// The time after the first use of a refresh token in which one repeated request gets the same
/// successor (OAP-2).
pub(crate) const GRACE: Duration = Duration::from_secs(10);

/// A grant: one row for each code that a client exchanged (OAP-12). Its refresh tokens are one
/// family.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredGrant {
    /// The identifier.
    pub id: OAuthGrantId,
    /// The user.
    pub user_id: UserId,
    /// The client.
    pub client_id: OAuthClientId,
    /// The resource, or `None` for the issuer (OAP-11).
    pub resource_id: Option<OAuthResourceId>,
    /// The session, or `None` for a grant with the scope `offline_access`. A grant with a session
    /// stops with it.
    pub session_id: Option<SessionId>,
    /// The challenge of the code. Maintenance deletes the challenge before the grant.
    pub code_id: ChallengeId,
    /// The scopes, in the sequence of their bytes.
    pub scopes: Vec<String>,
    /// The time of the authentication of the user.
    pub authenticated_at: Timestamp,
    /// The time of the exchange.
    pub created_at: Timestamp,
    /// The time of the revocation.
    pub revoked_at: Option<Timestamp>,
}

/// The state of a refresh token, as the store keeps it (OAP-2, OAP-12).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredRefreshToken {
    /// The time at which the server made the token.
    pub created_at: Timestamp,
    /// The time at which the token stops.
    pub expires_at: Timestamp,
    /// The time of the first use.
    pub used_at: Option<Timestamp>,
    /// The time of the repeated request in the grace window.
    pub repeated_at: Option<Timestamp>,
    /// The root key version of the successor. It has a value only after the first use.
    pub successor_key_version: Option<u32>,
}

/// The data of a user that userinfo can give (OAP-13).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserProfile {
    /// The email address, if the user has one.
    pub email: Option<Email>,
    /// `true` if the address is verified.
    pub email_verified: bool,
    /// The display name, if the user has one.
    pub name: Option<String>,
    /// The URL of the picture, if the user has one.
    pub image_url: Option<String>,
    /// The time of the last change of the user row.
    pub updated_at: Timestamp,
}

/// A refresh token that a batch writes.
#[derive(Debug, Clone)]
pub struct NewRefreshToken {
    /// The digest of the token (CRY-5).
    pub digest: TokenDigest,
    /// The time at which the server made the token.
    pub created_at: Timestamp,
    /// The time at which the token stops.
    pub expires_at: Timestamp,
}

/// An opaque access token that a batch writes. A JWT has no row.
#[derive(Debug, Clone)]
pub struct NewAccessToken {
    /// The digest of the token (CRY-5).
    pub digest: TokenDigest,
    /// The resource, or `None` for the issuer.
    pub resource_id: Option<OAuthResourceId>,
    /// The scopes, in the sequence of their bytes.
    pub scopes: Vec<String>,
    /// The time at which the server made the token.
    pub created_at: Timestamp,
    /// The time at which the token stops.
    pub expires_at: Timestamp,
}

/// An opaque access token that operates now (OAP-12).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LiveAccessToken {
    /// The client.
    pub client_id: OAuthClientId,
    /// The resource, or `None` for the issuer.
    pub resource_id: Option<OAuthResourceId>,
    /// The scopes, in the sequence of their bytes.
    pub scopes: Vec<String>,
    /// The time at which the server made the token.
    pub created_at: Timestamp,
    /// The time at which the token stops.
    pub expires_at: Timestamp,
    /// The grant, or `None` for a token of the client credentials grant.
    pub grant: Option<TokenGrant>,
}

/// The grant of an opaque access token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TokenGrant {
    /// The identifier.
    pub id: OAuthGrantId,
    /// The user.
    pub user_id: UserId,
    /// The session, or `None` for a grant with the scope `offline_access`.
    pub session_id: Option<SessionId>,
    /// The time of the authentication of the user.
    pub authenticated_at: Timestamp,
}

/// The rows that a batch of the token endpoint examines again (OAP-12).
#[derive(Debug, Clone, Copy)]
pub struct Parents<'a> {
    /// The client, as the feature read it.
    pub client: &'a StoredClient,
    /// The resource of the grant, as the feature read it. `None` for the issuer.
    pub resource: Option<&'a StoredResource>,
    /// The session that must be valid, if there is one.
    pub session: Option<SessionId>,
    /// `true` if the user must have a consent with each scope of the grant.
    pub consent: bool,
}

/// The data of the batch that exchanges a code for a grant (OAP-12).
#[derive(Debug, Clone, Copy)]
pub struct Exchange<'a> {
    /// The rows that must not change.
    pub parents: Parents<'a>,
    /// The new grant. Its time of creation is the time of the batch. The batch consumes the
    /// challenge `code_id`.
    pub grant: &'a StoredGrant,
    /// The first refresh token, if the client can have one.
    pub refresh: Option<&'a NewRefreshToken>,
    /// The access token, if it is opaque.
    pub access: Option<&'a NewAccessToken>,
}

/// What the batch of a refresh does with the old token (OAP-2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefreshStep {
    /// The first use. The batch marks the token as used, and it writes the successor.
    Use {
        /// The root key version of the successor (CRY-3).
        key_version: u32,
    },
    /// The repeated request in the grace window. The batch marks it. The successor must exist.
    /// It must not be expired, and no client used it.
    Repeat {
        /// The first use must be after this time.
        used_after: Timestamp,
    },
}

/// The data of the batch of a refresh (OAP-12).
#[derive(Debug, Clone, Copy)]
pub struct Refresh<'a> {
    /// The rows that must not change.
    pub parents: Parents<'a>,
    /// The grant, as the feature read it.
    pub grant: &'a StoredGrant,
    /// The digest of the old token.
    pub token: &'a TokenDigest,
    /// What the batch does with the old token.
    pub step: RefreshStep,
    /// The successor.
    pub successor: &'a NewRefreshToken,
    /// The access token, if it is opaque.
    pub access: Option<&'a NewAccessToken>,
    /// The time of the batch.
    pub now: Timestamp,
}
