//! The repository trait of the clients, the resources, the authorization requests, the codes, the
//! consents, the grants and the tokens (STO-2, STO-11, OAP-7, OAP-11, OAP-12).
//!
//! The feature holds no SQL. Each store crate implements this trait with its own SQL files.
//! Each method is one statement or one batch (STO-3).
//!
//! # How a change keeps a different change at the same time
//!
//! The rules of OAP-11 are in Rust, because they examine the URIs. A change has these steps:
//!
//! 1. The feature reads the row with its lists, and it examines the rules for the new values.
//! 2. The batch of the store gets the row that the feature read. It locks the row, reads it
//!    again, and compares the two.
//! 3. If a value is different, the batch writes nothing and gives [`Written::Stale`]. The
//!    feature then starts again from step 1.
//!
//! # The grants
//!
//! The token endpoint examines the rows, signs the tokens, and then calls one batch (OAP-12). The
//! batch examines the same rows again. If one of them changed, the batch writes nothing and gives
//! `false`. The feature then starts again with the first read. Thus no token goes to a client
//! without its row.
//!
//! Each batch takes its locks in this sequence: the principal and the user, the challenge of the
//! code, the session, the client, the resource, the grant and then the tokens.

use core::fmt;
use core::str::FromStr;

use pqauth_core::challenge::Challenge;
use pqauth_core::describe::{Describe, Schema};
use pqauth_core::ports::{BoxFuture, MaybeSend, MaybeSync};
use pqauth_core::store::{StoreError, TokenDigest};
use pqauth_types::{
    ChallengeId, OAuthClientId, OAuthConsentId, OAuthGrantId, OAuthResourceId, SessionId,
    Timestamp, UserId,
};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

pub use crate::flow::{
    Approval, Approved, AuthorizationCode, AuthorizationRequest, ConsentStep, ListedConsent,
    LogoutConfirmed, LogoutRequest, StoredConsent,
};
pub use crate::grants::{
    Exchange, LiveAccessToken, NewAccessToken, NewRefreshToken, Parents, Refresh, RefreshStep,
    StoredGrant, StoredRefreshToken, TokenGrant, UserProfile,
};

/// Defines an enum with one text for each value. The database and the API use the same text.
macro_rules! texts {
    (
        $(#[$doc:meta])*
        $name:ident { $($(#[$value_doc:meta])* $value:ident = $text:literal,)+ }
    ) => {
        $(#[$doc])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub enum $name {
            $($(#[$value_doc])* $value,)+
        }

        impl $name {
            /// Gives the text of the value.
            #[must_use]
            pub const fn as_str(self) -> &'static str {
                match self {
                    $(Self::$value => $text,)+
                }
            }
        }

        impl Serialize for $name {
            fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                serializer.serialize_str(self.as_str())
            }
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                let text = String::deserialize(deserializer)?;
                text.parse().map_err(serde::de::Error::custom)
            }
        }

        impl Describe for $name {
            fn describe() -> Schema {
                Schema::String
            }
        }

        impl FromStr for $name {
            type Err = UnknownText;

            fn from_str(text: &str) -> Result<Self, Self::Err> {
                match text {
                    $($text => Ok(Self::$value),)+
                    _ => Err(UnknownText),
                }
            }
        }
    };
}

/// The error of a text that is not the text of a value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnknownText;

impl fmt::Display for UnknownText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the text is not a known value")
    }
}

impl core::error::Error for UnknownText {}

texts! {
    /// How a client authenticates at the token endpoint (OAP-5, OAP-11).
    ClientAuthMethod {
        /// A public client. It has no secret.
        None = "none",
        /// A confidential client that sends its secret in the `Authorization` header.
        SecretBasic = "client_secret_basic",
        /// A confidential client that sends its secret in the body.
        SecretPost = "client_secret_post",
    }
}

texts! {
    /// If the user must give consent to the client (OAP-11).
    ConsentPolicy {
        /// The user must give consent.
        Required = "required",
        /// The client belongs to the operator and operates without consent.
        FirstParty = "first_party",
    }
}

texts! {
    /// The form of the `sub` claim that the client gets (OAP-11).
    SubjectType {
        /// The identifier of the user.
        Public = "public",
        /// A different value for each sector.
        Pairwise = "pairwise",
    }
}

texts! {
    /// The format of an access token (OAP-2).
    TokenFormat {
        /// A signed token that a resource verifies offline.
        Jwt = "jwt",
        /// A random token that a resource introspects.
        Opaque = "opaque",
    }
}

texts! {
    /// A grant that a client can use (OAP-11).
    GrantType {
        /// The authorization code grant.
        AuthorizationCode = "authorization_code",
        /// The refresh grant.
        RefreshToken = "refresh_token",
        /// The client credentials grant.
        ClientCredentials = "client_credentials",
    }
}

texts! {
    /// The prompt of an authorization request (OAP-7). The server reads `select_account` as
    /// `login`.
    RequestPrompt {
        /// The answer shows no page.
        None = "none",
        /// The user must authenticate again.
        Login = "login",
        /// The user must decide again.
        Consent = "consent",
        /// The user must authenticate again and decide again.
        LoginConsent = "login consent",
    }
}

impl RequestPrompt {
    /// Gives `true` if the user must authenticate again.
    #[must_use]
    pub const fn has_login(self) -> bool {
        matches!(self, Self::Login | Self::LoginConsent)
    }

    /// Gives `true` if the user must decide again.
    #[must_use]
    pub const fn has_consent(self) -> bool {
        matches!(self, Self::Consent | Self::LoginConsent)
    }
}

impl ClientAuthMethod {
    /// Gives `true` for a client with a secret.
    #[must_use]
    pub const fn is_confidential(self) -> bool {
        !matches!(self, Self::None)
    }
}

/// The grants that a client can use (OAP-11).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Grants {
    /// The authorization code grant.
    pub authorization_code: bool,
    /// The refresh grant.
    pub refresh_token: bool,
    /// The client credentials grant.
    pub client_credentials: bool,
}

impl Grants {
    /// Gives the grants as a list, in a fixed sequence.
    #[must_use]
    pub fn types(self) -> Vec<GrantType> {
        let all = [
            (self.authorization_code, GrantType::AuthorizationCode),
            (self.refresh_token, GrantType::RefreshToken),
            (self.client_credentials, GrantType::ClientCredentials),
        ];
        let permitted = all.into_iter().filter(|(permitted, _)| *permitted);
        permitted.map(|(_, grant)| grant).collect()
    }

    /// Gives `true` if the client has no grant.
    #[must_use]
    pub fn is_empty(self) -> bool {
        self == Self::default()
    }
}

impl FromIterator<GrantType> for Grants {
    fn from_iter<I: IntoIterator<Item = GrantType>>(grants: I) -> Self {
        let mut all = Self::default();
        for grant in grants {
            match grant {
                GrantType::AuthorizationCode => all.authorization_code = true,
                GrantType::RefreshToken => all.refresh_token = true,
                GrantType::ClientCredentials => all.client_credentials = true,
            }
        }
        all
    }
}

/// A client, as the store keeps it (OAP-11).
///
/// The row never has the secret. The store writes only the digest, and no method gives it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredClient {
    /// The identifier: the `client_id`.
    pub id: OAuthClientId,
    /// The name.
    pub name: String,
    /// How the client authenticates. A client is public if the method is `none`.
    pub auth_method: ClientAuthMethod,
    /// The grants.
    pub grants: Grants,
    /// If the user must give consent.
    pub consent_policy: ConsentPolicy,
    /// The form of the `sub` claim.
    pub subject_type: SubjectType,
    /// The format of the access tokens, or `None` to use the format of the resource.
    pub token_format: Option<TokenFormat>,
    /// The life of the access tokens in seconds, or `None` to use the life of the resource.
    pub token_lifetime: Option<u32>,
    /// The redirect URIs, in the sequence of their bytes.
    pub redirect_uris: Vec<String>,
    /// The post-logout URIs, in the sequence of their bytes.
    pub post_logout_redirect_uris: Vec<String>,
    /// The scopes that the client can request, in the sequence of their bytes.
    pub scopes: Vec<String>,
    /// The resources that the client can request, in the sequence of their identifiers.
    pub resources: Vec<OAuthResourceId>,
    /// The time of creation.
    pub created_at: Timestamp,
    /// The time of the last change or of the last rotation.
    pub updated_at: Timestamp,
}

/// A resource, as the store keeps it (OAP-11).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredResource {
    /// The identifier of the row.
    pub id: OAuthResourceId,
    /// The identifier of the resource: an absolute URI (RFC 8707). It is unique.
    pub identifier: String,
    /// The name.
    pub name: String,
    /// The format of the access tokens.
    pub token_format: TokenFormat,
    /// The life of the access tokens in seconds, or `None` to use the default.
    pub token_lifetime: Option<u32>,
    /// The scopes that the resource defines, in the sequence of their bytes.
    pub scopes: Vec<String>,
    /// The time of creation.
    pub created_at: Timestamp,
    /// The time of the last change.
    pub updated_at: Timestamp,
}

/// The result of a change (OAP-11).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Written {
    /// The store wrote the change.
    Done,
    /// The row is gone, or it is not the row that the feature read. The store wrote nothing.
    Stale,
    /// The list of resources has a resource that does not exist. The store wrote nothing.
    UnknownResource,
}

/// The repository trait of the OAuth provider (STO-2).
///
/// The caller gives each list sorted and with no duplicate. The store compares the lists.
pub trait OAuthProviderStore: MaybeSend + MaybeSync {
    /// Writes `client`, the digest of its secret and its lists. One batch (OAP-11).
    ///
    /// `secret` must be `None` for a public client only. Gives `false`, and writes nothing, if a
    /// resource of the client does not exist.
    fn create_client<'a>(
        &'a self,
        client: &'a StoredClient,
        secret: Option<&'a TokenDigest>,
    ) -> BoxFuture<'a, Result<bool, StoreError>>;

    /// Finds a client with its lists. One statement.
    fn find_client(
        &self,
        id: OAuthClientId,
    ) -> BoxFuture<'_, Result<Option<StoredClient>, StoreError>>;

    /// Gives a maximum of `limit` clients with an identifier after `after`, in the sequence of
    /// the identifiers. One statement (API-8).
    fn list_clients(
        &self,
        after: Option<OAuthClientId>,
        limit: u32,
    ) -> BoxFuture<'_, Result<Vec<StoredClient>, StoreError>>;

    /// Gives `true` if `secret` is the digest of the secret of the client. One statement
    /// (CRY-5). It is `false` for a public client and for an unknown client.
    fn has_client_secret<'a>(
        &'a self,
        id: OAuthClientId,
        secret: &'a TokenDigest,
    ) -> BoxFuture<'a, Result<bool, StoreError>>;

    /// Replaces the client `seen` with `new`. One batch (OAP-11).
    ///
    /// The batch locks the client, reads it again, and compares it with `seen`. The identifier,
    /// the subject type and the time of creation of the row never change.
    fn update_client<'a>(
        &'a self,
        seen: &'a StoredClient,
        new: &'a StoredClient,
    ) -> BoxFuture<'a, Result<Written, StoreError>>;

    /// Replaces the secret of the confidential client `seen`, and sets the time of the last
    /// change to `at`. One statement (OAP-11).
    ///
    /// Gives `false`, and writes nothing, if the client is public, if it is gone, or if its last
    /// change was not at `seen.updated_at`. Thus the secret of each successful rotation operates.
    fn rotate_client_secret<'a>(
        &'a self,
        seen: &'a StoredClient,
        secret: &'a TokenDigest,
        at: Timestamp,
    ) -> BoxFuture<'a, Result<bool, StoreError>>;

    /// Deletes a client. The cascade deletes its lists. One statement. Gives `false` for an
    /// unknown client.
    fn delete_client(&self, id: OAuthClientId) -> BoxFuture<'_, Result<bool, StoreError>>;

    /// Writes `resource` and its scopes. One batch (OAP-11). Gives `false`, and writes nothing,
    /// if a resource has the identifier.
    fn create_resource<'a>(
        &'a self,
        resource: &'a StoredResource,
    ) -> BoxFuture<'a, Result<bool, StoreError>>;

    /// Finds a resource with its scopes. One statement.
    fn find_resource(
        &self,
        id: OAuthResourceId,
    ) -> BoxFuture<'_, Result<Option<StoredResource>, StoreError>>;

    /// Gives a maximum of `limit` resources with an identifier of the row after `after`, in the
    /// sequence of these identifiers. One statement (API-8).
    fn list_resources(
        &self,
        after: Option<OAuthResourceId>,
        limit: u32,
    ) -> BoxFuture<'_, Result<Vec<StoredResource>, StoreError>>;

    /// Replaces the resource `seen` with `new`. One batch (OAP-11).
    ///
    /// The batch locks the resource, reads it again, and compares it with `seen`. The two
    /// identifiers and the time of creation of the row never change. The result is never
    /// [`Written::UnknownResource`].
    fn update_resource<'a>(
        &'a self,
        seen: &'a StoredResource,
        new: &'a StoredResource,
    ) -> BoxFuture<'a, Result<Written, StoreError>>;

    /// Deletes a resource. The cascade deletes its scopes and its link to each client. One
    /// statement. Gives `false` for an unknown resource.
    fn delete_resource(&self, id: OAuthResourceId) -> BoxFuture<'_, Result<bool, StoreError>>;

    /// Finds the resource with the identifier `identifier`, with its scopes. One statement
    /// (RFC 8707). The comparison is exact.
    fn find_resource_by_identifier<'a>(
        &'a self,
        identifier: &'a str,
    ) -> BoxFuture<'a, Result<Option<StoredResource>, StoreError>>;

    /// Writes the challenge of a request, its row and its scopes. One batch (OAP-7, STO-12).
    ///
    /// Gives [`StoreError::Constraint`], and writes nothing, if the client or the resource does
    /// not exist.
    fn create_authorization_request<'a>(
        &'a self,
        challenge: &'a Challenge,
        request: &'a AuthorizationRequest,
    ) -> BoxFuture<'a, Result<(), StoreError>>;

    /// Finds an authorization request with its scopes. One statement (OAP-7).
    ///
    /// Gives the request also if it expired or a caller consumed it. A request is gone with its
    /// client and with its resource.
    fn find_authorization_request(
        &self,
        id: ChallengeId,
    ) -> BoxFuture<'_, Result<Option<(Challenge, AuthorizationRequest)>, StoreError>>;

    /// Finds the consent of the user for the client and the resource. `None` is the issuer. One
    /// statement (OAP-7).
    fn find_consent(
        &self,
        user: UserId,
        client: OAuthClientId,
        resource: Option<OAuthResourceId>,
    ) -> BoxFuture<'_, Result<Option<StoredConsent>, StoreError>>;

    /// Consumes a request, does the step of the consent and writes the code. One batch (OAP-7,
    /// ARC-6, STO-3).
    ///
    /// The batch locks the user and consumes the request. Then it makes sure that the session is
    /// valid, and that the client and the resource have the same time of the last change. Two
    /// batches of one request give one code.
    fn approve_request<'a>(
        &'a self,
        approval: Approval<'a>,
    ) -> BoxFuture<'a, Result<Approved, StoreError>>;

    /// Finds the row of an authorization code, with its challenge and its scopes. One statement
    /// (OAP-7).
    ///
    /// Gives the code also if it expired or a caller consumed it. Thus the caller can see the
    /// second use of a code. A code is gone with its session, its client and its resource. To
    /// claim the code, use `claim_challenge` of the kernel.
    fn find_authorization_code<'a>(
        &'a self,
        digest: &'a TokenDigest,
    ) -> BoxFuture<'a, Result<Option<(Challenge, AuthorizationCode)>, StoreError>>;

    /// Gives a maximum of `limit` consents of the user with an identifier after `after`, in the
    /// sequence of the identifiers. One statement (API-8).
    fn list_consents(
        &self,
        user: UserId,
        after: Option<OAuthConsentId>,
        limit: u32,
    ) -> BoxFuture<'_, Result<Vec<ListedConsent>, StoreError>>;

    /// Deletes the consent `id` of the user, and gives it. One batch (OAP-7).
    ///
    /// The batch also deletes each code of the user and the client for the same resource that no
    /// caller consumed, and each grant of the user and the client for the same resource with its
    /// tokens (OAP-12). Gives `None` for an unknown consent and for a consent of a different user.
    fn delete_consent(
        &self,
        user: UserId,
        id: OAuthConsentId,
    ) -> BoxFuture<'_, Result<Option<StoredConsent>, StoreError>>;

    /// Consumes a code, and writes its grant, its scopes and its tokens. One batch (OAP-12, ARC-6,
    /// STO-3).
    ///
    /// Gives `false`, and writes nothing, if a caller consumed the code, if it expired, if the
    /// user is deleted, or if a row of the parents is not the same.
    fn exchange_code<'a>(
        &'a self,
        exchange: Exchange<'a>,
    ) -> BoxFuture<'a, Result<bool, StoreError>>;

    /// Finds a refresh token with its grant. One statement (OAP-12).
    ///
    /// Gives the token also if it expired, if a client used it or if its grant is revoked. A
    /// token is gone with its user, its session, its client and its resource. A deleted user gives
    /// no token.
    fn find_refresh_token<'a>(
        &'a self,
        digest: &'a TokenDigest,
    ) -> BoxFuture<'a, Result<Option<(StoredRefreshToken, StoredGrant)>, StoreError>>;

    /// Does the step of the old refresh token, and writes the new tokens. One batch (OAP-2,
    /// OAP-12, ARC-6, STO-3).
    ///
    /// Gives `false`, and writes nothing, if the step does not apply to the token, if the token
    /// expired before its first use, if the successor of a repeated request expired, if the grant is
    /// revoked, if the user is deleted, or if a row of the parents is not the same.
    fn refresh_grant<'a>(&'a self, refresh: Refresh<'a>)
    -> BoxFuture<'a, Result<bool, StoreError>>;

    /// Examines the client and the resource again, and writes an opaque access token of the client
    /// credentials grant. One batch (OAP-12). A JWT has no row. Thus its `token` is `None`.
    ///
    /// Gives `false`, and writes nothing, if the client or the resource is not the row that the
    /// feature read.
    fn create_client_token<'a>(
        &'a self,
        client: &'a StoredClient,
        resource: &'a StoredResource,
        token: Option<&'a NewAccessToken>,
    ) -> BoxFuture<'a, Result<bool, StoreError>>;

    /// Finds an opaque access token that operates at `now`. One statement (OAP-12).
    ///
    /// The token must not be expired. Its grant must not be revoked. Its session, if it has one,
    /// must be valid. Its user must not be deleted. The store does not know the bans. Thus the
    /// caller must also call [`check_account`](pqauth_core::contracts::check_account) with the user
    /// of the grant (ADM-2).
    fn find_access_token<'a>(
        &'a self,
        digest: &'a TokenDigest,
        now: Timestamp,
    ) -> BoxFuture<'a, Result<Option<LiveAccessToken>, StoreError>>;

    /// Finds the profile of a user that is not deleted. One statement (OAP-13, STO-19).
    fn find_user_profile(
        &self,
        user: UserId,
    ) -> BoxFuture<'_, Result<Option<UserProfile>, StoreError>>;

    /// Deletes an opaque access token of `client`. One statement (OAP-13). The grant and its other
    /// tokens stay. Gives `false` if the token does not exist or is of a different client.
    fn delete_access_token<'a>(
        &'a self,
        digest: &'a TokenDigest,
        client: OAuthClientId,
    ) -> BoxFuture<'a, Result<bool, StoreError>>;

    /// Revokes a grant. One statement (OAP-12). Gives `false` if it is gone or revoked.
    fn revoke_grant(
        &self,
        id: OAuthGrantId,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<bool, StoreError>>;

    /// Revokes the grant of a code. One statement (OAP-12). Gives `false` if it is gone or
    /// revoked.
    fn revoke_code_grant(
        &self,
        code: ChallengeId,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<bool, StoreError>>;

    /// Revokes all grants of a user, also of a deleted user. One statement (OAP-12). Gives the
    /// count of the grants that it revoked.
    fn revoke_user_grants(
        &self,
        user: UserId,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<u64, StoreError>>;

    /// Deletes a maximum of `limit` opaque access tokens that expired at `before` or earlier. One
    /// statement (STO-9). Gives the count.
    fn delete_expired_access_tokens(
        &self,
        before: Timestamp,
        limit: u32,
    ) -> BoxFuture<'_, Result<u64, StoreError>>;

    /// Deletes a maximum of `limit` refresh tokens that expired at `before` or earlier. One
    /// statement (STO-9). Gives the count.
    fn delete_expired_refresh_tokens(
        &self,
        before: Timestamp,
        limit: u32,
    ) -> BoxFuture<'_, Result<u64, StoreError>>;

    /// Deletes a maximum of `limit` grants that cannot issue a token again. One statement (STO-9).
    /// Gives the count.
    ///
    /// Such a grant was revoked at `before` or earlier. Or it was created at `before` or earlier,
    /// and it has no token. The cascade deletes the tokens of a revoked grant.
    fn delete_ended_grants(
        &self,
        before: Timestamp,
        limit: u32,
    ) -> BoxFuture<'_, Result<u64, StoreError>>;

    /// Counts the refresh tokens that a client used after `used_after`, and whose successor has the
    /// root key `version`. One statement (CRY-3).
    fn count_successor_key_version(
        &self,
        version: u32,
        used_after: Timestamp,
    ) -> BoxFuture<'_, Result<u64, StoreError>>;

    /// Writes the challenge of a logout request and its row. One batch (OAP-14, STO-12).
    ///
    /// The row has no session if the session of the request does not exist. Gives
    /// [`StoreError::Constraint`], and writes nothing, if the client does not exist.
    fn create_logout_request<'a>(
        &'a self,
        challenge: &'a Challenge,
        request: &'a LogoutRequest,
    ) -> BoxFuture<'a, Result<(), StoreError>>;

    /// Finds a logout request. One statement (OAP-14).
    ///
    /// Gives the request also if it expired or a caller consumed it. A request is gone with its
    /// client. It stays without its session.
    fn find_logout_request(
        &self,
        id: ChallengeId,
    ) -> BoxFuture<'_, Result<Option<(Challenge, LogoutRequest)>, StoreError>>;

    /// Consumes a logout request, and deletes the session `session` of the user. One batch
    /// (OAP-14, ARC-6, STO-3).
    ///
    /// The cascade deletes the codes and the grants of the session (OAP-12). Two batches of one
    /// request end one session. The deletion of the client deletes the request, but not its
    /// challenge. The batch then gives [`LogoutConfirmed::Gone`], and the session stays.
    fn confirm_logout_request(
        &self,
        id: ChallengeId,
        session: Option<(UserId, SessionId)>,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<LogoutConfirmed, StoreError>>;
}
