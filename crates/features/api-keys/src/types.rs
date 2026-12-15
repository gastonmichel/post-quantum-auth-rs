//! The inputs and the outputs of the routes (AKY-1, AKY-3, API-2).

use core::fmt;

use pqauth_core::describe::{Describe, Schema};
use pqauth_core::described;
use pqauth_types::{ApiKeyId, PrincipalId, PrincipalKind, Secret, SessionId, Timestamp, UserId};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::store::StoredApiKey;

/// A field of a change that the client can omit. The value cannot be null.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Given<T>(pub Option<T>);

impl<T> Default for Given<T> {
    fn default() -> Self {
        Self(None)
    }
}

impl<'de, T: Deserialize<'de>> Deserialize<'de> for Given<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        T::deserialize(deserializer).map(|value| Self(Some(value)))
    }
}

impl<T: Describe> Describe for Given<T> {
    fn describe() -> Schema {
        T::describe()
    }
}

/// A field of a change that the client can omit, set or clear. The value null clears the
/// field (API-2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Change<T> {
    /// The client omitted the field. The value of the key stays.
    #[default]
    Keep,
    /// The client sent null.
    Clear,
    /// The client sent a value.
    Set(T),
}

impl<'de, T: Deserialize<'de>> Deserialize<'de> for Change<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Option::deserialize(deserializer).map(|value| value.map_or(Self::Clear, Self::Set))
    }
}

impl<T: Describe> Describe for Change<T> {
    fn describe() -> Schema {
        Schema::Optional(Box::new(T::describe()))
    }
}

/// The secret of a new key. Its `Debug` form does not show the text (POL-8).
pub struct KeySecret(pub Secret<String>);

impl fmt::Debug for KeySecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl Serialize for KeySecret {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.0.expose_secret())
    }
}

impl Describe for KeySecret {
    fn describe() -> Schema {
        Schema::String
    }
}

described! {
    /// The input of `POST /v1/api-keys` (AKY-1).
    #[derive(Debug, Clone, Deserialize)]
    pub struct CreateKeyInput {
        /// The name: 1 to 100 characters.
        pub name: String,
        /// The scopes in the form `resource:action`. One scope is the minimum.
        pub scopes: Vec<String>,
        /// The expiry time. Without it, the key gets the default life.
        #[serde(default)]
        pub expires_at: Option<Timestamp>,
        /// `true` for a key with no expiry. The application must permit this option.
        #[serde(default)]
        pub no_expiry: bool,
        /// The maximum count of requests in one minute.
        #[serde(default)]
        pub rate_limit: Option<u64>,
    }
}

described! {
    /// The input of `POST /v1/principals/{id}/api-keys` (AKY-3).
    #[derive(Debug, Clone, Deserialize)]
    pub struct CreatePrincipalKeyInput {
        /// The identifier of the principal.
        pub id: String,
        /// The name: 1 to 100 characters.
        pub name: String,
        /// The scopes in the form `resource:action`. One scope is the minimum.
        pub scopes: Vec<String>,
        /// The expiry time. Without it, the key gets the default life.
        #[serde(default)]
        pub expires_at: Option<Timestamp>,
        /// `true` for a key with no expiry. The application must permit this option.
        #[serde(default)]
        pub no_expiry: bool,
        /// The maximum count of requests in one minute.
        #[serde(default)]
        pub rate_limit: Option<u64>,
    }
}

impl CreatePrincipalKeyInput {
    /// Gives the identifier of the principal, and the input of the key.
    pub(crate) fn split(self) -> (String, CreateKeyInput) {
        let input = CreateKeyInput {
            name: self.name,
            scopes: self.scopes,
            expires_at: self.expires_at,
            no_expiry: self.no_expiry,
            rate_limit: self.rate_limit,
        };
        (self.id, input)
    }
}

described! {
    /// The input of `PATCH /v1/api-keys/{id}` (AKY-1). A field that is not in the input does
    /// not change.
    #[derive(Debug, Clone, Deserialize)]
    pub struct ChangeKeyInput {
        /// The identifier of the key.
        pub id: String,
        /// The new name.
        #[serde(default)]
        pub name: Given<String>,
        /// The new scopes. They replace each scope of the key.
        #[serde(default)]
        pub scopes: Given<Vec<String>>,
        /// The new expiry time. Null removes the expiry, if the application permits it.
        #[serde(default)]
        pub expires_at: Change<Timestamp>,
        /// The new maximum count of requests in one minute. Null removes the limit.
        #[serde(default)]
        pub rate_limit: Change<u64>,
    }
}

described! {
    /// The input of `PATCH /v1/principals/{id}/api-keys/{key}` (AKY-3). A field that is not
    /// in the input does not change.
    #[derive(Debug, Clone, Deserialize)]
    pub struct ChangePrincipalKeyInput {
        /// The identifier of the principal.
        pub id: String,
        /// The identifier of the key.
        pub key: String,
        /// The new name.
        #[serde(default)]
        pub name: Given<String>,
        /// The new scopes. They replace each scope of the key.
        #[serde(default)]
        pub scopes: Given<Vec<String>>,
        /// The new expiry time. Null removes the expiry, if the application permits it.
        #[serde(default)]
        pub expires_at: Change<Timestamp>,
        /// The new maximum count of requests in one minute. Null removes the limit.
        #[serde(default)]
        pub rate_limit: Change<u64>,
    }
}

impl ChangePrincipalKeyInput {
    /// Gives the identifier of the principal, and the input of the key.
    pub(crate) fn split(self) -> (String, ChangeKeyInput) {
        let input = ChangeKeyInput {
            id: self.key,
            name: self.name,
            scopes: self.scopes,
            expires_at: self.expires_at,
            rate_limit: self.rate_limit,
        };
        (self.id, input)
    }
}

described! {
    /// The path of one key of the user, or of one principal.
    #[derive(Debug, Clone, Deserialize)]
    pub struct IdInput {
        /// The identifier.
        pub id: String,
    }
}

described! {
    /// The path of one key of a principal.
    #[derive(Debug, Clone, Deserialize)]
    pub struct PrincipalKeyInput {
        /// The identifier of the principal.
        pub id: String,
        /// The identifier of the key.
        pub key: String,
    }
}

described! {
    /// An API key in a response (AKY-1). It never has the secret.
    #[derive(Debug, Clone, PartialEq, Eq, Serialize)]
    pub struct ApiKeyOutput {
        /// The identifier.
        pub id: ApiKeyId,
        /// The principal that owns the key.
        pub owner_id: PrincipalId,
        /// The user who made the key.
        #[serde(skip_serializing_if = "Option::is_none")]
        pub created_by: Option<UserId>,
        /// The name.
        pub name: String,
        /// The eight characters after `pqk_`.
        pub display_prefix: String,
        /// The scopes, in alphabetical sequence.
        pub scopes: Vec<String>,
        /// The maximum count of requests in one minute.
        #[serde(skip_serializing_if = "Option::is_none")]
        pub rate_limit: Option<u64>,
        /// The expiry time. A key with no expiry does not have this field.
        #[serde(skip_serializing_if = "Option::is_none")]
        pub expires_at: Option<Timestamp>,
        /// The last use, with an error of one minute at maximum.
        #[serde(skip_serializing_if = "Option::is_none")]
        pub last_used_at: Option<Timestamp>,
        /// The time of creation.
        pub created_at: Timestamp,
    }
}

impl From<StoredApiKey> for ApiKeyOutput {
    fn from(key: StoredApiKey) -> Self {
        Self {
            id: key.id,
            owner_id: key.owner_id,
            created_by: key.created_by,
            name: key.name,
            display_prefix: key.display_prefix,
            scopes: key.scopes,
            rate_limit: key.rate_limit.map(u64::from),
            expires_at: key.expires_at,
            last_used_at: key.last_used_at,
            created_at: key.created_at,
        }
    }
}

described! {
    /// The output of the creation of a key (AKY-1).
    #[derive(Debug, Serialize)]
    pub struct CreatedKey {
        /// The key.
        pub api_key: ApiKeyOutput,
        /// The text of the key. The server shows it only in this response.
        pub secret: KeySecret,
    }
}

described! {
    /// The keys of one owner (AKY-1).
    #[derive(Debug, Clone, PartialEq, Eq, Serialize)]
    pub struct ApiKeyList {
        /// The keys, from the oldest to the newest.
        pub api_keys: Vec<ApiKeyOutput>,
    }
}

described! {
    /// A principal in a response (STO-20).
    #[derive(Debug, Clone, PartialEq, Eq, Serialize)]
    pub struct PrincipalOutput {
        /// The identifier.
        pub id: PrincipalId,
        /// The kind, for example `user`.
        pub kind: PrincipalKind,
    }
}

described! {
    /// The output of `GET /v1/identity`: the identity of the credential of the request.
    #[derive(Debug, Clone, PartialEq, Eq, Serialize)]
    pub struct IdentityOutput {
        /// The type of the credential: `session` or `api_key`.
        pub credential: String,
        /// The principal of the credential.
        pub principal: PrincipalOutput,
        /// The identifier of the session.
        #[serde(skip_serializing_if = "Option::is_none")]
        pub session_id: Option<SessionId>,
        /// The identifier of the API key.
        #[serde(skip_serializing_if = "Option::is_none")]
        pub key_id: Option<ApiKeyId>,
        /// What the API key can do at this time.
        #[serde(skip_serializing_if = "Option::is_none")]
        pub scopes: Option<Vec<String>>,
    }
}
