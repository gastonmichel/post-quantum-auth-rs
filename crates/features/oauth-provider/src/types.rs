//! The inputs and the outputs of the routes (OAP-11, API-2, API-8).

use core::fmt;

use pqauth_core::describe::{Describe, Schema};
use pqauth_core::described;
use pqauth_types::{
    ChallengeId, OAuthClientId, OAuthConsentId, OAuthResourceId, Secret, Timestamp,
};
use serde::de::IgnoredAny;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::store::{
    ClientAuthMethod, ConsentPolicy, GrantType, ListedConsent, StoredClient, StoredResource,
    SubjectType, TokenFormat,
};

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
    /// The client omitted the field. The value stays.
    #[default]
    Keep,
    /// The client sent null.
    Clear,
    /// The client sent a value.
    Set(T),
}

impl<T> Change<T> {
    /// Gives `true` if the value stays.
    pub fn is_keep(&self) -> bool {
        matches!(self, Self::Keep)
    }
}

impl<T> From<Option<T>> for Change<T> {
    fn from(value: Option<T>) -> Self {
        value.map_or(Self::Clear, Self::Set)
    }
}

impl<'de, T: Deserialize<'de>> Deserialize<'de> for Change<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Option::deserialize(deserializer).map(Self::from)
    }
}

/// The form of [`Change::Keep`] is null. Thus an output must omit the field for this value.
impl<T: Serialize> Serialize for Change<T> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Keep | Self::Clear => serializer.serialize_none(),
            Self::Set(value) => serializer.serialize_some(value),
        }
    }
}

impl<T: Describe> Describe for Change<T> {
    fn describe() -> Schema {
        Schema::Optional(Box::new(T::describe()))
    }
}

/// The text of `limit` in the query string (API-8). The operation parses it.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Limit(pub String);

impl Describe for Limit {
    fn describe() -> Schema {
        Schema::Integer
    }
}

/// The secret of a client. Its `Debug` form does not show the text (POL-8).
pub struct ClientSecret(pub Secret<String>);

impl fmt::Debug for ClientSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl Serialize for ClientSecret {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.0.expose_secret())
    }
}

impl<'de> Deserialize<'de> for ClientSecret {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer).map(|text| Self(Secret::new(text)))
    }
}

impl Describe for ClientSecret {
    fn describe() -> Schema {
        Schema::String
    }
}

described! {
    /// The query of the two lists (API-8).
    #[derive(Debug, Clone, Deserialize)]
    pub struct ListInput {
        /// The maximum count of items: 1 to 200. The default is 50.
        #[serde(default)]
        pub limit: Option<Limit>,
        /// The `next_cursor` of the page before.
        #[serde(default)]
        pub cursor: Option<String>,
    }
}

described! {
    /// The path of one client or of one resource.
    #[derive(Debug, Clone, Deserialize)]
    pub struct IdInput {
        /// The identifier in the path.
        pub id: String,
    }
}

described! {
    /// The input of `POST /v1/oauth/clients` (OAP-11).
    #[derive(Debug, Clone, Deserialize)]
    pub struct CreateClientInput {
        /// The name: 1 to 100 characters.
        pub name: String,
        /// `none` for a public client, or `client_secret_basic` or `client_secret_post`.
        pub token_endpoint_auth_method: String,
        /// One or more of `authorization_code`, `refresh_token` and `client_credentials`.
        pub grant_types: Vec<String>,
        /// The redirect URIs: a maximum of 20.
        #[serde(default)]
        pub redirect_uris: Vec<String>,
        /// The post-logout URIs: a maximum of 20.
        #[serde(default)]
        pub post_logout_redirect_uris: Vec<String>,
        /// The scopes that the client can request: a maximum of 100.
        #[serde(default)]
        pub scopes: Vec<String>,
        /// The `id` of each resource that the client can request: a maximum of 100.
        #[serde(default)]
        pub resources: Vec<String>,
        /// `required` or `first_party`. The default is `required`.
        #[serde(default)]
        pub consent_policy: Option<String>,
        /// `public` or `pairwise`. The default is `public`. No change is possible later.
        #[serde(default)]
        pub subject_type: Option<String>,
        /// `jwt` or `opaque`. Without it, the format of the resource applies.
        #[serde(default)]
        pub token_format: Option<String>,
        /// The life of an access token in seconds. Without it, the life of the resource applies.
        #[serde(default)]
        pub token_lifetime: Option<u64>,
    }
}

described! {
    /// The input of `PATCH /v1/oauth/clients/{id}` (OAP-11). A field that is not in the input
    /// does not change. A list replaces the full list.
    #[derive(Debug, Clone, Deserialize)]
    pub struct ChangeClientInput {
        /// The identifier of the client.
        pub id: String,
        /// The new name: 1 to 100 characters.
        #[serde(default)]
        pub name: Given<String>,
        /// The other secret method. A public client cannot become confidential, and a
        /// confidential client cannot become public.
        #[serde(default)]
        pub token_endpoint_auth_method: Given<String>,
        /// The new grants.
        #[serde(default)]
        pub grant_types: Given<Vec<String>>,
        /// The new redirect URIs.
        #[serde(default)]
        pub redirect_uris: Given<Vec<String>>,
        /// The new post-logout URIs.
        #[serde(default)]
        pub post_logout_redirect_uris: Given<Vec<String>>,
        /// The new scopes.
        #[serde(default)]
        pub scopes: Given<Vec<String>>,
        /// The `id` of each new resource.
        #[serde(default)]
        pub resources: Given<Vec<String>>,
        /// `required` or `first_party`.
        #[serde(default)]
        pub consent_policy: Given<String>,
        /// The subject type of the client. A different value is an error.
        #[serde(default)]
        pub subject_type: Given<String>,
        /// `jwt` or `opaque`. Null removes the format.
        #[serde(default)]
        pub token_format: Change<String>,
        /// The life of an access token in seconds. Null removes the life.
        #[serde(default)]
        pub token_lifetime: Change<u64>,
    }
}

described! {
    /// A client in a response (OAP-11). It never has the secret.
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct ClientOutput {
        /// The identifier.
        pub client_id: OAuthClientId,
        /// The name.
        pub name: String,
        /// `none` for a public client, or one of the two secret methods.
        pub token_endpoint_auth_method: ClientAuthMethod,
        /// The grants.
        pub grant_types: Vec<GrantType>,
        /// The redirect URIs.
        pub redirect_uris: Vec<String>,
        /// The post-logout URIs.
        pub post_logout_redirect_uris: Vec<String>,
        /// The scopes that the client can request.
        pub scopes: Vec<String>,
        /// The `id` of each resource that the client can request.
        pub resources: Vec<OAuthResourceId>,
        /// `required` or `first_party`.
        pub consent_policy: ConsentPolicy,
        /// `public` or `pairwise`.
        pub subject_type: SubjectType,
        /// The format of an access token, if the client has one.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub token_format: Option<TokenFormat>,
        /// The life of an access token in seconds, if the client has one.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub token_lifetime: Option<u64>,
        /// The time of creation.
        pub created_at: Timestamp,
        /// The time of the last change or of the last rotation of the secret.
        pub updated_at: Timestamp,
    }
}

impl From<StoredClient> for ClientOutput {
    fn from(client: StoredClient) -> Self {
        Self {
            client_id: client.id,
            name: client.name,
            token_endpoint_auth_method: client.auth_method,
            grant_types: client.grants.types(),
            redirect_uris: client.redirect_uris,
            post_logout_redirect_uris: client.post_logout_redirect_uris,
            scopes: client.scopes,
            resources: client.resources,
            consent_policy: client.consent_policy,
            subject_type: client.subject_type,
            token_format: client.token_format,
            token_lifetime: client.token_lifetime.map(u64::from),
            created_at: client.created_at,
            updated_at: client.updated_at,
        }
    }
}

described! {
    /// The output of the creation of a client (OAP-11).
    #[derive(Debug, Serialize, Deserialize)]
    pub struct CreatedClient {
        /// The client.
        pub client: ClientOutput,
        /// The secret of a confidential client. The server shows it only in this response.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub client_secret: Option<ClientSecret>,
    }
}

described! {
    /// The output of the rotation of a secret (OAP-11).
    #[derive(Debug, Serialize, Deserialize)]
    pub struct RotatedSecret {
        /// The new secret. The server shows it only in this response.
        pub client_secret: ClientSecret,
    }
}

described! {
    /// One page of the clients (API-8).
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct ClientList {
        /// The clients, from the oldest to the newest.
        pub clients: Vec<ClientOutput>,
        /// The cursor of the next page. It is absent on the last page.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub next_cursor: Option<String>,
    }
}

described! {
    /// The input of `POST /v1/admin/oauth/resources` (OAP-11).
    #[derive(Debug, Clone, Deserialize)]
    pub struct CreateResourceInput {
        /// The identifier: an absolute `https` URI (RFC 8707). No change is possible later.
        pub identifier: String,
        /// The name: 1 to 100 characters.
        pub name: String,
        /// The scopes that the resource defines: a maximum of 100.
        #[serde(default)]
        pub scopes: Vec<String>,
        /// `jwt` or `opaque`. The default is `jwt`.
        #[serde(default)]
        pub token_format: Option<String>,
        /// The life of an access token in seconds. Without it, the default life applies.
        #[serde(default)]
        pub token_lifetime: Option<u64>,
    }
}

described! {
    /// The input of `PATCH /v1/admin/oauth/resources/{id}` (OAP-11). A field that is not in the
    /// input does not change. A list replaces the full list.
    #[derive(Debug, Clone, Deserialize)]
    pub struct ChangeResourceInput {
        /// The identifier of the row in the path.
        pub id: String,
        /// The identifier of the resource. A different value is an error.
        #[serde(default)]
        pub identifier: Given<String>,
        /// The new name: 1 to 100 characters.
        #[serde(default)]
        pub name: Given<String>,
        /// The new scopes.
        #[serde(default)]
        pub scopes: Given<Vec<String>>,
        /// `jwt` or `opaque`.
        #[serde(default)]
        pub token_format: Given<String>,
        /// The life of an access token in seconds. Null removes the life.
        #[serde(default)]
        pub token_lifetime: Change<u64>,
    }
}

described! {
    /// A resource in a response (OAP-11).
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct ResourceOutput {
        /// The identifier of the row. The routes and the clients use it.
        pub id: OAuthResourceId,
        /// The identifier of the resource. An access token has it as the audience.
        pub identifier: String,
        /// The name.
        pub name: String,
        /// The scopes that the resource defines.
        pub scopes: Vec<String>,
        /// `jwt` or `opaque`.
        pub token_format: TokenFormat,
        /// The life of an access token in seconds, if the resource has one.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub token_lifetime: Option<u64>,
        /// The time of creation.
        pub created_at: Timestamp,
        /// The time of the last change.
        pub updated_at: Timestamp,
    }
}

impl From<StoredResource> for ResourceOutput {
    fn from(resource: StoredResource) -> Self {
        Self {
            id: resource.id,
            identifier: resource.identifier,
            name: resource.name,
            scopes: resource.scopes,
            token_format: resource.token_format,
            token_lifetime: resource.token_lifetime.map(u64::from),
            created_at: resource.created_at,
            updated_at: resource.updated_at,
        }
    }
}

described! {
    /// One page of the resources (API-8).
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct ResourceList {
        /// The resources, from the oldest to the newest.
        pub resources: Vec<ResourceOutput>,
        /// The cursor of the next page. It is absent on the last page.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub next_cursor: Option<String>,
    }
}

/// A parameter of an authorization request (OAP-7). The HTTP binding gives a name that occurs
/// two times as a list.
///
/// The `Debug` form does not show the text, because it can be a secret of the client (POL-8).
#[derive(Clone)]
pub enum Param {
    /// The parameter occurs one time.
    One(String),
    /// The parameter occurs two times or more.
    Many,
}

impl fmt::Debug for Param {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl<'de> Deserialize<'de> for Param {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Form {
            One(String),
            Many(IgnoredAny),
        }
        Form::deserialize(deserializer).map(|form| match form {
            Form::One(text) => Self::One(text),
            Form::Many(IgnoredAny) => Self::Many,
        })
    }
}

impl Describe for Param {
    fn describe() -> Schema {
        Schema::String
    }
}

described! {
    /// The parameters of `/oauth2/authorize` (OAP-7). The server ignores each other parameter.
    #[derive(Debug, Clone, Deserialize)]
    pub struct AuthorizeInput {
        /// The identifier of the client.
        #[serde(default)]
        pub client_id: Option<Param>,
        /// A redirect URI that the client registered.
        #[serde(default)]
        pub redirect_uri: Option<Param>,
        /// The value must be `code`.
        #[serde(default)]
        pub response_type: Option<Param>,
        /// The value must be `query`, which is the default.
        #[serde(default)]
        pub response_mode: Option<Param>,
        /// The PKCE challenge (RFC 7636).
        #[serde(default)]
        pub code_challenge: Option<Param>,
        /// The value must be `S256`.
        #[serde(default)]
        pub code_challenge_method: Option<Param>,
        /// The scopes with a space between them. Without it, the request has the scopes of the
        /// resource that the client also has.
        #[serde(default)]
        pub scope: Option<Param>,
        /// The identifier of a resource (RFC 8707). Without it, the resource is the issuer.
        #[serde(default)]
        pub resource: Option<Param>,
        /// A value that the server gives back: a maximum of 1,024 bytes.
        #[serde(default)]
        pub state: Option<Param>,
        /// A value that the ID token has: a maximum of 1,024 bytes.
        #[serde(default)]
        pub nonce: Option<Param>,
        /// `none`, or one or more of `login`, `consent` and `select_account`.
        #[serde(default)]
        pub prompt: Option<Param>,
        /// The maximum age of the authentication in seconds.
        #[serde(default)]
        pub max_age: Option<Param>,
        /// An ID token of the client. The signed-in user must be the user of the token. It can be
        /// an expired token.
        #[serde(default)]
        pub id_token_hint: Option<Param>,
        /// The server does not support this parameter.
        #[serde(default)]
        pub request: Option<Param>,
        /// The server does not support this parameter.
        #[serde(default)]
        pub request_uri: Option<Param>,
    }
}

/// The URL that returns the browser to the client (OAP-7). It can have a code. Thus its `Debug`
/// form does not show it (POL-8).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct RedirectUrl(pub String);

impl fmt::Debug for RedirectUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl Describe for RedirectUrl {
    fn describe() -> Schema {
        Schema::String
    }
}

described! {
    /// The parameters of `/oauth2/end-session` (OAP-14). Each one is optional. The server ignores
    /// each other parameter.
    #[derive(Debug, Clone, Deserialize)]
    pub struct EndSessionInput {
        /// An ID token of the client. It can be an expired token.
        #[serde(default)]
        pub id_token_hint: Option<Param>,
        /// The identifier of the client. It must be the client of the hint.
        #[serde(default)]
        pub client_id: Option<Param>,
        /// A post-logout URI that the client registered.
        #[serde(default)]
        pub post_logout_redirect_uri: Option<Param>,
        /// A value that the server gives back: a maximum of 1,024 bytes.
        #[serde(default)]
        pub state: Option<Param>,
    }
}

described! {
    /// The details of a logout request, for the logout page (OAP-14).
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct LogoutRequestOutput {
        /// The name of the client. It is absent if the request names no client.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub client_name: Option<String>,
        /// The host of the post-logout URI. It is absent with no URI, and for a private-use
        /// scheme.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub redirect_host: Option<String>,
        /// `true` if the confirmation ends the session of this browser.
        pub ends_session: bool,
    }
}

described! {
    /// The answer of the confirmation of a logout request (OAP-14).
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct LogoutOutput {
        /// `true` if the confirmation ended the session of this browser.
        pub session_ended: bool,
        /// The URL that returns the browser to the client. It is absent if the request has no
        /// post-logout URI.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub redirect_to: Option<RedirectUrl>,
    }
}

/// The next step of the authorization page (OAP-7).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InteractionStatus {
    /// The user must sign in, or must authenticate again.
    SignInRequired,
    /// The user must accept or refuse the request.
    ConsentRequired,
    /// The page must send the browser to `redirect_to`.
    Redirect,
}

impl Describe for InteractionStatus {
    fn describe() -> Schema {
        Schema::String
    }
}

described! {
    /// The details of an authorization request, for the authorization page (OAP-7).
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct RequestOutput {
        /// The identifier of the request.
        pub request_id: ChallengeId,
        /// The identifier of the client.
        pub client_id: OAuthClientId,
        /// The name of the client.
        pub client_name: String,
        /// The host of the redirect URI. It is absent for a private-use scheme.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub redirect_host: Option<String>,
        /// The identifier of the resource. It is the issuer if the client named no resource.
        pub resource: String,
        /// The name of the resource. It is absent for the issuer.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub resource_name: Option<String>,
        /// The scopes of the request.
        pub scopes: Vec<String>,
    }
}

described! {
    /// The answer of `continue` and of `decision` (OAP-7).
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct InteractionOutput {
        /// `sign_in_required`, `consent_required` or `redirect`.
        pub status: InteractionStatus,
        /// The details of the request. They are absent for `redirect`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub request: Option<RequestOutput>,
        /// The URL that returns the browser to the client. Only `redirect` has it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub redirect_to: Option<RedirectUrl>,
    }
}

described! {
    /// The input of `POST /v1/oauth/requests/{id}/decision` (OAP-7).
    #[derive(Debug, Clone, Deserialize)]
    pub struct DecisionInput {
        /// The identifier of the request.
        pub id: String,
        /// `true` if the user accepts all the scopes, and `false` if the user refuses.
        pub approve: bool,
    }
}

described! {
    /// A consent in a response (OAP-7).
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct ConsentOutput {
        /// The identifier.
        pub id: OAuthConsentId,
        /// The identifier of the client.
        pub client_id: OAuthClientId,
        /// The name of the client.
        pub client_name: String,
        /// The identifier of the resource. It is the issuer if the client named no resource.
        pub resource: String,
        /// The name of the resource. It is absent for the issuer.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub resource_name: Option<String>,
        /// The scopes that the user accepted.
        pub scopes: Vec<String>,
        /// The time of the first decision.
        pub created_at: Timestamp,
        /// The time of the last decision that added a scope.
        pub updated_at: Timestamp,
    }
}

impl ConsentOutput {
    pub(crate) fn new(row: ListedConsent, issuer: &str) -> Self {
        let (resource, resource_name) = match row.resource {
            Some((identifier, name)) => (identifier, Some(name)),
            None => (issuer.to_owned(), None),
        };
        Self {
            id: row.consent.id,
            client_id: row.consent.client_id,
            client_name: row.client_name,
            resource,
            resource_name,
            scopes: row.consent.scopes,
            created_at: row.consent.created_at,
            updated_at: row.consent.updated_at,
        }
    }
}

described! {
    /// One page of the consents (API-8).
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct ConsentList {
        /// The consents, from the oldest to the newest.
        pub consents: Vec<ConsentOutput>,
        /// The cursor of the next page. It is absent on the last page.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub next_cursor: Option<String>,
    }
}

described! {
    /// The parameters of `POST /oauth2/token` (OAP-12). The server ignores each other parameter.
    ///
    /// The `Debug` form shows no value (POL-8).
    #[derive(Debug, Clone, Default, Deserialize)]
    pub struct OAuthTokenInput {
        /// `authorization_code`, `refresh_token` or `client_credentials`.
        #[serde(default)]
        pub grant_type: Option<Param>,
        /// The code of the redirect. Only the grant `authorization_code` uses it.
        #[serde(default)]
        pub code: Option<Param>,
        /// The PKCE verifier: 43 to 128 characters (RFC 7636).
        #[serde(default)]
        pub code_verifier: Option<Param>,
        /// The redirect URI of the authorization request. It is optional.
        #[serde(default)]
        pub redirect_uri: Option<Param>,
        /// The refresh token. Only the grant `refresh_token` uses it.
        #[serde(default)]
        pub refresh_token: Option<Param>,
        /// The scopes of the access token, with a space between them.
        #[serde(default)]
        pub scope: Option<Param>,
        /// The identifier of a resource (RFC 8707).
        #[serde(default)]
        pub resource: Option<Param>,
        /// The identifier of the client, if the header `Authorization: Basic` does not have it.
        #[serde(default)]
        pub client_id: Option<Param>,
        /// The secret of a client with the method `client_secret_post`.
        #[serde(default)]
        pub client_secret: Option<Param>,
        /// The server does not support this method (OAP-4).
        #[serde(default)]
        pub client_assertion: Option<Param>,
    }
}

impl OAuthTokenInput {
    /// Gives `true` if a parameter occurs two times, also if the grant type does not use it
    /// (OAP-12).
    pub(crate) fn has_repeated(&self) -> bool {
        // The pattern has each field and no `..`. Thus a new field that is not here does not
        // compile.
        let Self {
            grant_type,
            code,
            code_verifier,
            redirect_uri,
            refresh_token,
            scope,
            resource,
            client_id,
            client_secret,
            client_assertion,
        } = self;
        [
            grant_type,
            code,
            code_verifier,
            redirect_uri,
            refresh_token,
            scope,
            resource,
            client_id,
            client_secret,
            client_assertion,
        ]
        .into_iter()
        .any(|param| matches!(param, Some(Param::Many)))
    }
}

described! {
    /// The answer of `POST /oauth2/token` (RFC 6749, OAP-12).
    #[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct OAuthTokenOutput {
        /// The access token: a JWT, or an opaque token with the prefix `pqa_`.
        pub access_token: String,
        /// The value is always `Bearer`.
        pub token_type: String,
        /// The life of the access token in seconds.
        pub expires_in: u64,
        /// The refresh token, if the client can have one.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub refresh_token: Option<String>,
        /// The ID token, if the access token has the scope `openid`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub id_token: Option<String>,
        /// The scopes of the access token, with a space between them.
        pub scope: String,
    }
}

/// The `Debug` form does not show the tokens (POL-8).
impl fmt::Debug for OAuthTokenOutput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OAuthTokenOutput")
            .field("expires_in", &self.expires_in)
            .field("scope", &self.scope)
            .finish_non_exhaustive()
    }
}

described! {
    /// The form of `POST /oauth2/userinfo` (OAP-13). The server ignores each other parameter.
    ///
    /// The `Debug` form shows no value (POL-8).
    #[derive(Debug, Clone, Default, Deserialize)]
    pub struct OAuthUserInfoInput {
        /// The access token, if the header `Authorization: Bearer` does not have it.
        #[serde(default)]
        pub access_token: Option<Param>,
    }
}

described! {
    /// The claims of the user of an access token (OAP-13).
    #[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct OAuthUserInfoOutput {
        /// The identifier of the user for the client. It is the same as in the ID token.
        pub sub: String,
        /// The display name. The scope `profile` gives it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub name: Option<String>,
        /// The URL of the picture. The scope `profile` gives it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub picture: Option<String>,
        /// The time of the last change of the user, in Unix seconds. The scope `profile` gives it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub updated_at: Option<u64>,
        /// The email address. The scope `email` gives it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub email: Option<String>,
        /// `true` if the address is verified. It has a value only with `email`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub email_verified: Option<bool>,
    }
}

/// The `Debug` form does not show the data of the user (POL-8).
impl fmt::Debug for OAuthUserInfoOutput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OAuthUserInfoOutput")
            .finish_non_exhaustive()
    }
}

described! {
    /// The parameters of `POST /oauth2/introspect` and of `POST /oauth2/revoke` (OAP-13). The
    /// server ignores each other parameter, also `token_type_hint`.
    ///
    /// The `Debug` form shows no value (POL-8).
    #[derive(Debug, Clone, Deserialize)]
    pub struct OAuthTokenReference {
        /// The token.
        #[serde(default)]
        pub token: Option<Param>,
        /// The identifier of the client, if the header `Authorization: Basic` does not have it.
        #[serde(default)]
        pub client_id: Option<Param>,
        /// The secret of a client with the method `client_secret_post`.
        #[serde(default)]
        pub client_secret: Option<Param>,
        /// The server does not support this method (OAP-4).
        #[serde(default)]
        pub client_assertion: Option<Param>,
    }
}

described! {
    /// The answer of `POST /oauth2/introspect` (RFC 7662, OAP-13). An answer with
    /// `active: false` has no other field.
    #[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
    pub struct OAuthIntrospectionOutput {
        /// `true` if the token operates now and the client can see it.
        pub active: bool,
        /// The scopes of the token, with a space between them.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub scope: Option<String>,
        /// The client of the token.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub client_id: Option<String>,
        /// The value is `Bearer`. A refresh token has no value.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub token_type: Option<String>,
        /// The identifier of the user for the client of the token, or the identifier of the
        /// client for its own token.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub sub: Option<String>,
        /// The identifier of the resource, or the issuer. A refresh token has no value.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub aud: Option<String>,
        /// The issuer.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub iss: Option<String>,
        /// The time of the creation of the token, in Unix seconds.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub iat: Option<u64>,
        /// The time at which the token stops, in Unix seconds.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub exp: Option<u64>,
    }
}

described! {
    /// The answer of `POST /oauth2/revoke`: an empty object (RFC 7009, OAP-13).
    #[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
    pub struct OAuthRevocationOutput {}
}

described! {
    /// The end of the path of the metadata at the root of the host (RFC 8414, OAP-13).
    #[derive(Debug, Clone, Deserialize)]
    pub struct OAuthMetadataInput {
        /// The path of the issuer, with no slash at its start.
        pub issuer: String,
    }
}

described! {
    /// The metadata of the server (RFC 8414, `OpenID` Connect Discovery 1.0, OAP-13).
    // Each flag is a member of the standard.
    #[allow(clippy::struct_excessive_bools)]
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct OAuthMetadataOutput {
        /// The issuer: the base URL and the mount point.
        pub issuer: String,
        /// The URL of the authorization endpoint.
        pub authorization_endpoint: String,
        /// The URL of the token endpoint.
        pub token_endpoint: String,
        /// The URL of the userinfo endpoint.
        pub userinfo_endpoint: String,
        /// The URL of the key set.
        pub jwks_uri: String,
        /// The URL of the introspection endpoint.
        pub introspection_endpoint: String,
        /// The URL of the revocation endpoint.
        pub revocation_endpoint: String,
        /// The URL of the logout endpoint (OAP-14).
        pub end_session_endpoint: String,
        /// The values of `response_type`.
        pub response_types_supported: Vec<String>,
        /// The values of `response_mode`.
        pub response_modes_supported: Vec<String>,
        /// The grants of the token endpoint.
        pub grant_types_supported: Vec<String>,
        /// The methods of PKCE.
        pub code_challenge_methods_supported: Vec<String>,
        /// The subject types. `pairwise` is only there with a `subject_key_version`.
        pub subject_types_supported: Vec<String>,
        /// The algorithms of the ID token.
        pub id_token_signing_alg_values_supported: Vec<String>,
        /// The client authentication of the token endpoint.
        pub token_endpoint_auth_methods_supported: Vec<String>,
        /// The client authentication of the introspection endpoint.
        pub introspection_endpoint_auth_methods_supported: Vec<String>,
        /// The client authentication of the revocation endpoint.
        pub revocation_endpoint_auth_methods_supported: Vec<String>,
        /// The scopes of the provider. The scopes of a resource are not here.
        pub scopes_supported: Vec<String>,
        /// The claims of the ID token and of userinfo.
        pub claims_supported: Vec<String>,
        /// `true`: the authorization response has `iss` (RFC 9207).
        pub authorization_response_iss_parameter_supported: bool,
        /// `false`: the server ignores the parameter `claims`.
        pub claims_parameter_supported: bool,
        /// `false`: the server refuses the parameter `request`.
        pub request_parameter_supported: bool,
        /// `false`: the server refuses the parameter `request_uri`.
        pub request_uri_parameter_supported: bool,
    }
}

described! {
    /// The end of the path of the metadata of a resource (RFC 9728, OAP-15).
    #[derive(Debug, Clone, Deserialize)]
    pub struct OAuthResourceMetadataInput {
        /// The path of the resource, with no slash at its start.
        pub resource: String,
    }
}

described! {
    /// The metadata of a protected resource (RFC 9728, OAP-15).
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct OAuthResourceMetadataOutput {
        /// The identifier of the resource.
        pub resource: String,
        /// The issuer. The list has one value.
        pub authorization_servers: Vec<String>,
        /// The scopes that the resource defines, if there are any.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub scopes_supported: Option<Vec<String>>,
        /// Only `header`: the resource reads a token only from the header `Authorization`.
        pub bearer_methods_supported: Vec<String>,
        /// The name of the resource.
        pub resource_name: String,
    }
}
