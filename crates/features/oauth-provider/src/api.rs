//! The server-side functions of the feature: `auth.oauth_provider()` (OAP-11).

use core::fmt;

use pqauth_core::feature::{FeatureId, RawInput};
use pqauth_core::operation::{Operation, OperationId};
use pqauth_core::{Auth, AuthError, Cx, ErrorCode};
use pqauth_types::{OAuthClientId, OAuthResourceId, Secret, UserId};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

use crate::feature::{
    ChangeClient, ChangeResource, CreateClient, CreateResource, DeleteClient, DeleteResource,
    GetClient, GetResource, ListClients, ListResources, RotateClientSecret,
};
use crate::store::{ClientAuthMethod, ConsentPolicy, GrantType, SubjectType, TokenFormat};
use crate::support::internal;
use crate::types::{
    Change, ClientList, ClientOutput, CreatedClient, ResourceList, ResourceOutput, RotatedSecret,
};

/// The operation behind [`OAuthProvider::revoke_user_grants`]. No route has it.
pub(crate) const REVOKE_USER_GRANTS: OperationId =
    OperationId::new("oauth_provider.revoke_user_grants");

/// The operation behind [`OAuthProvider::declare_resource`]. No route has it.
pub(crate) const DECLARE_RESOURCE: OperationId =
    OperationId::new("oauth_provider.declare_resource");

/// The values of a new client (OAP-11).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ClientCreation {
    /// The name: 1 to 100 characters.
    pub name: String,
    /// How the client authenticates. A client with `none` is public and gets no secret.
    #[serde(rename = "token_endpoint_auth_method")]
    pub auth_method: ClientAuthMethod,
    /// The grants: a minimum of one.
    pub grant_types: Vec<GrantType>,
    /// The redirect URIs: a maximum of 20.
    pub redirect_uris: Vec<String>,
    /// The post-logout URIs: a maximum of 20.
    pub post_logout_redirect_uris: Vec<String>,
    /// The scopes that the client can request: a maximum of 100.
    pub scopes: Vec<String>,
    /// The resources that the client can request: a maximum of 100.
    pub resources: Vec<OAuthResourceId>,
    /// If the user must give consent.
    pub consent_policy: ConsentPolicy,
    /// The form of the `sub` claim. No change is possible later.
    pub subject_type: SubjectType,
    /// The format of an access token, or `None` for the format of the resource.
    pub token_format: Option<TokenFormat>,
    /// The life of an access token in seconds, or `None` for the life of the resource.
    pub token_lifetime: Option<u64>,
}

impl ClientCreation {
    /// Makes a client with the authorization code grant and the refresh grant. The user must
    /// give consent. Each other field is empty or has its default.
    #[must_use]
    pub fn new(name: impl Into<String>, auth_method: ClientAuthMethod) -> Self {
        Self {
            name: name.into(),
            auth_method,
            grant_types: vec![GrantType::AuthorizationCode, GrantType::RefreshToken],
            redirect_uris: Vec::new(),
            post_logout_redirect_uris: Vec::new(),
            scopes: Vec::new(),
            resources: Vec::new(),
            consent_policy: ConsentPolicy::Required,
            subject_type: SubjectType::Public,
            token_format: None,
            token_lifetime: None,
        }
    }
}

/// The changes of a client (OAP-11). `None` and [`Change::Keep`] keep the value. A list replaces
/// the full list.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct ClientChanges {
    /// The new name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// The other secret method.
    #[serde(
        rename = "token_endpoint_auth_method",
        skip_serializing_if = "Option::is_none"
    )]
    pub auth_method: Option<ClientAuthMethod>,
    /// The new grants.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub grant_types: Option<Vec<GrantType>>,
    /// The new redirect URIs.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub redirect_uris: Option<Vec<String>>,
    /// The new post-logout URIs.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub post_logout_redirect_uris: Option<Vec<String>>,
    /// The new scopes.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scopes: Option<Vec<String>>,
    /// The new resources.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resources: Option<Vec<OAuthResourceId>>,
    /// The new consent policy.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub consent_policy: Option<ConsentPolicy>,
    /// The new format of an access token.
    #[serde(skip_serializing_if = "Change::is_keep")]
    pub token_format: Change<TokenFormat>,
    /// The new life of an access token in seconds.
    #[serde(skip_serializing_if = "Change::is_keep")]
    pub token_lifetime: Change<u64>,
}

/// The values of a new resource (OAP-11).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ResourceCreation {
    /// The identifier: an absolute `https` URI (RFC 8707). No change is possible later.
    pub identifier: String,
    /// The name: 1 to 100 characters.
    pub name: String,
    /// The scopes that the resource defines: a maximum of 100.
    pub scopes: Vec<String>,
    /// The format of an access token.
    pub token_format: TokenFormat,
    /// The life of an access token in seconds, or `None` for the default.
    pub token_lifetime: Option<u64>,
}

impl ResourceCreation {
    /// Makes a resource with the format `jwt`, the default life and no scope.
    #[must_use]
    pub fn new(identifier: impl Into<String>, name: impl Into<String>) -> Self {
        Self {
            identifier: identifier.into(),
            name: name.into(),
            scopes: Vec::new(),
            token_format: TokenFormat::Jwt,
            token_lifetime: None,
        }
    }
}

/// The changes of a resource (OAP-11). `None` and [`Change::Keep`] keep the value. A list
/// replaces the full list.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct ResourceChanges {
    /// The new name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// The new scopes.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scopes: Option<Vec<String>>,
    /// The new format of an access token.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub token_format: Option<TokenFormat>,
    /// The new life of an access token in seconds.
    #[serde(skip_serializing_if = "Change::is_keep")]
    pub token_lifetime: Change<u64>,
}

/// The page of a list (API-8). A field with `None` has no effect.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PageQuery {
    /// The maximum count of items: 1 to 200. The default is 50.
    pub limit: Option<u32>,
    /// The `next_cursor` of the page before.
    pub cursor: Option<String>,
}

impl PageQuery {
    /// Gives the query in the form of the route. Each value is a text.
    fn body(&self) -> Value {
        let limit = self.limit.map(|limit| limit.to_string());
        json!({"limit": limit, "cursor": self.cursor})
    }
}

/// Gives the functions of the OAuth provider of an [`Auth`] value (OAP-11).
pub trait AuthOAuthProvider {
    /// Gives the server-side functions of the OAuth provider.
    fn oauth_provider(&self) -> OAuthProvider<'_>;
}

impl AuthOAuthProvider for Auth {
    fn oauth_provider(&self) -> OAuthProvider<'_> {
        OAuthProvider { auth: self }
    }
}

/// The server-side functions of the OAuth provider.
///
/// The functions do the same actions as the management routes. They do not examine a permission,
/// and their events have the actor `system`. They operate also with no admin feature. Call them
/// only when all the conditions of the application are true. Each function returns `unavailable`
/// if the builder has no OAuth provider.
#[derive(Clone, Copy)]
pub struct OAuthProvider<'a> {
    auth: &'a Auth,
}

impl fmt::Debug for OAuthProvider<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OAuthProvider").finish_non_exhaustive()
    }
}

impl OAuthProvider<'_> {
    /// Lists the clients, from the oldest to the newest (API-8).
    ///
    /// # Errors
    ///
    /// Returns `validation_failed` for a limit or a cursor that is not valid, or an internal
    /// error.
    pub async fn list_clients(&self, page: &PageQuery) -> Result<ClientList, AuthError> {
        self.call(ListClients::ID, page.body()).await
    }

    /// Gives one client.
    ///
    /// # Errors
    ///
    /// Returns `not_found` for an unknown client, or an internal error.
    pub async fn client(&self, id: OAuthClientId) -> Result<ClientOutput, AuthError> {
        self.call(GetClient::ID, json!({"id": id})).await
    }

    /// Creates a client. Only this result has the secret of a confidential client.
    ///
    /// # Errors
    ///
    /// Returns `validation_failed` with an error for each field that is not valid, or an
    /// internal error.
    pub async fn create_client(&self, client: &ClientCreation) -> Result<CreatedClient, AuthError> {
        self.call(CreateClient::ID, value(client)?).await
    }

    /// Changes a client, and gives the new values.
    ///
    /// # Errors
    ///
    /// Returns `validation_failed` with an error for each field that is not valid, `not_found`,
    /// `conflict` for a different sector of a pair-wise client or for a different change at the
    /// same time, or an internal error.
    pub async fn change_client(
        &self,
        id: OAuthClientId,
        changes: &ClientChanges,
    ) -> Result<ClientOutput, AuthError> {
        let body = with_id(value(changes)?, &id);
        self.call(ChangeClient::ID, body).await
    }

    /// Deletes a client and all its rows.
    ///
    /// # Errors
    ///
    /// Returns `not_found` for an unknown client, or an internal error.
    pub async fn delete_client(&self, id: OAuthClientId) -> Result<(), AuthError> {
        self.call(DeleteClient::ID, json!({"id": id})).await
    }

    /// Gives a confidential client a new secret. The old secret stops at once.
    ///
    /// # Errors
    ///
    /// Returns `not_found`, `conflict` for a public client or for a different change at the same
    /// time, or an internal error.
    pub async fn rotate_client_secret(
        &self,
        id: OAuthClientId,
    ) -> Result<RotatedSecret, AuthError> {
        self.call(RotateClientSecret::ID, json!({"id": id})).await
    }

    /// Lists the resources, from the oldest to the newest (API-8).
    ///
    /// # Errors
    ///
    /// Returns `validation_failed` for a limit or a cursor that is not valid, or an internal
    /// error.
    pub async fn list_resources(&self, page: &PageQuery) -> Result<ResourceList, AuthError> {
        self.call(ListResources::ID, page.body()).await
    }

    /// Gives one resource.
    ///
    /// # Errors
    ///
    /// Returns `not_found` for an unknown resource, or an internal error.
    pub async fn resource(&self, id: OAuthResourceId) -> Result<ResourceOutput, AuthError> {
        self.call(GetResource::ID, json!({"id": id})).await
    }

    /// Creates a resource.
    ///
    /// # Errors
    ///
    /// Returns `validation_failed` with an error for each field that is not valid,
    /// `already_exists` if a resource has the identifier, or an internal error.
    pub async fn create_resource(
        &self,
        resource: &ResourceCreation,
    ) -> Result<ResourceOutput, AuthError> {
        self.call(CreateResource::ID, value(resource)?).await
    }

    /// Creates a resource, or changes the resource with the same identifier (OAP-15).
    ///
    /// Call this function at the start of the application, for example for an MCP server. The
    /// resource then has exactly the values of `resource`. Thus a change of an administrator does
    /// not stay after the next start. If no value is different, the function writes nothing and
    /// emits no event. Two instances of the application can call it at the same time.
    ///
    /// # Errors
    ///
    /// Returns `validation_failed` with an error for each field that is not valid, `conflict`
    /// after three different changes at the same time, or an internal error.
    pub async fn declare_resource(
        &self,
        resource: &ResourceCreation,
    ) -> Result<ResourceOutput, AuthError> {
        self.call(DECLARE_RESOURCE, value(resource)?).await
    }

    /// Changes a resource, and gives the new values.
    ///
    /// # Errors
    ///
    /// Returns `validation_failed` with an error for each field that is not valid, `not_found`,
    /// `conflict` for a different change at the same time, or an internal error.
    pub async fn change_resource(
        &self,
        id: OAuthResourceId,
        changes: &ResourceChanges,
    ) -> Result<ResourceOutput, AuthError> {
        let body = with_id(value(changes)?, &id);
        self.call(ChangeResource::ID, body).await
    }

    /// Deletes a resource, its scopes and its link to each client.
    ///
    /// # Errors
    ///
    /// Returns `not_found` for an unknown resource, or an internal error.
    pub async fn delete_resource(&self, id: OAuthResourceId) -> Result<(), AuthError> {
        self.call(DeleteResource::ID, json!({"id": id})).await
    }

    /// Revokes all grants of a user for the OAuth clients, and gives the count (OAP-12).
    ///
    /// The refresh tokens and the opaque access tokens of the grants stop at once. A JWT access
    /// token operates until its expiry. The consents and the sessions of the user stay.
    ///
    /// # Errors
    ///
    /// Returns an internal error if the store fails.
    pub async fn revoke_user_grants(&self, user: UserId) -> Result<u64, AuthError> {
        self.call(REVOKE_USER_GRANTS, json!({"id": user})).await
    }

    /// Calls the operation `op` of the feature as the system (PLT-2).
    async fn call<T: DeserializeOwned>(
        &self,
        op: OperationId,
        body: Value,
    ) -> Result<T, AuthError> {
        let mut features = self.auth.features();
        let feature = features
            .find(|feature| feature.id() == FeatureId::OAuthProvider)
            .ok_or_else(|| AuthError::new(ErrorCode::Unavailable))?;
        let body = value_bytes(&body)?;
        let cx = Cx::system(self.auth);
        let reply = feature.call(&cx, op, RawInput { body: &body }).await?;
        // The body of a reply can have the secret of a client.
        let reply = Secret::new(reply.body);
        serde_json::from_slice(reply.expose_secret()).map_err(|_| internal())
    }
}

fn value(body: &impl Serialize) -> Result<Value, AuthError> {
    serde_json::to_value(body).map_err(|_| internal())
}

fn value_bytes(body: &Value) -> Result<Vec<u8>, AuthError> {
    serde_json::to_vec(body).map_err(|_| internal())
}

/// Adds the path parameter `id`, as the router does.
fn with_id(mut body: Value, id: &impl ToString) -> Value {
    if let Value::Object(fields) = &mut body {
        fields.insert(String::from("id"), Value::from(id.to_string()));
    }
    body
}
