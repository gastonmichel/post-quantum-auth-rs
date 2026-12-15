//! The feature of the API keys: its routes, its operations and its contracts (ARC-4, ARC-5).

use std::sync::Arc;

use pqauth_core::contracts::{Contracts, KeyAction};
use pqauth_core::feature::{Feature, FeatureId, RawInput, RawReply, RequiredPort};
use pqauth_core::operation::{Effects, Operation, OperationId};
use pqauth_core::ports::BoxFuture;
use pqauth_core::route::{InputSource, Method, OperationDoc, RateClass, Requirement, Route};
use pqauth_core::{AuthError, ConfigProblem, Cx, ErrorCode};
use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::config::ApiKeysConfig;
use crate::keys::{Keys, identity, managed};
use crate::permissions::UserKeyPolicy;
use crate::store::ApiKeyStore;
use crate::support::internal;
use crate::types::{
    ApiKeyList, ApiKeyOutput, ChangeKeyInput, ChangePrincipalKeyInput, CreateKeyInput,
    CreatePrincipalKeyInput, CreatedKey, IdInput, IdentityOutput, PrincipalKeyInput,
};

/// The feature of the API keys (AKY-1, AKY-3).
pub struct ApiKeysFeature {
    keys: Keys,
}

impl ApiKeysFeature {
    /// Makes the feature with its configuration and its store (STO-2).
    pub fn new(config: ApiKeysConfig, store: impl ApiKeyStore + 'static) -> Self {
        Self {
            keys: Keys {
                store: Arc::new(store),
                config: Arc::new(config),
            },
        }
    }
}

/// Defines an operation from its identifier and its types (ARC-1).
macro_rules! operation {
    ($(#[$doc:meta])* $name:ident = $id:literal: $input:ty => $output:ty) => {
        $(#[$doc])*
        #[derive(Debug)]
        pub struct $name;

        impl Operation for $name {
            const ID: OperationId = OperationId::new($id);
            type Input = $input;
            type Output = $output;
        }
    };
}

operation! {
    /// The operation of `POST /v1/api-keys`.
    CreateApiKey = "api_keys.create": CreateKeyInput => CreatedKey
}
operation! {
    /// The operation of `GET /v1/api-keys`.
    ListApiKeys = "api_keys.list": () => ApiKeyList
}
operation! {
    /// The operation of `GET /v1/api-keys/{id}`.
    GetApiKey = "api_keys.get": IdInput => ApiKeyOutput
}
operation! {
    /// The operation of `PATCH /v1/api-keys/{id}`.
    ChangeApiKey = "api_keys.change": ChangeKeyInput => ApiKeyOutput
}
operation! {
    /// The operation of `DELETE /v1/api-keys/{id}`.
    RevokeApiKey = "api_keys.revoke": IdInput => ()
}
operation! {
    /// The operation of `POST /v1/principals/{id}/api-keys`.
    CreatePrincipalApiKey = "api_keys.create_for_principal": CreatePrincipalKeyInput => CreatedKey
}
operation! {
    /// The operation of `GET /v1/principals/{id}/api-keys`.
    ListPrincipalApiKeys = "api_keys.list_for_principal": IdInput => ApiKeyList
}
operation! {
    /// The operation of `GET /v1/principals/{id}/api-keys/{key}`.
    GetPrincipalApiKey = "api_keys.get_for_principal": PrincipalKeyInput => ApiKeyOutput
}
operation! {
    /// The operation of `PATCH /v1/principals/{id}/api-keys/{key}`.
    ChangePrincipalApiKey = "api_keys.change_for_principal": ChangePrincipalKeyInput => ApiKeyOutput
}
operation! {
    /// The operation of `DELETE /v1/principals/{id}/api-keys/{key}`.
    RevokePrincipalApiKey = "api_keys.revoke_for_principal": PrincipalKeyInput => ()
}
operation! {
    /// The operation of `GET /v1/identity`.
    GetIdentity = "api_keys.identity": () => IdentityOutput
}

static ROUTES: [Route; 11] = [
    Route {
        method: Method::Post,
        path: "/v1/api-keys",
        operation: CreateApiKey::ID,
        input: InputSource::Json,
        requires: Requirement::FreshSession,
        rate_class: RateClass::Send,
        browser_only: false,
        describe: || {
            OperationDoc::of::<CreateApiKey>(
                "Creates an API key for the user. The response shows the secret one time only.",
                &[
                    ErrorCode::ValidationFailed,
                    ErrorCode::Conflict,
                    ErrorCode::Unavailable,
                ],
            )
        },
    },
    Route {
        method: Method::Get,
        path: "/v1/api-keys",
        operation: ListApiKeys::ID,
        input: InputSource::None,
        requires: Requirement::Session,
        rate_class: RateClass::Default,
        browser_only: false,
        describe: || {
            OperationDoc::of::<ListApiKeys>("Lists the API keys of the user, without secrets.", &[])
        },
    },
    Route {
        method: Method::Get,
        path: "/v1/api-keys/{id}",
        operation: GetApiKey::ID,
        input: InputSource::Path,
        requires: Requirement::Session,
        rate_class: RateClass::Default,
        browser_only: false,
        describe: || {
            OperationDoc::of::<GetApiKey>(
                "Gives one API key of the user, without the secret.",
                &[ErrorCode::MalformedRequest, ErrorCode::NotFound],
            )
        },
    },
    Route {
        method: Method::Patch,
        path: "/v1/api-keys/{id}",
        operation: ChangeApiKey::ID,
        input: InputSource::Json,
        requires: Requirement::FreshSession,
        rate_class: RateClass::Default,
        browser_only: false,
        describe: || {
            OperationDoc::of::<ChangeApiKey>(
                "Changes the name, the scopes, the expiry or the limit of an API key of the user. An expired key cannot change.",
                &[
                    ErrorCode::MalformedRequest,
                    ErrorCode::ValidationFailed,
                    ErrorCode::NotFound,
                    ErrorCode::Conflict,
                    ErrorCode::Unavailable,
                ],
            )
        },
    },
    Route {
        method: Method::Delete,
        path: "/v1/api-keys/{id}",
        operation: RevokeApiKey::ID,
        input: InputSource::Path,
        requires: Requirement::FreshSession,
        rate_class: RateClass::Default,
        browser_only: false,
        describe: || {
            OperationDoc::of::<RevokeApiKey>(
                "Revokes an API key of the user. The effect is immediate.",
                &[ErrorCode::MalformedRequest, ErrorCode::NotFound],
            )
        },
    },
    Route {
        method: Method::Post,
        path: "/v1/principals/{id}/api-keys",
        operation: CreatePrincipalApiKey::ID,
        input: InputSource::Json,
        requires: Requirement::FreshSession,
        rate_class: RateClass::Send,
        browser_only: false,
        describe: || {
            OperationDoc::of::<CreatePrincipalApiKey>(
                "Creates an API key for a principal. The response shows the secret one time only.",
                &[
                    ErrorCode::MalformedRequest,
                    ErrorCode::ValidationFailed,
                    ErrorCode::NotFound,
                    ErrorCode::Conflict,
                    ErrorCode::Unavailable,
                ],
            )
        },
    },
    Route {
        method: Method::Get,
        path: "/v1/principals/{id}/api-keys",
        operation: ListPrincipalApiKeys::ID,
        input: InputSource::Path,
        requires: Requirement::Session,
        rate_class: RateClass::Default,
        browser_only: false,
        describe: || {
            OperationDoc::of::<ListPrincipalApiKeys>(
                "Lists the API keys of a principal, without secrets.",
                &[ErrorCode::MalformedRequest, ErrorCode::NotFound],
            )
        },
    },
    Route {
        method: Method::Get,
        path: "/v1/principals/{id}/api-keys/{key}",
        operation: GetPrincipalApiKey::ID,
        input: InputSource::Path,
        requires: Requirement::Session,
        rate_class: RateClass::Default,
        browser_only: false,
        describe: || {
            OperationDoc::of::<GetPrincipalApiKey>(
                "Gives one API key of a principal, without the secret.",
                &[ErrorCode::MalformedRequest, ErrorCode::NotFound],
            )
        },
    },
    Route {
        method: Method::Patch,
        path: "/v1/principals/{id}/api-keys/{key}",
        operation: ChangePrincipalApiKey::ID,
        input: InputSource::Json,
        requires: Requirement::FreshSession,
        rate_class: RateClass::Default,
        browser_only: false,
        describe: || {
            OperationDoc::of::<ChangePrincipalApiKey>(
                "Changes the name, the scopes, the expiry or the limit of an API key of a principal. An expired key cannot change.",
                &[
                    ErrorCode::MalformedRequest,
                    ErrorCode::ValidationFailed,
                    ErrorCode::NotFound,
                    ErrorCode::Conflict,
                    ErrorCode::Unavailable,
                ],
            )
        },
    },
    Route {
        method: Method::Delete,
        path: "/v1/principals/{id}/api-keys/{key}",
        operation: RevokePrincipalApiKey::ID,
        input: InputSource::Path,
        requires: Requirement::FreshSession,
        rate_class: RateClass::Default,
        browser_only: false,
        describe: || {
            OperationDoc::of::<RevokePrincipalApiKey>(
                "Revokes an API key of a principal. The effect is immediate.",
                &[ErrorCode::MalformedRequest, ErrorCode::NotFound],
            )
        },
    },
    Route {
        method: Method::Get,
        path: "/v1/identity",
        operation: GetIdentity::ID,
        input: InputSource::None,
        requires: Requirement::Credential,
        rate_class: RateClass::Default,
        browser_only: false,
        describe: || {
            OperationDoc::of::<GetIdentity>(
                "Gives the identity of the session or the API key of the request.",
                &[],
            )
        },
    },
];

impl Feature for ApiKeysFeature {
    fn id(&self) -> FeatureId {
        FeatureId::ApiKeys
    }

    fn routes(&self) -> &'static [Route] {
        &ROUTES
    }

    fn required_ports(&self) -> &'static [RequiredPort] {
        // AKY-1: the notices of a new key and of a key that expires soon.
        &[RequiredPort::Mailer]
    }

    fn contracts(&self, reg: &mut Contracts) {
        let keys = Arc::new(self.keys.clone());
        reg.credential_resolver(keys.clone());
        reg.count_keys_with(keys.clone());
        reg.maintenance_task(keys);
        // AKY-3: this feature has the policy of the kind `user` only.
        reg.key_owner_policy(Arc::new(UserKeyPolicy {
            source: self.keys.config.permissions.clone(),
        }));
    }

    fn call<'a>(
        &'a self,
        cx: &'a Cx<'a>,
        op: OperationId,
        input: RawInput<'a>,
    ) -> BoxFuture<'a, Result<RawReply, AuthError>> {
        Box::pin(self.run(cx, op, input))
    }

    fn config_problems(&self) -> Vec<ConfigProblem> {
        self.keys.config.problems()
    }
}

impl ApiKeysFeature {
    async fn run(
        &self,
        cx: &Cx<'_>,
        op: OperationId,
        input: RawInput<'_>,
    ) -> Result<RawReply, AuthError> {
        let keys = &self.keys;
        let (fresh, session) = (Requirement::FreshSession, Requirement::Session);
        match op {
            CreateApiKey::ID => {
                let owner = managed(cx, keys, fresh, None, KeyAction::Create).await?;
                reply(&keys.create(cx, &owner, decode(input)?).await?)
            }
            ListApiKeys::ID => {
                let owner = managed(cx, keys, session, None, KeyAction::Read).await?;
                reply(&keys.list(&owner).await?)
            }
            GetApiKey::ID => {
                let owner = managed(cx, keys, session, None, KeyAction::Read).await?;
                let IdInput { id } = decode(input)?;
                reply(&keys.get(&owner, &id).await?)
            }
            ChangeApiKey::ID => {
                let owner = managed(cx, keys, fresh, None, KeyAction::Update).await?;
                reply(&keys.change(cx, &owner, decode(input)?).await?)
            }
            RevokeApiKey::ID => {
                let owner = managed(cx, keys, fresh, None, KeyAction::Delete).await?;
                let IdInput { id } = decode(input)?;
                reply(&keys.revoke(cx, &owner, &id).await?)
            }
            CreatePrincipalApiKey::ID => {
                let (id, input) = decode::<CreatePrincipalKeyInput>(input)?.split();
                let owner = managed(cx, keys, fresh, Some(&id), KeyAction::Create).await?;
                reply(&keys.create(cx, &owner, input).await?)
            }
            ListPrincipalApiKeys::ID => {
                let IdInput { id } = decode(input)?;
                let owner = managed(cx, keys, session, Some(&id), KeyAction::Read).await?;
                reply(&keys.list(&owner).await?)
            }
            GetPrincipalApiKey::ID => {
                let PrincipalKeyInput { id, key } = decode(input)?;
                let owner = managed(cx, keys, session, Some(&id), KeyAction::Read).await?;
                reply(&keys.get(&owner, &key).await?)
            }
            ChangePrincipalApiKey::ID => {
                let (id, input) = decode::<ChangePrincipalKeyInput>(input)?.split();
                let owner = managed(cx, keys, fresh, Some(&id), KeyAction::Update).await?;
                reply(&keys.change(cx, &owner, input).await?)
            }
            RevokePrincipalApiKey::ID => {
                let PrincipalKeyInput { id, key } = decode(input)?;
                let owner = managed(cx, keys, fresh, Some(&id), KeyAction::Delete).await?;
                reply(&keys.revoke(cx, &owner, &key).await?)
            }
            GetIdentity::ID => reply(&identity(cx)?),
            _ => Err(AuthError::new(ErrorCode::NotFound)),
        }
    }
}

fn decode<T: DeserializeOwned>(input: RawInput<'_>) -> Result<T, AuthError> {
    serde_json::from_slice(input.body).map_err(|error| {
        // API-3: JSON of a different shape is not the same error as text that is not JSON.
        AuthError::new(if error.is_data() {
            ErrorCode::ValidationFailed
        } else {
            ErrorCode::MalformedRequest
        })
    })
}

fn reply(value: &impl Serialize) -> Result<RawReply, AuthError> {
    Ok(RawReply {
        body: serde_json::to_vec(value).map_err(|_| internal())?,
        effects: Effects::default(),
    })
}
