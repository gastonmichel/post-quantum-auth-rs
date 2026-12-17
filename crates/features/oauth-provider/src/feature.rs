//! The feature: its routes, its operations and its access rules (ARC-4, OAP-11).

use std::sync::Arc;

use pqauth_core::contracts::{Contracts, administrator_access};
use pqauth_core::feature::{Feature, FeatureId, RawInput, RawReply};
use pqauth_core::operation::{Effects, Operation, OperationId};
use pqauth_core::ports::BoxFuture;
use pqauth_core::route::{InputSource, Method, OperationDoc, RateClass, Requirement, Route};
use pqauth_core::{AuthError, ConfigProblem, Cx, ErrorCode};
use pqauth_tokens::KEY_SET_LIFETIME;
use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::api::{DECLARE_RESOURCE, REVOKE_USER_GRANTS};
use crate::config::OAuthProviderConfig;
use crate::store::OAuthProviderStore;
use crate::support::internal;
use crate::types::{
    AuthorizeInput, ChangeClientInput, ChangeResourceInput, ClientList, ClientOutput, ConsentList,
    CreateClientInput, CreateResourceInput, CreatedClient, DecisionInput, EndSessionInput, IdInput,
    InteractionOutput, ListInput, LogoutOutput, LogoutRequestOutput, OAuthIntrospectionOutput,
    OAuthMetadataInput, OAuthMetadataOutput, OAuthResourceMetadataInput,
    OAuthResourceMetadataOutput, OAuthRevocationOutput, OAuthTokenInput, OAuthTokenOutput,
    OAuthTokenReference, OAuthUserInfoInput, OAuthUserInfoOutput, RequestOutput, ResourceList,
    ResourceOutput, RotatedSecret,
};

/// The store and the configuration of the feature.
#[derive(Clone)]
pub(crate) struct Service {
    pub(crate) store: Arc<dyn OAuthProviderStore>,
    pub(crate) config: OAuthProviderConfig,
}

/// The OAuth provider (OAP-11).
pub struct OAuthProviderFeature {
    service: Service,
}

impl OAuthProviderFeature {
    /// Makes the feature with its configuration and its store (STO-2).
    pub fn new(config: OAuthProviderConfig, store: impl OAuthProviderStore + 'static) -> Self {
        Self {
            service: Service {
                store: Arc::new(store),
                config,
            },
        }
    }
}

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
    /// The operation of `GET /oauth2/authorize`.
    Authorize = "oauth_provider.authorize": AuthorizeInput => ()
}
operation! {
    /// The operation of `POST /oauth2/authorize`.
    AuthorizeForm = "oauth_provider.authorize_form": AuthorizeInput => ()
}
operation! {
    /// The operation of `POST /oauth2/token`.
    Token = "oauth_provider.token": OAuthTokenInput => OAuthTokenOutput
}
operation! {
    /// The operation of `GET /oauth2/userinfo`.
    UserInfo = "oauth_provider.userinfo": () => OAuthUserInfoOutput
}
operation! {
    /// The operation of `POST /oauth2/userinfo`.
    UserInfoForm = "oauth_provider.userinfo_form": OAuthUserInfoInput => OAuthUserInfoOutput
}
operation! {
    /// The operation of `POST /oauth2/introspect`.
    Introspect = "oauth_provider.introspect": OAuthTokenReference => OAuthIntrospectionOutput
}
operation! {
    /// The operation of `POST /oauth2/revoke`.
    Revoke = "oauth_provider.revoke": OAuthTokenReference => OAuthRevocationOutput
}
operation! {
    /// The operation of `GET /oauth2/end-session`.
    EndSession = "oauth_provider.end_session": EndSessionInput => ()
}
operation! {
    /// The operation of `POST /oauth2/end-session`.
    EndSessionForm = "oauth_provider.end_session_form": EndSessionInput => ()
}
operation! {
    /// The operation of `GET /.well-known/openid-configuration`.
    OpenIdConfiguration = "oauth_provider.openid_configuration": () => OAuthMetadataOutput
}
operation! {
    /// The operation of `GET /.well-known/oauth-authorization-server`.
    ServerMetadata = "oauth_provider.server_metadata": () => OAuthMetadataOutput
}
operation! {
    /// The operation of `GET /.well-known/oauth-authorization-server/{issuer}`, at the root of the
    /// host.
    RootServerMetadata = "oauth_provider.root_server_metadata": OAuthMetadataInput => OAuthMetadataOutput
}
operation! {
    /// The operation of `GET /.well-known/oauth-protected-resource`, at the root of the host.
    ResourceMetadata = "oauth_provider.resource_metadata": () => OAuthResourceMetadataOutput
}
operation! {
    /// The operation of `GET /.well-known/oauth-protected-resource/{resource}`, at the root of the
    /// host.
    PathResourceMetadata = "oauth_provider.path_resource_metadata": OAuthResourceMetadataInput => OAuthResourceMetadataOutput
}
operation! {
    /// The operation of `GET /v1/oauth/requests/{id}`.
    GetRequest = "oauth_provider.get_request": IdInput => RequestOutput
}
operation! {
    /// The operation of `POST /v1/oauth/requests/{id}/continue`.
    ContinueRequest = "oauth_provider.continue_request": IdInput => InteractionOutput
}
operation! {
    /// The operation of `POST /v1/oauth/requests/{id}/decision`.
    DecideRequest = "oauth_provider.decide_request": DecisionInput => InteractionOutput
}
operation! {
    /// The operation of `GET /v1/oauth/logout-requests/{id}`.
    GetLogoutRequest = "oauth_provider.get_logout_request": IdInput => LogoutRequestOutput
}
operation! {
    /// The operation of `POST /v1/oauth/logout-requests/{id}/confirm`.
    ConfirmLogoutRequest = "oauth_provider.confirm_logout_request": IdInput => LogoutOutput
}
operation! {
    /// The operation of `GET /v1/oauth/consents`.
    ListConsents = "oauth_provider.list_consents": ListInput => ConsentList
}
operation! {
    /// The operation of `DELETE /v1/oauth/consents/{id}`.
    DeleteConsent = "oauth_provider.delete_consent": IdInput => ()
}
operation! {
    /// The operation of `GET /v1/oauth/clients`.
    ListClients = "oauth_provider.list_clients": ListInput => ClientList
}
operation! {
    /// The operation of `POST /v1/oauth/clients`.
    CreateClient = "oauth_provider.create_client": CreateClientInput => CreatedClient
}
operation! {
    /// The operation of `GET /v1/oauth/clients/{id}`.
    GetClient = "oauth_provider.get_client": IdInput => ClientOutput
}
operation! {
    /// The operation of `PATCH /v1/oauth/clients/{id}`.
    ChangeClient = "oauth_provider.change_client": ChangeClientInput => ClientOutput
}
operation! {
    /// The operation of `DELETE /v1/oauth/clients/{id}`.
    DeleteClient = "oauth_provider.delete_client": IdInput => ()
}
operation! {
    /// The operation of `POST /v1/oauth/clients/{id}/rotate-secret`.
    RotateClientSecret = "oauth_provider.rotate_client_secret": IdInput => RotatedSecret
}
operation! {
    /// The operation of `GET /v1/admin/oauth/resources`.
    ListResources = "oauth_provider.list_resources": ListInput => ResourceList
}
operation! {
    /// The operation of `POST /v1/admin/oauth/resources`.
    CreateResource = "oauth_provider.create_resource": CreateResourceInput => ResourceOutput
}
operation! {
    /// The operation of `GET /v1/admin/oauth/resources/{id}`.
    GetResource = "oauth_provider.get_resource": IdInput => ResourceOutput
}
operation! {
    /// The operation of `PATCH /v1/admin/oauth/resources/{id}`.
    ChangeResource = "oauth_provider.change_resource": ChangeResourceInput => ResourceOutput
}
operation! {
    /// The operation of `DELETE /v1/admin/oauth/resources/{id}`.
    DeleteResource = "oauth_provider.delete_resource": IdInput => ()
}

/// Gives the permission of an operation, and `true` if the operation changes state (OAP-11).
fn rule(op: OperationId) -> Option<(&'static str, bool)> {
    Some(match op {
        ListClients::ID => ("oauth_client:list", false),
        GetClient::ID => ("oauth_client:get", false),
        CreateClient::ID => ("oauth_client:create", true),
        ChangeClient::ID => ("oauth_client:update", true),
        DeleteClient::ID => ("oauth_client:delete", true),
        RotateClientSecret::ID => ("oauth_client:rotate_secret", true),
        ListResources::ID => ("oauth_resource:list", false),
        GetResource::ID => ("oauth_resource:get", false),
        CreateResource::ID => ("oauth_resource:create", true),
        ChangeResource::ID => ("oauth_resource:update", true),
        DeleteResource::ID => ("oauth_resource:delete", true),
        _ => return None,
    })
}

/// Makes a management route. The contract `AdministratorAccess` examines the permission and the
/// second factor (OAP-11). Thus the route itself only must have a session.
const fn route(
    method: Method,
    path: &'static str,
    operation: OperationId,
    input: InputSource,
    describe: fn() -> OperationDoc,
) -> Route {
    Route {
        method,
        path,
        operation,
        input,
        requires: Requirement::Session,
        rate_class: RateClass::Default,
        browser_only: false,
        describe,
    }
}

/// Makes a route of the authorization endpoint or of the logout endpoint (OAP-7, OAP-14). It
/// reads no session.
const fn authorize_route(
    method: Method,
    path: &'static str,
    operation: OperationId,
    input: InputSource,
    describe: fn() -> OperationDoc,
) -> Route {
    Route {
        requires: Requirement::Anonymous,
        rate_class: RateClass::Token,
        browser_only: true,
        ..route(method, path, operation, input, describe)
    }
}

/// Makes a route of the authorization page or of the logout page (OAP-7, OAP-14). The operation reads the session, because a
/// request with no session is not an error.
const fn page_route(
    method: Method,
    path: &'static str,
    operation: OperationId,
    input: InputSource,
    describe: fn() -> OperationDoc,
) -> Route {
    Route {
        requires: Requirement::Anonymous,
        browser_only: true,
        ..route(method, path, operation, input, describe)
    }
}

/// The errors of the details of a request and of the removal of a consent.
const PAGE: &[ErrorCode] = &[
    ErrorCode::MalformedRequest,
    ErrorCode::PermissionDenied,
    ErrorCode::NotFound,
    ErrorCode::Unavailable,
];
/// The errors of the two routes that can write a code.
const ADVANCE: &[ErrorCode] = &[
    ErrorCode::MalformedRequest,
    ErrorCode::ValidationFailed,
    ErrorCode::PermissionDenied,
    ErrorCode::NotFound,
    ErrorCode::Conflict,
    ErrorCode::Unavailable,
];
/// The errors of a list.
const LIST: &[ErrorCode] = &[
    ErrorCode::ReauthenticationRequired,
    ErrorCode::ValidationFailed,
    ErrorCode::Unavailable,
];
/// The errors of a read and of a deletion.
const ONE: &[ErrorCode] = &[
    ErrorCode::ReauthenticationRequired,
    ErrorCode::MalformedRequest,
    ErrorCode::NotFound,
    ErrorCode::Unavailable,
];
/// The errors of a change.
const CHANGE: &[ErrorCode] = &[
    ErrorCode::ReauthenticationRequired,
    ErrorCode::MalformedRequest,
    ErrorCode::ValidationFailed,
    ErrorCode::NotFound,
    ErrorCode::Conflict,
    ErrorCode::Unavailable,
];

static ROUTES: [Route; 32] = [
    authorize_route(
        Method::Get,
        "/oauth2/authorize",
        Authorize::ID,
        InputSource::Query,
        || {
            OperationDoc::of::<Authorize>(
            "Starts an authorization, and redirects the browser to the authorization page. An error is also a redirect.",
            &[],
        )
        .redirects()
        },
    ),
    authorize_route(
        Method::Post,
        "/oauth2/authorize",
        AuthorizeForm::ID,
        InputSource::Form,
        || {
            OperationDoc::of::<AuthorizeForm>(
                "Starts an authorization with a form. The form can come from a different site.",
                &[],
            )
            .redirects()
        },
    ),
    Route {
        requires: Requirement::Anonymous,
        rate_class: RateClass::Token,
        ..route(
            Method::Post,
            "/oauth2/token",
            Token::ID,
            InputSource::Form,
            || {
                OperationDoc::of::<Token>(
                    "Gives tokens for a code, for a refresh token or for the client itself. The client authenticates with its method.",
                    &[],
                )
                .oauth_errors()
            },
        )
    },
    Route {
        requires: Requirement::Anonymous,
        ..route(
            Method::Get,
            "/oauth2/userinfo",
            UserInfo::ID,
            InputSource::None,
            || {
                OperationDoc::of::<UserInfo>(
                    "Gives the claims of the user of an access token. The token must be for the issuer, with the scope openid.",
                    &[],
                )
                .access_token()
            },
        )
    },
    Route {
        requires: Requirement::Anonymous,
        ..route(
            Method::Post,
            "/oauth2/userinfo",
            UserInfoForm::ID,
            InputSource::Form,
            || {
                OperationDoc::of::<UserInfoForm>(
                    "Gives the same claims as the GET route. The form can have the access token.",
                    &[],
                )
                .access_token()
            },
        )
    },
    Route {
        requires: Requirement::Anonymous,
        ..route(
            Method::Post,
            "/oauth2/introspect",
            Introspect::ID,
            InputSource::Form,
            || {
                OperationDoc::of::<Introspect>(
                    "Gives the state of a token (RFC 7662). Only a confidential client can use it. A token that it cannot see gives only active: false.",
                    &[],
                )
                .oauth_errors()
            },
        )
    },
    Route {
        requires: Requirement::Anonymous,
        rate_class: RateClass::Token,
        ..route(
            Method::Post,
            "/oauth2/revoke",
            Revoke::ID,
            InputSource::Form,
            || {
                OperationDoc::of::<Revoke>(
                    "Revokes a token (RFC 7009). A refresh token stops its grant. An unknown token is not an error.",
                    &[],
                )
                .oauth_errors()
            },
        )
    },
    authorize_route(
        Method::Get,
        "/oauth2/end-session",
        EndSession::ID,
        InputSource::Query,
        || {
            OperationDoc::of::<EndSession>(
                "Starts the logout of a relying party, and redirects the browser to the logout page. It ends no session. An error is also a redirect.",
                &[],
            )
            .redirects()
        },
    ),
    authorize_route(
        Method::Post,
        "/oauth2/end-session",
        EndSessionForm::ID,
        InputSource::Form,
        || {
            OperationDoc::of::<EndSessionForm>(
                "Starts the logout of a relying party with a form. The form can come from a different site.",
                &[],
            )
            .redirects()
        },
    ),
    Route {
        requires: Requirement::Anonymous,
        ..route(
            Method::Get,
            "/.well-known/openid-configuration",
            OpenIdConfiguration::ID,
            InputSource::None,
            || {
                OperationDoc::of::<OpenIdConfiguration>(
                    "Gives the metadata of the server (OpenID Connect Discovery 1.0).",
                    &[ErrorCode::Unavailable],
                )
            },
        )
    },
    Route {
        requires: Requirement::Anonymous,
        ..route(
            Method::Get,
            "/.well-known/oauth-authorization-server",
            ServerMetadata::ID,
            InputSource::None,
            || {
                OperationDoc::of::<ServerMetadata>(
                    "Gives the metadata of the server (RFC 8414). The content is the same as in the OpenID document.",
                    &[ErrorCode::Unavailable],
                )
            },
        )
    },
    Route {
        requires: Requirement::Anonymous,
        ..route(
            Method::Get,
            "/.well-known/oauth-authorization-server/{*issuer}",
            RootServerMetadata::ID,
            InputSource::Path,
            || {
                OperationDoc::of::<RootServerMetadata>(
                    "Gives the metadata at the location of RFC 8414 for an issuer with a path. The application sends this path at the root of the host to the server.",
                    &[ErrorCode::NotFound, ErrorCode::Unavailable],
                )
            },
        )
    },
    Route {
        requires: Requirement::Anonymous,
        ..route(
            Method::Get,
            "/.well-known/oauth-protected-resource",
            ResourceMetadata::ID,
            InputSource::None,
            || {
                OperationDoc::of::<ResourceMetadata>(
                    "Gives the metadata of the OAuth resource at the root of the host of the server (RFC 9728).",
                    &[ErrorCode::NotFound, ErrorCode::Unavailable],
                )
            },
        )
    },
    Route {
        requires: Requirement::Anonymous,
        ..route(
            Method::Get,
            "/.well-known/oauth-protected-resource/{*resource}",
            PathResourceMetadata::ID,
            InputSource::Path,
            || {
                OperationDoc::of::<PathResourceMetadata>(
                    "Gives the metadata of an OAuth resource with a path on the host of the server (RFC 9728). The application sends this path at the root of the host to the server.",
                    &[ErrorCode::NotFound, ErrorCode::Unavailable],
                )
            },
        )
    },
    page_route(
        Method::Get,
        "/v1/oauth/requests/{id}",
        GetRequest::ID,
        InputSource::Path,
        || {
            OperationDoc::of::<GetRequest>(
                "Gives the details of an authorization request. The browser must have the cookie of the request.",
                PAGE,
            )
        },
    ),
    page_route(
        Method::Post,
        "/v1/oauth/requests/{id}/continue",
        ContinueRequest::ID,
        InputSource::Path,
        || {
            OperationDoc::of::<ContinueRequest>(
                "Gives the next step of an authorization request: sign_in_required, consent_required or redirect.",
                ADVANCE,
            )
        },
    ),
    page_route(
        Method::Post,
        "/v1/oauth/requests/{id}/decision",
        DecideRequest::ID,
        InputSource::Json,
        || {
            OperationDoc::of::<DecideRequest>(
                "Accepts or refuses an authorization request. The answer is redirect or sign_in_required.",
                ADVANCE,
            )
        },
    ),
    page_route(
        Method::Get,
        "/v1/oauth/logout-requests/{id}",
        GetLogoutRequest::ID,
        InputSource::Path,
        || {
            OperationDoc::of::<GetLogoutRequest>(
                "Gives the details of a logout request. The browser must have the cookie of the request.",
                PAGE,
            )
        },
    ),
    page_route(
        Method::Post,
        "/v1/oauth/logout-requests/{id}/confirm",
        ConfirmLogoutRequest::ID,
        InputSource::Path,
        || {
            OperationDoc::of::<ConfirmLogoutRequest>(
                "Confirms a logout request. It ends the session of the browser if the request has no hint, or if the hint names this session.",
                PAGE,
            )
        },
    ),
    route(
        Method::Get,
        "/v1/oauth/consents",
        ListConsents::ID,
        InputSource::Query,
        || {
            OperationDoc::of::<ListConsents>(
                "Lists the consents that the user gave to the OAuth clients.",
                &[
                    ErrorCode::PermissionDenied,
                    ErrorCode::ValidationFailed,
                    ErrorCode::Unavailable,
                ],
            )
        },
    ),
    route(
        Method::Delete,
        "/v1/oauth/consents/{id}",
        DeleteConsent::ID,
        InputSource::Path,
        || {
            OperationDoc::of::<DeleteConsent>(
                "Removes a consent of the user, and the open codes of the client for the resource.",
                PAGE,
            )
        },
    ),
    route(
        Method::Get,
        "/v1/oauth/clients",
        ListClients::ID,
        InputSource::Query,
        || {
            OperationDoc::of::<ListClients>(
                "Lists the OAuth clients. The caller must have oauth_client:list.",
                LIST,
            )
        },
    ),
    route(
        Method::Post,
        "/v1/oauth/clients",
        CreateClient::ID,
        InputSource::Json,
        || {
            OperationDoc::of::<CreateClient>(
                "Creates an OAuth client. Only this response has the secret. The caller must have oauth_client:create.",
                &[
                    ErrorCode::ReauthenticationRequired,
                    ErrorCode::MalformedRequest,
                    ErrorCode::ValidationFailed,
                    ErrorCode::Unavailable,
                ],
            )
        },
    ),
    route(
        Method::Get,
        "/v1/oauth/clients/{id}",
        GetClient::ID,
        InputSource::Path,
        || {
            OperationDoc::of::<GetClient>(
                "Gives one OAuth client. The caller must have oauth_client:get.",
                ONE,
            )
        },
    ),
    route(
        Method::Patch,
        "/v1/oauth/clients/{id}",
        ChangeClient::ID,
        InputSource::Json,
        || {
            OperationDoc::of::<ChangeClient>(
                "Changes an OAuth client. A list replaces the full list. The caller must have oauth_client:update.",
                CHANGE,
            )
        },
    ),
    route(
        Method::Delete,
        "/v1/oauth/clients/{id}",
        DeleteClient::ID,
        InputSource::Path,
        || {
            OperationDoc::of::<DeleteClient>(
                "Deletes an OAuth client. The caller must have oauth_client:delete.",
                ONE,
            )
        },
    ),
    route(
        Method::Post,
        "/v1/oauth/clients/{id}/rotate-secret",
        RotateClientSecret::ID,
        InputSource::Path,
        || {
            OperationDoc::of::<RotateClientSecret>(
                "Replaces the secret of an OAuth client. The old secret stops at once. The caller must have oauth_client:rotate_secret.",
                &[
                    ErrorCode::ReauthenticationRequired,
                    ErrorCode::MalformedRequest,
                    ErrorCode::NotFound,
                    ErrorCode::Conflict,
                    ErrorCode::Unavailable,
                ],
            )
        },
    ),
    route(
        Method::Get,
        "/v1/admin/oauth/resources",
        ListResources::ID,
        InputSource::Query,
        || {
            OperationDoc::of::<ListResources>(
                "Lists the OAuth resources. The caller must have oauth_resource:list.",
                LIST,
            )
        },
    ),
    route(
        Method::Post,
        "/v1/admin/oauth/resources",
        CreateResource::ID,
        InputSource::Json,
        || {
            OperationDoc::of::<CreateResource>(
                "Creates an OAuth resource. The caller must have oauth_resource:create.",
                &[
                    ErrorCode::ReauthenticationRequired,
                    ErrorCode::MalformedRequest,
                    ErrorCode::ValidationFailed,
                    ErrorCode::AlreadyExists,
                    ErrorCode::Unavailable,
                ],
            )
        },
    ),
    route(
        Method::Get,
        "/v1/admin/oauth/resources/{id}",
        GetResource::ID,
        InputSource::Path,
        || {
            OperationDoc::of::<GetResource>(
                "Gives one OAuth resource. The caller must have oauth_resource:get.",
                ONE,
            )
        },
    ),
    route(
        Method::Patch,
        "/v1/admin/oauth/resources/{id}",
        ChangeResource::ID,
        InputSource::Json,
        || {
            OperationDoc::of::<ChangeResource>(
                "Changes an OAuth resource. A list replaces the full list. The caller must have oauth_resource:update.",
                CHANGE,
            )
        },
    ),
    route(
        Method::Delete,
        "/v1/admin/oauth/resources/{id}",
        DeleteResource::ID,
        InputSource::Path,
        || {
            OperationDoc::of::<DeleteResource>(
                "Deletes an OAuth resource and its link to each client. The caller must have oauth_resource:delete.",
                ONE,
            )
        },
    ),
];

impl Feature for OAuthProviderFeature {
    fn id(&self) -> FeatureId {
        FeatureId::OAuthProvider
    }

    fn routes(&self) -> &'static [Route] {
        &ROUTES
    }

    fn contracts(&self, reg: &mut Contracts) {
        let service = Arc::new(self.service.clone());
        // OAP-12: a password change, a deletion, a ban and a deny of a sign-in.
        reg.listener(service.clone());
        reg.maintenance_task(service.clone());
        // CRY-3: the successors of the refresh tokens.
        reg.key_use(service);
    }

    fn call<'a>(
        &'a self,
        cx: &'a Cx<'a>,
        op: OperationId,
        input: RawInput<'a>,
    ) -> BoxFuture<'a, Result<RawReply, AuthError>> {
        Box::pin(self.run(cx, op, input))
    }

    /// The provider signs its tokens with the keys of the tokens feature, and it has the same
    /// issuer.
    fn required_features(&self) -> &'static [FeatureId] {
        &[FeatureId::Tokens]
    }

    /// A client can send the browser to the authorization endpoint and to the logout endpoint with a
    /// form of its own site (OAP-7, OAP-14). The two endpoints read no session. The endpoints of a client and userinfo read no cookie
    /// (OAP-12, OAP-13).
    fn accepts_each_site(&self, op: OperationId) -> bool {
        matches!(
            op,
            Authorize::ID
                | AuthorizeForm::ID
                | Token::ID
                | UserInfo::ID
                | UserInfoForm::ID
                | Introspect::ID
                | Revoke::ID
                | EndSession::ID
                | EndSessionForm::ID
        )
    }

    fn config_problems(&self) -> Vec<ConfigProblem> {
        self.service.config.problems()
    }

    fn key_versions(&self) -> Vec<(&'static str, u32)> {
        let version = self.service.config.subject_key_version;
        version
            .map(|version| ("subject_key_version", version))
            .into_iter()
            .collect()
    }
}

impl OAuthProviderFeature {
    async fn run(
        &self,
        cx: &Cx<'_>,
        op: OperationId,
        input: RawInput<'_>,
    ) -> Result<RawReply, AuthError> {
        let service = &self.service;
        match op {
            Authorize::ID | AuthorizeForm::ID => {
                return Ok(RawReply {
                    effects: service.authorize(cx, &decode(input)?).await?,
                    ..reply(&())?
                });
            }
            Token::ID => return reply(&service.token(cx, &decode(input)?).await?),
            UserInfo::ID => {
                let input = OAuthUserInfoInput::default();
                return reply(&service.userinfo(cx, &input).await?);
            }
            UserInfoForm::ID => return reply(&service.userinfo(cx, &decode(input)?).await?),
            Introspect::ID => return reply(&service.introspect(cx, &decode(input)?).await?),
            Revoke::ID => return reply(&service.revoke(cx, &decode(input)?).await?),
            EndSession::ID | EndSessionForm::ID => {
                return Ok(RawReply {
                    effects: service.end_session(cx, &decode(input)?).await?,
                    ..reply(&())?
                });
            }
            GetLogoutRequest::ID => {
                let input: IdInput = decode(input)?;
                return reply(&service.logout_details(cx, &input.id).await?);
            }
            ConfirmLogoutRequest::ID => {
                let input: IdInput = decode(input)?;
                let (output, effects) = service.confirm_logout(cx, &input.id).await?;
                return Ok(RawReply {
                    effects,
                    ..reply(&output)?
                });
            }
            OpenIdConfiguration::ID | ServerMetadata::ID => {
                return cached(&service.metadata(cx).await?);
            }
            RootServerMetadata::ID => {
                let input: OAuthMetadataInput = decode(input)?;
                return cached(&service.root_metadata(cx, &input.issuer).await?);
            }
            ResourceMetadata::ID => {
                return Ok(cached_text(service.resource_metadata(cx, None).await?));
            }
            PathResourceMetadata::ID => {
                let input: OAuthResourceMetadataInput = decode(input)?;
                let path = Some(input.resource.as_str());
                return Ok(cached_text(service.resource_metadata(cx, path).await?));
            }
            GetRequest::ID => {
                let input: IdInput = decode(input)?;
                return reply(&service.request_details(cx, &input.id).await?);
            }
            ContinueRequest::ID => {
                let input: IdInput = decode(input)?;
                return reply(&service.advance(cx, &input.id, None).await?);
            }
            DecideRequest::ID => {
                let input: DecisionInput = decode(input)?;
                return reply(&service.advance(cx, &input.id, Some(input.approve)).await?);
            }
            ListConsents::ID => return reply(&service.list_consents(cx, &decode(input)?).await?),
            DeleteConsent::ID => return reply(&service.delete_consent(cx, &decode(input)?).await?),
            REVOKE_USER_GRANTS => {
                return reply(&service.revoke_user_grants(cx, &decode(input)?).await?);
            }
            DECLARE_RESOURCE => {
                return reply(&service.declare_resource(cx, decode(input)?).await?);
            }
            _ => {}
        }
        let (permission, changes) = rule(op).ok_or_else(|| AuthError::new(ErrorCode::NotFound))?;
        // The access comes before the input. Thus a person with no permission gets the same
        // answer for each target.
        let cx = &administrator_access(cx, permission, changes).await?;
        match op {
            ListClients::ID => reply(&service.list_clients(&decode(input)?).await?),
            CreateClient::ID => reply(&service.create_client(cx, decode(input)?).await?),
            GetClient::ID => reply(&service.get_client(&decode(input)?).await?),
            ChangeClient::ID => reply(&service.change_client(cx, decode(input)?).await?),
            DeleteClient::ID => reply(&service.delete_client(cx, &decode(input)?).await?),
            RotateClientSecret::ID => reply(&service.rotate_secret(cx, &decode(input)?).await?),
            ListResources::ID => reply(&service.list_resources(&decode(input)?).await?),
            CreateResource::ID => reply(&service.create_resource(cx, decode(input)?).await?),
            GetResource::ID => reply(&service.get_resource(&decode(input)?).await?),
            ChangeResource::ID => reply(&service.change_resource(cx, decode(input)?).await?),
            DeleteResource::ID => reply(&service.delete_resource(cx, &decode(input)?).await?),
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

/// Makes a reply that a client can store for the time of the key set (OAP-13, TOK-2).
fn cached(value: &impl Serialize) -> Result<RawReply, AuthError> {
    let mut reply = reply(value)?;
    reply.effects.cache_for = Some(KEY_SET_LIFETIME);
    Ok(reply)
}

/// Makes the same reply as [`cached`] for a JSON text (OAP-15).
fn cached_text(body: String) -> RawReply {
    RawReply {
        body: body.into_bytes(),
        effects: Effects {
            cache_for: Some(KEY_SET_LIFETIME),
            ..Effects::default()
        },
    }
}

fn reply(value: &impl Serialize) -> Result<RawReply, AuthError> {
    Ok(RawReply {
        body: serde_json::to_vec(value).map_err(|_| internal())?,
        effects: Effects::default(),
    })
}
