//! The feature: its routes, its operations and its contracts (ARC-4, ARC-5).

use std::sync::Arc;

use pqauth_codec::origin::Origin;
use pqauth_core::contracts::{
    Contracts, CredentialLock, FirstFactorStatus, IdentityUnlink, KeyUse, ProviderView,
    StepUpMethod, StepUpOffer,
};
use pqauth_core::deployment::Capabilities;
use pqauth_core::feature::{Feature, FeatureId, RawInput, RawReply, RequiredPort};
use pqauth_core::operation::{Operation, OperationId, Reply};
use pqauth_core::ports::BoxFuture;
use pqauth_core::route::{InputSource, Method, OperationDoc, RateClass, Requirement, Route};
use pqauth_core::{AuthError, ConfigProblem, Cx, ErrorCode};
use pqauth_types::{IdentityId, UserId};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::callback::{Callback, CallbackInput, FormCallback, FormCallbackInput, callback};
use crate::config::OAuthClientConfig;
use crate::id_token_sign_in::{self, IdTokenOptions, IdTokenSignIn};
use crate::identities::{
    ListIdentities, UnlinkIdentity, list_identities, unlink_denied, unlink_identity,
};
use crate::provider::ResponseMode;
use crate::start::{LinkIdentity, StartInput, StartSignIn, StartStepUp, start, start_step_up};
use crate::store::{LinkStart, OAuthClientStore};
use crate::tokens::{self, GetProviderToken};

/// The feature: sign-in with an OAuth 2 provider (OAC-1 to OAC-8).
pub struct OAuthClient {
    config: Arc<OAuthClientConfig>,
    store: Arc<dyn OAuthClientStore>,
}

impl OAuthClient {
    /// Makes the feature with its configuration and its store (STO-2).
    pub fn new(config: OAuthClientConfig, store: impl OAuthClientStore + 'static) -> Self {
        Self {
            config: Arc::new(config),
            store: Arc::new(store),
        }
    }
}

const START_ERRORS: &[ErrorCode] = &[
    ErrorCode::NotFound,
    ErrorCode::ValidationFailed,
    ErrorCode::HandoffRequired,
    // OAC-12: the discovery document of an `OpenID` Connect provider is not available.
    ErrorCode::Unavailable,
];

static ROUTES: [Route; 9] = [
    Route {
        method: Method::Post,
        path: "/v1/sign-in/oauth/{provider}",
        operation: StartSignIn::ID,
        input: InputSource::Json,
        requires: Requirement::Anonymous,
        rate_class: RateClass::Credential,
        browser_only: false,
        describe: || {
            OperationDoc::of::<StartSignIn>(
                "Starts a sign-in with a provider and gives the URL of the provider.",
                START_ERRORS,
            )
            // API-10, OAC-1: only the cookie transport gets the flow cookie. A different client
            // gets `handoff_required`.
            .selects_transport()
        },
    },
    Route {
        method: Method::Get,
        path: "/v1/oauth/callback/{provider}",
        operation: Callback::ID,
        input: InputSource::Query,
        requires: Requirement::Anonymous,
        rate_class: RateClass::Token,
        browser_only: true,
        describe: || {
            OperationDoc::of::<Callback>(
                "Completes a flow. The provider sends the browser to this route.",
                &[],
            )
            .redirects()
        },
    },
    Route {
        method: Method::Post,
        path: "/v1/oauth/callback/{provider}",
        operation: FormCallback::ID,
        input: InputSource::Form,
        requires: Requirement::Anonymous,
        rate_class: RateClass::Token,
        browser_only: true,
        describe: || {
            OperationDoc::of::<FormCallback>(
                "Completes a flow of a provider that answers with a form.",
                &[],
            )
            .redirects()
        },
    },
    Route {
        method: Method::Post,
        path: "/v1/user/identities/{provider}/link",
        operation: LinkIdentity::ID,
        input: InputSource::Json,
        requires: Requirement::FreshSession,
        rate_class: RateClass::Credential,
        browser_only: false,
        describe: || {
            OperationDoc::of::<LinkIdentity>(
                "Starts a link of a provider to the user and gives the URL of the provider.",
                START_ERRORS,
            )
        },
    },
    Route {
        method: Method::Post,
        path: "/v1/reauthenticate/oauth/{provider}",
        operation: StartStepUp::ID,
        input: InputSource::Json,
        requires: Requirement::Session,
        rate_class: RateClass::Credential,
        browser_only: false,
        describe: || {
            OperationDoc::of::<StartStepUp>(
                "Starts a step-up through a provider and gives the URL of the provider.",
                &[
                    ErrorCode::Unauthenticated,
                    ErrorCode::ReauthenticationRequired,
                    ErrorCode::NotFound,
                    ErrorCode::ValidationFailed,
                    ErrorCode::HandoffRequired,
                    ErrorCode::Unavailable,
                ],
            )
        },
    },
    Route {
        method: Method::Get,
        path: "/v1/user/identities",
        operation: ListIdentities::ID,
        input: InputSource::None,
        requires: Requirement::Session,
        rate_class: RateClass::Default,
        browser_only: false,
        describe: || OperationDoc::of::<ListIdentities>("Lists the linked providers.", &[]),
    },
    Route {
        method: Method::Delete,
        path: "/v1/user/identities/{id}",
        operation: UnlinkIdentity::ID,
        input: InputSource::Path,
        requires: Requirement::FreshSession,
        rate_class: RateClass::Default,
        browser_only: false,
        describe: || {
            OperationDoc::of::<UnlinkIdentity>(
                "Unlinks a provider. The last sign-in method stays.",
                &[ErrorCode::NotFound, ErrorCode::LastSignInMethod],
            )
        },
    },
    Route {
        method: Method::Post,
        path: "/v1/sign-in/oauth/{provider}/id-token/options",
        operation: IdTokenOptions::ID,
        input: InputSource::Json,
        requires: Requirement::Anonymous,
        // OAC-14: a page can ask for a nonce each time it loads. Thus the route does not use the
        // limit of the sign-ins.
        rate_class: RateClass::Default,
        browser_only: false,
        describe: || {
            OperationDoc::of::<IdTokenOptions>(
                "Gives a nonce for a sign-in with an ID token from the client. A browser also gets the nonce in a cookie.",
                &[ErrorCode::NotFound, ErrorCode::ValidationFailed],
            )
            // API-10: the route sets the cookie only for the cookie transport.
            .selects_transport()
        },
    },
    Route {
        method: Method::Post,
        path: "/v1/sign-in/oauth/{provider}/id-token",
        operation: IdTokenSignIn::ID,
        input: InputSource::Json,
        requires: Requirement::Anonymous,
        rate_class: RateClass::Credential,
        browser_only: false,
        describe: || {
            OperationDoc::of::<IdTokenSignIn>(
                "Verifies an ID token from the client, for example from Google One Tap, and signs the user in.",
                &[
                    ErrorCode::NotFound,
                    ErrorCode::ValidationFailed,
                    ErrorCode::InvalidToken,
                    ErrorCode::WrongBrowser,
                    ErrorCode::PermissionDenied,
                    ErrorCode::AccountLinkRequired,
                    ErrorCode::EmailRequired,
                    ErrorCode::EmailNotVerified,
                    ErrorCode::SignUpNotPermitted,
                    ErrorCode::AccountDisabled,
                    ErrorCode::RateLimited,
                    ErrorCode::Unavailable,
                    // SES-12: a client with no cookies cannot confirm a social sign-in.
                    ErrorCode::HandoffRequired,
                    // The kernel sign-in: the user or the known device is gone.
                    ErrorCode::InvalidCredentials,
                ],
            )
            .runs_hooks()
            .issues_session()
        },
    },
];

/// The path parameter of the routes of one provider.
#[derive(Deserialize)]
struct ProviderPath {
    provider: String,
}

/// The path parameter of the unlink route.
#[derive(Deserialize)]
struct IdentityPath {
    id: String,
}

impl Feature for OAuthClient {
    fn capabilities(&self, document: &mut Capabilities) {
        document.sign_in_methods.push(String::from("oauth"));
        let providers = self.config.providers.iter();
        document
            .providers
            .extend(providers.map(|provider| ProviderView {
                id: provider.definition.id.clone().into_owned(),
                name: provider.definition.name.clone().into_owned(),
            }));
        // OAC-14: the providers that accept an ID token from the client.
        let id_token = self.config.providers.iter();
        document.id_token_sign_in = Some(
            id_token
                .filter(|provider| provider.id_token_sign_in)
                .map(|provider| provider.definition.id.clone().into_owned())
                .collect(),
        );
    }

    fn id(&self) -> FeatureId {
        FeatureId::OAuthClient
    }

    fn routes(&self) -> &'static [Route] {
        &ROUTES
    }

    fn contracts(&self, reg: &mut Contracts) {
        reg.credential_lock(Arc::new(NoLock));
        reg.identity_unlink(Arc::new(DeniedIdentity {
            config: Arc::clone(&self.config),
            store: Arc::clone(&self.store),
        }));
        reg.key_use(Arc::new(SealedRows {
            store: Arc::clone(&self.store),
        }));
        // SES-5: a user with a linked provider can do a step-up with it.
        reg.first_factor_status(Arc::new(LinkedProvider {
            providers: self
                .config
                .providers
                .iter()
                .map(|provider| provider.definition.id.clone().into_owned())
                .collect(),
            names: self
                .config
                .providers
                .iter()
                .map(|provider| provider.definition.name.clone().into_owned())
                .collect(),
            store: Arc::clone(&self.store),
        }));
    }

    fn call<'a>(
        &'a self,
        cx: &'a Cx<'a>,
        op: OperationId,
        input: RawInput<'a>,
    ) -> BoxFuture<'a, Result<RawReply, AuthError>> {
        Box::pin(async move {
            let (config, store) = (&self.config, self.store.as_ref());
            match op {
                StartSignIn::ID | LinkIdentity::ID => {
                    let link = if op == LinkIdentity::ID {
                        Some(link_start(cx)?)
                    } else {
                        None
                    };
                    let path: ProviderPath = decode(input)?;
                    let input: StartInput = decode(input)?;
                    encode(start(cx, config, store, &path.provider, input, link).await?)
                }
                StartStepUp::ID => {
                    let path: ProviderPath = decode(input)?;
                    let input = decode(input)?;
                    encode(start_step_up(cx, config, store, &path.provider, input).await?)
                }
                IdTokenOptions::ID => {
                    let path: ProviderPath = decode(input)?;
                    let id_token_sign_in::IdTokenOptionsInput {} = decode(input)?;
                    encode(id_token_sign_in::options(cx, config, &path.provider).await?)
                }
                IdTokenSignIn::ID => {
                    let path: ProviderPath = decode(input)?;
                    let input = decode(input)?;
                    encode(
                        id_token_sign_in::sign_in(cx, config, store, &path.provider, input).await?,
                    )
                }
                Callback::ID | FormCallback::ID => {
                    let path: ProviderPath = decode(input)?;
                    let (mode, input) = if op == Callback::ID {
                        let query: Option<CallbackInput> = decode(input).ok();
                        (ResponseMode::Query, query.map(FormCallbackInput::from))
                    } else {
                        (ResponseMode::FormPost, decode(input).ok())
                    };
                    encode(callback(cx, config, store, &path.provider, mode, input).await?)
                }
                ListIdentities::ID => encode(list_identities(cx, store).await?),
                UnlinkIdentity::ID => {
                    let path: IdentityPath = decode(input)?;
                    let id: IdentityId = path
                        .id
                        .parse()
                        .map_err(|_| AuthError::new(ErrorCode::MalformedRequest))?;
                    encode(unlink_identity(cx, config, store, id).await?)
                }
                // OAC-6: no route has this operation. Only the server-side function calls it.
                GetProviderToken::ID if cx.is_system() => {
                    encode(tokens::provider_token(cx, config, store, decode(input)?).await?)
                }
                _ => Err(AuthError::new(ErrorCode::NotFound)),
            }
        })
    }

    fn trusts_origin(
        &self,
        op: OperationId,
        params: &[(&'static str, String)],
        origin: &Origin,
    ) -> bool {
        // API-5: only the form callback of a provider accepts the origin of that provider.
        op == FormCallback::ID
            && params
                .iter()
                .find(|(name, _)| *name == "provider")
                .and_then(|(_, id)| self.config.provider(id))
                .and_then(|provider| provider.definition.form_origin())
                .is_some_and(|expected| expected == *origin)
    }

    fn required_ports(&self) -> &'static [RequiredPort] {
        // OAC-5: each link and each unlink sends a notice.
        &[RequiredPort::HttpClient, RequiredPort::Mailer]
    }

    fn holds_first_factor(&self) -> bool {
        true
    }

    fn config_problems(&self) -> Vec<ConfigProblem> {
        self.config.problems()
    }
}

/// Gives the user and the session that start a link (OAC-5).
fn link_start(cx: &Cx<'_>) -> Result<LinkStart, AuthError> {
    let resolved = cx
        .session()
        .ok_or_else(|| AuthError::new(ErrorCode::Unauthenticated))?;
    Ok(LinkStart {
        user_id: resolved.user.id,
        session_id: resolved.session.id,
    })
}

/// The `CredentialLock` contract of the feature (ARC-5, SES-11). It changes no row.
///
/// A deny of a password sign-in and a password reset keep the linked providers (OAC-5). In
/// place of a lock, the feature sends a notice for each link and each unlink. Thus a user can
/// find a link that a different person made, and unlink it. [`DeniedIdentity`] is for a deny of
/// a sign-in through a provider.
struct NoLock;

impl CredentialLock for NoLock {
    fn lock<'a>(&'a self, _cx: &'a Cx<'a>, _user: UserId) -> BoxFuture<'a, Result<(), AuthError>> {
        Box::pin(async { Ok(()) })
    }
}

/// The `IdentityUnlink` contract of the feature (ARC-5, SES-12): a deny of a sign-in through a
/// provider unlinks the identity of this sign-in.
struct DeniedIdentity {
    config: Arc<OAuthClientConfig>,
    store: Arc<dyn OAuthClientStore>,
}

impl IdentityUnlink for DeniedIdentity {
    fn unlink<'a>(
        &'a self,
        cx: &'a Cx<'a>,
        user: UserId,
        identity: IdentityId,
    ) -> BoxFuture<'a, Result<(), AuthError>> {
        let store = self.store.as_ref();
        Box::pin(unlink_denied(cx, &self.config, store, user, identity))
    }
}

/// The value "the user can sign in with a linked provider" (OAC-5, SES-5).
struct LinkedProvider {
    /// The identifiers of the providers of the configuration.
    providers: Vec<String>,
    /// The names of these providers, in the same sequence.
    names: Vec<String>,
    store: Arc<dyn OAuthClientStore>,
}

impl FirstFactorStatus for LinkedProvider {
    fn feature(&self) -> FeatureId {
        FeatureId::OAuthClient
    }

    fn has_first_factor<'a>(
        &'a self,
        _cx: &'a Cx<'a>,
        user: UserId,
    ) -> BoxFuture<'a, Result<bool, AuthError>> {
        Box::pin(async move {
            let rows = self.store.list_identities(user).await?;
            // A provider that the application removed gives no sign-in.
            Ok(rows
                .iter()
                .any(|(row, _)| self.providers.contains(&row.provider)))
        })
    }

    fn linked_providers<'a>(
        &'a self,
        _cx: &'a Cx<'a>,
        user: UserId,
    ) -> BoxFuture<'a, Result<Vec<ProviderView>, AuthError>> {
        Box::pin(async move {
            let rows = self.store.list_identities(user).await?;
            let configured = self.providers.iter().zip(&self.names);
            Ok(configured
                .filter(|(id, _)| rows.iter().any(|(row, _)| row.provider == **id))
                .map(|(id, name)| ProviderView {
                    id: id.clone(),
                    name: name.clone(),
                })
                .collect())
        })
    }

    fn step_up<'a>(
        &'a self,
        cx: &'a Cx<'a>,
        user: UserId,
    ) -> BoxFuture<'a, Result<Option<StepUpOffer>, AuthError>> {
        Box::pin(async move {
            let linked = self.has_first_factor(cx, user).await?;
            Ok(linked.then_some(StepUpOffer {
                method: StepUpMethod::Provider,
                usable: true,
            }))
        })
    }
}

/// The count of sealed rows for each root key version, for `auth keys status` (CRY-3, OAC-6).
struct SealedRows {
    store: Arc<dyn OAuthClientStore>,
}

impl KeyUse for SealedRows {
    fn count<'a>(&'a self, _cx: &'a Cx<'a>, version: u32) -> BoxFuture<'a, Result<u64, AuthError>> {
        Box::pin(async move { Ok(self.store.count_sealed_with_key_version(version).await?) })
    }
}

fn decode<T: DeserializeOwned>(input: RawInput<'_>) -> Result<T, AuthError> {
    serde_json::from_slice(input.body).map_err(|_| AuthError::new(ErrorCode::ValidationFailed))
}

fn encode<T: Serialize>(reply: Reply<T>) -> Result<RawReply, AuthError> {
    let body = serde_json::to_vec(&reply.body).map_err(|_| AuthError::new(ErrorCode::Internal))?;
    Ok(RawReply {
        body,
        effects: reply.effects,
    })
}
