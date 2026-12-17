//! The tokens feature: its routes, its operations and its contracts (ARC-4, ARC-5).

use std::sync::Arc;

use pqauth_core::contracts::Contracts;
use pqauth_core::feature::{Feature, FeatureId, RawInput, RawReply};
use pqauth_core::operation::{Effects, Operation, OperationId};
use pqauth_core::ports::BoxFuture;
use pqauth_core::route::{InputSource, Method, OperationDoc, RateClass, Requirement, Route};
use pqauth_core::{AuthError, ConfigProblem, Cx, ErrorCode};
use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::api::{EACH_KEY, ISSUER, MINT, REGISTER, SIGN};
use crate::config::TokensConfig;
use crate::issue::{
    CreateToken, GetKeySet, GetWellKnownKeySet, create_token, issuer, key_set, mint, sign_claims,
};
use crate::keys::Keys;
use crate::store::TokenStore;
use crate::support::internal;

/// The tokens feature: signed tokens, the key set and the signing keys (TOK-1, TOK-2, CRY-4).
pub struct TokensFeature {
    keys: Keys,
}

impl TokensFeature {
    /// Makes the feature with its configuration and its store (STO-2).
    pub fn new(config: TokensConfig, store: impl TokenStore + 'static) -> Self {
        Self {
            keys: Keys {
                store: Arc::new(store),
                config: Arc::new(config),
            },
        }
    }
}

static ROUTES: [Route; 3] = [
    Route {
        method: Method::Post,
        path: "/v1/token",
        operation: CreateToken::ID,
        input: InputSource::Json,
        requires: Requirement::Session,
        rate_class: RateClass::Token,
        browser_only: false,
        describe: || {
            OperationDoc::of::<CreateToken>(
                "Issues a short-lived ML-DSA token for one audience. A session gets a new token for the same audience after half of the life of the last token.",
                &[
                    ErrorCode::ValidationFailed,
                    ErrorCode::Unauthenticated,
                    ErrorCode::RateLimited,
                    ErrorCode::HookUnavailable,
                    ErrorCode::Unavailable,
                ],
            )
        },
    },
    Route {
        method: Method::Get,
        path: "/v1/jwks",
        operation: GetKeySet::ID,
        input: InputSource::None,
        requires: Requirement::Anonymous,
        rate_class: RateClass::Default,
        browser_only: false,
        describe: || {
            OperationDoc::of::<GetKeySet>(
                "Gives the key set that verifies the tokens. A client can keep it for 5 minutes.",
                &[ErrorCode::RateLimited],
            )
        },
    },
    Route {
        method: Method::Get,
        path: "/.well-known/jwks.json",
        operation: GetWellKnownKeySet::ID,
        input: InputSource::None,
        requires: Requirement::Anonymous,
        rate_class: RateClass::Default,
        browser_only: false,
        describe: || {
            OperationDoc::of::<GetWellKnownKeySet>(
                "Gives the same key set as `/v1/jwks`, at the well-known path.",
                &[ErrorCode::RateLimited],
            )
        },
    },
];

impl Feature for TokensFeature {
    fn id(&self) -> FeatureId {
        FeatureId::Tokens
    }

    fn routes(&self) -> &'static [Route] {
        &ROUTES
    }

    fn contracts(&self, reg: &mut Contracts) {
        // TOK-2, STO-9: the maintenance call starts a rotation that is due.
        reg.maintenance_task(Arc::new(self.keys.clone()));
        // PLT-3: the commands of the signing keys.
        reg.manage_signing_keys(Arc::new(self.keys.clone()));
        // CRY-3: a row uses the version of the root key that sealed its seed.
        reg.key_use(Arc::new(self.keys.clone()));
    }

    fn call<'a>(
        &'a self,
        cx: &'a Cx<'a>,
        op: OperationId,
        input: RawInput<'a>,
    ) -> BoxFuture<'a, Result<RawReply, AuthError>> {
        Box::pin(async move {
            let keys = &self.keys;
            match op {
                CreateToken::ID => {
                    let reply = create_token(cx, keys, decode(input)?).await?;
                    Ok(RawReply {
                        body: encode(&reply.body)?,
                        effects: reply.effects,
                    })
                }
                GetKeySet::ID | GetWellKnownKeySet::ID => key_set(cx, keys).await,
                // No route has these operations. Only the server-side functions call them.
                MINT if cx.is_system() => plain(&mint(cx, keys, decode(input)?).await?),
                SIGN if cx.is_system() => plain(&sign_claims(cx, keys, decode(input)?).await?),
                EACH_KEY if cx.is_system() => Ok(RawReply {
                    body: keys.each_key().await?.to_json().into_bytes(),
                    effects: Effects::default(),
                }),
                ISSUER if cx.is_system() => plain(&issuer(cx.auth(), &keys.config)),
                REGISTER if cx.is_system() => {
                    let name: String = decode(input)?;
                    plain(&keys.register(cx, &name).await?.kid)
                }
                _ => Err(AuthError::new(ErrorCode::NotFound)),
            }
        })
    }

    fn config_problems(&self) -> Vec<ConfigProblem> {
        self.keys.config.problems()
    }
}

fn decode<T: DeserializeOwned>(input: RawInput<'_>) -> Result<T, AuthError> {
    serde_json::from_slice(input.body).map_err(|_| AuthError::new(ErrorCode::ValidationFailed))
}

fn encode(value: &impl Serialize) -> Result<Vec<u8>, AuthError> {
    serde_json::to_vec(value).map_err(|_| internal())
}

fn plain(value: &impl Serialize) -> Result<RawReply, AuthError> {
    Ok(RawReply {
        body: encode(value)?,
        effects: Effects::default(),
    })
}
