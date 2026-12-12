//! The credentials feature: its routes and its operations (ARC-4).

use std::sync::Arc;

use pqauth_core::contracts::Contracts;
use pqauth_core::feature::{Feature, FeatureId, RawInput, RawReply, RequiredPort};
use pqauth_core::operation::{Operation, OperationId, Reply};
use pqauth_core::ports::BoxFuture;
use pqauth_core::route::{InputSource, Method, OperationDoc, RateClass, Requirement, Route};
use pqauth_core::{AuthError, Cx, ErrorCode};
use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::config::CredentialsConfig;
use crate::sign_up::{SignUp, sign_up};
use crate::store::CredentialStore;
use crate::verify::{VerifyEmailAddress, verify_email};

/// The credentials feature: password sign-up and email verification (CRD-1, CRD-4).
pub struct Credentials {
    config: CredentialsConfig,
    store: Arc<dyn CredentialStore>,
}

impl Credentials {
    /// Makes the feature with its configuration and its store (STO-2).
    pub fn new(config: CredentialsConfig, store: impl CredentialStore + 'static) -> Self {
        Self {
            config,
            store: Arc::new(store),
        }
    }
}

static ROUTES: [Route; 2] = [
    Route {
        method: Method::Post,
        path: "/v1/sign-up/password",
        operation: SignUp::ID,
        input: InputSource::Json,
        requires: Requirement::Anonymous,
        rate_class: RateClass::Send,
        browser_only: false,
        describe: || {
            OperationDoc::of::<SignUp>(
                "Signs up an email address. The response does not show if the address has an account.",
                &[ErrorCode::ValidationFailed, ErrorCode::RateLimited],
            )
        },
    },
    Route {
        method: Method::Post,
        path: "/v1/email/verify",
        operation: VerifyEmailAddress::ID,
        input: InputSource::Json,
        requires: Requirement::Anonymous,
        rate_class: RateClass::Token,
        browser_only: false,
        describe: || {
            OperationDoc::of::<VerifyEmailAddress>(
                "Verifies the address of a sign-up and sets the first password.",
                &[
                    ErrorCode::InvalidToken,
                    ErrorCode::ChallengeConsumed,
                    ErrorCode::ChallengeExpired,
                    ErrorCode::ValidationFailed,
                    ErrorCode::AlreadyExists,
                    ErrorCode::SignUpNotPermitted,
                ],
            )
        },
    },
];

impl Feature for Credentials {
    fn id(&self) -> FeatureId {
        FeatureId::Credentials
    }

    fn routes(&self) -> &'static [Route] {
        &ROUTES
    }

    fn contracts(&self, _reg: &mut Contracts) {}

    fn call<'a>(
        &'a self,
        cx: &'a Cx<'a>,
        op: OperationId,
        input: RawInput<'a>,
    ) -> BoxFuture<'a, Result<RawReply, AuthError>> {
        Box::pin(async move {
            let store = self.store.as_ref();
            match op {
                SignUp::ID => {
                    let reply = sign_up(cx, &self.config, store, decode(input)?).await?;
                    encode(reply)
                }
                VerifyEmailAddress::ID => {
                    let reply = verify_email(cx, &self.config, store, decode(input)?).await?;
                    encode(reply)
                }
                _ => Err(AuthError::new(ErrorCode::NotFound)),
            }
        })
    }

    fn required_ports(&self) -> &'static [RequiredPort] {
        &[RequiredPort::Mailer]
    }

    fn sets_passwords(&self) -> bool {
        true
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
