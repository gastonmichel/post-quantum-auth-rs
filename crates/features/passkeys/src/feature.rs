//! The feature of the passkeys: its routes, its operations and its contracts (ARC-4, PKY-9).

use std::sync::Arc;

use pqauth_codec::origin::Origin;
use pqauth_core::contracts::Contracts;
use pqauth_core::feature::{Feature, FeatureId, RawInput, RawReply, RequiredPort};
use pqauth_core::operation::{Effects, Operation, OperationId};
use pqauth_core::ports::BoxFuture;
use pqauth_core::route::{InputSource, Method, OperationDoc, RateClass, Requirement, Route};
use pqauth_core::{AuthError, ConfigProblem, Cx, ErrorCode};
use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::config::{PasskeysConfig, RelyingParty, problems};
use crate::store::PasskeyStore;
use crate::support::internal;
use crate::types::{CreationOptions, PasskeyOutput, VerifyInput};

/// The feature of the passkeys (PKY-9).
pub struct PasskeysFeature {
    pub(crate) store: Arc<dyn PasskeyStore>,
    pub(crate) config: Arc<PasskeysConfig>,
    pub(crate) party: Arc<RelyingParty>,
}

impl PasskeysFeature {
    /// Makes the feature with its configuration, the base URL of the application and its store
    /// (STO-2). The relying-party id and the origins have defaults from `base_url` (PKY-9).
    pub fn new(
        config: PasskeysConfig,
        base_url: &Origin,
        store: impl PasskeyStore + 'static,
    ) -> Self {
        let party = RelyingParty::of(&config, base_url);
        Self {
            store: Arc::new(store),
            config: Arc::new(config),
            party: Arc::new(party),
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
    /// The operation of `POST /v1/passkeys/registration/options`.
    RegistrationOptions = "passkeys.registration_options": () => CreationOptions
}
operation! {
    /// The operation of `POST /v1/passkeys/registration/verify`.
    RegistrationVerify = "passkeys.registration_verify": VerifyInput => PasskeyOutput
}

static ROUTES: [Route; 2] = [
    Route {
        method: Method::Post,
        path: "/v1/passkeys/registration/options",
        operation: RegistrationOptions::ID,
        input: InputSource::None,
        requires: Requirement::FreshSession,
        rate_class: RateClass::Default,
        browser_only: false,
        describe: || {
            OperationDoc::of::<RegistrationOptions>(
                "Gives the creation options of a passkey registration. A new request ends the earlier challenge of the user.",
                &[ErrorCode::Conflict],
            )
        },
    },
    Route {
        method: Method::Post,
        path: "/v1/passkeys/registration/verify",
        operation: RegistrationVerify::ID,
        input: InputSource::Json,
        requires: Requirement::FreshSession,
        rate_class: RateClass::Send,
        browser_only: false,
        describe: || {
            OperationDoc::of::<RegistrationVerify>(
                "Verifies the response of the browser and stores the passkey.",
                &[
                    ErrorCode::MalformedRequest,
                    ErrorCode::ValidationFailed,
                    ErrorCode::InvalidToken,
                    ErrorCode::AlreadyExists,
                    ErrorCode::Conflict,
                ],
            )
        },
    },
];

impl Feature for PasskeysFeature {
    fn id(&self) -> FeatureId {
        FeatureId::Passkeys
    }

    fn routes(&self) -> &'static [Route] {
        &ROUTES
    }

    fn required_ports(&self) -> &'static [RequiredPort] {
        // PKY-9: the notice of an added or deleted passkey.
        &[RequiredPort::Mailer]
    }

    // PKY-9: the passkey is not a sign-in method before the sign-in routes exist. Thus the
    // feature registers no contract.
    fn contracts(&self, _reg: &mut Contracts) {}

    fn call<'a>(
        &'a self,
        cx: &'a Cx<'a>,
        op: OperationId,
        input: RawInput<'a>,
    ) -> BoxFuture<'a, Result<RawReply, AuthError>> {
        Box::pin(self.run(cx, op, input))
    }

    fn config_problems(&self) -> Vec<ConfigProblem> {
        problems(&self.config, &self.party)
    }
}

impl PasskeysFeature {
    async fn run(
        &self,
        cx: &Cx<'_>,
        op: OperationId,
        input: RawInput<'_>,
    ) -> Result<RawReply, AuthError> {
        match op {
            RegistrationOptions::ID => reply(&self.options(cx).await?),
            RegistrationVerify::ID => {
                let (output, _) = self.verify(cx, decode(input)?).await?;
                reply(&output)
            }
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
