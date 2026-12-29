//! The feature of the passkeys: its routes, its operations and its contracts (ARC-4, PKY-9).

use std::sync::Arc;

use pqauth_codec::origin::Origin;
use pqauth_core::contracts::{Contracts, FirstFactorStatus, PasskeyRevocation};
use pqauth_core::deployment::Capabilities;
use pqauth_core::events::EventKind;
use pqauth_core::feature::{Feature, FeatureId, RawInput, RawReply, RequiredPort};
use pqauth_core::mail::PasskeyAction;
use pqauth_core::operation::{Effects, Operation, OperationId, Reply};
use pqauth_core::ports::BoxFuture;
use pqauth_core::route::{InputSource, Method, OperationDoc, RateClass, Requirement, Route};
use pqauth_core::sign_in::SignInOutput;
use pqauth_core::store::Committed;
use pqauth_core::{AuthError, ConfigProblem, ConfigWarning, Cx, ErrorCode};
use pqauth_types::{SessionId, Timestamp, UserId};
use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::config::{PasskeysConfig, RelyingParty, problems};
use crate::second_factor::PasskeyVerifier;
use crate::store::{ML_DSA_ALGORITHMS, PasskeyStore};
use crate::support::{internal, notify_change, record_deleted, record_event};
use crate::types::{
    CreationOptions, IdInput, PasskeyList, PasskeyOutput, PasskeySignInInput,
    PasskeySignInOptionsInput, RenameInput, RequestOptions, SignUpOptionsInput, SignUpVerifyInput,
    SignUpVerifyOutput, VerifyInput,
};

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

operation! {
    /// The operation of `GET /v1/passkeys`.
    ListPasskeys = "passkeys.list": () => PasskeyList
}
operation! {
    /// The operation of `PATCH /v1/passkeys/{id}`.
    RenamePasskey = "passkeys.rename": RenameInput => PasskeyOutput
}
operation! {
    /// The operation of `DELETE /v1/passkeys/{id}`.
    DeletePasskey = "passkeys.delete": IdInput => ()
}

operation! {
    /// The operation of `POST /v1/sign-in/passkey/options`.
    PasskeySignInOptions = "passkeys.sign_in_options": PasskeySignInOptionsInput => RequestOptions
}
operation! {
    /// The operation of `POST /v1/sign-in/passkey/verify`.
    PasskeySignInVerify = "passkeys.sign_in_verify": PasskeySignInInput => SignInOutput
}

operation! {
    /// The operation of `POST /v1/challenges/{id}/passkey-options` (PKY-12).
    PasskeyFactorOptions = "passkeys.factor_options": IdInput => RequestOptions
}

operation! {
    /// The operation of `POST /v1/reauthenticate/passkey/options` (PKY-12).
    PasskeyStepUpOptions = "passkeys.step_up_options": () => RequestOptions
}

operation! {
    /// The operation of `POST /v1/sign-up/passkey/options` (PKY-13).
    SignUpOptions = "passkeys.sign_up_options": SignUpOptionsInput => CreationOptions
}

operation! {
    /// The operation of `POST /v1/sign-up/passkey/verify` (PKY-13).
    SignUpVerify = "passkeys.sign_up_verify": SignUpVerifyInput => SignUpVerifyOutput
}

/// The count of the routes at the end of [`ROUTES`] that exist only with the setting
/// `sign_up_with_passkey` (PKY-13).
const SIGN_UP_ROUTES: usize = 2;

static ROUTES: [Route; 11] = [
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
    Route {
        method: Method::Get,
        path: "/v1/passkeys",
        operation: ListPasskeys::ID,
        input: InputSource::None,
        requires: Requirement::Session,
        rate_class: RateClass::Default,
        browser_only: false,
        describe: || {
            OperationDoc::of::<ListPasskeys>(
                "Lists the passkeys of the user, without the public keys and the credential identifiers.",
                &[],
            )
        },
    },
    Route {
        method: Method::Patch,
        path: "/v1/passkeys/{id}",
        operation: RenamePasskey::ID,
        input: InputSource::Json,
        requires: Requirement::Session,
        rate_class: RateClass::Default,
        browser_only: false,
        describe: || {
            OperationDoc::of::<RenamePasskey>(
                "Changes the name of a passkey of the user.",
                &[
                    ErrorCode::MalformedRequest,
                    ErrorCode::ValidationFailed,
                    ErrorCode::NotFound,
                ],
            )
        },
    },
    Route {
        method: Method::Delete,
        path: "/v1/passkeys/{id}",
        operation: DeletePasskey::ID,
        input: InputSource::Path,
        requires: Requirement::FreshSession,
        rate_class: RateClass::Send,
        browser_only: false,
        describe: || {
            OperationDoc::of::<DeletePasskey>(
                "Deletes a passkey of the user.",
                &[
                    ErrorCode::MalformedRequest,
                    ErrorCode::NotFound,
                    ErrorCode::LastSignInMethod,
                ],
            )
        },
    },
    Route {
        method: Method::Post,
        path: "/v1/sign-in/passkey/options",
        operation: PasskeySignInOptions::ID,
        input: InputSource::Json,
        requires: Requirement::Anonymous,
        rate_class: RateClass::Default,
        browser_only: false,
        describe: || {
            OperationDoc::of::<PasskeySignInOptions>(
                "Gives the request options of a passkey sign-in. A browser also gets the challenge in a cookie.",
                &[ErrorCode::MalformedRequest, ErrorCode::ValidationFailed],
            )
            // API-10: the route sets the cookie only for the cookie transport.
            .selects_transport()
        },
    },
    Route {
        method: Method::Post,
        path: "/v1/sign-in/passkey/verify",
        operation: PasskeySignInVerify::ID,
        input: InputSource::Json,
        requires: Requirement::Anonymous,
        rate_class: RateClass::Credential,
        browser_only: false,
        describe: || {
            OperationDoc::of::<PasskeySignInVerify>(
                "Verifies the assertion of the browser and signs the user in.",
                &[
                    ErrorCode::MalformedRequest,
                    ErrorCode::ValidationFailed,
                    ErrorCode::InvalidToken,
                    ErrorCode::WrongBrowser,
                    ErrorCode::InvalidCredentials,
                    ErrorCode::SecondFactorOnly,
                    ErrorCode::AccountDisabled,
                    ErrorCode::RateLimited,
                ],
            )
            .runs_hooks()
            .issues_session()
        },
    },
    Route {
        method: Method::Post,
        path: "/v1/challenges/{id}/passkey-options",
        operation: PasskeyFactorOptions::ID,
        input: InputSource::Path,
        requires: Requirement::Anonymous,
        rate_class: RateClass::Default,
        browser_only: false,
        describe: || {
            OperationDoc::of::<PasskeyFactorOptions>(
                "Gives the request options of a passkey as the second factor of a pending sign-in. A new request ends the earlier challenge.",
                &[
                    ErrorCode::NotFound,
                    ErrorCode::ChallengeConsumed,
                    ErrorCode::ChallengeExpired,
                    ErrorCode::ValidationFailed,
                    ErrorCode::RateLimited,
                ],
            )
        },
    },
    Route {
        method: Method::Post,
        path: "/v1/reauthenticate/passkey/options",
        operation: PasskeyStepUpOptions::ID,
        input: InputSource::None,
        requires: Requirement::Session,
        rate_class: RateClass::Default,
        browser_only: false,
        describe: || {
            OperationDoc::of::<PasskeyStepUpOptions>(
                "Gives the request options of a passkey step-up of the session. A new request ends the earlier challenge.",
                &[
                    ErrorCode::Unauthenticated,
                    ErrorCode::ReauthenticationRequired,
                    ErrorCode::RateLimited,
                ],
            )
        },
    },
    Route {
        method: Method::Post,
        path: "/v1/sign-up/passkey/options",
        operation: SignUpOptions::ID,
        input: InputSource::Json,
        requires: Requirement::Anonymous,
        rate_class: RateClass::Token,
        browser_only: false,
        describe: || {
            OperationDoc::of::<SignUpOptions>(
                "Gives the creation options of a sign-up with a passkey for the token of the sign-up link. The route does not use the link.",
                &[
                    ErrorCode::MalformedRequest,
                    ErrorCode::ValidationFailed,
                    ErrorCode::InvalidToken,
                    ErrorCode::ChallengeConsumed,
                    ErrorCode::ChallengeExpired,
                    ErrorCode::SignUpNotPermitted,
                    ErrorCode::RateLimited,
                ],
            )
        },
    },
    Route {
        method: Method::Post,
        path: "/v1/sign-up/passkey/verify",
        operation: SignUpVerify::ID,
        input: InputSource::Json,
        requires: Requirement::Anonymous,
        rate_class: RateClass::Token,
        browser_only: false,
        describe: || {
            OperationDoc::of::<SignUpVerify>(
                "Verifies the response of the browser, and creates the user with the passkey. Only the browser that signed up gets a session.",
                &[
                    ErrorCode::MalformedRequest,
                    ErrorCode::ValidationFailed,
                    ErrorCode::InvalidToken,
                    ErrorCode::ChallengeConsumed,
                    ErrorCode::ChallengeExpired,
                    ErrorCode::AlreadyExists,
                    ErrorCode::SignUpNotPermitted,
                    ErrorCode::AccountDisabled,
                    ErrorCode::Unavailable,
                    ErrorCode::RateLimited,
                ],
            )
            .runs_hooks()
            // API-10, PKY-13: only the cookie transport can get a session.
            .selects_transport()
        },
    },
];

impl Feature for PasskeysFeature {
    fn id(&self) -> FeatureId {
        FeatureId::Passkeys
    }

    fn routes(&self) -> &'static [Route] {
        // PKY-13: without the setting, the routes of the sign-up give 404.
        match ROUTES.split_last_chunk::<SIGN_UP_ROUTES>() {
            Some((always, _)) if !self.config.sign_up_with_passkey => always,
            _ => &ROUTES,
        }
    }

    fn required_ports(&self) -> &'static [RequiredPort] {
        // PKY-9: the notice of an added or deleted passkey.
        &[RequiredPort::Mailer]
    }

    // PKY-13: the credentials feature sends the link of a sign-up with a passkey.
    fn required_features(&self) -> &'static [FeatureId] {
        if self.config.sign_up_with_passkey {
            &[FeatureId::Credentials]
        } else {
            &[]
        }
    }

    // PKY-10: an ML-DSA passkey is a sign-in method.
    fn contracts(&self, reg: &mut Contracts) {
        reg.first_factor_status(Arc::new(SignInMethod(self.store.clone())));
        // PKY-11: a deny after a completed sign-in deletes the new passkeys.
        reg.passkey_revocation(Arc::new(Revocation(self.store.clone())));
        // PKY-12: a passkey answers a second-factor challenge and a step-up.
        reg.factor_verifier(Arc::new(PasskeyVerifier(Self {
            store: self.store.clone(),
            config: self.config.clone(),
            party: self.party.clone(),
        })));
    }

    fn capabilities(&self, document: &mut Capabilities) {
        // PKY-10: an ML-DSA passkey signs in.
        document.sign_in_methods.push(String::from("passkey"));
        // PKY-13: a page shows the passkey on the page of the link only with the setting.
        document.sign_up_with_passkey = Some(self.config.sign_up_with_passkey);
        // PKY-3, PKY-14: the client can explain a failed registration.
        document.classical_passkeys = Some(self.config.classical_verifier.is_some());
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
        problems(&self.config, &self.party)
    }

    // PKY-14: the server accepts classical passkeys.
    fn config_warnings(&self) -> Vec<ConfigWarning> {
        if self.config.classical_verifier.is_some() {
            vec![ConfigWarning::ClassicalPasskeys]
        } else {
            Vec::new()
        }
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
                let (output, passkey) = self.verify(cx, decode(input)?).await?;
                record_event(cx, EventKind::PasskeyCreated, &passkey).await;
                notify(cx, PasskeyAction::Added, &passkey.name);
                reply(&output)
            }
            PasskeySignInOptions::ID => {
                let PasskeySignInOptionsInput {} = decode(input)?;
                encode(self.sign_in_options(cx).await?)
            }
            PasskeySignInVerify::ID => encode(self.sign_in_verify(cx, decode(input)?).await?),
            PasskeyFactorOptions::ID => {
                let IdInput { id } = decode(input)?;
                encode(self.factor_options(cx, &id).await?)
            }
            PasskeyStepUpOptions::ID => encode(self.step_up_options(cx).await?),
            SignUpOptions::ID => reply(&self.sign_up_options(cx, decode(input)?).await?),
            SignUpVerify::ID => encode(self.sign_up_verify(cx, decode(input)?).await?),
            ListPasskeys::ID => reply(&self.list(cx).await?),
            RenamePasskey::ID => {
                let passkey = self.rename(cx, decode(input)?).await?;
                // PKY-9: a change of the name sends no message.
                record_event(cx, EventKind::PasskeyChanged, &passkey).await;
                reply(&PasskeyOutput::from(passkey))
            }
            DeletePasskey::ID => {
                let IdInput { id } = decode(input)?;
                let passkey = self.delete(cx, &id).await?;
                record_event(cx, EventKind::PasskeyDeleted, &passkey).await;
                notify(cx, PasskeyAction::Deleted, &passkey.name);
                reply(&())
            }
            _ => Err(AuthError::new(ErrorCode::NotFound)),
        }
    }
}

/// The passkeys as a sign-in method (PKY-10): only an ML-DSA passkey can sign in.
struct SignInMethod(Arc<dyn PasskeyStore>);

impl SignInMethod {
    async fn count(&self, user: UserId) -> Result<u64, AuthError> {
        let passkeys = self.0.list_passkeys(user).await?;
        let usable = passkeys
            .iter()
            .filter(|passkey| ML_DSA_ALGORITHMS.contains(&passkey.algorithm));
        u64::try_from(usable.count()).map_err(|_| internal())
    }
}

impl FirstFactorStatus for SignInMethod {
    fn feature(&self) -> FeatureId {
        FeatureId::Passkeys
    }

    fn has_first_factor<'a>(
        &'a self,
        _cx: &'a Cx<'a>,
        user: UserId,
    ) -> BoxFuture<'a, Result<bool, AuthError>> {
        Box::pin(async move { Ok(self.count(user).await? > 0) })
    }

    fn passkey_count<'a>(
        &'a self,
        _cx: &'a Cx<'a>,
        user: UserId,
    ) -> BoxFuture<'a, Result<Option<u64>, AuthError>> {
        Box::pin(async move { self.count(user).await.map(Some) })
    }
}

/// The deletion of the passkeys that a user added during a denied sign-in (PKY-11).
struct Revocation(Arc<dyn PasskeyStore>);

impl PasskeyRevocation for Revocation {
    fn delete_added_since<'a>(
        &'a self,
        cx: &'a Cx<'a>,
        user: UserId,
        since: Timestamp,
        now: Timestamp,
    ) -> BoxFuture<'a, Result<Committed<Vec<SessionId>>, AuthError>> {
        Box::pin(async move {
            // The read of the user comes before the batch. After the batch, no step can fail
            // (STO-3).
            let owner = cx.auth().store().find_user(user).await?;
            let revoked = self.0.revoke_passkeys_added_since(user, since, now).await?;
            let (revoked, rows) = revoked.into_parts();
            for passkey in &revoked.passkeys {
                record_deleted(cx, user, passkey).await;
                if let Some(owner) = &owner {
                    notify_change(cx, owner, PasskeyAction::Deleted, &passkey.name);
                }
            }
            Ok(Committed::new(revoked.sessions, rows))
        })
    }
}

/// Sends the notice of a change to the user of the session (PKY-9).
fn notify(cx: &Cx<'_>, change: PasskeyAction, name: &str) {
    if let Some(resolved) = cx.session() {
        notify_change(cx, &resolved.user, change, name);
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

fn encode<T: Serialize>(reply: Reply<T>) -> Result<RawReply, AuthError> {
    Ok(RawReply {
        body: serde_json::to_vec(&reply.body).map_err(|_| internal())?,
        effects: reply.effects,
    })
}

fn reply(value: &impl Serialize) -> Result<RawReply, AuthError> {
    Ok(RawReply {
        body: serde_json::to_vec(value).map_err(|_| internal())?,
        effects: Effects::default(),
    })
}
