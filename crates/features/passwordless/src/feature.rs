//! The passwordless feature: its routes and its operations (ARC-4).

use std::sync::Arc;

use pqauth_core::contracts::{
    Contracts, CredentialLock, FirstFactorStatus, StepUpMethod, StepUpOffer,
};
use pqauth_core::deployment::Capabilities;
use pqauth_core::feature::{Feature, FeatureId, RawInput, RawReply, RequiredPort};
use pqauth_core::operation::{Operation, OperationId, Reply};
use pqauth_core::ports::BoxFuture;
use pqauth_core::route::{InputSource, Method, OperationDoc, RateClass, Requirement, Route};
use pqauth_core::{AuthError, ConfigProblem, ConfigWarning, Cx, ErrorCode};
use pqauth_types::UserId;
use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::config::{MAX_LIFETIME, MIN_LIFETIME, PasswordlessConfig};
use crate::email::{
    CompleteEmailSignIn, RequestEmailSignIn, complete_email_sign_in, request_email_sign_in,
};
use crate::handoff::{ExchangeHandoff, StartHandoff, exchange_handoff, start_handoff};
use crate::second_factor::{
    CodeVerifier, EmailCodeGate, RequestSignInCode, RequestStepUpCode, request_sign_in_code,
    request_step_up_code,
};
use crate::step_up::{
    CompleteEmailStepUp, RequestEmailStepUp, complete_email_step_up, request_email_step_up,
};
use crate::store::PasswordlessStore;

/// The passwordless feature: sign-in with an email link or an email code (PWL-1), the
/// session handoff (PWL-7), the step-up with an email link (SES-5), and the email code as a
/// second factor (TFA-6).
pub struct Passwordless {
    config: PasswordlessConfig,
    store: Arc<dyn PasswordlessStore>,
}

impl Passwordless {
    /// Makes the feature with its configuration and its store (STO-2).
    pub fn new(config: PasswordlessConfig, store: impl PasswordlessStore + 'static) -> Self {
        Self {
            config,
            store: Arc::new(store),
        }
    }
}

/// The number of routes at the end of [`ROUTES`] that exist only with the setting
/// `second_factor` (TFA-6).
const SECOND_FACTOR_ROUTES: usize = 2;

static ROUTES: [Route; 8] = [
    Route {
        method: Method::Post,
        path: "/v1/sign-in/email",
        operation: RequestEmailSignIn::ID,
        input: InputSource::Json,
        requires: Requirement::Anonymous,
        rate_class: RateClass::Send,
        browser_only: false,
        describe: || {
            OperationDoc::of::<RequestEmailSignIn>(
                "Asks for a sign-in link. The response does not show if the address has an account.",
                &[ErrorCode::ValidationFailed, ErrorCode::RateLimited],
            )
            // API-10, PWL-2: a browser gets the binding in a cookie, and a bearer client in the body.
            .selects_transport()
        },
    },
    Route {
        method: Method::Post,
        path: "/v1/sign-in/email/complete",
        operation: CompleteEmailSignIn::ID,
        input: InputSource::Json,
        requires: Requirement::Anonymous,
        rate_class: RateClass::Token,
        browser_only: false,
        describe: || {
            OperationDoc::of::<CompleteEmailSignIn>(
                "Completes an email sign-in with the token of the link or with the code.",
                &[
                    ErrorCode::InvalidToken,
                    ErrorCode::WrongBrowser,
                    ErrorCode::NotFound,
                    ErrorCode::ChallengeConsumed,
                    ErrorCode::ChallengeExpired,
                    ErrorCode::InvalidCredentials,
                    ErrorCode::ValidationFailed,
                    ErrorCode::SignUpNotPermitted,
                    ErrorCode::AlreadyExists,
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
        path: "/v1/handoff",
        operation: StartHandoff::ID,
        input: InputSource::Json,
        requires: Requirement::Session,
        rate_class: RateClass::Token,
        browser_only: false,
        describe: || {
            OperationDoc::of::<StartHandoff>(
                "Gives a single-use code that moves the session to a different context.",
                &[
                    ErrorCode::ValidationFailed,
                    ErrorCode::Unauthenticated,
                    ErrorCode::RateLimited,
                ],
            )
        },
    },
    Route {
        method: Method::Post,
        path: "/v1/handoff/exchange",
        operation: ExchangeHandoff::ID,
        input: InputSource::Json,
        requires: Requirement::Anonymous,
        rate_class: RateClass::Token,
        browser_only: false,
        describe: || {
            OperationDoc::of::<ExchangeHandoff>(
                "Gives a new session for a handoff code and its PKCE verifier.",
                &[
                    ErrorCode::InvalidToken,
                    ErrorCode::ValidationFailed,
                    // TFA-8: the user must enroll a second factor with a sign-in.
                    ErrorCode::PermissionDenied,
                    ErrorCode::AccountDisabled,
                    ErrorCode::RateLimited,
                    // ARC-8: the hook of a new session can fail.
                    ErrorCode::HookUnavailable,
                ],
            )
            .runs_hooks()
            .issues_session()
        },
    },
    Route {
        method: Method::Post,
        path: "/v1/reauthenticate/email",
        operation: RequestEmailStepUp::ID,
        input: InputSource::None,
        requires: Requirement::Session,
        rate_class: RateClass::Send,
        browser_only: false,
        describe: || {
            OperationDoc::of::<RequestEmailStepUp>(
                "Sends a step-up link to the verified address of the user.",
                &[
                    ErrorCode::Unauthenticated,
                    ErrorCode::ReauthenticationRequired,
                    ErrorCode::EmailNotVerified,
                    ErrorCode::RateLimited,
                ],
            )
        },
    },
    Route {
        method: Method::Post,
        path: "/v1/reauthenticate/email/complete",
        operation: CompleteEmailStepUp::ID,
        input: InputSource::Json,
        requires: Requirement::Session,
        rate_class: RateClass::Token,
        browser_only: false,
        describe: || {
            OperationDoc::of::<CompleteEmailStepUp>(
                "Completes a step-up with the token of the link, and rotates the session token.",
                &[
                    ErrorCode::Unauthenticated,
                    ErrorCode::InvalidToken,
                    ErrorCode::WrongBrowser,
                    ErrorCode::ReauthenticationRequired,
                    ErrorCode::AccountDisabled,
                    ErrorCode::ChallengeConsumed,
                    ErrorCode::ChallengeExpired,
                    ErrorCode::ValidationFailed,
                    ErrorCode::RateLimited,
                ],
            )
            .issues_session()
        },
    },
    Route {
        method: Method::Post,
        path: "/v1/challenges/{id}/email-code",
        operation: RequestSignInCode::ID,
        input: InputSource::Path,
        requires: Requirement::Anonymous,
        rate_class: RateClass::Send,
        browser_only: false,
        describe: || {
            OperationDoc::of::<RequestSignInCode>(
                "Sends a code as the second factor of a pending sign-in.",
                &[
                    ErrorCode::NotFound,
                    ErrorCode::ChallengeConsumed,
                    ErrorCode::ChallengeExpired,
                    ErrorCode::ValidationFailed,
                    ErrorCode::EmailNotVerified,
                    ErrorCode::RateLimited,
                    // TFA-6: no mailer.
                    ErrorCode::Unavailable,
                ],
            )
        },
    },
    Route {
        method: Method::Post,
        path: "/v1/reauthenticate/email-code",
        operation: RequestStepUpCode::ID,
        input: InputSource::None,
        requires: Requirement::Session,
        rate_class: RateClass::Send,
        browser_only: false,
        describe: || {
            OperationDoc::of::<RequestStepUpCode>(
                "Sends a step-up code to the verified address of the user.",
                &[
                    ErrorCode::Unauthenticated,
                    ErrorCode::ReauthenticationRequired,
                    ErrorCode::EmailNotVerified,
                    ErrorCode::RateLimited,
                    // TFA-6: no mailer.
                    ErrorCode::Unavailable,
                ],
            )
        },
    },
];

impl Feature for Passwordless {
    fn capabilities(&self, document: &mut Capabilities) {
        document.sign_in_methods.push(String::from("email_link"));
        if !self.config.same_device {
            // PWL-2, SES-10: a typed code completes the sign-in on a different device.
            document.sign_in_methods.push(String::from("email_code"));
            document.relaxed_device_confirmation = true;
        }
    }

    fn id(&self) -> FeatureId {
        FeatureId::Passwordless
    }

    fn routes(&self) -> &'static [Route] {
        match ROUTES.split_last_chunk::<SECOND_FACTOR_ROUTES>() {
            Some((always, _)) if !self.config.second_factor => always,
            _ => &ROUTES,
        }
    }

    fn contracts(&self, reg: &mut Contracts) {
        reg.credential_lock(Arc::new(EmailLock));
        // OAC-5: a user with a verified address can unlink each provider.
        reg.first_factor_status(Arc::new(VerifiedAddress));
        // TFA-6: the email code is off by default. The feature does not register it as a value
        // "the user has a second factor", because the user did not enroll it (TFA-8).
        if self.config.second_factor {
            reg.sign_in_gate(Arc::new(EmailCodeGate));
            reg.factor_verifier(Arc::new(CodeVerifier {
                store: Arc::clone(&self.store),
            }));
        }
    }

    fn call<'a>(
        &'a self,
        cx: &'a Cx<'a>,
        op: OperationId,
        input: RawInput<'a>,
    ) -> BoxFuture<'a, Result<RawReply, AuthError>> {
        Box::pin(async move {
            let store = self.store.as_ref();
            match op {
                RequestEmailSignIn::ID => {
                    let reply =
                        request_email_sign_in(cx, &self.config, store, decode(input)?).await?;
                    encode(reply)
                }
                CompleteEmailSignIn::ID => {
                    let reply =
                        complete_email_sign_in(cx, &self.config, store, decode(input)?).await?;
                    encode(reply)
                }
                StartHandoff::ID => encode(start_handoff(cx, store, decode(input)?).await?),
                ExchangeHandoff::ID => encode(exchange_handoff(cx, store, decode(input)?).await?),
                RequestEmailStepUp::ID => {
                    encode(request_email_step_up(cx, &self.config, store).await?)
                }
                CompleteEmailStepUp::ID => {
                    encode(complete_email_step_up(cx, store, decode(input)?).await?)
                }
                RequestSignInCode::ID if self.config.second_factor => {
                    let input = decode(input)?;
                    encode(request_sign_in_code(cx, &self.config, store, &input).await?)
                }
                RequestStepUpCode::ID if self.config.second_factor => {
                    encode(request_step_up_code(cx, &self.config, store).await?)
                }
                _ => Err(AuthError::new(ErrorCode::NotFound)),
            }
        })
    }

    fn required_ports(&self) -> &'static [RequiredPort] {
        &[RequiredPort::Mailer]
    }

    fn holds_first_factor(&self) -> bool {
        true
    }

    fn config_problems(&self) -> Vec<ConfigProblem> {
        let range = MIN_LIFETIME..=MAX_LIFETIME;
        if range.contains(&self.config.lifetime) {
            Vec::new()
        } else {
            // PWL-1: the lifetime is from 5 minutes to 30 minutes.
            vec![ConfigProblem::SettingOutOfRange {
                feature: FeatureId::Passwordless,
                setting: "lifetime",
            }]
        }
    }

    fn config_warnings(&self) -> Vec<ConfigWarning> {
        if self.config.same_device {
            Vec::new()
        } else {
            // PWL-2, SES-10: a phishing page can relay a typed code.
            vec![ConfigWarning::RelayableCode {
                feature: FeatureId::Passwordless,
            }]
        }
    }
}

/// The `CredentialLock` contract of the email sign-in (ARC-5, SES-11).
///
/// The lock changes no row (PWL-1). The deny already ended each open email sign-in of the
/// user, and the feature keeps no password.
struct EmailLock;

impl CredentialLock for EmailLock {
    fn lock<'a>(&'a self, _cx: &'a Cx<'a>, _user: UserId) -> BoxFuture<'a, Result<(), AuthError>> {
        Box::pin(async { Ok(()) })
    }
}

/// The value "the user can sign in with an email link" (OAC-5).
struct VerifiedAddress;

impl FirstFactorStatus for VerifiedAddress {
    fn feature(&self) -> FeatureId {
        FeatureId::Passwordless
    }

    fn has_first_factor<'a>(
        &'a self,
        cx: &'a Cx<'a>,
        user: UserId,
    ) -> BoxFuture<'a, Result<bool, AuthError>> {
        Box::pin(async move {
            let user = cx.auth().store().find_user(user).await?;
            Ok(user.is_some_and(|user| user.email.is_some() && user.email_verified_at.is_some()))
        })
    }

    fn step_up<'a>(
        &'a self,
        cx: &'a Cx<'a>,
        user: UserId,
    ) -> BoxFuture<'a, Result<Option<StepUpOffer>, AuthError>> {
        Box::pin(async move {
            let verified = self.has_first_factor(cx, user).await?;
            Ok(verified.then_some(StepUpOffer {
                method: StepUpMethod::EmailLink,
                usable: true,
            }))
        })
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
