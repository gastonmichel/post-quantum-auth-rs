//! The credentials feature: its routes and its operations (ARC-4).

use std::sync::Arc;

use pqauth_core::contracts::{
    Contracts, CredentialLock, FirstFactorStatus, KeyUse, StepUpMethod, StepUpOffer,
};
use pqauth_core::deployment::{Capabilities, PasswordPolicyView};
use pqauth_core::feature::{Feature, FeatureId, RawInput, RawReply, RequiredPort};
use pqauth_core::operation::{Operation, OperationId, Reply};
use pqauth_core::ports::BoxFuture;
use pqauth_core::route::{InputSource, Method, OperationDoc, RateClass, Requirement, Route};
use pqauth_core::{AuthError, Cx, ErrorCode};
use pqauth_types::UserId;
use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::change::{ChangePassword, SetPassword, change_password, set_password};
use crate::config::CredentialsConfig;
use crate::email_change::{
    CancelEmailChange, ConfirmEmailChange, RequestEmailChange, cancel_email_change,
    confirm_email_change, request_email_change,
};
use crate::links::AdministratorLinks;
use crate::reset::{
    CheckReset, RequestReset, ResetPassword, check_reset, request_reset, reset_password,
};
use crate::sign_in::{SignIn, sign_in};
use crate::sign_up::{SignUp, sign_up};
use crate::step_up::StepUpPasswords;
use crate::store::CredentialStore;
use crate::support::now;
use crate::verification_request::{RequestVerification, request_verification};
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

static ROUTES: [Route; 12] = [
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
            // API-10, CRD-4: the route sets the challenge cookie only for the cookie transport.
            .selects_transport()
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
                    ErrorCode::AccountDisabled,
                    ErrorCode::Unavailable,
                ],
            )
            .runs_hooks()
            // API-10, CRD-4: only the cookie transport gets a session or the known-device cookie.
            .selects_transport()
        },
    },
    Route {
        method: Method::Post,
        path: "/v1/email/verification-request",
        operation: RequestVerification::ID,
        input: InputSource::Json,
        requires: Requirement::Anonymous,
        rate_class: RateClass::Send,
        browser_only: false,
        describe: || {
            OperationDoc::of::<RequestVerification>(
                "Asks for a new verification link. The response does not show if the address waits for one.",
                &[ErrorCode::ValidationFailed, ErrorCode::RateLimited],
            )
        },
    },
    Route {
        method: Method::Post,
        path: "/v1/sign-in/password",
        operation: SignIn::ID,
        input: InputSource::Json,
        requires: Requirement::Anonymous,
        rate_class: RateClass::Credential,
        browser_only: false,
        describe: || {
            OperationDoc::of::<SignIn>(
                "Signs in with an email address and a password.",
                &[
                    ErrorCode::ValidationFailed,
                    ErrorCode::InvalidCredentials,
                    ErrorCode::EmailNotVerified,
                    ErrorCode::AccountDisabled,
                    ErrorCode::HandoffRequired,
                    ErrorCode::RateLimited,
                    ErrorCode::Unavailable,
                ],
            )
            .runs_hooks()
            .issues_session()
        },
    },
    Route {
        method: Method::Post,
        path: "/v1/password/reset-request",
        operation: RequestReset::ID,
        input: InputSource::Json,
        requires: Requirement::Anonymous,
        rate_class: RateClass::Send,
        browser_only: false,
        describe: || {
            OperationDoc::of::<RequestReset>(
                "Asks for a password reset link. The response does not show if the address has an account.",
                &[ErrorCode::ValidationFailed, ErrorCode::RateLimited],
            )
        },
    },
    Route {
        method: Method::Post,
        path: "/v1/password/reset-check",
        operation: CheckReset::ID,
        input: InputSource::Json,
        requires: Requirement::Anonymous,
        rate_class: RateClass::Token,
        browser_only: false,
        describe: || {
            OperationDoc::of::<CheckReset>(
                "Checks a password reset token and does not close it.",
                &[
                    ErrorCode::InvalidToken,
                    ErrorCode::ChallengeConsumed,
                    ErrorCode::ChallengeExpired,
                    ErrorCode::RateLimited,
                ],
            )
        },
    },
    Route {
        method: Method::Post,
        path: "/v1/password/reset",
        operation: ResetPassword::ID,
        input: InputSource::Json,
        requires: Requirement::Anonymous,
        rate_class: RateClass::Token,
        browser_only: false,
        describe: || {
            OperationDoc::of::<ResetPassword>(
                "Sets a new password with a reset token, and revokes each session.",
                &[
                    ErrorCode::InvalidToken,
                    ErrorCode::ChallengeConsumed,
                    ErrorCode::ChallengeExpired,
                    ErrorCode::ValidationFailed,
                    ErrorCode::RateLimited,
                    ErrorCode::Unavailable,
                ],
            )
            // API-10, CRD-5: the route sets the known-device cookie only for the cookie transport.
            .selects_transport()
        },
    },
    Route {
        method: Method::Post,
        path: "/v1/password/change",
        operation: ChangePassword::ID,
        input: InputSource::Json,
        requires: Requirement::FreshSession,
        rate_class: RateClass::Credential,
        browser_only: false,
        describe: || {
            OperationDoc::of::<ChangePassword>(
                "Changes the password, revokes the other sessions and rotates the session token.",
                &[
                    ErrorCode::Unauthenticated,
                    ErrorCode::ReauthenticationRequired,
                    ErrorCode::InvalidCredentials,
                    ErrorCode::ValidationFailed,
                    ErrorCode::RateLimited,
                    ErrorCode::Unavailable,
                ],
            )
            .issues_session()
        },
    },
    Route {
        method: Method::Post,
        path: "/v1/password/set",
        operation: SetPassword::ID,
        input: InputSource::Json,
        requires: Requirement::FreshSession,
        rate_class: RateClass::Credential,
        browser_only: false,
        describe: || {
            OperationDoc::of::<SetPassword>(
                "Sets a first password for an account that has no password.",
                &[
                    ErrorCode::Unauthenticated,
                    ErrorCode::ReauthenticationRequired,
                    ErrorCode::AlreadyExists,
                    ErrorCode::ValidationFailed,
                    ErrorCode::RateLimited,
                    ErrorCode::Unavailable,
                ],
            )
        },
    },
    Route {
        method: Method::Post,
        path: "/v1/email/change",
        operation: RequestEmailChange::ID,
        input: InputSource::Json,
        requires: Requirement::FreshSession,
        rate_class: RateClass::Send,
        browser_only: false,
        describe: || {
            OperationDoc::of::<RequestEmailChange>(
                "Starts an email change. The response does not show if the new address has an account.",
                &[
                    ErrorCode::Unauthenticated,
                    ErrorCode::ReauthenticationRequired,
                    ErrorCode::ValidationFailed,
                    ErrorCode::RateLimited,
                ],
            )
        },
    },
    Route {
        method: Method::Delete,
        path: "/v1/email/change",
        operation: CancelEmailChange::ID,
        input: InputSource::None,
        requires: Requirement::Session,
        rate_class: RateClass::Default,
        browser_only: false,
        describe: || {
            OperationDoc::of::<CancelEmailChange>(
                "Cancels the pending email change. Its two links then stop.",
                &[ErrorCode::Unauthenticated],
            )
        },
    },
    Route {
        method: Method::Post,
        path: "/v1/email/change/confirm",
        operation: ConfirmEmailChange::ID,
        input: InputSource::Json,
        requires: Requirement::Anonymous,
        rate_class: RateClass::Token,
        browser_only: false,
        describe: || {
            OperationDoc::of::<ConfirmEmailChange>(
                "Answers one link of an email change. The change applies after the last link.",
                &[
                    ErrorCode::InvalidToken,
                    ErrorCode::ChallengeConsumed,
                    ErrorCode::ChallengeExpired,
                    ErrorCode::AlreadyExists,
                    ErrorCode::RateLimited,
                ],
            )
        },
    },
];

impl Feature for Credentials {
    fn capabilities(&self, document: &mut Capabilities) {
        // CRD-2: the lengths are in characters.
        let length = |length: usize| u64::try_from(length).unwrap_or(u64::MAX);
        document.sign_in_methods.push(String::from("password"));
        document.password_policy = Some(PasswordPolicyView {
            min_length: length(self.config.policy.min_length()),
            max_length: length(crate::policy::MAX_LENGTH),
        });
    }

    fn id(&self) -> FeatureId {
        FeatureId::Credentials
    }

    fn routes(&self) -> &'static [Route] {
        &ROUTES
    }

    fn contracts(&self, reg: &mut Contracts) {
        // ARC-5, SES-11: a deny makes the password unusable until a reset.
        reg.credential_lock(Arc::new(PasswordLock {
            store: Arc::clone(&self.store),
        }));
        // SES-5: the password completes a step-up.
        reg.password_verifier(Arc::new(StepUpPasswords {
            config: self.config.clone(),
            store: Arc::clone(&self.store),
        }));
        // CRY-3, CRY-9: a password row uses the root key version of its pepper.
        reg.key_use(Arc::new(PepperUse {
            store: Arc::clone(&self.store),
        }));
        // ADM-4: the links to set a password that an administrator sends.
        reg.send_password_links(Arc::new(AdministratorLinks {
            store: Arc::clone(&self.store),
        }));
        // PKY-13: a different feature completes a sign-up with the rules of the link.
        reg.find_sign_up_links_with(Arc::new(crate::sign_up_link::PendingSignUps {
            config: self.config.clone(),
            store: Arc::clone(&self.store),
        }));
        // OAC-5: a user with a usable password can unlink each provider.
        reg.first_factor_status(Arc::new(UsablePassword {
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
                RequestVerification::ID => {
                    let input = decode(input)?;
                    encode(request_verification(cx, &self.config, &self.store, &input)?)
                }
                SignIn::ID => {
                    let reply = sign_in(cx, &self.config, store, decode(input)?).await?;
                    encode(reply)
                }
                RequestReset::ID => encode(request_reset(
                    cx,
                    &self.config,
                    &self.store,
                    &decode(input)?,
                )?),
                CheckReset::ID => encode(check_reset(cx, store, &decode(input)?).await?),
                ResetPassword::ID => {
                    let reply = reset_password(cx, &self.config, store, decode(input)?).await?;
                    encode(reply)
                }
                ChangePassword::ID => {
                    let reply = change_password(cx, &self.config, store, decode(input)?).await?;
                    encode(reply)
                }
                SetPassword::ID => {
                    let reply = set_password(cx, &self.config, store, decode(input)?).await?;
                    encode(reply)
                }
                RequestEmailChange::ID => {
                    let reply =
                        request_email_change(cx, &self.config, store, &decode(input)?).await?;
                    encode(reply)
                }
                CancelEmailChange::ID => encode(cancel_email_change(cx, store).await?),
                ConfirmEmailChange::ID => {
                    encode(confirm_email_change(cx, store, &decode(input)?).await?)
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

    fn holds_first_factor(&self) -> bool {
        true
    }
}

/// The `CredentialLock` contract of the password (ARC-5, SES-11).
struct PasswordLock {
    store: Arc<dyn CredentialStore>,
}

impl CredentialLock for PasswordLock {
    fn lock<'a>(&'a self, cx: &'a Cx<'a>, user: UserId) -> BoxFuture<'a, Result<(), AuthError>> {
        Box::pin(async move {
            let at = now(cx.auth())?;
            self.store.require_password_reset(user, at).await?;
            // CRD-5: the kernel sends a new reset link after the lock. The earlier links end.
            Ok(self.store.end_reset_links(user, at).await?)
        })
    }
}

/// The value "the user can sign in with a password" (OAC-5).
struct UsablePassword {
    store: Arc<dyn CredentialStore>,
}

impl FirstFactorStatus for UsablePassword {
    fn feature(&self) -> FeatureId {
        FeatureId::Credentials
    }

    fn has_first_factor<'a>(
        &'a self,
        cx: &'a Cx<'a>,
        user: UserId,
    ) -> BoxFuture<'a, Result<bool, AuthError>> {
        Box::pin(async move {
            // SES-11: a sign-in on an unknown browser must have a verified address.
            let verified = cx.auth().store().find_user(user).await?;
            if verified.is_none_or(|user| user.email_verified_at.is_none()) {
                return Ok(false);
            }
            let password = self.store.find_password(user).await?;
            Ok(password.is_some_and(|password| password.reset_required_at.is_none()))
        })
    }

    fn step_up<'a>(
        &'a self,
        _cx: &'a Cx<'a>,
        user: UserId,
    ) -> BoxFuture<'a, Result<Option<StepUpOffer>, AuthError>> {
        Box::pin(async move {
            let password = self.store.find_password(user).await?;
            Ok(password.map(|password| StepUpOffer {
                method: StepUpMethod::Password,
                // SES-11: a deny locked the password until a reset.
                usable: password.reset_required_at.is_none(),
            }))
        })
    }
}

/// The count of password rows for each pepper version, for `auth keys status` (CRY-3, CRY-9).
struct PepperUse {
    store: Arc<dyn CredentialStore>,
}

impl KeyUse for PepperUse {
    fn count<'a>(&'a self, _cx: &'a Cx<'a>, version: u32) -> BoxFuture<'a, Result<u64, AuthError>> {
        Box::pin(async move {
            Ok(self
                .store
                .count_passwords_with_pepper_version(version)
                .await?)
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
