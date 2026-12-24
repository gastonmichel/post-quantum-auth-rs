//! The two-factor feature: its routes, its operations and its contracts (ARC-4, ARC-5).

use std::sync::Arc;

use pqauth_core::contracts::{Contracts, FactorKind, KeyUse};
use pqauth_core::feature::{Feature, FeatureId, RawInput, RawReply, RequiredPort};
use pqauth_core::operation::{Operation, OperationId, Reply};
use pqauth_core::ports::BoxFuture;
use pqauth_core::route::{InputSource, Method, OperationDoc, RateClass, Requirement, Route};
use pqauth_core::{AuthError, Cx, ErrorCode};
use pqauth_types::DeviceId;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::config::TwoFactorConfig;
use crate::enrollment::{
    ConfirmEnrollment, RequiredForAll, StartEnrollment, confirm_enrollment, start_enrollment,
};
use crate::factors::{Gate, RecoveryCodeVerifier, Removal, Status, TotpVerifier};
use crate::import::{ImportTotp, import_totp};
use crate::manage::{
    ClearTrustedDevice, ConfirmTotp, DeleteTotp, DisablePasskey, EnablePasskey, EnrollTotp,
    GetTwoFactor, ReplaceRecoveryCodes, clear_trusted_device, confirm_totp, delete_totp,
    disable_passkey, enable_passkey, enroll_totp, get_status, replace_recovery_codes,
};
use crate::store::TwoFactorStore;

/// The two-factor feature: TOTP and recovery codes (TFA-1 to TFA-5, TFA-7, TFA-8).
pub struct TwoFactor {
    config: TwoFactorConfig,
    store: Arc<dyn TwoFactorStore>,
}

impl TwoFactor {
    /// Makes the feature with its configuration and its store (STO-2).
    pub fn new(config: TwoFactorConfig, store: impl TwoFactorStore + 'static) -> Self {
        Self {
            config,
            store: Arc::new(store),
        }
    }
}

/// The errors of each route with a fresh session (SES-5).
const FRESH: [ErrorCode; 3] = [
    ErrorCode::Unauthenticated,
    ErrorCode::ReauthenticationRequired,
    ErrorCode::RateLimited,
];

/// The errors of each route with the identifier of a pending sign-in (TFA-8, API-7).
const PENDING: [ErrorCode; 6] = [
    ErrorCode::NotFound,
    ErrorCode::ChallengeConsumed,
    ErrorCode::ChallengeExpired,
    ErrorCode::ValidationFailed,
    ErrorCode::AlreadyExists,
    ErrorCode::RateLimited,
];

static ROUTES: [Route; 10] = [
    Route {
        method: Method::Get,
        path: "/v1/two-factor",
        operation: GetTwoFactor::ID,
        input: InputSource::None,
        requires: Requirement::Session,
        rate_class: RateClass::Default,
        browser_only: false,
        describe: || {
            OperationDoc::of::<GetTwoFactor>(
                "Gives the second factors of the user and the count of the recovery codes that remain.",
                &[ErrorCode::Unauthenticated, ErrorCode::RateLimited],
            )
        },
    },
    Route {
        method: Method::Post,
        path: "/v1/two-factor/totp/enroll",
        operation: EnrollTotp::ID,
        input: InputSource::None,
        requires: Requirement::FreshSession,
        rate_class: RateClass::Default,
        browser_only: false,
        describe: || {
            OperationDoc::of::<EnrollTotp>(
                "Starts a TOTP enrollment and gives the otpauth URI. The factor stays pending until a valid code confirms it.",
                &[FRESH[0], FRESH[1], FRESH[2], ErrorCode::AlreadyExists],
            )
        },
    },
    Route {
        method: Method::Post,
        path: "/v1/two-factor/totp/confirm",
        operation: ConfirmTotp::ID,
        input: InputSource::Json,
        requires: Requirement::FreshSession,
        rate_class: RateClass::Credential,
        browser_only: false,
        describe: || {
            OperationDoc::of::<ConfirmTotp>(
                "Makes the pending TOTP factor active with a valid code, and gives the recovery codes.",
                &[
                    FRESH[0],
                    FRESH[1],
                    FRESH[2],
                    ErrorCode::ValidationFailed,
                    ErrorCode::NotFound,
                    ErrorCode::ChallengeExpired,
                    ErrorCode::InvalidCredentials,
                ],
            )
        },
    },
    Route {
        method: Method::Delete,
        path: "/v1/two-factor/totp",
        operation: DeleteTotp::ID,
        input: InputSource::None,
        requires: Requirement::FreshSession,
        rate_class: RateClass::Default,
        browser_only: false,
        describe: || {
            OperationDoc::of::<DeleteTotp>(
                "Removes the TOTP factor and the recovery codes.",
                &[
                    FRESH[0],
                    FRESH[1],
                    FRESH[2],
                    ErrorCode::NotFound,
                    ErrorCode::Conflict,
                ],
            )
        },
    },
    Route {
        method: Method::Post,
        path: "/v1/two-factor/passkey",
        operation: EnablePasskey::ID,
        input: InputSource::None,
        requires: Requirement::FreshSession,
        rate_class: RateClass::Default,
        browser_only: false,
        describe: || {
            OperationDoc::of::<EnablePasskey>(
                "Turns on the passkey as a second factor, and gives the recovery codes one time. The list is empty if the user has TOTP.",
                &[
                    FRESH[0],
                    FRESH[1],
                    FRESH[2],
                    ErrorCode::Conflict,
                    ErrorCode::AlreadyExists,
                    ErrorCode::NotFound,
                ],
            )
        },
    },
    Route {
        method: Method::Delete,
        path: "/v1/two-factor/passkey",
        operation: DisablePasskey::ID,
        input: InputSource::None,
        requires: Requirement::FreshSession,
        rate_class: RateClass::Default,
        browser_only: false,
        describe: || {
            OperationDoc::of::<DisablePasskey>(
                "Turns off the passkey as a second factor. The passkeys stay as sign-in methods.",
                &[
                    FRESH[0],
                    FRESH[1],
                    FRESH[2],
                    ErrorCode::NotFound,
                    ErrorCode::Conflict,
                ],
            )
        },
    },
    Route {
        method: Method::Post,
        path: "/v1/two-factor/recovery-codes",
        operation: ReplaceRecoveryCodes::ID,
        input: InputSource::None,
        requires: Requirement::FreshSession,
        rate_class: RateClass::Default,
        browser_only: false,
        describe: || {
            OperationDoc::of::<ReplaceRecoveryCodes>(
                "Makes a new set of recovery codes. The new set replaces the old set.",
                &[FRESH[0], FRESH[1], FRESH[2], ErrorCode::NotFound],
            )
        },
    },
    Route {
        method: Method::Delete,
        path: "/v1/two-factor/trusted-devices/{id}",
        operation: ClearTrustedDevice::ID,
        input: InputSource::Path,
        requires: Requirement::Session,
        rate_class: RateClass::Default,
        browser_only: false,
        describe: || {
            OperationDoc::of::<ClearTrustedDevice>(
                "Clears \"do not ask again on this device\" of one known device. The device stays known.",
                &[
                    ErrorCode::Unauthenticated,
                    ErrorCode::RateLimited,
                    ErrorCode::NotFound,
                ],
            )
        },
    },
    Route {
        method: Method::Post,
        path: "/v1/challenges/{id}/totp-enrollment",
        operation: StartEnrollment::ID,
        input: InputSource::Path,
        requires: Requirement::Anonymous,
        rate_class: RateClass::Credential,
        browser_only: false,
        describe: || {
            OperationDoc::of::<StartEnrollment>(
                "Gives a TOTP secret to a user who must enroll a second factor to sign in. A second request gives a new secret.",
                &PENDING,
            )
        },
    },
    Route {
        method: Method::Post,
        path: "/v1/challenges/{id}/totp-enrollment/confirm",
        operation: ConfirmEnrollment::ID,
        input: InputSource::Json,
        requires: Requirement::Anonymous,
        rate_class: RateClass::Credential,
        browser_only: false,
        describe: || {
            OperationDoc::of::<ConfirmEnrollment>(
                "Makes the TOTP factor active with a valid code, completes the sign-in, and gives the recovery codes.",
                &[
                    PENDING[0],
                    PENDING[1],
                    PENDING[2],
                    PENDING[3],
                    PENDING[4],
                    PENDING[5],
                    ErrorCode::InvalidCredentials,
                    ErrorCode::AccountDisabled,
                ],
            )
            .runs_hooks()
            .issues_session()
        },
    },
];

/// The path parameter of the route of one trusted device.
#[derive(Deserialize)]
struct DevicePath {
    id: String,
}

impl Feature for TwoFactor {
    fn id(&self) -> FeatureId {
        FeatureId::TwoFactor
    }

    fn routes(&self) -> &'static [Route] {
        &ROUTES
    }

    fn contracts(&self, reg: &mut Contracts) {
        // TFA-1: the gate runs after each first factor. The verifiers answer the challenge.
        reg.sign_in_gate(Arc::new(Gate {
            store: Arc::clone(&self.store),
            refuse_codes: self.config.refuse_codes_with_passkey,
        }));
        reg.factor_verifier(Arc::new(TotpVerifier {
            store: Arc::clone(&self.store),
            refuse_codes: self.config.refuse_codes_with_passkey,
        }));
        reg.factor_verifier(Arc::new(RecoveryCodeVerifier {
            store: Arc::clone(&self.store),
        }));
        // TFA-8: the value "the user has a second factor".
        reg.second_factor_status(Arc::new(Status {
            store: Arc::clone(&self.store),
        }));
        // TFA-8: the value "a second factor is necessary".
        if self.config.required_for_all {
            reg.second_factor_requirement(Arc::new(RequiredForAll));
        }
        // TFA-4: the removal by the application.
        reg.second_factor_removal(Arc::new(Removal {
            store: Arc::clone(&self.store),
        }));
        // CRY-3, PLT-3: a TOTP row uses the version of its seal, and a recovery code uses the
        // version of its MAC.
        reg.key_use(Arc::new(FactorKeyUse {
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
                GetTwoFactor::ID => encode(get_status(cx, store).await?),
                EnrollTotp::ID => encode(enroll_totp(cx, &self.config, store).await?),
                ConfirmTotp::ID => encode(confirm_totp(cx, store, decode(input)?).await?),
                DeleteTotp::ID => encode(delete_totp(cx, store).await?),
                EnablePasskey::ID => encode(enable_passkey(cx, store).await?),
                DisablePasskey::ID => encode(disable_passkey(cx, store).await?),
                StartEnrollment::ID => {
                    encode(start_enrollment(cx, &self.config, store, &decode(input)?).await?)
                }
                ConfirmEnrollment::ID => {
                    encode(confirm_enrollment(cx, store, &decode(input)?).await?)
                }
                ReplaceRecoveryCodes::ID => encode(replace_recovery_codes(cx, store).await?),
                ClearTrustedDevice::ID => {
                    let path: DevicePath = decode(input)?;
                    let device: DeviceId = path
                        .id
                        .parse()
                        .map_err(|_| AuthError::new(ErrorCode::MalformedRequest))?;
                    encode(clear_trusted_device(cx, device).await?)
                }
                // TFA-3: no route has this operation. Only the server-side function calls it.
                ImportTotp::ID if cx.is_system() => {
                    encode(import_totp(cx, store, decode(input)?).await?)
                }
                _ => Err(AuthError::new(ErrorCode::NotFound)),
            }
        })
    }

    fn required_ports(&self) -> &'static [RequiredPort] {
        // TFA-4, TFA-8: each change of a factor sends a notice.
        &[RequiredPort::Mailer]
    }

    fn required_factors(&self) -> Vec<FactorKind> {
        // PKY-12: the setting that refuses the codes needs the verifier of the passkeys feature.
        if self.config.refuse_codes_with_passkey {
            vec![FactorKind::Passkey]
        } else {
            Vec::new()
        }
    }
}

/// The count of the TOTP rows and of the unused recovery codes for each root key version, for
/// `auth keys status` (CRY-3, PLT-3).
struct FactorKeyUse {
    store: Arc<dyn TwoFactorStore>,
}

impl KeyUse for FactorKeyUse {
    fn count<'a>(&'a self, _cx: &'a Cx<'a>, version: u32) -> BoxFuture<'a, Result<u64, AuthError>> {
        Box::pin(async move {
            let totp = self.store.count_totp_with_key_version(version).await?;
            let codes = self
                .store
                .count_recovery_codes_with_key_version(version)
                .await?;
            Ok(totp.saturating_add(codes))
        })
    }
}

pub(crate) fn decode<T: DeserializeOwned>(input: RawInput<'_>) -> Result<T, AuthError> {
    serde_json::from_slice(input.body).map_err(|_| AuthError::new(ErrorCode::ValidationFailed))
}

fn encode<T: Serialize>(reply: Reply<T>) -> Result<RawReply, AuthError> {
    let body = serde_json::to_vec(&reply.body).map_err(|_| AuthError::new(ErrorCode::Internal))?;
    Ok(RawReply {
        body,
        effects: reply.effects,
    })
}
