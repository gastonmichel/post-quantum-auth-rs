//! The import of a TOTP secret from a different system (TFA-3). No route does this.

use pqauth_core::feature::{FeatureId, RawInput};
use pqauth_core::mail::SecondFactorChange;
use pqauth_core::operation::{OperationId, Reply};
use pqauth_core::ports::BoxFuture;
use pqauth_core::store::StoreError;
use pqauth_core::{Auth, AuthError, Cx, ErrorCode, FieldError};
use pqauth_crypto::seal::{self, SealPurpose};
use pqauth_types::{EnrollmentId, Secret, UserId};
use serde::{Deserialize, Serialize};

use crate::factors::new_recovery_codes;
use crate::manage::{RecoveryCodes, notice_after_change};
use crate::store::{StoredTotp, TotpAlgorithm, TotpStatus, TwoFactorStore};
use crate::support::{SecretText, internal, new_id, now};
use crate::{base32, totp};

/// The minimum length of an imported secret in bytes: 128 bits (RFC 4226, section 4).
pub const MIN_IMPORTED_SECRET_LEN: usize = 16;

/// A TOTP secret of a different system (TFA-3).
///
/// The import accepts only a secret that the other system used with HMAC-SHA-256, six digits
/// and a time step of 30 seconds. Most other systems use HMAC-SHA-1. Do not import such a
/// secret as SHA-256. The authenticator application continues to make SHA-1 codes, and the
/// server refuses them (TFA-2).
#[derive(Debug)]
pub struct ImportedTotp {
    /// The bytes of the secret, after the base32 decode. The minimum is 16 bytes.
    pub secret: Secret<Vec<u8>>,
    /// The hash that the other system used with the secret.
    pub algorithm: TotpAlgorithm,
    /// The count of digits of a code. Only 6 is valid.
    pub digits: u32,
    /// The time step in seconds. Only 30 is valid.
    pub period_seconds: u64,
}

/// The server-side import of the feature on [`Auth`] (TFA-3).
pub trait TotpImport {
    /// Writes `factor` as the active TOTP factor of `user`, and gives new recovery codes
    /// (TFA-4). The server shows the codes only in this result.
    ///
    /// The import replaces a pending enrollment. It ends each "do not ask again on this
    /// device" of the user (TFA-5), and it sends the notice `SecondFactorChanged` (TFA-8).
    /// The current sessions stay.
    ///
    /// No route does this.
    ///
    /// # Errors
    ///
    /// Returns `validation_failed` for a different count of digits, a different time step or
    /// a secret that is too short, `not_found` for an unknown or a deleted user,
    /// `already_exists` for a user with an active factor, `unavailable` if the builder has
    /// no two-factor feature, or an internal error.
    fn import_totp(
        &self,
        user: UserId,
        factor: ImportedTotp,
    ) -> BoxFuture<'_, Result<RecoveryCodes, AuthError>>;
}

impl TotpImport for Auth {
    fn import_totp(
        &self,
        user: UserId,
        factor: ImportedTotp,
    ) -> BoxFuture<'_, Result<RecoveryCodes, AuthError>> {
        Box::pin(async move {
            let feature = self
                .features()
                .find(|feature| feature.id() == FeatureId::TwoFactor)
                .ok_or_else(|| AuthError::new(ErrorCode::Unavailable))?;
            let input = ImportInput {
                user,
                secret: SecretText(Secret::new(base32::encode(factor.secret.expose_secret()))),
                algorithm: factor.algorithm.as_str().to_owned(),
                digits: factor.digits,
                period_seconds: factor.period_seconds,
            };
            let input = Secret::new(serde_json::to_vec(&input).map_err(|_| internal())?);
            let cx = Cx::system(self);
            let raw = RawInput {
                body: input.expose_secret(),
            };
            let reply = feature.call(&cx, ImportTotp::ID, raw).await?;
            let body = Secret::new(reply.body);
            let codes: ImportOutput =
                serde_json::from_slice(body.expose_secret()).map_err(|_| internal())?;
            Ok(RecoveryCodes {
                recovery_codes: codes.recovery_codes,
            })
        })
    }
}

/// The operation behind [`TotpImport::import_totp`]. No route has it.
#[derive(Debug)]
pub(crate) struct ImportTotp;

impl ImportTotp {
    pub(crate) const ID: OperationId = OperationId::new("two_factor.import_totp");
}

/// The input between the function and the operation.
#[derive(Serialize, Deserialize)]
pub(crate) struct ImportInput {
    user: UserId,
    secret: SecretText,
    algorithm: String,
    digits: u32,
    period_seconds: u64,
}

/// The output between the operation and the function.
#[derive(Deserialize)]
struct ImportOutput {
    recovery_codes: Vec<SecretText>,
}

/// Examines and writes the factor of `input` (TFA-3).
pub(crate) async fn import_totp(
    cx: &Cx<'_>,
    store: &dyn TwoFactorStore,
    input: ImportInput,
) -> Result<Reply<RecoveryCodes>, AuthError> {
    let algorithm = TotpAlgorithm::from_column(&input.algorithm)
        .ok_or_else(|| invalid("algorithm", "not_supported"))?;
    if input.digits != totp::DIGITS {
        return Err(invalid("digits", "not_supported"));
    }
    if input.period_seconds != totp::STEP_SECONDS {
        return Err(invalid("period_seconds", "not_supported"));
    }
    let key = base32::decode(input.secret.0.expose_secret())
        .map(Secret::new)
        .ok_or_else(|| invalid("secret", "invalid"))?;
    if key.expose_secret().len() < MIN_IMPORTED_SECRET_LEN {
        return Err(invalid("secret", "too_short"));
    }
    let auth = cx.auth();
    let not_found = || AuthError::new(ErrorCode::NotFound);
    let user = auth.store().find_user(input.user).await?;
    let user = user.ok_or_else(not_found)?;
    let sealed = seal::seal(
        auth.keyring(),
        SealPurpose::TotpSeed,
        user.id.to_string().as_bytes(),
        key.expose_secret(),
        auth.entropy(),
    )
    .map_err(|_| internal())?;
    let at = now(auth)?;
    let stored = StoredTotp {
        user_id: user.id,
        enrollment: new_id(auth, at, EnrollmentId::new)?,
        secret: sealed,
        algorithm,
        status: TotpStatus::Active,
        last_step: None,
        created_at: at,
        confirmed_at: Some(at),
    };
    let (codes, rows) = new_recovery_codes(auth, user.id)?;
    match store.import_totp(&stored, &rows).await {
        Ok(true) => {}
        Ok(false) => return Err(AuthError::new(ErrorCode::AlreadyExists)),
        // STO-19: a deletion of the user won the race.
        Err(StoreError::Deleted) => return Err(not_found()),
        Err(error) => return Err(error.into()),
    }
    notice_after_change(cx, &user, SecondFactorChange::Added);
    Ok(Reply::new(RecoveryCodes {
        recovery_codes: codes,
    }))
}

fn invalid(field: &'static str, code: &'static str) -> AuthError {
    AuthError::new(ErrorCode::ValidationFailed).with_field(FieldError::new(field, code))
}
