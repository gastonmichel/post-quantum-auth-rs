//! The routes that manage the factors of the user of the session (TFA-3, TFA-4, TFA-8):
//! the status, the TOTP enrollment in two calls, the removal and a new set of recovery
//! codes.

use core::fmt;
use core::time::Duration;

use pqauth_core::devices::{DeviceSummary, list_devices};
use pqauth_core::mail::SecondFactorChange;
use pqauth_core::operation::{Operation, OperationId, Reply};
use pqauth_core::route::Requirement;
use pqauth_core::sessions::require;
use pqauth_core::user::User;
use pqauth_core::{AuthError, Cx, ErrorCode};
use pqauth_crypto::seal::{self, SealPurpose};
use pqauth_types::{DeviceId, EnrollmentId, Secret};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::config::TwoFactorConfig;
use crate::factors::{new_recovery_codes, open_secret, resealed, unix_seconds};
use crate::store::{StoredTotp, TotpAlgorithm, TotpStatus, TwoFactorStore};
use crate::support::{SecretText, before, internal, new_id, notify_change, now};
use crate::{base32, totp};

/// A pending factor expires after this period (TFA-3).
const PENDING_FOR: Duration = Duration::from_mins(10);

/// The operation that gives the factors of the user (TFA-8).
#[derive(Debug)]
pub struct GetTwoFactor;

impl Operation for GetTwoFactor {
    const ID: OperationId = OperationId::new("two_factor.status");
    type Input = ();
    type Output = TwoFactorStatus;
}

/// The operation that starts a TOTP enrollment (TFA-3).
#[derive(Debug)]
pub struct EnrollTotp;

impl Operation for EnrollTotp {
    const ID: OperationId = OperationId::new("two_factor.enroll_totp");
    type Input = ();
    type Output = TotpEnrollment;
}

/// The operation that confirms a TOTP enrollment with a valid code (TFA-3).
#[derive(Debug)]
pub struct ConfirmTotp;

impl Operation for ConfirmTotp {
    const ID: OperationId = OperationId::new("two_factor.confirm_totp");
    type Input = CodeInput;
    type Output = RecoveryCodes;
}

/// The operation that removes the TOTP factor and the recovery codes (TFA-8).
#[derive(Debug)]
pub struct DeleteTotp;

impl Operation for DeleteTotp {
    const ID: OperationId = OperationId::new("two_factor.delete_totp");
    type Input = ();
    type Output = ();
}

/// The operation that makes a new set of recovery codes (TFA-4).
#[derive(Debug)]
pub struct ReplaceRecoveryCodes;

impl Operation for ReplaceRecoveryCodes {
    const ID: OperationId = OperationId::new("two_factor.replace_recovery_codes");
    type Input = ();
    type Output = RecoveryCodes;
}

/// The operation that clears the skip of the second factor on one known device (TFA-5).
#[derive(Debug)]
pub struct ClearTrustedDevice;

impl Operation for ClearTrustedDevice {
    const ID: OperationId = OperationId::new("two_factor.clear_trusted_device");
    type Input = ();
    type Output = ();
}

pqauth_core::described! {
    /// The factors of the user (TFA-8).
    #[derive(Debug, Serialize)]
    pub struct TwoFactorStatus {
        /// The state of the TOTP factor: `active`, `pending`, or `null` with no factor or
        /// with a pending factor older than 10 minutes.
        pub totp: Option<String>,
        /// The count of the recovery codes that remain.
        pub recovery_codes: u64,
        /// The known devices that skip the second factor at this time (TFA-5).
        pub trusted_devices: Vec<DeviceSummary>,
    }
}

pqauth_core::described! {
    /// The secret of a new TOTP enrollment (TFA-3). The server shows it one time.
    #[derive(Serialize)]
    pub struct TotpEnrollment {
        /// The `otpauth://` URI for a QR code. It holds the secret in base32.
        pub otpauth_uri: SecretText,
        /// The secret in base32, for a person who types it.
        pub secret: SecretText,
    }
}

impl fmt::Debug for TotpEnrollment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TotpEnrollment([REDACTED])")
    }
}

pqauth_core::described! {
    /// A code that the user typed.
    #[derive(Debug, Deserialize)]
    pub struct CodeInput {
        /// The code.
        pub code: SecretText,
    }
}

pqauth_core::described! {
    /// A new set of recovery codes (TFA-4). The server shows them one time.
    #[derive(Debug, Serialize)]
    pub struct RecoveryCodes {
        /// The codes in the form `xxxx-xxxx-xxxx`.
        pub recovery_codes: Vec<SecretText>,
    }
}

/// Gives the factors of the user of the session: `GET /v1/two-factor` (TFA-8).
///
/// # Errors
///
/// Returns `unauthenticated` with no session, or an internal error.
pub async fn get_status(
    cx: &Cx<'_>,
    store: &dyn TwoFactorStore,
) -> Result<Reply<TwoFactorStatus>, AuthError> {
    let user = session_user(cx)?;
    let totp = store.find_totp(user.id).await?;
    let recovery_codes = store.count_recovery_codes(user.id).await?;
    // TFA-3: a pending factor older than 10 minutes does not show.
    let expired = before(now(cx.auth())?, PENDING_FOR)?;
    let totp = totp.filter(|row| row.status == TotpStatus::Active || row.created_at > expired);
    let mut trusted_devices = list_devices(cx).await?.body.items;
    trusted_devices.retain(|device| device.skip_second_factor_until.is_some());
    Ok(Reply::new(TwoFactorStatus {
        totp: totp.map(|row| row.status.as_str().to_owned()),
        recovery_codes: u64::from(recovery_codes),
        trusted_devices,
    }))
}

/// Starts a TOTP enrollment: `POST /v1/two-factor/totp/enroll` (TFA-3).
///
/// The secret has 32 bytes from the entropy port. The store keeps it sealed under
/// `seal/totp-seed`. A new enrollment replaces a pending factor.
///
/// # Errors
///
/// Returns `unauthenticated` with no session, `reauthentication_required` for a session
/// that is not fresh, `already_exists` when the user has an active
/// factor, or an internal error.
pub async fn enroll_totp(
    cx: &Cx<'_>,
    config: &TwoFactorConfig,
    store: &dyn TwoFactorStore,
) -> Result<Reply<TotpEnrollment>, AuthError> {
    let user = fresh_session_user(cx)?;
    let auth = cx.auth();
    let mut key = Zeroizing::new([0_u8; totp::SECRET_LEN]);
    auth.entropy().fill(key.as_mut()).map_err(|_| internal())?;
    let row = user.id.to_string();
    let sealed = seal::seal(
        auth.keyring(),
        SealPurpose::TotpSeed,
        row.as_bytes(),
        key.as_ref(),
        auth.entropy(),
    )
    .map_err(|_| internal())?;
    let created_at = now(auth)?;
    let stored = StoredTotp {
        user_id: user.id,
        enrollment: new_id(auth, created_at, EnrollmentId::new)?,
        secret: sealed,
        algorithm: TotpAlgorithm::Sha256,
        status: TotpStatus::Pending,
        last_step: None,
        created_at,
        confirmed_at: None,
    };
    if !store.write_pending_totp(&stored).await? {
        return Err(AuthError::new(ErrorCode::AlreadyExists));
    }
    let secret = Secret::new(base32::encode(key.as_ref()));
    let account = user
        .email
        .as_ref()
        .map_or_else(|| user.id.to_string(), |email| email.as_str().to_owned());
    let issuer = percent_encode(&config.issuer);
    let uri = format!(
        "otpauth://totp/{issuer}:{account}?secret={secret}&issuer={issuer}&algorithm=SHA256&digits={digits}&period={period}",
        account = percent_encode(&account),
        secret = secret.expose_secret(),
        digits = totp::DIGITS,
        period = totp::STEP_SECONDS,
    );
    Ok(Reply::new(TotpEnrollment {
        otpauth_uri: SecretText(Secret::new(uri)),
        secret: SecretText(secret),
    }))
}

/// Confirms a TOTP enrollment: `POST /v1/two-factor/totp/confirm` (TFA-3, TFA-4).
///
/// A valid code makes the pending factor active. The step of the code becomes the last
/// accepted step. The response gives the recovery codes one time.
///
/// # Errors
///
/// Returns `unauthenticated` with no session, `reauthentication_required` for a session
/// that is not fresh, `not_found` with no pending factor,
/// `challenge_expired` for a pending factor older than 10 minutes, `invalid_credentials`
/// for a wrong code, or an internal error.
pub async fn confirm_totp(
    cx: &Cx<'_>,
    store: &dyn TwoFactorStore,
    input: CodeInput,
) -> Result<Reply<RecoveryCodes>, AuthError> {
    let user = fresh_session_user(cx)?;
    let auth = cx.auth();
    let Some(stored) = store.find_totp(user.id).await? else {
        return Err(AuthError::new(ErrorCode::NotFound));
    };
    if stored.status != TotpStatus::Pending {
        return Err(AuthError::new(ErrorCode::NotFound));
    }
    let at = now(auth)?;
    if stored.created_at <= before(at, PENDING_FOR)? {
        return Err(AuthError::new(ErrorCode::ChallengeExpired));
    }
    let key = open_secret(auth, &stored)?;
    let step = totp::step_at(unix_seconds(at)?);
    let Some(step) = totp::matching_step(key.expose_secret(), step, input.code.0.expose_secret())
    else {
        return Err(AuthError::new(ErrorCode::InvalidCredentials));
    };
    let (codes, rows) = new_recovery_codes(auth, user.id)?;
    // CRY-3: the activation writes the secret sealed again under the current key.
    let row = resealed(auth, &stored, &key)?;
    // The store checks the state, the enrollment and the expiry again, with a new read of
    // the clock (TFA-3).
    let at = now(auth)?;
    if !store
        .activate_totp(&row, step, at, before(at, PENDING_FOR)?, &rows)
        .await?
    {
        return Err(AuthError::new(ErrorCode::ChallengeExpired));
    }
    notice_after_change(cx, &user, SecondFactorChange::Added);
    Ok(Reply::new(RecoveryCodes {
        recovery_codes: codes,
    }))
}

/// Removes the TOTP factor and the recovery codes: `DELETE /v1/two-factor/totp` (TFA-8).
///
/// # Errors
///
/// Returns `unauthenticated` with no session, `reauthentication_required` for a session
/// that is not fresh, `not_found` with no active factor, or an internal error.
pub async fn delete_totp(cx: &Cx<'_>, store: &dyn TwoFactorStore) -> Result<Reply<()>, AuthError> {
    let user = fresh_session_user(cx)?;
    if !store.delete_totp(user.id).await? {
        return Err(AuthError::new(ErrorCode::NotFound));
    }
    notice_after_change(cx, &user, SecondFactorChange::Removed);
    Ok(Reply::new(()))
}

/// Makes a new set of recovery codes: `POST /v1/two-factor/recovery-codes` (TFA-4).
///
/// The new set replaces the old set. The response gives the codes one time.
///
/// # Errors
///
/// Returns `unauthenticated` with no session, `reauthentication_required` for a session
/// that is not fresh, `not_found` with no active factor, or an internal error.
pub async fn replace_recovery_codes(
    cx: &Cx<'_>,
    store: &dyn TwoFactorStore,
) -> Result<Reply<RecoveryCodes>, AuthError> {
    let user = fresh_session_user(cx)?;
    let (codes, rows) = new_recovery_codes(cx.auth(), user.id)?;
    if !store.replace_recovery_codes(user.id, &rows).await? {
        return Err(AuthError::new(ErrorCode::NotFound));
    }
    let change = SecondFactorChange::RecoveryCodesReplaced;
    notice_after_change(cx, &user, change);
    Ok(Reply::new(RecoveryCodes {
        recovery_codes: codes,
    }))
}

/// Clears the skip of the second factor on the known device `device` of the user:
/// `DELETE /v1/two-factor/trusted-devices/{id}` (TFA-5). The device stays known.
///
/// # Errors
///
/// Returns `unauthenticated` with no session, `not_found` for a device that the user does not
/// have or that has no skip, or an internal error.
pub async fn clear_trusted_device(cx: &Cx<'_>, device: DeviceId) -> Result<Reply<()>, AuthError> {
    let user = session_user(cx)?;
    if !cx.auth().store().clear_device_skip(user.id, device).await? {
        return Err(AuthError::new(ErrorCode::NotFound));
    }
    Ok(Reply::new(()))
}

/// Encodes `text` for the label and the query of a URI (RFC 3986). Only the unreserved
/// characters stay as they are.
fn percent_encode(text: &str) -> String {
    let mut encoded = String::with_capacity(text.len());
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            encoded.push(char::from(byte));
        } else {
            encoded.push('%');
            for digit in [byte >> 4, byte & 0x0f] {
                encoded
                    .extend(char::from_digit(u32::from(digit), 16).map(|c| c.to_ascii_uppercase()));
            }
        }
    }
    encoded
}

/// Sends the notice of a change that the store already made (TFA-3, TFA-8). A failed
/// notice does not fail the change (ARC-11: a notice has no delivery guarantee).
pub(crate) fn notice_after_change(cx: &Cx<'_>, user: &User, change: SecondFactorChange) {
    if let Ok(at) = now(cx.auth()) {
        let _ = notify_change(cx, user, change, at);
    }
}

/// Gives the user of a fresh session of the request (SES-5, TFA-8). The function examines
/// the session itself, thus a caller that does not use the route cannot omit the check.
fn fresh_session_user(cx: &Cx<'_>) -> Result<User, AuthError> {
    require(cx, Requirement::FreshSession)?;
    session_user(cx)
}

/// Gives the user of the session of the request.
pub(crate) fn session_user(cx: &Cx<'_>) -> Result<User, AuthError> {
    cx.session()
        .map(|resolved| resolved.user.clone())
        .ok_or_else(|| AuthError::new(ErrorCode::Unauthenticated))
}
