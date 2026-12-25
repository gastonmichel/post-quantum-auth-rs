//! The contracts of the feature with the kernel (ARC-5, TFA-1, TFA-8): the sign-in gate,
//! the verifiers of a TOTP code and of a recovery code, and the value "the user has a
//! second factor", with the passkey as a second factor (PKY-12). This module also makes and examines the recovery codes (TFA-4).

use std::sync::Arc;

use pqauth_core::contracts::{
    Authenticated, FactorKind, FactorVerifier, GateDecision, SecondFactorRemoval,
    SecondFactorStatus, SignInGate,
};
use pqauth_core::feature::RawInput;
use pqauth_core::mail::{OutboundEmail, RecoveryCodeUsed, SecondFactorChange};
use pqauth_core::ports::BoxFuture;
use pqauth_core::session::AuthMethod;
use pqauth_core::sign_in::skips_second_factor;
use pqauth_core::store::{Committed, StoreError};
use pqauth_core::user::User;
use pqauth_core::{Auth, AuthError, Cx, ErrorCode};
use pqauth_crypto::mac::{self, MacPurpose, Tag};
use pqauth_crypto::seal::{self, SealPurpose};
use pqauth_types::{ChallengeId, MessageId, RecoveryCodeId, Secret, Timestamp, UserId};
use serde::Deserialize;
use zeroize::Zeroizing;

use crate::manage::notice_after_change;
use crate::store::{NewRecoveryCode, StoredTotp, TotpStatus, TwoFactorStore};
use crate::support::{SecretText, internal, new_id, now, request_data, send_mail};
use crate::{recovery, totp};

/// The gate: a user with an active factor must answer a TOTP code, a passkey or a recovery code
/// (TFA-1, PKY-12), but not on a known device that skips the second factor (TFA-5).
pub(crate) struct Gate {
    pub(crate) store: Arc<dyn TwoFactorStore>,
    /// The setting `refuse_codes_with_passkey` (PKY-12).
    pub(crate) refuse_codes: bool,
}

impl SignInGate for Gate {
    fn check<'a>(
        &'a self,
        cx: &'a Cx<'a>,
        attempt: &'a Authenticated,
    ) -> BoxFuture<'a, Result<GateDecision, AuthError>> {
        Box::pin(async move {
            let user = attempt.user_id;
            let totp = active(self.store.as_ref(), user).await?;
            // PKY-12: after a sign-in with a passkey, the same passkey is not a second factor.
            let passkey = attempt.method != AuthMethod::Passkey
                && passkey_factor(cx, self.store.as_ref(), user).await?;
            // TFA-5: a device with a valid skip signs in with the first factor only.
            if !(totp || passkey) || skips_second_factor(cx, user).await? {
                return Ok(GateDecision::Permit);
            }
            // PKY-12: with the setting, a code is not a second factor of a user with a passkey.
            // After a sign-in with a passkey, the setting does not apply.
            if self.refuse_codes
                && attempt.method != AuthMethod::Passkey
                && has_passkey(cx, user).await?
            {
                return Ok(GateDecision::Challenge(vec![
                    FactorKind::Passkey,
                    FactorKind::RecoveryCode,
                ]));
            }
            let mut methods = Vec::with_capacity(3);
            if totp {
                methods.push(FactorKind::Totp);
            }
            // PKY-14: the gate offers only a passkey that the server can verify.
            if passkey && has_passkey(cx, user).await? {
                methods.push(FactorKind::Passkey);
            }
            methods.push(FactorKind::RecoveryCode);
            Ok(GateDecision::Challenge(methods))
        })
    }
}

/// The verifier of a TOTP code (TFA-3).
pub(crate) struct TotpVerifier {
    pub(crate) store: Arc<dyn TwoFactorStore>,
    /// The setting `refuse_codes_with_passkey` (PKY-12).
    pub(crate) refuse_codes: bool,
}

impl TotpVerifier {
    /// Gives `true` if the setting refuses a TOTP code of `user` for a step-up (PKY-12).
    async fn refused(&self, cx: &Cx<'_>, user: UserId) -> Result<bool, AuthError> {
        Ok(self.refuse_codes && has_passkey(cx, user).await?)
    }
}

impl FactorVerifier for TotpVerifier {
    fn kind(&self) -> FactorKind {
        FactorKind::Totp
    }

    fn verify<'a>(
        &'a self,
        cx: &'a Cx<'a>,
        user: UserId,
        challenge: Option<ChallengeId>,
        answer: RawInput<'a>,
    ) -> BoxFuture<'a, Result<(), AuthError>> {
        Box::pin(async move {
            // PKY-12: the gate does not offer the code of a pending sign-in, and the kernel
            // refuses a method that the gate did not offer (TFA-1).
            if challenge.is_none() && self.refused(cx, user).await? {
                return Err(AuthError::new(ErrorCode::ValidationFailed));
            }
            let code = answer_code(answer)?;
            let auth = cx.auth();
            let Some(stored) = self.store.find_totp(user).await? else {
                return Err(wrong());
            };
            if stored.status != TotpStatus::Active {
                return Err(wrong());
            }
            let key = open_secret(auth, &stored)?;
            let step = totp::step_at(unix_seconds(now(auth)?)?);
            let step = totp::matching_step(key.expose_secret(), step, code.0.expose_secret())
                .ok_or_else(wrong)?;
            // TFA-3: the conditional update accepts each step one time only, and only for the
            // enrollment that the server examined. CRY-3: it writes the secret sealed again.
            let row = resealed(auth, &stored, &key)?;
            if self.store.accept_totp_step(&row, step).await? {
                Ok(())
            } else {
                Err(wrong())
            }
        })
    }

    /// PKY-12: a user with only the passkey as a second factor has no TOTP code. With the
    /// setting, a user with a passkey cannot use the code.
    fn available<'a>(
        &'a self,
        cx: &'a Cx<'a>,
        user: UserId,
    ) -> BoxFuture<'a, Result<bool, AuthError>> {
        Box::pin(async move {
            Ok(active(self.store.as_ref(), user).await? && !self.refused(cx, user).await?)
        })
    }
}

/// The verifier of a recovery code (TFA-4).
pub(crate) struct RecoveryCodeVerifier {
    pub(crate) store: Arc<dyn TwoFactorStore>,
}

impl FactorVerifier for RecoveryCodeVerifier {
    fn kind(&self) -> FactorKind {
        FactorKind::RecoveryCode
    }

    fn verify<'a>(
        &'a self,
        cx: &'a Cx<'a>,
        user: UserId,
        _challenge: Option<ChallengeId>,
        answer: RawInput<'a>,
    ) -> BoxFuture<'a, Result<(), AuthError>> {
        Box::pin(async move {
            let code = answer_code(answer)?;
            let canonical = recovery::canonical(code.0.expose_secret()).ok_or_else(wrong)?;
            let auth = cx.auth();
            let ring = auth.keyring();
            // CRY-3: a code keeps the key version of its MAC. Thus the server tries each version.
            for version in ring.versions() {
                let mac = recovery_mac(auth, version, user, &canonical)?;
                // The store sets `used_at` only for an unused code, with a new read of the clock.
                let at = now(auth)?;
                if let Some(remaining) = self.store.use_recovery_code(user, &mac, at).await? {
                    // TFA-3: the code is used. A failed notice does not fail the answer
                    // (ARC-11: a notice has no delivery guarantee).
                    let _ = notify_use(cx, user, remaining, at).await;
                    return Ok(());
                }
            }
            Err(wrong())
        })
    }

    fn available<'a>(
        &'a self,
        _cx: &'a Cx<'a>,
        user: UserId,
    ) -> BoxFuture<'a, Result<bool, AuthError>> {
        Box::pin(async move { Ok(self.store.count_recovery_codes(user).await? > 0) })
    }
}

/// The value "the user has a second factor" (TFA-8).
pub(crate) struct Status {
    pub(crate) store: Arc<dyn TwoFactorStore>,
}

impl SecondFactorStatus for Status {
    fn has_second_factor<'a>(
        &'a self,
        cx: &'a Cx<'a>,
        user: UserId,
    ) -> BoxFuture<'a, Result<bool, AuthError>> {
        Box::pin(async move {
            let store = self.store.as_ref();
            Ok(active(store, user).await? || passkey_factor(cx, store, user).await?)
        })
    }

    /// PKY-12: the stored choice, also while the user has no passkey.
    fn has_passkey_choice<'a>(
        &'a self,
        _cx: &'a Cx<'a>,
        user: UserId,
    ) -> BoxFuture<'a, Result<bool, AuthError>> {
        Box::pin(async move { Ok(self.store.has_passkey_factor(user).await?) })
    }
}

/// The removal of the factors by the application (TFA-4).
pub(crate) struct Removal {
    pub(crate) store: Arc<dyn TwoFactorStore>,
}

impl SecondFactorRemoval for Removal {
    fn remove_factors<'a>(
        &'a self,
        cx: &'a Cx<'a>,
        user: &'a User,
    ) -> BoxFuture<'a, Result<bool, AuthError>> {
        Box::pin(async move {
            let written = self.remove_factors_committed(cx, user).await?;
            Ok(written.into_result()?)
        })
    }

    fn remove_factors_committed<'a>(
        &'a self,
        cx: &'a Cx<'a>,
        user: &'a User,
    ) -> BoxFuture<'a, Result<Committed<bool>, AuthError>> {
        Box::pin(async move {
            let at = now(cx.auth())?;
            match self.store.remove_factors_committed(user.id, at).await {
                Ok(written) => {
                    let (removed, rows) = written.into_parts();
                    if removed {
                        notice_after_change(cx, user, SecondFactorChange::Removed);
                    }
                    Ok(Committed::new(removed, rows))
                }
                // STO-19: a deletion of the user won the race.
                Err(StoreError::Deleted) => Err(AuthError::new(ErrorCode::NotFound)),
                Err(error) => Err(error.into()),
            }
        })
    }
}

/// Gives `true` if `user` has a passkey: the verifier of the method `passkey` can answer for
/// the user (PKY-12). The passkeys feature gives this verifier. Thus this feature reads no table
/// of the passkeys feature (ARC-5).
pub(crate) async fn has_passkey(cx: &Cx<'_>, user: UserId) -> Result<bool, AuthError> {
    for verifier in cx.auth().contracts().factor_verifiers() {
        if verifier.kind() == FactorKind::Passkey && verifier.available(cx, user).await? {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Gives `true` if `user` has a stored passkey, also one that the server cannot verify at this
/// time (PKY-14).
async fn has_enrolled_passkey(cx: &Cx<'_>, user: UserId) -> Result<bool, AuthError> {
    for verifier in cx.auth().contracts().factor_verifiers() {
        if verifier.kind() == FactorKind::Passkey && verifier.enrolled(cx, user).await? {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Gives `true` if the passkey is a second factor of `user`: the choice is on and the user has
/// a passkey (PKY-12). A passkey that the server cannot verify at this time also counts. Thus a
/// change of the configuration does not remove a second factor (PKY-14).
pub(crate) async fn passkey_factor(
    cx: &Cx<'_>,
    store: &dyn TwoFactorStore,
    user: UserId,
) -> Result<bool, AuthError> {
    Ok(store.has_passkey_factor(user).await? && has_enrolled_passkey(cx, user).await?)
}

/// Gives `true` if `user` has an active TOTP factor.
pub(crate) async fn active(store: &dyn TwoFactorStore, user: UserId) -> Result<bool, AuthError> {
    let stored = store.find_totp(user).await?;
    Ok(stored.is_some_and(|row| row.status == TotpStatus::Active))
}

/// The answer to a challenge or to a step-up: the kernel gives the complete body.
#[derive(Deserialize)]
struct Answer {
    code: SecretText,
}

/// Gives the code of the answer. An answer with no code or with a code that is not text is
/// a wrong answer.
fn answer_code(answer: RawInput<'_>) -> Result<SecretText, AuthError> {
    serde_json::from_slice::<Answer>(answer.body)
        .map(|answer| answer.code)
        .map_err(|_| wrong())
}

fn wrong() -> AuthError {
    AuthError::new(ErrorCode::InvalidCredentials)
}

/// Opens the sealed secret of `stored`. The row of the seal is the identifier of the user.
pub(crate) fn open_secret(auth: &Auth, stored: &StoredTotp) -> Result<Secret<Vec<u8>>, AuthError> {
    let row = stored.user_id.to_string();
    seal::open(
        auth.keyring(),
        SealPurpose::TotpSeed,
        row.as_bytes(),
        &stored.secret,
    )
    .map_err(|_| internal())
}

/// Gives `stored` with its secret `key` sealed again under the current key version, if
/// an older version sealed it (CRY-3). The store writes the secret with the next update of
/// the row. Thus a rotation ends for each row that the server writes.
pub(crate) fn resealed(
    auth: &Auth,
    stored: &StoredTotp,
    key: &Secret<Vec<u8>>,
) -> Result<StoredTotp, AuthError> {
    let mut row = stored.clone();
    if stored.secret.key_version() == Some(auth.keyring().current_version()) {
        return Ok(row);
    }
    let owner = stored.user_id.to_string();
    row.secret = seal::seal(
        auth.keyring(),
        SealPurpose::TotpSeed,
        owner.as_bytes(),
        key.expose_secret(),
        auth.entropy(),
    )
    .map_err(|_| internal())?;
    Ok(row)
}

/// Gives the seconds since the Unix epoch of `at`.
pub(crate) fn unix_seconds(at: Timestamp) -> Result<u64, AuthError> {
    u64::try_from(at.unix_micros() / 1_000_000).map_err(|_| internal())
}

/// Calculates the MAC of the canonical code `canonical` of `user` under the key version
/// `version` (TFA-4). The message is the identifier of the user and then the code. Thus a
/// code of one user does not match a row of a different user.
fn recovery_mac(
    auth: &Auth,
    version: u32,
    user: UserId,
    canonical: &Secret<String>,
) -> Result<Tag, AuthError> {
    let mut message = Zeroizing::new(user.to_string().into_bytes());
    message.push(b':');
    message.extend_from_slice(canonical.expose_secret().as_bytes());
    mac::tag_at(auth.keyring(), MacPurpose::RecoveryCode, version, &message).map_err(|_| internal())
}

/// Makes a new set of recovery codes for `user` (TFA-4). Gives the codes for the response
/// and the rows for the store. Each code has 60 bits from the entropy port.
pub(crate) fn new_recovery_codes(
    auth: &Auth,
    user: UserId,
) -> Result<(Vec<SecretText>, Vec<NewRecoveryCode>), AuthError> {
    let at = now(auth)?;
    let version = auth.keyring().current_version();
    let mut codes = Vec::with_capacity(recovery::COUNT);
    let mut rows = Vec::with_capacity(recovery::COUNT);
    for _ in 0..recovery::COUNT {
        let mut random = Zeroizing::new([0_u8; 8]);
        auth.entropy()
            .fill(random.as_mut())
            .map_err(|_| internal())?;
        let code = recovery::format(u64::from_be_bytes(*random));
        let canonical = recovery::canonical(code.expose_secret()).ok_or_else(internal)?;
        rows.push(NewRecoveryCode {
            id: new_id(auth, at, RecoveryCodeId::new)?,
            mac: recovery_mac(auth, version, user, &canonical)?,
            created_at: at,
        });
        codes.push(SecretText(code));
    }
    Ok((codes, rows))
}

/// Sends the notice of a used recovery code with the count of the codes that remain (TFA-4).
async fn notify_use(
    cx: &Cx<'_>,
    user: UserId,
    remaining: u32,
    at: Timestamp,
) -> Result<(), AuthError> {
    let Some(user) = cx.auth().store().find_user(user).await? else {
        return Ok(());
    };
    let (Some(email), Some(_)) = (user.email, user.email_verified_at) else {
        return Ok(());
    };
    let message = RecoveryCodeUsed {
        to: email,
        locale: cx.caller().locale.clone(),
        message_id: new_id(cx.auth(), at, MessageId::new)?,
        display_name: user.name,
        remaining,
        occurred_at: at,
        request: request_data(cx),
    };
    send_mail(cx, OutboundEmail::RecoveryCodeUsed(message))
}
