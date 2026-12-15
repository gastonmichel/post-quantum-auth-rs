//! The enrollment of a user who must have a second factor, with a pending sign-in and with no
//! session (TFA-8).

use pqauth_core::contracts::{SecondFactorRequirement, SecondFactorRule};
use pqauth_core::enrollment::{FactorEnrollment, complete_enrollment, pending_enrollment};
use pqauth_core::mail::SecondFactorChange;
use pqauth_core::operation::{Operation, OperationId, Reply};
use pqauth_core::ports::BoxFuture;
use pqauth_core::sign_in::{SessionView, SignInStatus, UserView, sign_in_reply};
use pqauth_core::user::User;
use pqauth_core::{AuthError, Cx, ErrorCode};
use pqauth_types::{ChallengeId, UserId};
use serde::{Deserialize, Serialize};

use crate::config::TwoFactorConfig;
use crate::manage::{
    Confirmed, TotpEnrollment, activate, is_expired, matching_code, notice_after_change,
    write_enrollment,
};
use crate::store::{StoredTotp, TotpStatus, TwoFactorStore};
use crate::support::SecretText;

/// The operation that gives the TOTP secret of a pending sign-in (TFA-8).
#[derive(Debug)]
pub struct StartEnrollment;

impl Operation for StartEnrollment {
    const ID: OperationId = OperationId::new("two_factor.start_enrollment");
    type Input = StartEnrollmentInput;
    type Output = TotpEnrollment;
}

/// The operation that confirms the enrollment of a pending sign-in (TFA-8).
#[derive(Debug)]
pub struct ConfirmEnrollment;

impl Operation for ConfirmEnrollment {
    const ID: OperationId = OperationId::new("two_factor.confirm_enrollment");
    type Input = ConfirmEnrollmentInput;
    type Output = EnrollmentOutput;
}

pqauth_core::described! {
    /// The input of the request of a secret: the identifier of the challenge, from the path.
    #[derive(Debug, Deserialize)]
    pub struct StartEnrollmentInput {
        /// The identifier of the challenge.
        pub id: String,
    }
}

pqauth_core::described! {
    /// The input of the confirmation.
    #[derive(Debug, Deserialize)]
    pub struct ConfirmEnrollmentInput {
        /// The identifier of the challenge, from the path.
        pub id: String,
        /// The code of the authenticator application.
        pub code: SecretText,
    }
}

pqauth_core::described! {
    /// The result of the confirmation: a complete sign-in (API-7) and the recovery codes. The
    /// server shows the codes one time.
    #[derive(Debug, Serialize)]
    pub struct EnrollmentOutput {
        /// Always `complete`.
        pub status: SignInStatus,
        /// The user.
        pub user: UserView,
        /// The session. The token is never here.
        pub session: SessionView,
        /// The recovery codes in the form `xxxx-xxxx-xxxx` (TFA-4).
        pub recovery_codes: Vec<SecretText>,
    }
}

/// The setting [`TwoFactorConfig::required_for_all`] as a rule for the kernel (TFA-8).
pub(crate) struct RequiredForAll;

impl SecondFactorRequirement for RequiredForAll {
    fn rule<'a>(
        &'a self,
        _cx: &'a Cx<'a>,
        _user: UserId,
    ) -> BoxFuture<'a, Result<SecondFactorRule, AuthError>> {
        Box::pin(async { Ok(SecondFactorRule::Necessary) })
    }
}

/// An identifier that is not valid gives the answer of an unknown identifier (API-7).
fn challenge_id(text: &str) -> Result<ChallengeId, AuthError> {
    text.parse()
        .map_err(|_| AuthError::new(ErrorCode::NotFound))
}

/// Gives a new TOTP secret for a pending sign-in: `POST /v1/challenges/{id}/totp-enrollment`
/// (TFA-8).
///
/// The caller must have the binding secret of the challenge (API-7). A second request gives a
/// new secret, and the earlier secret stops.
///
/// # Errors
///
/// Returns the errors of [`pending_enrollment`], `already_exists` for a user who has an active
/// factor now, and an internal error if a port fails.
pub async fn start_enrollment(
    cx: &Cx<'_>,
    config: &TwoFactorConfig,
    store: &dyn TwoFactorStore,
    input: &StartEnrollmentInput,
) -> Result<Reply<TotpEnrollment>, AuthError> {
    let pending = pending_enrollment(cx, challenge_id(&input.id)?).await?;
    write_enrollment(cx, config, store, pending.user()).await
}

/// The steps of the confirmation that the kernel calls.
struct Enrollment<'a> {
    cx: &'a Cx<'a>,
    store: &'a dyn TwoFactorStore,
    user: &'a User,
    stored: StoredTotp,
    code: &'a SecretText,
}

impl FactorEnrollment for Enrollment<'_> {
    type Proof = Confirmed;
    type Output = Vec<SecretText>;

    fn verify(&self) -> BoxFuture<'_, Result<Confirmed, AuthError>> {
        Box::pin(async { matching_code(self.cx, &self.stored, self.code) })
    }

    fn activate(&self, proof: Confirmed) -> BoxFuture<'_, Result<Vec<SecretText>, AuthError>> {
        Box::pin(async move {
            // A different enrollment came first, or the secret expired. The challenge has no
            // more use, and the user signs in again.
            let codes = activate(self.cx, self.store, &proof)
                .await?
                .ok_or_else(|| AuthError::new(ErrorCode::ChallengeConsumed))?;
            notice_after_change(self.cx, self.user, SecondFactorChange::Added);
            Ok(codes)
        })
    }

    fn remove(&self) -> BoxFuture<'_, Result<(), AuthError>> {
        Box::pin(async {
            // A different enrollment can have a new factor at this time. That factor stays.
            let (user, enrollment) = (self.user.id, self.stored.enrollment);
            if self.store.delete_enrollment(user, enrollment).await? {
                notice_after_change(self.cx, self.user, SecondFactorChange::Removed);
            }
            Ok(())
        })
    }
}

/// Confirms the enrollment of a pending sign-in, and gives the session and the recovery codes:
/// `POST /v1/challenges/{id}/totp-enrollment/confirm` (TFA-8).
///
/// The limits of TFA-7 apply to each code. The kernel function [`complete_enrollment`] has the
/// sequence of the steps.
///
/// # Errors
///
/// Returns the errors of [`pending_enrollment`] and of [`complete_enrollment`],
/// `already_exists` for a user who has an active factor now, `validation_failed` with no secret
/// or with a secret older than 10 minutes (TFA-3), and `invalid_credentials` for a wrong code.
pub async fn confirm_enrollment(
    cx: &Cx<'_>,
    store: &dyn TwoFactorStore,
    input: &ConfirmEnrollmentInput,
) -> Result<Reply<EnrollmentOutput>, AuthError> {
    let pending = pending_enrollment(cx, challenge_id(&input.id)?).await?;
    let user = pending.user();
    let no_secret = || AuthError::new(ErrorCode::ValidationFailed);
    let stored = store.find_totp(user.id).await?.ok_or_else(no_secret)?;
    if stored.status == TotpStatus::Active {
        return Err(AuthError::new(ErrorCode::AlreadyExists));
    }
    if is_expired(cx, &stored)? {
        return Err(no_secret());
    }
    let enrollment = Enrollment {
        cx,
        store,
        user,
        stored,
        code: &input.code,
    };
    let (outcome, recovery_codes) = complete_enrollment(cx, &pending, &enrollment).await?;
    let reply = sign_in_reply(cx, outcome)?;
    let (Some(user), Some(session)) = (reply.body.user, reply.body.session) else {
        return Err(AuthError::new(ErrorCode::Internal));
    };
    Ok(Reply {
        body: EnrollmentOutput {
            status: reply.body.status,
            user,
            session,
            recovery_codes,
        },
        effects: reply.effects,
    })
}
