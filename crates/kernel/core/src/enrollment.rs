//! The enrollment of a second factor with a pending sign-in (TFA-8).
//!
//! A user who must have a second factor gets a challenge with the one method
//! `totp_enrollment`, and no session. A feature has the routes of the enrollment. The kernel
//! keeps the rules of the challenge: the binding secret (API-7), the limits (TFA-7), the claim
//! (ARC-6), and the session.

use crate::challenge::{Challenge, ChallengePurpose, PendingSignIn};
use crate::context::Cx;
use crate::contracts::{FactorKind, second_factor_rule};
use crate::error::{AuthError, ErrorCode};
use crate::events::{Event, EventKind, Outcome, record};
use crate::kernel::{now, until};
use crate::limits::{
    check_second_factor_lock, count_second_factor_answer, count_wrong_second_factor,
    limit_identifier,
};
use crate::ports::{BoxFuture, MaybeSend, MaybeSync};
use crate::session::{AuthMethod, MethodRecord, Strength};
use crate::sign_in::{
    Pending, SignInOutcome, digest_matches, end_sign_in, is_denied, undo_if_denied,
};
use crate::user::User;
use pqauth_types::ChallengeId;

/// An open sign-in challenge with the method `totp_enrollment` (TFA-8).
///
/// Only [`pending_enrollment`] makes this value. Thus the caller of the request has the binding
/// secret.
#[derive(Debug)]
pub struct PendingEnrollment {
    challenge: Challenge,
    row: PendingSignIn,
    user: User,
}

impl PendingEnrollment {
    /// Gives the user who must enroll.
    #[must_use]
    pub fn user(&self) -> &User {
        &self.user
    }
}

/// The steps of a feature that makes a new factor active (TFA-8). [`complete_enrollment`]
/// calls them in its sequence.
pub trait FactorEnrollment: MaybeSync {
    /// The result of a correct code.
    type Proof: MaybeSend;
    /// The data that the server shows one time, for example the recovery codes.
    type Output: MaybeSend;

    /// Examines the code. It changes no row.
    ///
    /// An error with a category that is not internal is a wrong answer (TFA-7).
    fn verify(&self) -> BoxFuture<'_, Result<Self::Proof, AuthError>>;

    /// Makes the factor active, in one batch (STO-3). An error says that the factor of this
    /// enrollment is not active.
    fn activate(&self, proof: Self::Proof) -> BoxFuture<'_, Result<Self::Output, AuthError>>;

    /// Removes the factor that [`FactorEnrollment::activate`] made active.
    ///
    /// It keeps a factor that a different enrollment activated after that.
    fn remove(&self) -> BoxFuture<'_, Result<(), AuthError>>;
}

/// Gives the open challenge `id` of an enrollment (TFA-8, API-7).
///
/// The function examines the binding secret of the caller before all other checks. It counts
/// one request on the limit for the user of the challenge (ARC-7).
///
/// # Errors
///
/// Returns `not_found` for an unknown challenge and for a missing or wrong binding secret,
/// `challenge_consumed`, `challenge_expired`, `validation_failed` for a challenge that does not
/// ask for an enrollment, for example the confirmation of a browser (SES-10), `rate_limited`,
/// and an internal error if a port fails.
pub async fn pending_enrollment(
    cx: &Cx<'_>,
    id: ChallengeId,
) -> Result<PendingEnrollment, AuthError> {
    let store = cx.auth().store();
    let not_found = || AuthError::new(ErrorCode::NotFound);
    let found = store.find_pending_sign_in(id).await?;
    let stored = found.as_ref().map(|(_, row)| &row.binding_digest);
    let binding = cx.caller().challenge_binding.as_ref();
    let bound = digest_matches(binding.map(|text| text.expose_secret().as_str()), stored);
    let (challenge, row) = found.filter(|_| bound).ok_or_else(not_found)?;
    if challenge.consumed_at.is_some() {
        return Err(AuthError::new(ErrorCode::ChallengeConsumed));
    }
    if challenge.expires_at <= now(cx.auth())? {
        return Err(AuthError::new(ErrorCode::ChallengeExpired));
    }
    if challenge.purpose != ChallengePurpose::SignInPending
        || row.factors != [FactorKind::TotpEnrollment]
    {
        return Err(AuthError::new(ErrorCode::ValidationFailed));
    }
    let user_id = challenge.user_id.ok_or_else(not_found)?;
    limit_identifier(cx, &user_id.to_string()).await?;
    let user = store.find_user(user_id).await?.ok_or_else(not_found)?;
    Ok(PendingEnrollment {
        challenge,
        row,
        user,
    })
}

/// Completes the sign-in of `pending` with the new factor of `enrollment` (TFA-8).
///
/// The sequence is: the limits of TFA-7, the code, the claim of the challenge, the activation of
/// the factor, and the session.
///
/// - Only one caller wins the claim (ARC-6). Thus two confirmations at the same time give one
///   session and one activation.
/// - A failure before the activation leaves no active factor. The user signs in again and gets a
///   new enrollment.
/// - After a failure that follows the activation, the factor stays active. The user examined it
///   with a code. Thus the user signs in with it, and then makes new recovery codes (TFA-4).
/// - If a deny or a password reset marked the challenge, the kernel removes the session (SES-11)
///   and the factor, because a different person can have its secret. This also applies after a
///   failure that follows the activation.
///
/// # Errors
///
/// Returns `rate_limited` and `challenge_consumed` for the limits of TFA-7,
/// `challenge_consumed` for a challenge that a different request, a deny or a reset ended, the
/// error of `enrollment`, of a rule or of a hook, and an internal error if a port fails.
pub async fn complete_enrollment<E: FactorEnrollment>(
    cx: &Cx<'_>,
    pending: &PendingEnrollment,
    enrollment: &E,
) -> Result<(SignInOutcome, E::Output), AuthError> {
    let store = cx.auth().store();
    let (id, user_id) = (pending.challenge.id, pending.user.id);
    let now = now(cx.auth())?;
    let rule = second_factor_rule(cx, user_id).await?;
    // TFA-7: the code completes a sign-in. Thus the kernel counts it before the examination, as
    // it counts each answer to a challenge.
    check_second_factor_lock(cx, user_id).await?;
    let window = until(now, pending.challenge.expires_at);
    let limit = Some((id, pending.challenge.max_attempts, window));
    count_second_factor_answer(cx, user_id, limit).await?;
    let proof = match enrollment.verify().await {
        Ok(proof) => proof,
        Err(error) => {
            // TFA-7: an error of the server is not a wrong answer.
            if count_wrong_second_factor(cx, user_id, &error).await? {
                store.count_failure(id, now).await?;
                let failed = Event::new(EventKind::ChallengeFailed(id), Outcome::Failure)
                    .subject(user_id)
                    .method(AuthMethod::Totp);
                record(cx, failed).await;
            }
            return Err(error);
        }
    };
    if !store.claim_challenge(id, now).await? {
        return Err(AuthError::new(ErrorCode::ChallengeConsumed));
    }
    let output = enrollment.activate(proof).await?;
    let methods = vec![
        pending.row.first,
        MethodRecord {
            method: AuthMethod::Totp,
            strength: Strength::Symmetric,
            at: now,
        },
    ];
    let next = Pending::stored(user_id, &pending.row);
    let outcome = match end_sign_in(cx, pending.user.clone(), methods, &next, rule, now).await {
        Ok(outcome) => outcome,
        // SES-11: the mark is the final state of the challenge, also after a failure.
        Err(_) if is_denied(cx, id).await? => {
            enrollment.remove().await?;
            return Err(AuthError::new(ErrorCode::ChallengeConsumed));
        }
        Err(error) => return Err(error),
    };
    if let Err(error) = undo_if_denied(cx, id, user_id, &outcome, now).await {
        if error.code() == ErrorCode::ChallengeConsumed {
            enrollment.remove().await?;
        }
        return Err(error);
    }
    Ok((outcome, output))
}
