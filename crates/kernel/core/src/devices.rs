//! The operations of the known devices and the "this was not me" option (SES-10, SES-11).

use core::fmt;
use core::time::Duration;

use pqauth_crypto::ct_eq;
use pqauth_crypto::token::{self, SecretToken, TokenKind};
use pqauth_types::{ChallengeId, DeviceId, MessageId, Timestamp, UserId};
use serde::{Deserialize, Serialize};

use crate::challenge::{Challenge, ChallengePurpose};
use crate::context::Cx;
use crate::contracts::KernelEvent;
use crate::error::{AuthError, ErrorCode};
use crate::kernel::{after, new_id, new_token, now};
use crate::mail::{ForcedPasswordReset, OutboundEmail};
use crate::operation::{ClientState, Reply};
use crate::route::Requirement;
use crate::session::AuthMethod;
use crate::sessions::{emit, session_for};
use crate::sign_in::{CHALLENGE_COOKIE, digest_matches, link_digest, send_mail, skip_period};
use crate::user::User;
use crate::users::keeps_address;

crate::described! {
    /// The input of `POST /v1/challenges/{id}/deny`: the "this was not me" option (SES-11).
    #[derive(Deserialize)]
    pub struct DenySignInInput {
        /// The token of the confirmation link.
        pub token: String,
    }
}

impl fmt::Debug for DenySignInInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DenySignInInput")
            .field("token", &"[REDACTED]")
            .finish()
    }
}

/// The "this was not me" option of a confirmation link (SES-11, SES-12).
///
/// Only the holder of the link token can use it, until the link expires.
/// First, the kernel writes a deny mark on the challenge and consumes it.
/// A sign-in that completes after the mark deletes its own session. The
/// kernel also marks each email sign-in challenge of the user (PWL-1). Then
/// the kernel calls each `CredentialLock` (ARC-5), and each feature makes the
/// first factors of the user unusable until a reset. After the locks, the
/// kernel marks each sign-in challenge of the user, because the other pending
/// sign-ins possibly used the same password (TFA-7). For a sign-in through a
/// provider, the kernel calls each `IdentityUnlink` in place of the locks, and
/// the feature unlinks the identity of the sign-in (SES-12). The password stays
/// usable, and a second-factor challenge of a different sign-in stays. If a
/// confirmation already completed the sign-in, the kernel marks each sign-in
/// challenge of the user for each method and calls each `PasskeyRevocation`. Its
/// batch deletes the passkeys that the user added after the start of the sign-in
/// and all sessions of the user (PKY-11). Then the kernel deletes all known devices
/// and all sessions of the user again. Then the kernel emits `SignInDenied` for the
/// audit record and sends a reset link in a `ForcedPasswordReset` message.
/// It sends no reset link for a sign-in through a provider. Last, the link
/// expires. For a pending sign-in, the current sessions of the user stay.
///
/// # Errors
///
/// Returns `not_found` for an unknown challenge or a wrong link token,
/// `challenge_expired` for an expired link or a link that a deny already
/// used, the error of a credential lock or of an unlink, `unavailable` with
/// no mailer for the reset link, or an internal error. If a step fails, the link does not
/// expire, and the client can send the deny again. The retry does each step
/// again. A deleted session with a corrupt row does not stop the steps, and the
/// result is an internal error (STO-3). After a batch committed, a failed deletion of passkeys,
/// devices or sessions also does not stop the steps, but the link does not expire.
/// The link expires only if each later step is successful.
/// If the reset message also fails, the link stays usable. The error of the row is the first
/// error, thus it comes before an error of a later step.
pub async fn deny_sign_in(
    cx: &Cx<'_>,
    id: ChallengeId,
    input: &DenySignInInput,
) -> Result<Reply<()>, AuthError> {
    let auth = cx.auth();
    let now = now(auth)?;
    let found = auth.store().find_pending_sign_in(id).await?;
    let link = found
        .as_ref()
        .and_then(|(challenge, _)| link_digest(challenge));
    let correct = digest_matches(Some(&input.token), link);
    let Some((challenge, pending)) = found.filter(|_| correct) else {
        return Err(AuthError::new(ErrorCode::NotFound));
    };
    let Some(user_id) = challenge.user_id else {
        return Err(AuthError::new(ErrorCode::NotFound));
    };
    if challenge.expires_at <= now {
        return Err(AuthError::new(ErrorCode::ChallengeExpired));
    }
    // SES-11: the mark comes first. A sign-in that completes later reads it and
    // deletes its own session. A retry of a deny that failed finds the same mark.
    let Some(after_sign_in) = auth.store().deny_challenge(id, now).await? else {
        return Err(AuthError::new(ErrorCode::ChallengeExpired));
    };
    // PWL-1, SES-12: each deny ends the open email sign-ins and the pending provider sign-ins
    // of the user. After a pending social sign-in, a second-factor challenge of a different
    // sign-in stays (TFA-7). An enrollment does not stay, because it asks for no factor that the
    // user has (TFA-8).
    auth.store().deny_email_sign_ins(user_id, now).await?;
    // SES-12: a different person controls the account at the provider, and this person did not
    // show the password. Thus the password stays usable.
    let provider = pending.first.method == AuthMethod::Provider;
    if provider {
        if let Some(identity) = pending.identity {
            for unlink in auth.contracts().identity_unlinks() {
                unlink.unlink(cx, user_id, identity).await?;
            }
        }
    } else {
        for lock in auth.contracts().credential_locks() {
            lock.lock(cx, user_id).await?;
        }
    }
    // SES-11, TFA-7: a pending password sign-in ends each other pending sign-in of the user,
    // because these sign-ins possibly used the same password. A completed sign-in ends them for
    // each method, because a different person can read the mailbox. The mark comes after the
    // lock. A sign-in that verified the password before the lock and writes its challenge later
    // then gets this mark, or it reads the lock again (CRD-6).
    if !provider || after_sign_in {
        auth.store().deny_sign_ins(user_id, now).await?;
    }
    let mut rows: Result<(), AuthError> = Ok(());
    // STO-3: after a commit, a failed deletion does not stop the steps that follow it. But the
    // link stays open, and the client can send the deny again.
    let deleted_all = !after_sign_in
        || delete_after_sign_in(cx, user_id, challenge.created_at, now, &mut rows).await?;
    emit(cx, &KernelEvent::SignInDenied(user_id)).await;
    let steps = async {
        if !provider && let Some(user) = auth.store().find_user(user_id).await? {
            send_forced_reset(cx, &user, now).await?;
        }
        // SES-11: this step comes last. Then a later deny sends no second message. If the message
        // failed, the link stays open, and the client can send the deny again.
        if deleted_all {
            auth.store().expire_challenge(id, now).await?;
        }
        Ok::<_, AuthError>(())
    };
    let steps = steps.await;
    // STO-3: the error of a corrupt row or of a failed deletion is the first error. It comes
    // after the steps.
    rows?;
    steps?;
    let mut reply = Reply::new(());
    reply.effects.client_state.push(ClientState {
        name: CHALLENGE_COOKIE,
        value: None,
        max_age: Duration::ZERO,
    });
    Ok(reply)
}

/// Deletes the new passkeys, the known devices and the sessions of `user` after a completed
/// sign-in (SES-11, PKY-11). Gives `false` if a deletion failed after a commit, and puts its
/// error in `rows` (STO-3).
async fn delete_after_sign_in(
    cx: &Cx<'_>,
    user_id: UserId,
    since: Timestamp,
    now: Timestamp,
    rows: &mut Result<(), AuthError>,
) -> Result<bool, AuthError> {
    let auth = cx.auth();
    let mut deleted_all = true;
    let mut committed = false;
    // PKY-11: the person who got the session can add a passkey, and the passkey can sign in
    // alone. One batch of the feature ends the open registrations, deletes the new passkeys
    // and deletes the sessions. Thus no registration comes between two steps. If the batch
    // fails, the sessions stay, and a retry does each step again.
    for revocation in auth.contracts().passkey_revocations() {
        match revocation.delete_added_since(cx, user_id, since, now).await {
            Ok(revoked) => {
                committed = true;
                let (deleted, invalid) = revoked.into_parts();
                keep_first(rows, invalid.map_err(AuthError::from));
                for session in deleted {
                    emit(cx, &KernelEvent::SessionRevoked(session)).await;
                }
            }
            Err(error) if committed => {
                keep_first(rows, Err(error));
                deleted_all = false;
            }
            Err(error) => return Err(error),
        }
    }
    // A build with no passkeys feature needs the steps that follow, and a repeat does no
    // damage. The devices go first. A sign-in on a known device reads the device again after
    // it writes its session. Thus the sign-in or this deny deletes that session.
    match auth.store().delete_devices(user_id).await {
        Ok(()) => {}
        Err(error) if committed => {
            keep_first(rows, Err(error.into()));
            deleted_all = false;
        }
        Err(error) => return Err(error.into()),
    }
    match auth.store().delete_sessions_committed(user_id, None).await {
        Ok(deleted) => {
            let (deleted, invalid) = deleted.into_parts();
            keep_first(rows, invalid.map_err(AuthError::from));
            for session in deleted {
                emit(cx, &KernelEvent::SessionRevoked(session)).await;
            }
        }
        Err(error) => {
            keep_first(rows, Err(error.into()));
            deleted_all = false;
        }
    }
    Ok(deleted_all)
}

/// Keeps the first error in `rows` (STO-3).
fn keep_first(rows: &mut Result<(), AuthError>, next: Result<(), AuthError>) {
    if rows.is_ok() {
        *rows = next;
    }
}

/// Writes a `password_reset` challenge in place of the earlier reset links of the user, and
/// sends its link (SES-11, CRD-5, ADP-20).
async fn send_forced_reset(cx: &Cx<'_>, user: &User, now: Timestamp) -> Result<(), AuthError> {
    let Some(email) = &user.email else {
        return Ok(());
    };
    let auth = cx.auth();
    let config = auth.session_config();
    let reset = new_token(auth, TokenKind::OneTime)?;
    let expires_at = after(now, config.password_reset_lifetime)?;
    let challenge = Challenge {
        id: new_id(auth, now, ChallengeId::new)?,
        purpose: ChallengePurpose::PasswordReset,
        user_id: Some(user.id),
        secret_digest: Some(token::digest(&reset)),
        attempts: 0,
        max_attempts: config.max_attempts,
        created_at: now,
        expires_at,
        consumed_at: None,
        denied_after_sign_in: None,
    };
    // SES-11, CRD-5: the newest link is the only open link. Two denies at the same time
    // also leave one open link.
    auth.store().replace_challenge(&challenge).await?;
    // ADM-4: the link must go to the address that the user has now.
    if !keeps_address(cx, user, &[challenge.id], now).await? {
        return Ok(());
    }
    let message = ForcedPasswordReset {
        to: email.clone(),
        locale: cx.caller().locale.clone(),
        message_id: new_id(auth, now, MessageId::new)?,
        display_name: user.name.clone(),
        link: format!(
            "{}{}?token={}",
            auth.base_url().as_str(),
            config.password_reset_page,
            reset.expose_secret()
        ),
        expires_at,
    };
    send_mail(cx, OutboundEmail::ForcedPasswordReset(message))
}

crate::described! {
    /// One known device of the user (SES-11). It never contains the token.
    #[derive(Debug, Serialize)]
    pub struct DeviceSummary {
        /// The identifier.
        pub id: DeviceId,
        /// `true` for the browser of the request.
        pub current: bool,
        /// A label from the `User-Agent` text.
        #[serde(skip_serializing_if = "Option::is_none")]
        pub label: Option<String>,
        /// The time of creation.
        pub created_at: Timestamp,
        /// The time of the last use.
        pub last_used_at: Timestamp,
        /// The expiry.
        pub expires_at: Timestamp,
        /// The end of "do not ask again on this device", while the device skips the second
        /// factor (TFA-5).
        #[serde(skip_serializing_if = "Option::is_none")]
        pub skip_second_factor_until: Option<Timestamp>,
    }
}

crate::described! {
    /// The known devices of the user (SES-11).
    #[derive(Debug, Serialize)]
    pub struct DeviceList {
        /// The devices.
        pub items: Vec<DeviceSummary>,
    }
}

/// Lists the known devices of the user: `GET /v1/devices` (SES-11).
///
/// # Errors
///
/// Returns `unauthenticated` with no session, or an internal error.
pub async fn list_devices(cx: &Cx<'_>) -> Result<Reply<DeviceList>, AuthError> {
    let resolved = session_for(cx, Requirement::Session)?;
    let now = now(cx.auth())?;
    let devices = cx
        .auth()
        .store()
        .list_devices(resolved.user.id, now)
        .await?;
    // TFA-5: the list shows only a skip that has an effect.
    let can_skip = skip_period(cx, resolved.user.id).await?.is_some();
    let current = cx
        .caller()
        .known_device
        .as_ref()
        .and_then(|text| SecretToken::parse(TokenKind::KnownDevice, text.expose_secret()).ok())
        .map(|token| *token::digest(&token).as_bytes());
    let items = devices
        .into_iter()
        .map(|device| DeviceSummary {
            id: device.id,
            current: current.is_some_and(|digest| ct_eq(&digest, device.token_digest.as_bytes())),
            label: device.label,
            created_at: device.created_at,
            last_used_at: device.last_used_at,
            expires_at: device.expires_at,
            skip_second_factor_until: device
                .skip_second_factor_until
                .filter(|until| can_skip && *until > now),
        })
        .collect();
    Ok(Reply::new(DeviceList { items }))
}

/// Revokes one known device of the user: `DELETE /v1/devices/{id}` (SES-11).
///
/// # Errors
///
/// Returns the error of a fresh-session requirement, `not_found` for a
/// device that the user does not have, or an internal error.
pub async fn revoke_device(cx: &Cx<'_>, id: DeviceId) -> Result<Reply<()>, AuthError> {
    let resolved = session_for(cx, Requirement::FreshSession)?;
    if !cx
        .auth()
        .store()
        .delete_device(resolved.user.id, id)
        .await?
    {
        return Err(AuthError::new(ErrorCode::NotFound));
    }
    Ok(Reply::new(()))
}
