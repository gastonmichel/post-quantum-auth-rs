//! Small helpers of the feature: the time, new identifiers and the errors. The kernel has the
//! same helpers, but they are not public.

use core::time::Duration;

use pqauth_core::events::{Event, EventKind, Outcome, PasskeyChange, record};
use pqauth_core::mail::{OutboundEmail, PasskeyAction, PasskeyChanged, RequestData};
use pqauth_core::user::User;
use pqauth_core::{Auth, AuthError, Cx, ErrorCode, FieldError};
use pqauth_types::{IdError, MessageId, Timestamp, UserId};

use crate::PasskeyError;
use crate::store::{RevokedPasskey, StoredPasskey};

pub(crate) fn internal() -> AuthError {
    AuthError::new(ErrorCode::Internal)
}

pub(crate) fn not_found() -> AuthError {
    AuthError::new(ErrorCode::NotFound)
}

/// The error of an identifier in a path that is not a `UUIDv7` (API-2).
pub(crate) fn malformed() -> AuthError {
    AuthError::new(ErrorCode::MalformedRequest)
}

pub(crate) fn invalid(field: &'static str, code: &'static str) -> AuthError {
    AuthError::new(ErrorCode::ValidationFailed).with_field(FieldError::new(field, code))
}

/// The error of a response that fails a check (PKY-9). The detail names the check, and it
/// contains no data of the request.
pub(crate) fn refused(check: &'static str) -> AuthError {
    AuthError::new(ErrorCode::ValidationFailed).with_detail(check)
}

/// The error of a check of a parser (PKY-9).
pub(crate) fn refused_by(error: PasskeyError) -> AuthError {
    AuthError::new(ErrorCode::ValidationFailed).with_detail(error.to_string())
}

/// The error of a challenge that is unknown, used, expired or of a different user (PKY-9).
pub(crate) fn invalid_token() -> AuthError {
    AuthError::new(ErrorCode::InvalidToken)
}

/// Gives the time of the clock port.
pub(crate) fn now(auth: &Auth) -> Result<Timestamp, AuthError> {
    let micros = i64::try_from(auth.clock().now().as_micros()).map_err(|_| internal())?;
    Timestamp::from_unix_micros(micros).map_err(|_| internal())
}

/// Gives `at` plus `by`.
pub(crate) fn after(at: Timestamp, by: Duration) -> Result<Timestamp, AuthError> {
    let by = i64::try_from(by.as_micros()).map_err(|_| internal())?;
    let micros = at.unix_micros().checked_add(by).ok_or_else(internal)?;
    Timestamp::from_unix_micros(micros).map_err(|_| internal())
}

/// Makes a new identifier from the clock port and the entropy port (STO-5).
pub(crate) fn new_id<T>(
    auth: &Auth,
    at: Timestamp,
    make: fn(Timestamp, [u8; 10]) -> Result<T, IdError>,
) -> Result<T, AuthError> {
    let mut random = [0; 10];
    auth.entropy().fill(&mut random).map_err(|_| internal())?;
    make(at, random).map_err(|_| internal())
}

/// Emits the event `kind` of `passkey`, with the user as the subject and with no name (PKY-9,
/// PLT-2).
pub(crate) async fn record_event(
    cx: &Cx<'_>,
    kind: fn(PasskeyChange) -> EventKind,
    passkey: &StoredPasskey,
) {
    let change = PasskeyChange {
        passkey_id: passkey.id,
        algorithm: passkey.algorithm,
    };
    let event = Event::new(kind(change), Outcome::Success).subject(passkey.user_id);
    record(cx, event).await;
}

/// Emits `passkey_deleted` for the passkey of `user` that the batch of a deny deleted, with the
/// user as the subject and with no name (PKY-11, PLT-2).
pub(crate) async fn record_deleted(cx: &Cx<'_>, user: UserId, passkey: &RevokedPasskey) {
    let change = PasskeyChange {
        passkey_id: passkey.id,
        algorithm: passkey.algorithm,
    };
    let event = Event::new(EventKind::PasskeyDeleted(change), Outcome::Success).subject(user);
    record(cx, event).await;
}

/// Sends the notice `PasskeyChanged` to the verified address of `user` (PKY-9, ADP-20). A user
/// with no verified address gets no notice.
///
/// The store already made the change. Thus a failed notice gives no error to the client. A
/// notice has no delivery guarantee (ARC-11).
pub(crate) fn notify_change(cx: &Cx<'_>, user: &User, change: PasskeyAction, passkey_name: &str) {
    let auth = cx.auth().clone();
    let (Some(email), Some(_)) = (&user.email, user.email_verified_at) else {
        return;
    };
    let Ok(at) = now(&auth) else { return };
    let Ok(message_id) = new_id(&auth, at, MessageId::new) else {
        return;
    };
    let message = OutboundEmail::PasskeyChanged(PasskeyChanged {
        to: email.clone(),
        locale: cx.caller().locale.clone(),
        message_id,
        display_name: user.name.clone(),
        change,
        passkey_name: passkey_name.to_owned(),
        occurred_at: at,
        request: RequestData {
            client_address: cx.caller().client_address,
            user_agent: cx.caller().user_agent.clone(),
        },
    });
    cx.auth().spawner().spawn(Box::pin(async move {
        if let Some(mailer) = auth.mailer() {
            let _ = mailer.send(&message).await;
        }
    }));
}
