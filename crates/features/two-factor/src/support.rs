//! Small helpers of the feature: the time, new identifiers, the mail send, and the secret
//! text of an input or an output. The kernel has the same helpers, but they are not public.

use core::fmt;
use core::time::Duration;

use pqauth_core::describe::{Describe, Schema};
use pqauth_core::mail::{OutboundEmail, RequestData, SecondFactorChange, SecondFactorChanged};
use pqauth_core::user::User;
use pqauth_core::{Auth, AuthError, Cx, ErrorCode};
use pqauth_types::{IdError, MessageId, Secret, Timestamp};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

pub(crate) fn internal() -> AuthError {
    AuthError::new(ErrorCode::Internal)
}

/// Gives the time of the clock port.
pub(crate) fn now(auth: &Auth) -> Result<Timestamp, AuthError> {
    let micros = i64::try_from(auth.clock().now().as_micros()).map_err(|_| internal())?;
    Timestamp::from_unix_micros(micros).map_err(|_| internal())
}

/// Gives `at` minus `by`.
pub(crate) fn before(at: Timestamp, by: Duration) -> Result<Timestamp, AuthError> {
    let by = i64::try_from(by.as_micros()).map_err(|_| internal())?;
    let micros = at.unix_micros().checked_sub(by).ok_or_else(internal)?;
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

/// Sends `message` after the response, through the spawner (ARC-11).
pub(crate) fn send_mail(cx: &Cx<'_>, message: OutboundEmail) -> Result<(), AuthError> {
    let auth = cx.auth().clone();
    if auth.mailer().is_none() {
        return Err(AuthError::new(ErrorCode::Unavailable));
    }
    cx.auth().spawner().spawn(Box::pin(async move {
        if let Some(mailer) = auth.mailer() {
            // ARC-11: a notification has no delivery guarantee in milestone 1.
            let _ = mailer.send(&message).await;
        }
    }));
    Ok(())
}

/// Gives the request data of a message (ADP-20).
pub(crate) fn request_data(cx: &Cx<'_>) -> RequestData {
    RequestData {
        client_address: cx.caller().client_address,
        user_agent: cx.caller().user_agent.clone(),
    }
}

/// A secret text: a code in an input, or a secret or a recovery code in an output. The
/// text goes into the secret type at once, and its `Debug` form does not show it.
pub struct SecretText(pub Secret<String>);

impl fmt::Debug for SecretText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl<'de> Deserialize<'de> for SecretText {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer).map(|text| Self(Secret::new(text)))
    }
}

impl Serialize for SecretText {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.0.expose_secret())
    }
}

impl Describe for SecretText {
    fn describe() -> Schema {
        Schema::String
    }
}

/// Sends the notice of a change of the second factors to the verified address of `user`
/// (TFA-4, TFA-8). A user with no verified address gets no notice.
pub(crate) fn notify_change(
    cx: &Cx<'_>,
    user: &User,
    change: SecondFactorChange,
    at: Timestamp,
) -> Result<(), AuthError> {
    let (Some(email), Some(_)) = (&user.email, user.email_verified_at) else {
        return Ok(());
    };
    let message = SecondFactorChanged {
        to: email.clone(),
        locale: cx.caller().locale.clone(),
        message_id: new_id(cx.auth(), at, MessageId::new)?,
        display_name: user.name.clone(),
        change,
        occurred_at: at,
        request: request_data(cx),
    };
    send_mail(cx, OutboundEmail::SecondFactorChanged(message))
}
