//! Operations and effects (ARC-1, ARC-2).
//!
//! An operation is a typed async function that does not depend on a
//! transport. It gives an output and effects. A binding decides how to show
//! the effects on the wire. A feature crate never makes a header.

use core::fmt;
use core::time::Duration;

use pqauth_codec::origin::RedirectTarget;
use pqauth_crypto::token::SecretToken;
use pqauth_types::{SessionId, Timestamp};
use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::describe::Describe;
use crate::session::AuthMethod;
use crate::user::User;

/// The stable identifier of an operation, for example `"credentials.sign_in"`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct OperationId(&'static str);

impl OperationId {
    /// Makes an identifier from its text.
    #[must_use]
    pub const fn new(id: &'static str) -> Self {
        Self(id)
    }

    /// Gives the text of the identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        self.0
    }
}

impl fmt::Display for OperationId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}

/// An operation of the kernel or of a feature (ARC-1).
pub trait Operation: 'static {
    /// The stable identifier of the operation.
    const ID: OperationId;
    /// The input of the operation.
    type Input: DeserializeOwned + Describe;
    /// The output of the operation.
    type Output: Serialize + Describe;
}

/// The result of an operation: the body and the effects (ARC-1).
#[derive(Debug)]
pub struct Reply<T> {
    /// The output of the operation.
    pub body: T,
    /// The effects that the binding applies.
    pub effects: Effects,
}

impl<T> Reply<T> {
    /// Makes a reply with `body` and no effect.
    pub fn new(body: T) -> Self {
        Self {
            body,
            effects: Effects::default(),
        }
    }
}

/// The instructions that do not depend on the transport (ARC-2).
#[derive(Debug, Default)]
pub struct Effects {
    /// The effect on the session.
    pub session: SessionEffect,
    /// A validated redirect target, for browser flows only.
    pub redirect: Option<RedirectTarget>,
    /// Small named values bound to this client, each with a lifetime.
    pub client_state: Vec<ClientState>,
    /// `true` when the operation accepted the request and did not show its result,
    /// for example a sign-up (CRD-1). The HTTP binding sends the status 202.
    pub accepted: bool,
    /// The time that a public cache can keep the output. The default `None` gives
    /// `Cache-Control: no-store`.
    ///
    /// Only the key set sets this value (TOK-2). The output must be the same for each
    /// caller. The HTTP binding then sets no cookie in the response.
    pub cache_for: Option<Duration>,
}

/// The effect of an operation on the session (ARC-2).
#[derive(Debug, Default)]
#[allow(
    clippy::large_enum_variant,
    reason = "one value for each response, and the binding moves the session out of it"
)]
pub enum SessionEffect {
    /// Do not change the session.
    #[default]
    Keep,
    /// Issue a new session.
    Issue(IssuedSession),
    /// Clear the session.
    Clear,
}

/// A session that the kernel issued (SES-1).
#[derive(Debug)]
#[non_exhaustive]
pub struct IssuedSession {
    /// The identifier of the session.
    pub id: SessionId,
    /// The session token. The binding sends it in a cookie or in the body (API-4).
    pub token: SecretToken,
    /// The time when the session expires if the client does not use it.
    pub expires_at: Timestamp,
    /// `false` for "do not remember me": the cookie has no `Max-Age` (SES-2).
    pub persistent: bool,
    /// The user of the session.
    pub user: User,
    /// The methods of the session (SES-4).
    pub methods: Vec<AuthMethod>,
    /// The assurance of the session (SES-4).
    pub assurance: u8,
    /// A new known-device token for the browser, if the browser was not known (SES-10).
    pub device: Option<SecretToken>,
    /// `true` when the kernel extended the known device of the request (SES-11).
    ///
    /// The kernel has only the digest of that token. Thus the reply sets the
    /// device cookie again with the token that the caller sent.
    pub device_extended: bool,
}

/// A small named value bound to this client, with a lifetime (ARC-2).
///
/// The HTTP binding changes it into a cookie with a short life. The value
/// can be a secret. Thus the `Debug` form does not show it.
#[derive(Clone, PartialEq, Eq)]
pub struct ClientState {
    /// The name of the value.
    pub name: &'static str,
    /// The value. `None` clears the value on the client.
    pub value: Option<String>,
    /// The lifetime of the value.
    pub max_age: Duration,
}

impl fmt::Debug for ClientState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientState")
            .field("name", &self.name)
            .field("value", &self.value.as_ref().map(|_| "[REDACTED]"))
            .field("max_age", &self.max_age)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::describe::{Describe, Schema};

    struct VerifyEmail;

    impl Operation for VerifyEmail {
        const ID: OperationId = OperationId::new("credentials.verify_email");
        type Input = u64;
        type Output = ();
    }

    #[test]
    fn arc_1_an_operation_has_an_identifier_and_described_input_and_output() {
        assert_eq!(VerifyEmail::ID.as_str(), "credentials.verify_email");
        assert_eq!(VerifyEmail::ID.to_string(), "credentials.verify_email");
        assert_eq!(
            <VerifyEmail as Operation>::Input::describe(),
            Schema::Integer
        );
        assert_eq!(
            <VerifyEmail as Operation>::Output::describe(),
            Schema::Empty
        );
    }

    #[test]
    fn arc_2_a_reply_keeps_the_session_and_has_no_other_effect_by_default() {
        let reply = Reply::new(7_u64);
        assert_eq!(reply.body, 7);
        assert!(matches!(reply.effects.session, SessionEffect::Keep));
        assert!(reply.effects.redirect.is_none());
        assert_eq!(reply.effects.client_state, []);
    }

    #[test]
    fn arc_2_a_handler_gives_effects_that_do_not_depend_on_a_transport() {
        let mut reply = Reply::new(());
        reply.effects.session = SessionEffect::Clear;
        reply.effects.client_state.push(ClientState {
            name: "challenge",
            value: Some(String::from("pqc_value")),
            max_age: Duration::from_secs(600),
        });
        assert!(matches!(reply.effects.session, SessionEffect::Clear));
        assert_eq!(reply.effects.client_state[0].name, "challenge");
    }
}
