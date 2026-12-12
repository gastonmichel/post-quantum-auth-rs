//! The breach-check port (CRD-7).
//!
//! The port is optional. An application can connect its own list of leaked
//! passwords to it. The credentials feature calls it each time a user sets or
//! changes a password.

use core::fmt;

use pqauth_types::Secret;

use crate::ports::{BoxFuture, MaybeSend, MaybeSync};

/// The port that compares a new password against a list of leaked passwords (CRD-7).
pub trait BreachChecker: MaybeSend + MaybeSync {
    /// Gives `true` if the list of leaked passwords contains `password`.
    fn is_breached<'a>(
        &'a self,
        password: &'a Secret<String>,
    ) -> BoxFuture<'a, Result<bool, BreachCheckError>>;
}

/// The breach checker could not examine the password (CRD-7).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BreachCheckError;

impl fmt::Display for BreachCheckError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the breach checker could not examine the password")
    }
}

impl std::error::Error for BreachCheckError {}
