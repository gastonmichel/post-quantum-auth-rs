//! The context of an operation call (ARC-1).
//!
//! The context contains no HTTP types. The resolved session comes with the
//! sessions work.

use core::net::IpAddr;

use pqauth_codec::origin::Origin;
use pqauth_types::Secret;

use crate::auth::Auth;

/// The context of an operation call: the caller, the ports and the configuration (ARC-1).
pub struct Cx<'a> {
    auth: &'a Auth,
    caller: Caller,
}

impl<'a> Cx<'a> {
    /// Makes the context of a call from `caller` on `auth`.
    #[must_use]
    pub fn new(auth: &'a Auth, caller: Caller) -> Self {
        Self { auth, caller }
    }

    /// Gives the `Auth` handle, with the ports and the configuration.
    #[must_use]
    pub fn auth(&self) -> &'a Auth {
        self.auth
    }

    /// Gives the data of the caller.
    #[must_use]
    pub fn caller(&self) -> &Caller {
        &self.caller
    }
}

/// The data of the caller of an operation (ARC-1).
#[derive(Debug, Default)]
pub struct Caller {
    /// The credential that the caller sends, if there is one.
    pub credential: Option<Secret<String>>,
    /// The address of the client, if the kernel knows it.
    pub client_address: Option<IpAddr>,
    /// The raw text of the `User-Agent` header, if the request had one.
    pub user_agent: Option<String>,
    /// The origin of the request, if the request had one.
    pub origin: Option<Origin>,
    /// The locale of the caller, if the kernel knows it.
    pub locale: Option<String>,
}
