//! The context of an operation call (ARC-1).
//!
//! The context contains no HTTP types. A binding reads the cookies and the
//! headers, and it gives their values to the kernel in a [`Caller`].

use core::net::IpAddr;

use pqauth_codec::origin::Origin;
use pqauth_types::Secret;

use crate::auth::Auth;
use crate::session::ResolvedSession;

/// The context of an operation call: the caller, the resolved session, the ports and the configuration (ARC-1).
pub struct Cx<'a> {
    auth: &'a Auth,
    caller: Caller,
    session: Option<ResolvedSession>,
    system: bool,
}

impl<'a> Cx<'a> {
    /// Makes the context of a call from `caller` on `auth`, with no session.
    ///
    /// To find the session of the credential of `caller`, use [`Cx::resolve`].
    #[must_use]
    pub fn new(auth: &'a Auth, caller: Caller) -> Self {
        Self {
            auth,
            caller,
            session: None,
            system: false,
        }
    }

    /// Makes the context of a server-side call: a function that the application calls
    /// with no caller (PLT-2). An event of this call has the actor [`Actor::System`].
    ///
    /// [`Actor::System`]: crate::events::Actor::System
    #[must_use]
    pub fn system(auth: &'a Auth) -> Self {
        Self {
            auth,
            caller: Caller::default(),
            session: None,
            system: true,
        }
    }

    /// Makes the context of a call from `caller` on `auth`, with a session that [`Cx::resolve`] found before.
    ///
    /// A binding uses this function when it examines a requirement after it
    /// resolved the session one time for the request (ADP-3).
    #[must_use]
    pub fn with_session(auth: &'a Auth, caller: Caller, session: Option<ResolvedSession>) -> Self {
        Self {
            auth,
            caller,
            session,
            system: false,
        }
    }

    /// Gives the resolved session, or `None` for an anonymous request.
    #[must_use]
    pub fn session(&self) -> Option<&ResolvedSession> {
        self.session.as_ref()
    }

    /// Gives the `Auth` handle, with the ports and the configuration.
    #[must_use]
    pub fn auth(&self) -> &'a Auth {
        self.auth
    }

    /// Gives `true` for the context of a server-side call (PLT-2).
    #[must_use]
    pub fn is_system(&self) -> bool {
        self.system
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
    /// The credential that the caller sends, if there is one: the bearer token, or else the session cookie.
    pub credential: Option<Secret<String>>,
    /// The transport of the session token that the client requests (API-4).
    pub transport: Transport,
    /// The binding secret of a pending challenge (API-7): the header `X-Pqauth-Challenge`, or else the cookie `__Host-pqauth.challenge`.
    pub challenge_binding: Option<Secret<String>>,
    /// The known-device token: the cookie `__Host-pqauth.device` (SES-10).
    pub known_device: Option<Secret<String>>,
    /// The flow secret of a provider that answers with a redirect: the cookie `__Host-pqauth.oauth` (OAC-1).
    pub oauth_flow: Option<Secret<String>>,
    /// The flow secret of a provider that answers with a form: the cookie `__Host-pqauth.oauth-post` (OAC-1).
    pub oauth_flow_post: Option<Secret<String>>,
    /// The address of the client, if the kernel knows it.
    pub client_address: Option<IpAddr>,
    /// The raw text of the `User-Agent` header, if the request had one.
    pub user_agent: Option<String>,
    /// The origin of the request, if the request had one.
    pub origin: Option<Origin>,
    /// The locale of the caller, if the kernel knows it.
    pub locale: Option<String>,
    /// The identifier of the request, if the binding gives one (PLT-2).
    pub request_id: Option<String>,
}

/// The transport of the session token and of the binding secret (API-4, API-7).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Transport {
    /// A browser: the secrets go in cookies, never in a response body.
    #[default]
    Cookie,
    /// A native or a server client (`"token_transport": "body"`): the secrets go in the response body.
    Body,
}
