//! The context of an operation call (ARC-1).
//!
//! The context contains no HTTP types. A binding reads the cookies and the
//! headers, and it gives their values to the kernel in a [`Caller`].

use core::net::IpAddr;

use pqauth_codec::origin::Origin;
use pqauth_types::{Secret, UserId};

use crate::auth::Auth;
use crate::bearer::Bearer;
use crate::session::ResolvedSession;

/// The context of an operation call: the caller, the resolved session, the ports and the configuration (ARC-1).
pub struct Cx<'a> {
    auth: &'a Auth,
    caller: Caller,
    session: Option<ResolvedSession>,
    bearer: Option<Bearer>,
    system: bool,
    administrator: Option<UserId>,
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
            bearer: None,
            system: false,
            administrator: None,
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
            bearer: None,
            system: true,
            administrator: None,
        }
    }

    /// Makes the context of an action of the administrator `user` on a different account, from
    /// the context of the request (PLT-2, ADM-1). An event of this context has the actor
    /// [`Actor::Administrator`].
    ///
    /// The context has the client address, the `User-Agent` text and the identifier of the
    /// request. It has no session, no credential and no locale: the messages go to a different
    /// person. The caller must make sure that the user has the permission.
    ///
    /// [`Actor::Administrator`]: crate::events::Actor::Administrator
    #[must_use]
    pub fn administrator(request: &Cx<'a>, user: UserId) -> Self {
        let caller = Caller {
            client_address: request.caller.client_address,
            user_agent: request.caller.user_agent.clone(),
            request_id: request.caller.request_id.clone(),
            ..Caller::default()
        };
        Self {
            administrator: Some(user),
            ..Self::new(request.auth, caller)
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
            bearer: None,
            system: false,
            administrator: None,
        }
    }

    /// Makes the context of a call from `caller` on `auth`, with a bearer that [`Cx::resolve`]
    /// found before (AKY-1). The context has no session.
    ///
    /// A binding uses this function when it resolved the API key one time for the request.
    /// Thus the limit of the key counts the request one time.
    #[must_use]
    pub fn with_bearer(auth: &'a Auth, caller: Caller, bearer: Bearer) -> Self {
        Self::new(auth, caller).and_bearer(Some(bearer))
    }

    /// Puts `bearer` in a context that has no session.
    pub(crate) fn and_bearer(mut self, bearer: Option<Bearer>) -> Self {
        self.bearer = bearer;
        self
    }

    /// Gives the resolved session, or `None` for an anonymous request.
    #[must_use]
    pub fn session(&self) -> Option<&ResolvedSession> {
        self.session.as_ref()
    }

    /// Gives the bearer of the API key of the request, or `None` for each other request
    /// (AKY-1). A request with a bearer has no session.
    #[must_use]
    pub fn bearer(&self) -> Option<&Bearer> {
        self.bearer.as_ref()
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

    /// Gives the administrator of an action on a different account (PLT-2).
    pub(crate) fn administrator_id(&self) -> Option<UserId> {
        self.administrator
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
    /// The API key of the header `Authorization: Bearer pqk_…` (AKY-1). A binding puts a key
    /// here, and never in `credential`. With a key, the kernel ignores `credential`, and the
    /// request has no session. A binding never reads a key from a cookie.
    pub api_key: Option<Secret<String>>,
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
    /// The browser secret of the authorization requests of the OAuth provider: the cookie `__Host-pqauth_authorize` (OAP-7).
    pub oauth_authorize: Option<Secret<String>>,
    /// The challenge of a passkey sign-in: the cookie `__Host-pqauth.passkey` (PKY-10).
    pub passkey_challenge: Option<Secret<String>>,
    /// The nonce of a sign-in with an ID token from the client: the cookie `__Host-pqauth.id-token` (OAC-14).
    pub id_token_nonce: Option<Secret<String>>,
    /// The credentials of an OAuth client: the value of the header `Authorization: Basic` after the
    /// scheme (OAP-12). Only an operation that declares the OAuth error form gets it.
    pub client_credentials: Option<Secret<String>>,
    /// The access token of an OAuth client: the value of the header `Authorization: Bearer`
    /// (OAP-13). Only an operation that declares an access token gets it.
    pub access_token: Option<Secret<String>>,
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
