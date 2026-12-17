//! The configuration of the HTTP service (ADP-1, ADP-8, API-1, API-4, API-5, ARC-7).

use core::fmt;
use std::sync::{Arc, OnceLock};

use pqauth_codec::origin::{Origin, TrustedOrigins};
use pqauth_core::{Auth, AuthError, ErrorCode};

use crate::address::ClientAddressSource;
use crate::service::AuthService;

/// The default limit of a request body: 64 KiB (ADP-1).
pub const DEFAULT_BODY_LIMIT: usize = 64 * 1024;

/// The settings of a built service.
pub(crate) struct Settings {
    pub(crate) auth: Auth,
    pub(crate) mount: String,
    pub(crate) trusted_origins: TrustedOrigins,
    pub(crate) bearer_origins: Option<TrustedOrigins>,
    pub(crate) body_limit: usize,
    pub(crate) client_address: ClientAddressSource,
    pub(crate) problem_base: String,
    /// `true` for a base URL on plain HTTP: the cookies then have no `__Host-` prefix and no `Secure` (API-4).
    pub(crate) local: bool,
    /// The document of `GET /v1/openapi.json`. The first request makes it, and the route table
    /// does not change after that (API-10).
    pub(crate) openapi: OnceLock<Option<String>>,
    /// The identity of the service. Its address is different for each service (ADP-1).
    pub(crate) identity: Arc<()>,
}

impl Settings {
    /// Gives the `OpenAPI` document of the enabled features (API-10).
    ///
    /// # Errors
    ///
    /// Returns an internal error if the route table has a problem.
    pub(crate) fn openapi(&self) -> Result<&str, AuthError> {
        self.openapi
            .get_or_init(|| crate::openapi::for_auth(&self.auth).ok())
            .as_deref()
            .ok_or_else(|| AuthError::new(ErrorCode::Internal))
    }

    /// Returns `true` if the server trusts `origin` for a request that a browser sends (API-5).
    pub(crate) fn trusts(&self, origin: &Origin) -> bool {
        origin == self.auth.base_url() || self.trusted_origins.contains(origin)
    }
}

/// The builder of an [`AuthService`].
#[must_use]
pub struct AuthServiceBuilder {
    auth: Auth,
    mount: String,
    trusted_origins: TrustedOrigins,
    bearer_origins: Option<TrustedOrigins>,
    body_limit: usize,
    client_address: Option<ClientAddressSource>,
    problem_base: Option<String>,
}

impl fmt::Debug for AuthServiceBuilder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthServiceBuilder")
            .field("mount", &self.mount)
            .field("body_limit", &self.body_limit)
            .finish_non_exhaustive()
    }
}

impl AuthServiceBuilder {
    pub(crate) fn new(auth: Auth) -> Self {
        Self {
            auth,
            mount: String::new(),
            trusted_origins: TrustedOrigins::default(),
            bearer_origins: None,
            body_limit: DEFAULT_BODY_LIMIT,
            client_address: None,
            problem_base: None,
        }
    }

    /// Sets the mount point of the routes, for example `"/auth"` (API-1).
    ///
    /// The service removes the mount point from the path before it finds the
    /// route. The default is no mount point: an adapter that nests the
    /// service removes the prefix itself.
    ///
    /// These paths do not start with the mount point. For the OAuth provider, also send
    /// `/.well-known/oauth-authorization-server` with the mount point at its end to the service,
    /// for example `/.well-known/oauth-authorization-server/auth` (OAP-13, RFC 8414). If an OAuth
    /// resource is on the host of the base URL, also send
    /// `/.well-known/oauth-protected-resource` with the path of the resource at its end, for
    /// example `/.well-known/oauth-protected-resource/mcp` (OAP-15, RFC 9728).
    pub fn mount(mut self, path: &str) -> Self {
        path.clone_into(&mut self.mount);
        self
    }

    /// Sets the origins that the server trusts for a request from a browser (API-5).
    ///
    /// The server always trusts its base URL.
    pub fn trusted_origins(mut self, origins: TrustedOrigins) -> Self {
        self.trusted_origins = origins;
        self
    }

    /// Enables the bearer transport (API-4).
    ///
    /// A request with a browser `Origin` can use this transport only when
    /// `browser_origins` contains its origin.
    pub fn bearer_transport(mut self, browser_origins: TrustedOrigins) -> Self {
        self.bearer_origins = Some(browser_origins);
        self
    }

    /// Sets the hard limit of a request body, in bytes (ADP-1).
    pub fn body_limit(mut self, bytes: usize) -> Self {
        self.body_limit = bytes;
        self
    }

    /// Sets the source of the client address (ADP-8, ARC-7). This setting is necessary.
    pub fn client_address(mut self, source: ClientAddressSource) -> Self {
        self.client_address = Some(source);
        self
    }

    /// Sets the start of the `type` URL of a problem document (API-3).
    ///
    /// The default is the base URL followed by `/problems/`.
    pub fn problem_base(mut self, base: &str) -> Self {
        self.problem_base = Some(base.to_owned());
        self
    }

    /// Makes the service.
    ///
    /// # Errors
    ///
    /// Returns [`HttpConfigError::NoClientAddressSource`] if no source of the
    /// client address is set (ARC-7), and [`HttpConfigError::MalformedMount`]
    /// if the mount point does not start with `/` or stops with `/` (API-1).
    pub fn build(self) -> Result<AuthService, HttpConfigError> {
        let Some(client_address) = self.client_address else {
            return Err(HttpConfigError::NoClientAddressSource);
        };
        if !self.mount.is_empty() && (!self.mount.starts_with('/') || self.mount.ends_with('/')) {
            return Err(HttpConfigError::MalformedMount);
        }
        let base = self.auth.base_url().as_str().to_owned();
        let problem_base = self
            .problem_base
            .unwrap_or_else(|| format!("{base}/problems/"));
        Ok(AuthService::from_settings(Arc::new(Settings {
            local: base.starts_with("http://"),
            auth: self.auth,
            mount: self.mount,
            trusted_origins: self.trusted_origins,
            bearer_origins: self.bearer_origins,
            body_limit: self.body_limit,
            client_address,
            problem_base,
            openapi: OnceLock::new(),
            identity: Arc::new(()),
        })))
    }
}

/// A configuration problem of the HTTP service.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum HttpConfigError {
    /// No source of the client address is set (ARC-7, ADP-8).
    NoClientAddressSource,
    /// The mount point does not start with `/`, or it stops with `/` (API-1).
    MalformedMount,
    /// An entry of the trusted proxy networks has an incorrect format (ADP-8).
    MalformedProxyNetwork(String),
}

impl fmt::Display for HttpConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoClientAddressSource => f.write_str("no source of the client address is set"),
            Self::MalformedMount => {
                f.write_str("the mount point must start with `/` and must not stop with `/`")
            }
            Self::MalformedProxyNetwork(entry) => {
                write!(
                    f,
                    "the trusted proxy network `{entry}` has an incorrect format"
                )
            }
        }
    }
}

impl std::error::Error for HttpConfigError {}
