//! The internal feature contract (ARC-4).
//!
//! This contract is not part of the supported API, and the semver guarantees
//! do not include it. The facade builder has one specific method for each
//! feature. It has no method that registers a feature of a third party.

use core::fmt;

use pqauth_codec::origin::Origin;

use crate::auth::{ConfigProblem, ConfigWarning};
use crate::context::Cx;
use crate::contracts::{Contracts, FactorKind};
use crate::deployment::Capabilities;
use crate::error::AuthError;
use crate::operation::{Effects, OperationId};
use crate::ports::{BoxFuture, MaybeSend, MaybeSync};
use crate::route::Route;

/// A first-party feature crate (ARC-4).
#[doc(hidden)]
pub trait Feature: MaybeSend + MaybeSync + 'static {
    /// Gives the identity of the feature.
    fn id(&self) -> FeatureId;

    /// Gives the routes of the feature. The routes are data, not closures.
    fn routes(&self) -> &'static [Route];

    /// Registers the gates, the verifiers, the resolvers, the enrichers, the credential locks, the identity unlinks and the listeners of the feature (ARC-5).
    fn contracts(&self, reg: &mut Contracts);

    /// Calls the operation `op` with the raw input.
    fn call<'a>(
        &'a self,
        cx: &'a Cx<'a>,
        op: OperationId,
        input: RawInput<'a>,
    ) -> BoxFuture<'a, Result<RawReply, AuthError>>;

    /// Gives `true` if the operation `op` accepts a cross-site request from `origin` (API-5).
    /// `params` has the path parameters of the route.
    ///
    /// Only the callback of a provider that answers with a form uses this exception: it accepts
    /// the origin of that provider (OAC-1). The trusted origins of the configuration do not change.
    fn trusts_origin(
        &self,
        op: OperationId,
        params: &[(&'static str, String)],
        origin: &Origin,
    ) -> bool {
        let _ = (op, params, origin);
        false
    }

    /// Gives `true` if the operation `op` accepts a request from each site (API-5).
    ///
    /// Only the endpoints of the OAuth provider use this exception: each client can send a form to
    /// them (OAP-7, OAP-12). The binding removes the session token and the API key from such a
    /// request. Thus a different site cannot use the session of the user.
    fn accepts_each_site(&self, op: OperationId) -> bool {
        let _ = op;
        false
    }

    /// Gives the optional ports that the feature must have. `build` fails if one of them is not configured (ARC-10).
    fn required_ports(&self) -> &'static [RequiredPort] {
        &[]
    }

    /// Gives the factors for which a feature must register a `FactorVerifier`. `build` fails if
    /// one of them has no verifier (ARC-10, TFA-8).
    fn required_factors(&self) -> Vec<FactorKind> {
        Vec::new()
    }

    /// Gives the features that this feature must have. `build` fails if one of them is not
    /// registered (ARC-10). For example, the OAuth provider signs with the keys of the tokens
    /// feature (OAP-11).
    fn required_features(&self) -> &'static [FeatureId] {
        &[]
    }

    /// Gives each setting that names a version of the root key ring, with its version. `build`
    /// fails if the ring does not have the version (CRY-3).
    fn key_versions(&self) -> Vec<(&'static str, u32)> {
        Vec::new()
    }

    /// Gives `true` for a feature that sets passwords. Then `build` warns if
    /// no breach checker is configured (CRD-7).
    fn sets_passwords(&self) -> bool {
        false
    }

    /// Gives `true` for a feature that holds a first factor. Then `build` fails if no
    /// feature registers a `CredentialLock` (ARC-5, SES-11).
    fn holds_first_factor(&self) -> bool {
        false
    }

    /// Gives the problems in the configuration of the feature. `build` fails if the list
    /// is not empty (ARC-10). For example, a setting is out of its range (PWL-1).
    fn config_problems(&self) -> Vec<ConfigProblem> {
        Vec::new()
    }

    /// Gives the warnings about the configuration of the feature. `build` adds them to
    /// its warnings (ARC-10). For example, the feature accepts a typed code (SES-10).
    fn config_warnings(&self) -> Vec<ConfigWarning> {
        Vec::new()
    }

    /// Adds the settings of the feature to the capabilities document (API-9). The default adds
    /// nothing.
    ///
    /// Each person can read the document. Do not write a secret or the data of a user.
    fn capabilities(&self, document: &mut Capabilities) {
        let _ = document;
    }
}

/// An optional port that a feature can make necessary (ARC-10).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum RequiredPort {
    /// The [`Mailer`](crate::mail::Mailer) port.
    Mailer,
    /// The [`HttpClient`](crate::ports::HttpClient) port.
    HttpClient,
}

/// The raw input of an operation, before the feature decodes it.
///
/// The body can contain a secret. Thus the `Debug` form shows only its length (PWL-1).
#[derive(Clone, Copy)]
pub struct RawInput<'a> {
    /// The body of the input.
    pub body: &'a [u8],
}

impl fmt::Debug for RawInput<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RawInput")
            .field("body", &Redacted(self.body.len()))
            .finish()
    }
}

/// The raw reply of an operation, before the binding encodes it.
///
/// The body can contain a secret, for example a sign-in code, a TOTP secret or recovery
/// codes (PWL-1, TFA-3, TFA-4). Thus the `Debug` form shows only its length.
pub struct RawReply {
    /// The encoded output.
    pub body: Vec<u8>,
    /// The effects that the binding applies.
    pub effects: Effects,
}

impl fmt::Debug for RawReply {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RawReply")
            .field("body", &Redacted(self.body.len()))
            .field("effects", &self.effects)
            .finish()
    }
}

/// The `Debug` form of a body that can contain a secret: its length only.
struct Redacted(usize);

impl fmt::Debug for Redacted {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[REDACTED] ({} bytes)", self.0)
    }
}

macro_rules! features {
    ($($(#[$doc:meta])* $name:ident = $text:literal;)+) => {
        /// The identity of a first-party feature (ARC-4).
        ///
        /// The kernel owns this closed enum. Thus a crate outside the
        /// workspace cannot add a new identity, a new namespace for routes or
        /// a new namespace for migrations.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub enum FeatureId {
            $($(#[$doc])* $name,)+
        }

        impl FeatureId {
            /// Each feature identity.
            pub const ALL: &'static [Self] = &[$(Self::$name,)+];

            /// Gives the namespace of the feature, for example `"two_factor"`.
            #[must_use]
            pub const fn as_str(self) -> &'static str {
                match self {
                    $(Self::$name => $text,)+
                }
            }
        }
    };
}

features! {
    /// Password sign-up, sign-in, verification and reset.
    Credentials = "credentials";
    /// Sign-in with an OAuth 2 provider.
    OAuthClient = "oauth_client";
    /// Sign-in with an email link or code.
    Passwordless = "passwordless";
    /// TOTP, recovery codes and trusted devices.
    TwoFactor = "two_factor";
    /// Passkeys.
    Passkeys = "passkeys";
    /// ML-DSA tokens and the key set.
    Tokens = "tokens";
    /// The API keys of each kind of owner (AKY-1, AKY-3).
    ApiKeys = "api_keys";
    /// Organizations.
    Organizations = "organizations";
    /// Administrator operations.
    Admin = "admin";
    /// The OAuth 2.1 and OIDC provider.
    OAuthProvider = "oauth_provider";
    /// Enterprise OIDC connections.
    Sso = "sso";
    /// SCIM.
    Scim = "scim";
}
