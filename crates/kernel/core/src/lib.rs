//! The domain, the ports, the operations and the sessions of pqauth.
#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )
)]

mod auth;
mod bearer;
pub mod breach;
pub mod challenge;
mod context;
pub mod contracts;
mod counters;
pub mod deletion;
pub mod deployment;
pub mod describe;
pub mod device;
pub mod devices;
pub mod enrollment;
mod error;
pub mod events;
pub mod feature;
pub mod hooks;
mod kernel;
pub mod kernel_routes;
pub mod keys;
pub mod limits;
pub mod mail;
pub mod maintenance;
pub mod operation;
pub mod ports;
pub mod profile;
mod required_factor;
pub mod route;
pub mod session;
pub mod sessions;
pub mod sign_in;
pub mod signer;
pub mod step_up;
pub mod store;
pub mod user;
pub mod users;

pub use auth::{
    Auth, AuthBuilder, BaseUrl, ConfigError, ConfigProblem, ConfigWarning, NoBaseUrl, NoStore,
    Runtime, SIGN_IN_FEATURES, SqlCounters, Store, WithStore,
};
pub use context::{Caller, Cx, Transport};
pub use error::{AuthError, BoxError, ErrorCategory, ErrorCode, FieldError, OAuthError};
pub use pqauth_crypto::{Keyring, KeyringError, RootKey};
