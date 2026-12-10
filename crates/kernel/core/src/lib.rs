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
mod context;
pub mod contracts;
pub mod describe;
mod error;
pub mod feature;
pub mod mail;
pub mod operation;
pub mod ports;
pub mod route;

pub use auth::{
    Auth, AuthBuilder, BaseUrl, ConfigError, ConfigProblem, NoBaseUrl, NoStore, Runtime, Store,
    WithStore,
};
pub use context::{Caller, Cx};
pub use error::{AuthError, BoxError, ErrorCategory, ErrorCode, FieldError};
