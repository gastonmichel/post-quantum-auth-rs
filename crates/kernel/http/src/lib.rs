//! The HTTP binding of pqauth (ADP-1).
//!
//! [`AuthService`] is a `tower_service::Service` over the `http` types. It
//! maps each route of the route table to its operation. It reads the
//! credential from the bearer header or from the session cookie, it does the
//! cross-site checks and the rate limit by client address, and it changes
//! each error into a problem document (API-3, API-4, API-5, ARC-7).
//!
//! [`AuthLayer`] is the companion layer. It finds the session for the routes
//! of the application and stores it in the request extensions (ADP-1).
//!
//! The crate does not depend on tokio, hyper or axum.
#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )
)]

mod address;
mod body;
mod caller;
mod config;
mod cookies;
mod cross_site;
mod dispatch;
mod headers;
mod layer;
mod oauth;
pub mod openapi;
pub mod problem;
mod reply;
mod service;

pub use address::{ClientAddressSource, PeerAddress, TrustedProxies};
pub use body::{AuthBody, Buffered};
#[doc(hidden)]
pub use caller::LayerBearer;
pub use config::{AuthServiceBuilder, DEFAULT_BODY_LIMIT, HttpConfigError};
pub use headers::{CHALLENGE_BINDING, REQUEST_ID, SEC_FETCH_SITE};
pub use layer::{AuthLayer, AuthMiddleware, OriginRefused};
pub use service::AuthService;
