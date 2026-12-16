//! The data of the deployment that each client can read: `GET /v1/health` (API-9).

use serde::Serialize;

crate::described! {
    /// The answer of `GET /v1/health`. It has no version of the software.
    #[derive(Debug, Clone, PartialEq, Eq, Serialize)]
    pub struct Health {
        /// The value is always `ok`. A server that is not in operation gives no answer.
        pub status: String,
    }
}

/// Gives the liveness of the server: `GET /v1/health`.
///
/// The function reads no port and no store. Thus a database that is not available does not make
/// the orchestrator stop the server.
#[must_use]
pub fn health() -> Health {
    Health {
        status: String::from("ok"),
    }
}
