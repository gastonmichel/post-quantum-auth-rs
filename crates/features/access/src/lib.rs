//! The permission engine of pqauth (ACC-1).
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

mod name;
mod permission;

pub use name::{Action, NameError, Resource, RoleName};
pub use permission::{Permission, PermissionError};
