//! The permission engine of pqauth (ACC-1).
//!
//! A permission is a pair `resource:action`. A role is a set of permissions. The
//! application gives its resources and its roles to the builder of [`AccessControl`]:
//!
//! ```
//! use pqauth_access::{AccessControl, ORGANIZATION_RESOURCES, Permission};
//!
//! let ac = AccessControl::builder()
//!     .resources(ORGANIZATION_RESOURCES)
//!     .resource("project", ["create", "read", "update", "delete"])
//!     .role("owner", |r| r.all())
//!     .role("admin", |r| r.all().except("organization", ["delete"]))
//!     .role("member", |r| r.allow("project", ["read"]))
//!     .build()?;
//!
//! let delete: Permission = "organization:delete".parse()?;
//! assert!(ac.allows(["owner"], &delete));
//! assert!(!ac.allows(["admin", "member"], &delete));
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
//!
//! A check is a pure function. It reads no storage. The default result is deny, and
//! there are no negative grants.
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

mod builtin;
mod control;
mod name;
mod permission;
mod problem;

pub use builtin::{ADMIN_RESOURCES, ORGANIZATION_RESOURCES};
pub use control::{AccessControl, AccessControlBuilder, Role, RoleBuilder, UnknownRole};
pub use name::{Action, NameError, Resource, RoleName};
pub use permission::{Permission, PermissionError, PermissionSet};
pub use problem::{AccessError, AccessProblem};
