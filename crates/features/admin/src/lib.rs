//! Global roles, the user list, changes of a user and bans (ADM-1, ADM-2).
//!
//! A user with a global role is an administrator. The role gives permissions on the admin routes
//! (ACC-1). The operator makes the first administrator with the command `auth admin create`.
//!
//! # The setup
//!
//! The default configuration has one role, `admin`, with each permission. An application can add
//! its own roles with the access engine:
//!
//! ```
//! use pqauth_admin::{ADMIN_RESOURCES, AccessControl, AdminConfig};
//!
//! let mut config = AdminConfig::default();
//! config.access = AccessControl::builder()
//!     .resources(ADMIN_RESOURCES)
//!     .role("admin", |r| r.all())
//!     .role("support", |r| r.allow("user", ["list", "get"]))
//!     .build()?;
//! # Ok::<(), pqauth_admin::AccessError>(())
//! ```
//!
//! Give `user:set_email` only to a role that examines the identity of users. A person who can
//! change the address and send a reset link can take the account.
//!
//! # The access to an admin route
//!
//! The server examines these points in this sequence:
//!
//! 1. The request has a session. An API key gets `permission_denied`.
//! 2. A global role of the user gives the permission of the route. If not, the answer is
//!    `permission_denied`, also for an unknown user.
//! 3. The session has no classical method (SES-4).
//! 4. The session has a second factor. For a route that changes state, its proof must be fresh. If
//!    not, the answer is `reauthentication_required` with the accepted factors.
//!
//! An administrator can change a different user only if the administrator holds each global
//! permission of that user. An administrator cannot change the own roles and cannot ban the own
//! account. The module [`store`] shows how the batch of the store protects these rules.
//!
//! # A second factor for administrators
//!
//! A user with a global role must have a TOTP factor (TFA-8). At the next sign-in, a user with no
//! factor must enroll one. "Do not ask again on this device" has no effect for this user (TFA-5).
//! Thus the builder must also have the two-factor feature.
//!
//! # Bans
//!
//! A ban deletes the sessions of the user and stops each sign-in (ADM-2). After a correct
//! authentication, the user gets `account_disabled` with the end time, but not the reason. The API
//! keys of the user do not operate during the ban.
#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )
)]

mod access;
mod api;
mod bans;
mod config;
mod feature;
mod page;
mod policy;
pub mod store;
mod support;
mod types;
mod users;

pub use api::{Admin, AuthAdmin, UserChanges, UserQuery};
pub use config::AdminConfig;
pub use feature::{
    AdminFeature, BanUser, ChangeUser, CountUsers, GetUser, ListUsers, SetGlobalRoles, UnbanUser,
};
pub use pqauth_access::{ADMIN_RESOURCES, AccessControl, AccessError, Permission, PermissionSet};
pub use types::{
    BanOutput, BanUserInput, Change, ChangeUserInput, CountUsersInput, Flag, Given, Limit,
    ListUsersInput, SetRolesInput, UserCount, UserDetails, UserInput, UserItem, UserList,
};
