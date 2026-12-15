//! API keys for a user and for each other principal (AKY-1, AKY-3).
//!
//! A key is a bearer secret. It starts with `pqk_`, and the client sends it in the header
//! `Authorization: Bearer`. The store has only its digest. The server shows the key one time,
//! in the response of the creation.
//!
//! # The setup
//!
//! The application gives the permissions of a user. Implement [`UserPermissions`], or use one
//! fixed set for all users. Without one of the two, the feature cannot start.
//!
//! ```
//! use pqauth_api_keys::{ApiKeysConfig, PermissionSet};
//!
//! let permissions = ["project:read", "project:update"];
//! let permissions: Result<PermissionSet, _> = permissions.iter().map(|p| p.parse()).collect();
//! let mut config = ApiKeysConfig::with_fixed_permissions(permissions.unwrap_or_default());
//! config.max_keys = 10;
//! ```
//!
//! # What a key can do
//!
//! A key has scopes in the form `resource:action`. At each request, a key of a user has only
//! the scopes that the user also has at that time. A route of the application reads the bearer
//! with [`Cx::bearer`](pqauth_core::Cx::bearer) and examines
//! [`BearerPermissions::permissions`]. The routes of pqauth that must have a session refuse a
//! key with `permission_denied`.
//!
//! The owner of a key can be a principal that is not a user. A route that must have a user
//! examines the kind with [`KeyOwner::user`](pqauth_core::contracts::KeyOwner::user).
//!
//! # A new password keeps the keys
//!
//! A password reset, a password change and a denied sign-in do not revoke a key (AKY-1). The
//! message `PasswordChanged` gives the count of the active keys. A user who thinks that a
//! different person had access must also revoke the keys.
//!
//! # The maintenance call
//!
//! [`Auth::maintenance`](pqauth_core::Auth::maintenance) sends the notice `ApiKeyExpiring` 7
//! days before a key expires. It also deletes each key that expired 30 days ago. If the
//! application does not call it, a key expires at the same time, but with no notice.
#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )
)]

mod config;
mod expiry;
mod feature;
mod keys;
mod permissions;
mod resolver;
pub mod store;
mod support;
mod types;

pub use config::{
    ApiKeysConfig, DEFAULT_LIFETIME, DEFAULT_MAX_KEYS, DEFAULT_MAX_LIFETIME, MIN_LIFETIME,
};
pub use feature::{
    ApiKeysFeature, ChangeApiKey, ChangePrincipalApiKey, CreateApiKey, CreatePrincipalApiKey,
    GetApiKey, GetIdentity, GetPrincipalApiKey, ListApiKeys, ListPrincipalApiKeys, RevokeApiKey,
    RevokePrincipalApiKey,
};
pub use pqauth_access::{Permission, PermissionSet};
pub use pqauth_core::contracts::{Bearer, KeyOwner};

pub use permissions::{BearerPermissions, PermissionsError, UserPermissions};
pub use types::{
    ApiKeyList, ApiKeyOutput, Change, ChangeKeyInput, ChangePrincipalKeyInput, CreateKeyInput,
    CreatePrincipalKeyInput, CreatedKey, Given, IdInput, IdentityOutput, KeySecret,
    PrincipalKeyInput, PrincipalOutput,
};
