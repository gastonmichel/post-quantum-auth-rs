//! The configuration of the organizations (ACC-1, ORG-4, ARC-10).

use core::fmt;
use std::sync::Arc;

use pqauth_access::{AccessControl, Permission};
use pqauth_core::ConfigProblem;
use pqauth_core::feature::FeatureId;
use pqauth_core::ports::{BoxFuture, MaybeSend, MaybeSync};
use pqauth_types::UserId;

use crate::store::OWNER;

/// The default maximum count of organizations that one user owns (ORG-4).
pub const DEFAULT_MAX_OWNED: u32 = 5;

/// The minimum count of characters of a slug (ORG-4).
pub const MIN_SLUG_LEN: usize = 3;

/// The maximum count of characters of a slug (ORG-4).
pub const MAX_SLUG_LEN: usize = 48;

/// The slugs that no organization can have by default (ORG-4).
///
/// An application often uses the slug in a path or in the name of a host. Thus the list has the
/// names that a page of the application, a route or a service can have.
pub const DEFAULT_RESERVED_SLUGS: &[&str] = &[
    "about",
    "account",
    "accounts",
    "admin",
    "administrator",
    "api",
    "app",
    "assets",
    "auth",
    "billing",
    "blog",
    "dashboard",
    "docs",
    "help",
    "invitations",
    "invite",
    "login",
    "logout",
    "mail",
    "new",
    "null",
    "oauth",
    "organization",
    "organizations",
    "pricing",
    "public",
    "root",
    "security",
    "settings",
    "signin",
    "sign-in",
    "signout",
    "sign-out",
    "signup",
    "sign-up",
    "static",
    "status",
    "support",
    "system",
    "undefined",
    "user",
    "users",
    "www",
];

/// The callback of the application that examines a global permission of a user (ORG-4).
///
/// The feature calls it when a user creates an organization and the configuration has
/// [`Creators::WithPermission`]. The callback has the time limit of the hooks (ARC-8). If it
/// fails or does not answer in time, the server refuses the request with `unavailable`.
pub trait GlobalPermissions: MaybeSend + MaybeSync {
    /// Gives `true` if `user` has the global permission `permission` at this time.
    fn has_permission<'a>(
        &'a self,
        user: UserId,
        permission: &'a Permission,
    ) -> BoxFuture<'a, Result<bool, GlobalPermissionsError>>;
}

/// The application cannot examine the global permission of the user.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GlobalPermissionsError;

impl fmt::Display for GlobalPermissionsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the callback did not examine the global permission of the user")
    }
}

impl std::error::Error for GlobalPermissionsError {}

/// The users who can create an organization (ORG-4).
#[derive(Clone, Default)]
#[non_exhaustive]
pub enum Creators {
    /// Each user.
    AnyUser,
    /// Each user with a verified email address. This is the default.
    #[default]
    VerifiedUsers,
    /// Each user with the global permission.
    WithPermission {
        /// The permission, for example `organization:create`.
        permission: Permission,
        /// The callback of the application.
        source: Arc<dyn GlobalPermissions>,
    },
}

impl fmt::Debug for Creators {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AnyUser => f.write_str("AnyUser"),
            Self::VerifiedUsers => f.write_str("VerifiedUsers"),
            Self::WithPermission { permission, .. } => f
                .debug_struct("WithPermission")
                .field("permission", permission)
                .finish_non_exhaustive(),
        }
    }
}

/// The configuration of the organizations feature.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct OrganizationsConfig {
    /// The resources and the roles of an organization (ACC-1). The role `owner` must exist.
    ///
    /// The default is [`AccessControl::for_organizations`]. Do not use the value of the global
    /// roles here.
    pub access: AccessControl,
    /// The users who can create an organization (ORG-4).
    pub creators: Creators,
    /// The maximum count of active organizations that a user owns when the user creates one
    /// (ORG-4). The default is 5.
    pub max_owned: u32,
    /// The slugs that no organization can have (ORG-4). The default is
    /// [`DEFAULT_RESERVED_SLUGS`].
    pub reserved_slugs: Vec<String>,
}

impl Default for OrganizationsConfig {
    fn default() -> Self {
        let reserved = DEFAULT_RESERVED_SLUGS.iter();
        Self {
            access: AccessControl::for_organizations(),
            creators: Creators::default(),
            max_owned: DEFAULT_MAX_OWNED,
            reserved_slugs: reserved.map(|slug| (*slug).to_owned()).collect(),
        }
    }
}

impl OrganizationsConfig {
    /// Gives each problem of the values (ARC-10).
    pub(crate) fn problems(&self) -> Vec<ConfigProblem> {
        let mut settings = Vec::new();
        if self.access.grant_permissions([OWNER]).is_err() {
            settings.push("access");
        }
        if self.max_owned == 0 {
            settings.push("max_owned");
        }
        // A text that no slug can have has no effect. It is an error of the operator.
        if !self.reserved_slugs.iter().all(|slug| has_slug_form(slug)) {
            settings.push("reserved_slugs");
        }
        settings
            .into_iter()
            .map(|setting| ConfigProblem::SettingOutOfRange {
                feature: FeatureId::Organizations,
                setting,
            })
            .collect()
    }
}

/// Gives `true` for 3 to 48 lower-case ASCII letters, digits and hyphens (ORG-4). The first and
/// the last character is not a hyphen.
pub(crate) fn has_slug_form(slug: &str) -> bool {
    (MIN_SLUG_LEN..=MAX_SLUG_LEN).contains(&slug.len())
        && slug
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !slug.starts_with('-')
        && !slug.ends_with('-')
}

#[cfg(test)]
mod tests {
    use super::*;
    use pqauth_access::RoleBuilder;

    fn settings(change: impl FnOnce(&mut OrganizationsConfig)) -> Vec<&'static str> {
        let mut config = OrganizationsConfig::default();
        change(&mut config);
        let problems = config.problems().into_iter();
        problems
            .map(|problem| match problem {
                ConfigProblem::SettingOutOfRange {
                    feature: FeatureId::Organizations,
                    setting,
                } => setting,
                other => panic!("{other:?}"),
            })
            .collect()
    }

    #[test]
    fn org_4_the_defaults_are_verified_users_and_5_organizations() {
        let config = OrganizationsConfig::default();
        assert!(matches!(config.creators, Creators::VerifiedUsers));
        assert_eq!(config.max_owned, 5);
        assert_eq!(config.access, AccessControl::for_organizations());
        assert!(config.reserved_slugs.contains(&String::from("admin")));
        assert_eq!(settings(|_| {}), [""; 0]);
    }

    #[test]
    fn acc_1_the_role_owner_must_exist() {
        let with_role = |name: &str| {
            let name = name.to_owned();
            settings(move |config| {
                let access = AccessControl::builder().role(&name, RoleBuilder::all);
                config.access = access.build().unwrap();
            })
        };
        assert_eq!(with_role("admin"), ["access"]);
        assert_eq!(with_role("owner"), [""; 0]);
    }

    #[test]
    fn org_4_the_maximum_count_is_not_zero_and_a_reserved_slug_has_the_form_of_a_slug() {
        assert_eq!(settings(|config| config.max_owned = 0), ["max_owned"]);
        for slug in ["ab", "Admin", "a b", "é12", &"a".repeat(49)] {
            let problems = settings(|config| config.reserved_slugs.push(slug.to_owned()));
            assert_eq!(problems, ["reserved_slugs"], "{slug}");
        }
    }

    #[test]
    fn org_4_a_reserved_slug_does_not_start_or_end_with_a_hyphen() {
        for slug in ["-acme", "acme-"] {
            let problems = settings(|config| config.reserved_slugs.push(slug.to_owned()));
            assert_eq!(problems, ["reserved_slugs"], "{slug}");
        }
        let permitted = settings(|config| config.reserved_slugs.push(String::from("ac--me")));
        assert_eq!(permitted, [""; 0]);
    }
}
