//! The configuration of the API keys (AKY-1).

use core::fmt;
use core::time::Duration;
use std::sync::Arc;

use pqauth_access::PermissionSet;
use pqauth_core::ConfigProblem;
use pqauth_core::feature::FeatureId;

use crate::permissions::UserPermissions;

/// The minimum life of a key (AKY-1).
pub const MIN_LIFETIME: Duration = Duration::from_mins(5);
/// The default life of a key (AKY-1).
pub const DEFAULT_LIFETIME: Duration = Duration::from_hours(90 * 24);
/// The default maximum life of a key (AKY-1).
pub const DEFAULT_MAX_LIFETIME: Duration = Duration::from_hours(365 * 24);
/// The default maximum count of keys for one owner (AKY-1).
pub const DEFAULT_MAX_KEYS: u32 = 50;

/// The highest value of [`ApiKeysConfig::max_lifetime`]: 100 years. A longer life is the
/// option "no expiry".
const LONGEST_LIFETIME: Duration = Duration::from_hours(36_500 * 24);

/// The source of the permissions of a user (AKY-1).
#[derive(Clone)]
pub(crate) enum PermissionSource {
    Callback(Arc<dyn UserPermissions>),
    Fixed(PermissionSet),
}

/// The configuration of the API keys.
///
/// Use [`ApiKeysConfig::with_permissions`] or [`ApiKeysConfig::with_fixed_permissions`].
/// The default value has no source of permissions, and `build` then gives an error (AKY-1).
#[derive(Clone)]
#[non_exhaustive]
pub struct ApiKeysConfig {
    pub(crate) permissions: Option<PermissionSource>,
    /// The life of a key when the user selects no expiry time. The default is 90 days.
    pub default_lifetime: Duration,
    /// The maximum life that a user can select. The default is 365 days.
    pub max_lifetime: Duration,
    /// `true` if a user can select "no expiry". The default is `false`.
    ///
    /// Do not set this value without a reason. A lost key with no expiry gives access until a
    /// person revokes it.
    pub allow_no_expiry: bool,
    /// The maximum count of keys for one owner. The default is 50. An expired key counts until
    /// the maintenance call or the owner deletes it.
    pub max_keys: u32,
}

impl Default for ApiKeysConfig {
    fn default() -> Self {
        Self {
            permissions: None,
            default_lifetime: DEFAULT_LIFETIME,
            max_lifetime: DEFAULT_MAX_LIFETIME,
            allow_no_expiry: false,
            max_keys: DEFAULT_MAX_KEYS,
        }
    }
}

impl ApiKeysConfig {
    /// Makes a configuration with the callback for the permissions of a user (AKY-1).
    ///
    /// The feature calls it when a user gives scopes to a key, and at each request with a key
    /// of a user.
    pub fn with_permissions(permissions: impl UserPermissions + 'static) -> Self {
        Self {
            permissions: Some(PermissionSource::Callback(Arc::new(permissions))),
            ..Self::default()
        }
    }

    /// Makes a configuration in which each user has the same permissions (AKY-1).
    #[must_use]
    pub fn with_fixed_permissions(permissions: PermissionSet) -> Self {
        Self {
            permissions: Some(PermissionSource::Fixed(permissions)),
            ..Self::default()
        }
    }

    /// Gives each problem of the configuration (ARC-10).
    pub(crate) fn problems(&self) -> Vec<ConfigProblem> {
        let mut settings = Vec::new();
        if self.permissions.is_none() {
            settings.push("permissions");
        }
        if !(MIN_LIFETIME..=LONGEST_LIFETIME).contains(&self.max_lifetime) {
            settings.push("max_lifetime");
        }
        if !(MIN_LIFETIME..=self.max_lifetime.max(MIN_LIFETIME)).contains(&self.default_lifetime) {
            settings.push("default_lifetime");
        }
        if self.max_keys == 0 {
            settings.push("max_keys");
        }
        settings
            .into_iter()
            .map(|setting| ConfigProblem::SettingOutOfRange {
                feature: FeatureId::ApiKeys,
                setting,
            })
            .collect()
    }
}

impl fmt::Debug for ApiKeysConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ApiKeysConfig")
            .field("permissions", &self.permissions.is_some())
            .field("default_lifetime", &self.default_lifetime)
            .field("max_lifetime", &self.max_lifetime)
            .field("allow_no_expiry", &self.allow_no_expiry)
            .field("max_keys", &self.max_keys)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn settings(config: &ApiKeysConfig) -> Vec<&'static str> {
        let problems = config.problems().into_iter();
        problems
            .map(|problem| match problem {
                ConfigProblem::SettingOutOfRange {
                    feature: FeatureId::ApiKeys,
                    setting,
                } => setting,
                other => panic!("{other:?}"),
            })
            .collect()
    }

    fn fixed() -> ApiKeysConfig {
        ApiKeysConfig::with_fixed_permissions(PermissionSet::default())
    }

    #[test]
    fn aky_1_the_defaults_are_90_days_365_days_50_keys_and_no_option_for_no_expiry() {
        let config = fixed();
        assert_eq!(config.default_lifetime, Duration::from_hours(90 * 24));
        assert_eq!(config.max_lifetime, Duration::from_hours(365 * 24));
        assert_eq!(config.max_keys, 50);
        assert!(!config.allow_no_expiry);
        assert_eq!(settings(&config), [""; 0]);
    }

    #[test]
    fn aky_1_without_a_source_of_permissions_the_feature_cannot_start() {
        assert_eq!(settings(&ApiKeysConfig::default()), ["permissions"]);
    }

    #[test]
    fn aky_1_a_life_is_a_minimum_of_5_minutes_and_the_default_is_not_above_the_maximum() {
        let with = |default, max| {
            let mut config = fixed();
            config.default_lifetime = Duration::from_secs(default);
            config.max_lifetime = Duration::from_secs(max);
            settings(&config)
        };
        assert_eq!(with(300, 300), [""; 0]);
        assert_eq!(with(299, 300), ["default_lifetime"]);
        assert_eq!(with(301, 300), ["default_lifetime"]);
        assert_eq!(with(300, 299), ["max_lifetime"]);
        assert_eq!(with(300, u64::MAX), ["max_lifetime"]);
    }

    #[test]
    fn aky_1_the_maximum_count_of_keys_is_not_zero() {
        let mut config = fixed();
        config.max_keys = 0;
        assert_eq!(settings(&config), ["max_keys"]);
    }
}
