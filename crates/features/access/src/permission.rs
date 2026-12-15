//! The permission: one action on one resource (ACC-1).

use core::fmt;
use core::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer, de};

use crate::{Action, Resource};

/// One action on one resource (ACC-1). The text form is `resource:action`.
///
/// A permission from a text has a correct form, but it is possible that no resource
/// definition has it. A check gives `false` for such a permission.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Permission {
    resource: Resource,
    action: Action,
}

impl Permission {
    /// Makes the permission for `action` on `resource`.
    #[must_use]
    pub fn new(resource: Resource, action: Action) -> Self {
        Self { resource, action }
    }
}

impl fmt::Display for Permission {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.resource, self.action)
    }
}

impl FromStr for Permission {
    type Err = PermissionError;

    fn from_str(text: &str) -> Result<Self, PermissionError> {
        let (resource, action) = text.split_once(':').ok_or(PermissionError)?;
        Ok(Self {
            resource: resource.parse().map_err(|_| PermissionError)?,
            action: action.parse().map_err(|_| PermissionError)?,
        })
    }
}

impl Serialize for Permission {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Permission {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer)?
            .parse()
            .map_err(de::Error::custom)
    }
}

/// The text is not a permission in the form `resource:action` (ACC-1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PermissionError;

impl fmt::Display for PermissionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a permission has the form resource:action, with two valid names")
    }
}

impl std::error::Error for PermissionError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn acc_1_a_permission_has_the_text_form_resource_colon_action() {
        let permission = Permission::new("api_key".parse().unwrap(), "create".parse().unwrap());
        assert_eq!(permission.to_string(), "api_key:create");
        assert_eq!("api_key:create".parse(), Ok(permission));
    }

    #[test]
    fn acc_1_a_permission_text_with_an_incorrect_form_is_refused() {
        for text in [
            "",
            ":",
            "project",
            "project:",
            ":read",
            "project:read:all",
            "project: read",
            "project:*",
            "Project:read",
            "project.read",
        ] {
            assert_eq!(text.parse::<Permission>(), Err(PermissionError), "{text:?}");
        }
    }

    #[test]
    fn acc_1_a_permission_is_its_text_in_json() {
        let permission: Permission = "project:read".parse().unwrap();
        let json = serde_json::to_string(&permission).unwrap();
        assert_eq!(json, "\"project:read\"");
        assert_eq!(
            serde_json::from_str::<Permission>(&json).unwrap(),
            permission
        );
        assert!(serde_json::from_str::<Permission>("\"project\"").is_err());
    }
}
