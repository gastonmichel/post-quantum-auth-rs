//! The built-in resources of pqauth (ACC-1).

/// The resources of the organizations feature, with their actions (ACC-1).
///
/// Give this value to [`AccessControlBuilder::resources`](crate::AccessControlBuilder::resources).
pub const ORGANIZATION_RESOURCES: &[(&str, &[&str])] = &[
    ("organization", &["update", "delete"]),
    ("member", &["update", "delete"]),
    ("invitation", &["create", "cancel"]),
    ("role", &["create", "read", "update", "delete"]),
    ("api_key", &["create", "read", "update", "delete"]),
];

/// The resources of the admin feature, with their actions (ACC-1, ADM-1).
///
/// Give this value to [`AccessControlBuilder::resources`](crate::AccessControlBuilder::resources).
///
/// Use two different [`AccessControl`](crate::AccessControl) values: one for the global roles
/// and one for the roles of an organization. Give this list only to the value for the global
/// roles. Thus `all()` for the owner of an organization gives no permission on the users of
/// the deployment.
///
/// Do not put this list and [`ORGANIZATION_RESOURCES`] in one builder. The two lists define
/// the resource `organization`, and `build` then gives the problem
/// [`DuplicateResource`](crate::AccessProblem::DuplicateResource).
pub const ADMIN_RESOURCES: &[(&str, &[&str])] = &[
    (
        "user",
        &[
            "list",
            "create",
            "get",
            "update",
            "delete",
            "restore",
            "purge",
            "set_role",
            "ban",
            "reset_password",
            "reset_factors",
        ],
    ),
    ("session", &["list", "revoke"]),
    ("organization", &["restore", "purge"]),
];

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{AccessControl, AccessProblem, RoleBuilder};

    /// Gives the permissions of a role that has each permission of `resources`.
    fn all(resources: &[(&str, &[&str])]) -> serde_json::Value {
        let ac = AccessControl::builder()
            .resources(resources)
            .role("owner", RoleBuilder::all)
            .build()
            .unwrap();
        serde_json::to_value(ac.held_permissions(["owner"])).unwrap()
    }

    #[test]
    fn acc_1_the_resources_for_organizations_have_the_actions_of_the_records() {
        assert_eq!(
            all(ORGANIZATION_RESOURCES),
            serde_json::json!([
                "api_key:create",
                "api_key:delete",
                "api_key:read",
                "api_key:update",
                "invitation:cancel",
                "invitation:create",
                "member:delete",
                "member:update",
                "organization:delete",
                "organization:update",
                "role:create",
                "role:delete",
                "role:read",
                "role:update",
            ])
        );
    }

    #[test]
    fn acc_1_the_resources_for_admin_have_the_actions_of_the_admin_routes() {
        assert_eq!(
            all(ADMIN_RESOURCES),
            serde_json::json!([
                "organization:purge",
                "organization:restore",
                "session:list",
                "session:revoke",
                "user:ban",
                "user:create",
                "user:delete",
                "user:get",
                "user:list",
                "user:purge",
                "user:reset_factors",
                "user:reset_password",
                "user:restore",
                "user:set_role",
                "user:update",
            ])
        );
    }

    #[test]
    fn acc_1_one_builder_cannot_have_the_two_lists_of_resources() {
        let error = AccessControl::builder()
            .resources(ORGANIZATION_RESOURCES)
            .resources(ADMIN_RESOURCES)
            .role("owner", RoleBuilder::all)
            .build()
            .unwrap_err();
        assert_eq!(
            error.problems(),
            [AccessProblem::DuplicateResource {
                resource: "organization".into()
            }]
        );
    }
}
