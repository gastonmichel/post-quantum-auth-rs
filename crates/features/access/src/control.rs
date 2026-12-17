//! The definitions of the resources and the roles, and the checks (ACC-1).

use core::fmt;
use std::collections::{BTreeMap, BTreeSet};

use serde::Serialize;

use crate::problem::{AccessError, AccessProblem};
use crate::{Action, Permission, PermissionSet, Resource, RoleName, name};

/// A role: a name and a set of permissions (ACC-1).
///
/// The serialized form has the fields `name` and `permissions`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Role {
    name: RoleName,
    #[serde(rename = "permissions")]
    grants: PermissionSet,
}

impl Role {
    /// Gives the name of the role, for the capabilities document (API-9).
    #[must_use]
    pub fn name(&self) -> &str {
        self.name.as_str()
    }

    /// Gives the texts of the permissions in alphabetical sequence, for the capabilities
    /// document (API-9).
    #[must_use]
    pub fn permissions(&self) -> Vec<String> {
        self.grants.0.iter().map(ToString::to_string).collect()
    }
}

/// The resources with their actions, and the roles with their permissions (ACC-1).
///
/// Each check is a pure function. The default result is deny.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccessControl {
    roles: BTreeMap<RoleName, Role>,
}

impl AccessControl {
    /// Starts a builder with no resource and no role.
    pub fn builder() -> AccessControlBuilder {
        AccessControlBuilder::default()
    }

    /// Gives the resources of [`ORGANIZATION_RESOURCES`](crate::ORGANIZATION_RESOURCES) with
    /// the [default roles](AccessControlBuilder::organization_roles) of an organization.
    #[must_use]
    pub fn for_organizations() -> Self {
        let definitions = Self::builder()
            .resources(crate::ORGANIZATION_RESOURCES)
            .organization_roles()
            .build();
        // The definitions are constant, and a test examines them. With no role, each check
        // gives deny.
        definitions.unwrap_or_else(|_| Self {
            roles: BTreeMap::new(),
        })
    }

    /// Gives the resources of [`ADMIN_RESOURCES`](crate::ADMIN_RESOURCES) with the one default
    /// global role: `admin` has each permission (ADM-1).
    #[must_use]
    pub fn for_administrators() -> Self {
        let definitions = Self::builder()
            .resources(crate::ADMIN_RESOURCES)
            .role("admin", RoleBuilder::all)
            .build();
        // As for the organizations: the definitions are constant, and a test examines them.
        definitions.unwrap_or_else(|_| Self {
            roles: BTreeMap::new(),
        })
    }

    /// Gives `true` if one or more of the roles have the permission (ACC-1).
    ///
    /// A role name that the definitions do not have gives no permission, because the
    /// database can hold a role that the code does not have now. A permission that the
    /// definitions do not have gives `false` for each role.
    pub fn allows<I>(&self, roles: I, permission: &Permission) -> bool
    where
        I: IntoIterator<Item: AsRef<str>>,
    {
        roles
            .into_iter()
            .filter_map(|role| self.roles.get(role.as_ref()))
            .any(|role| role.grants.contains(permission))
    }

    /// Gives the permissions that a person with these roles holds (ACC-1).
    ///
    /// The permissions of the roles add together. A role name that the definitions do
    /// not have gives no permission. Do not use this function for the roles that a person
    /// wants to grant. Use [`grant_permissions`](Self::grant_permissions) for them.
    pub fn held_permissions<I>(&self, roles: I) -> PermissionSet
    where
        I: IntoIterator<Item: AsRef<str>>,
    {
        roles
            .into_iter()
            .filter_map(|role| self.roles.get(role.as_ref()))
            .flat_map(|role| role.grants.0.iter().cloned())
            .collect()
    }

    /// Gives the permissions of the roles that a person wants to grant (ORG-3, ORG-4).
    ///
    /// Compare the result with [`held_permissions`](Self::held_permissions) of that
    /// person through [`PermissionSet::is_subset`].
    ///
    /// # Errors
    ///
    /// Returns [`UnknownRole`] if the definitions do not have one of the roles. An empty
    /// set is a subset of each set. Thus, without this error, each person can grant an
    /// unknown role.
    pub fn grant_permissions<I>(&self, roles: I) -> Result<PermissionSet, UnknownRole>
    where
        I: IntoIterator<Item: AsRef<str>>,
    {
        let mut permissions = BTreeSet::new();
        for role in roles {
            let role = self.roles.get(role.as_ref()).ok_or(UnknownRole)?;
            permissions.extend(role.grants.0.iter().cloned());
        }
        Ok(PermissionSet(permissions))
    }

    /// Gives the role definitions for the capabilities document (API-9).
    ///
    /// The sequence is the alphabetical sequence of the role names. It does not depend on
    /// the sequence in the builder.
    #[must_use]
    pub fn roles(&self) -> Vec<&Role> {
        self.roles.values().collect()
    }
}

/// A role to grant is not in the definitions (ORG-3, ORG-4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UnknownRole;

impl fmt::Display for UnknownRole {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a role to grant is not in the role definitions")
    }
}

impl std::error::Error for UnknownRole {}

/// The actions of one resource, as the application gave them.
#[derive(Clone, Debug)]
struct Actions {
    resource: String,
    actions: Vec<String>,
}

impl Actions {
    fn new<I>(resource: &str, actions: I) -> Self
    where
        I: IntoIterator<Item: AsRef<str>>,
    {
        Self {
            resource: resource.to_owned(),
            actions: actions
                .into_iter()
                .map(|action| action.as_ref().to_owned())
                .collect(),
        }
    }
}

/// The builder of [`AccessControl`] (ACC-1).
#[derive(Clone, Debug, Default)]
#[must_use = "the builder has no effect before a call of build"]
pub struct AccessControlBuilder {
    resources: Vec<Actions>,
    roles: Vec<(String, RoleBuilder)>,
}

impl AccessControlBuilder {
    /// Adds a resource with its actions.
    pub fn resource<I>(mut self, name: &str, actions: I) -> Self
    where
        I: IntoIterator<Item: AsRef<str>>,
    {
        self.resources.push(Actions::new(name, actions));
        self
    }

    /// Adds each resource of a list, for example
    /// [`ORGANIZATION_RESOURCES`](crate::ORGANIZATION_RESOURCES).
    pub fn resources(self, resources: &[(&str, &[&str])]) -> Self {
        resources.iter().fold(self, |builder, (name, actions)| {
            builder.resource(name, *actions)
        })
    }

    /// Adds a role. The function `rules` gives the permissions of the role.
    ///
    /// The sequence of the resources and the roles in the builder has no effect.
    pub fn role(mut self, name: &str, rules: impl FnOnce(RoleBuilder) -> RoleBuilder) -> Self {
        self.roles
            .push((name.to_owned(), rules(RoleBuilder::default())));
        self
    }

    /// Adds the default roles of an organization (ACC-1).
    ///
    /// The builder must also have [`ORGANIZATION_RESOURCES`](crate::ORGANIZATION_RESOURCES).
    ///
    /// - `owner` has each permission, also of the resources of the application.
    /// - `admin` has each permission except `organization:delete`.
    /// - `member` has `member:read`. Thus each member can see the list of the members.
    pub fn organization_roles(self) -> Self {
        self.role("owner", RoleBuilder::all)
            .role("admin", |r| r.all().except("organization", ["delete"]))
            .role("member", |r| r.allow("member", ["read"]))
    }

    /// Validates the definitions.
    ///
    /// # Errors
    ///
    /// Returns an [`AccessError`] with all the problems, and not only the first one.
    pub fn build(self) -> Result<AccessControl, AccessError> {
        let mut problems = Vec::new();
        let definitions = Definitions::new(self.resources, &mut problems);
        let mut roles = BTreeMap::new();
        for (text, rules) in self.roles {
            if !name::is_valid(&text) {
                problems.push(AccessProblem::InvalidRole { role: text.clone() });
            }
            let name = RoleName::unchecked(&text);
            let grants = definitions.grants(&text, rules, &mut problems);
            let role = Role {
                name: name.clone(),
                grants,
            };
            if roles.insert(name, role).is_some() {
                problems.push(AccessProblem::DuplicateRole { role: text });
            }
        }
        if problems.is_empty() {
            Ok(AccessControl { roles })
        } else {
            Err(AccessError { problems })
        }
    }
}

/// The permission of each action of each resource, by the text of the names.
///
/// The map also keeps a name that is not valid. Thus a role rule with that name gives no
/// second problem. `build` discards the map when there is a problem.
struct Definitions(BTreeMap<String, BTreeMap<String, Permission>>);

impl Definitions {
    fn new(resources: Vec<Actions>, problems: &mut Vec<AccessProblem>) -> Self {
        let mut definitions = BTreeMap::<String, BTreeMap<String, Permission>>::new();
        for Actions { resource, actions } in resources {
            if !name::is_valid(&resource) {
                problems.push(AccessProblem::InvalidResource {
                    resource: resource.clone(),
                });
            }
            if definitions.contains_key(&resource) {
                problems.push(AccessProblem::DuplicateResource {
                    resource: resource.clone(),
                });
            }
            if actions.is_empty() {
                problems.push(AccessProblem::NoActions {
                    resource: resource.clone(),
                });
            }
            let name = Resource::unchecked(&resource);
            let mut permissions = BTreeMap::new();
            for action in actions {
                if !name::is_valid(&action) {
                    problems.push(AccessProblem::InvalidAction {
                        resource: resource.clone(),
                        action: action.clone(),
                    });
                }
                let permission = Permission::new(name.clone(), Action::unchecked(&action));
                if permissions.insert(action.clone(), permission).is_some() {
                    problems.push(AccessProblem::DuplicateAction {
                        resource: resource.clone(),
                        action,
                    });
                }
            }
            definitions.entry(resource).or_default().extend(permissions);
        }
        Self(definitions)
    }

    /// Gives the permissions of a role from its rules.
    fn grants(
        &self,
        role: &str,
        rules: RoleBuilder,
        problems: &mut Vec<AccessProblem>,
    ) -> PermissionSet {
        let mut grants = self.find(role, rules.allow, problems);
        if rules.all {
            grants.extend(self.0.values().flat_map(BTreeMap::values).cloned());
        }
        for permission in self.find(role, rules.except, problems) {
            grants.remove(&permission);
        }
        PermissionSet(grants)
    }

    /// Finds the permissions that the rules of a role name.
    fn find(
        &self,
        role: &str,
        rules: Vec<Actions>,
        problems: &mut Vec<AccessProblem>,
    ) -> BTreeSet<Permission> {
        let mut found = BTreeSet::new();
        for Actions { resource, actions } in rules {
            if actions.is_empty() {
                problems.push(AccessProblem::RuleWithoutActions {
                    role: role.to_owned(),
                    resource: resource.clone(),
                });
            }
            let Some(permissions) = self.0.get(&resource) else {
                problems.push(AccessProblem::UnknownResource {
                    role: role.to_owned(),
                    resource,
                });
                continue;
            };
            for action in actions {
                if let Some(permission) = permissions.get(&action) {
                    found.insert(permission.clone());
                } else {
                    problems.push(AccessProblem::UnknownAction {
                        role: role.to_owned(),
                        resource: resource.clone(),
                        action,
                    });
                }
            }
        }
        found
    }
}

/// The rules of one role in the builder (ACC-1).
#[derive(Clone, Debug, Default)]
#[must_use = "return the rules from the function of the role"]
pub struct RoleBuilder {
    all: bool,
    allow: Vec<Actions>,
    except: Vec<Actions>,
}

impl RoleBuilder {
    /// Adds each permission of each resource, also of a resource that the application
    /// adds after this role.
    pub fn all(mut self) -> Self {
        self.all = true;
        self
    }

    /// Adds permissions.
    pub fn allow<I>(mut self, resource: &str, actions: I) -> Self
    where
        I: IntoIterator<Item: AsRef<str>>,
    {
        self.allow.push(Actions::new(resource, actions));
        self
    }

    /// Removes permissions from this role.
    ///
    /// The sequence of the rules has no effect: this rule also removes a permission that
    /// a later rule of the same role adds. The result is only a smaller set. It is not a
    /// negative grant, thus a different role of the caller can give the permission.
    pub fn except<I>(mut self, resource: &str, actions: I) -> Self
    where
        I: IntoIterator<Item: AsRef<str>>,
    {
        self.except.push(Actions::new(resource, actions));
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::AccessProblem;

    const NONE: [&str; 0] = [];

    fn permission(text: &str) -> Permission {
        text.parse().unwrap()
    }

    /// The example of ACC-1, with more roles.
    fn example() -> AccessControl {
        AccessControl::builder()
            .resource("organization", ["update", "delete"])
            .role("owner", RoleBuilder::all)
            .role("admin", |r| r.all().except("organization", ["delete"]))
            .role("member", |r| r.allow("project", ["read"]))
            .role("editor", |r| r.allow("project", ["create", "update"]))
            .role("guest", |r| r)
            .resource("project", ["create", "read", "update", "delete"])
            .build()
            .unwrap()
    }

    const ROLES: [&str; 6] = ["owner", "admin", "member", "editor", "guest", "removed"];

    const PERMISSIONS: [&str; 7] = [
        "organization:update",
        "organization:delete",
        "project:create",
        "project:read",
        "project:update",
        "project:delete",
        "project:unknown",
    ];

    fn problems(builder: AccessControlBuilder) -> Vec<AccessProblem> {
        builder.build().unwrap_err().problems().to_vec()
    }

    fn view(ac: &AccessControl) -> serde_json::Value {
        serde_json::to_value(ac.roles()).unwrap()
    }

    #[test]
    fn acc_1_a_role_with_all_has_each_permission_of_each_resource() {
        // The example adds the resource `project` after the roles.
        let ac = example();
        for text in &PERMISSIONS[..6] {
            assert!(ac.allows(["owner"], &permission(text)), "{text}");
        }
    }

    #[test]
    fn acc_1_except_removes_only_its_permissions() {
        let ac = example();
        assert!(!ac.allows(["admin"], &permission("organization:delete")));
        assert!(ac.allows(["admin"], &permission("organization:update")));
        assert!(ac.allows(["admin"], &permission("project:delete")));
    }

    #[test]
    fn acc_1_allow_adds_only_its_permissions() {
        let ac = example();
        assert!(ac.allows(["member"], &permission("project:read")));
        for text in PERMISSIONS.iter().filter(|text| **text != "project:read") {
            assert!(!ac.allows(["member"], &permission(text)), "{text}");
        }
    }

    #[test]
    fn acc_1_the_sequence_of_the_rules_of_a_role_has_no_effect() {
        let ac = AccessControl::builder()
            .resource("project", ["read", "delete"])
            .role("a", |r| r.except("project", ["delete"]).all())
            .role("b", |r| {
                r.except("project", ["delete"])
                    .allow("project", ["read", "delete"])
            })
            .build()
            .unwrap();
        for role in ["a", "b"] {
            assert!(ac.allows([role], &permission("project:read")), "{role}");
            assert!(!ac.allows([role], &permission("project:delete")), "{role}");
        }
    }

    #[test]
    fn acc_1_except_in_one_role_is_not_a_negative_grant_for_a_different_role() {
        let ac = example();
        let delete = permission("organization:delete");
        assert!(ac.allows(["admin", "owner"], &delete));
        assert!(ac.allows(["owner", "admin"], &delete));
    }

    #[test]
    fn acc_1_the_default_result_is_deny() {
        let ac = example();
        let empty = AccessControl::builder().build().unwrap();
        for text in PERMISSIONS {
            assert!(!ac.allows(NONE, &permission(text)), "{text}");
            assert!(!ac.allows(["guest"], &permission(text)), "{text}");
            assert!(!empty.allows(["owner"], &permission(text)), "{text}");
        }
    }

    #[test]
    fn acc_1_an_unknown_role_gives_no_permission() {
        let ac = example();
        let read = permission("project:read");
        for role in ["removed", "", "Owner", "owner ", "owner,member", "*"] {
            assert!(!ac.allows([role], &read), "{role:?}");
            assert_eq!(ac.held_permissions([role]), PermissionSet::default());
            // The unknown role does not change the result of a known role.
            assert!(ac.allows([role, "member"], &read), "{role:?}");
        }
    }

    #[test]
    fn acc_1_an_unknown_permission_gives_false_for_a_role_with_all() {
        let ac = example();
        for text in ["project:unknown", "unknown:read", "organization:read"] {
            assert!(!ac.allows(["owner"], &permission(text)), "{text}");
        }
        assert!(ac.allows(["owner"], &permission("project:read")));
    }

    #[test]
    fn acc_1_the_permissions_of_the_roles_add_together() {
        let ac = example();
        assert_eq!(
            serde_json::to_value(ac.held_permissions(["member", "editor"])).unwrap(),
            serde_json::json!(["project:create", "project:read", "project:update"])
        );
        assert!(ac.allows(["member", "editor"], &permission("project:read")));
        assert!(ac.allows(["member", "editor"], &permission("project:create")));
        assert!(!ac.allows(["member", "editor"], &permission("project:delete")));
    }

    /// Gives each list of roles that the bits of `mask` select.
    fn selected(mask: usize) -> Vec<&'static str> {
        ROLES
            .into_iter()
            .enumerate()
            .filter(|(bit, _)| mask & (1 << bit) != 0)
            .map(|(_, role)| role)
            .collect()
    }

    #[test]
    fn acc_1_more_roles_never_remove_a_permission() {
        let ac = example();
        let mut allowed = 0;
        for mask in 0..1 << ROLES.len() {
            let roles = selected(mask);
            for text in PERMISSIONS {
                let permission = permission(text);
                if !ac.allows(&roles, &permission) {
                    continue;
                }
                allowed += 1;
                for role in ROLES {
                    let mut more = roles.clone();
                    more.push(role);
                    assert!(ac.allows(&more, &permission), "{more:?} {text}");
                }
            }
        }
        assert!(allowed > 0);
    }

    #[test]
    fn acc_1_the_sequence_of_the_roles_does_not_change_a_check() {
        let ac = example();
        for mask in 0..1 << ROLES.len() {
            let roles = selected(mask);
            for text in PERMISSIONS {
                let permission = permission(text);
                // The expected result has no sequence: one of the roles alone gives it.
                let expected = roles.iter().any(|role| match *role {
                    "owner" => text != "project:unknown",
                    "admin" => text != "project:unknown" && text != "organization:delete",
                    "member" => text == "project:read",
                    "editor" => text == "project:create" || text == "project:update",
                    _ => false,
                });
                for start in 0..roles.len().max(1) {
                    let mut turned = roles.clone();
                    turned.rotate_left(start);
                    assert_eq!(ac.allows(&turned, &permission), expected, "{turned:?}");
                    turned.reverse();
                    assert_eq!(ac.allows(&turned, &permission), expected, "{turned:?}");
                }
            }
        }
    }

    #[test]
    fn acc_1_a_check_agrees_with_the_set_of_held_permissions() {
        let ac = example();
        for mask in 0..1 << ROLES.len() {
            let roles = selected(mask);
            let held = ac.held_permissions(&roles);
            for text in PERMISSIONS {
                let permission = permission(text);
                assert_eq!(held.contains(&permission), ac.allows(&roles, &permission));
            }
        }
        assert!(
            ac.held_permissions(["owner"])
                .contains(&permission("project:read"))
        );
    }

    #[test]
    fn acc_1_an_inviter_cannot_give_a_role_with_more_permissions() {
        let ac = example();
        let can_grant = |inviter: &str, role: &str| {
            ac.grant_permissions([role])
                .unwrap()
                .is_subset(&ac.held_permissions([inviter]))
        };
        assert!(can_grant("owner", "owner"));
        assert!(can_grant("owner", "admin"));
        assert!(can_grant("admin", "admin"));
        assert!(can_grant("admin", "member"));
        assert!(!can_grant("admin", "owner"));
        assert!(!can_grant("member", "editor"));
    }

    #[test]
    fn acc_1_an_unknown_role_in_a_grant_is_an_error_and_not_an_empty_set() {
        let ac = example();
        assert_eq!(ac.grant_permissions(["removed"]), Err(UnknownRole));
        assert_eq!(
            ac.grant_permissions(["member", "removed"]),
            Err(UnknownRole)
        );
        assert_eq!(
            ac.grant_permissions(["removed", "member"]),
            Err(UnknownRole)
        );
        // A known role with no permission is not an error.
        assert_eq!(
            ac.grant_permissions(["guest"]),
            Ok(PermissionSet::default())
        );
        assert_eq!(
            ac.grant_permissions(["member", "editor"]),
            Ok(ac.held_permissions(["member", "editor"]))
        );
    }

    #[test]
    fn acc_1_a_scope_that_the_user_does_not_hold_is_refused() {
        let ac = example();
        let held = ac.held_permissions(["owner"]);
        let scopes = |text: &str| PermissionSet::from_iter([permission(text)]);
        assert!(scopes("project:read").is_subset(&held));
        assert!(!scopes("project:delete").is_subset(&ac.held_permissions(["member"])));
        // No definition has this permission. Thus the owner does not hold it.
        assert!(!scopes("project:unknown").is_subset(&held));
    }

    #[test]
    fn acc_1_the_view_of_the_role_definitions_has_a_stable_sequence() {
        let expected = serde_json::json!([
            { "name": "a", "permissions": [] },
            { "name": "b", "permissions": ["project:delete", "project:read"] },
            { "name": "c", "permissions": ["member:update", "project:delete", "project:read"] },
        ]);
        let first = AccessControl::builder()
            .resource("project", ["read", "delete"])
            .resource("member", ["update"])
            .role("c", RoleBuilder::all)
            .role("a", |r| r)
            .role("b", |r| r.allow("project", ["read", "delete"]))
            .build()
            .unwrap();
        let second = AccessControl::builder()
            .role("b", |r| r.allow("project", ["delete", "read"]))
            .role("c", RoleBuilder::all)
            .role("a", |r| r)
            .resource("member", ["update"])
            .resource("project", ["delete", "read"])
            .build()
            .unwrap();
        assert_eq!(view(&first), expected);
        assert_eq!(view(&second), expected);
    }

    #[test]
    fn acc_1_a_name_that_is_not_valid_is_a_problem() {
        let builder = AccessControl::builder()
            .resource("Project", ["read"])
            .resource("member", ["set-role"])
            .role("the owner", RoleBuilder::all);
        assert_eq!(
            problems(builder),
            [
                AccessProblem::InvalidResource {
                    resource: "Project".into()
                },
                AccessProblem::InvalidAction {
                    resource: "member".into(),
                    action: "set-role".into()
                },
                AccessProblem::InvalidRole {
                    role: "the owner".into()
                },
            ]
        );
    }

    #[test]
    fn acc_1_a_duplicate_definition_is_a_problem() {
        let builder = AccessControl::builder()
            .resource("project", ["read", "read"])
            .resource("project", ["delete"])
            .role("owner", RoleBuilder::all)
            // The rule names an action of the second definition. It gives no more problems.
            .role("owner", |r| r.allow("project", ["read", "delete"]));
        assert_eq!(
            problems(builder),
            [
                AccessProblem::DuplicateAction {
                    resource: "project".into(),
                    action: "read".into()
                },
                AccessProblem::DuplicateResource {
                    resource: "project".into()
                },
                AccessProblem::DuplicateRole {
                    role: "owner".into()
                },
            ]
        );
    }

    #[test]
    fn acc_1_an_unknown_name_in_a_role_rule_is_a_problem() {
        let builder = AccessControl::builder()
            .resource("project", ["read"])
            .role("member", |r| {
                r.allow("projects", ["read"]).allow("project", ["raed"])
            })
            .role("admin", |r| {
                r.all()
                    .except("organisation", ["delete"])
                    .except("project", ["delete"])
            });
        assert_eq!(
            problems(builder),
            [
                AccessProblem::UnknownResource {
                    role: "member".into(),
                    resource: "projects".into()
                },
                AccessProblem::UnknownAction {
                    role: "member".into(),
                    resource: "project".into(),
                    action: "raed".into()
                },
                AccessProblem::UnknownResource {
                    role: "admin".into(),
                    resource: "organisation".into()
                },
                AccessProblem::UnknownAction {
                    role: "admin".into(),
                    resource: "project".into(),
                    action: "delete".into()
                },
            ]
        );
    }

    #[test]
    fn acc_1_an_empty_list_of_actions_is_a_problem() {
        let builder = AccessControl::builder()
            .resource("project", NONE)
            .resource("member", ["update"])
            .role("admin", |r| r.all().except("member", NONE))
            .role("member", |r| r.allow("member", NONE));
        assert_eq!(
            problems(builder),
            [
                AccessProblem::NoActions {
                    resource: "project".into()
                },
                AccessProblem::RuleWithoutActions {
                    role: "admin".into(),
                    resource: "member".into()
                },
                AccessProblem::RuleWithoutActions {
                    role: "member".into(),
                    resource: "member".into()
                },
            ]
        );
    }

    #[test]
    fn arc_10_one_error_gives_all_the_problems() {
        let error = AccessControl::builder()
            .resource("Project", NONE)
            .role("Owner", |r| r.allow("unknown", ["read"]))
            .build()
            .unwrap_err();
        assert_eq!(error.problems().len(), 4);
        assert_eq!(
            error.to_string(),
            "the definitions of the permissions are not valid:\n\
             - the resource name \"Project\" is not valid\n\
             - the resource \"Project\" has no action\n\
             - the role name \"Owner\" is not valid\n\
             - the role \"Owner\" names the resource \"unknown\", but no definition has it"
        );
    }
}
