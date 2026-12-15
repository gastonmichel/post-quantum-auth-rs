# pqauth-access

This crate is the permission engine of pqauth (ACC-1). A permission is a pair `resource:action`. A role is a set of permissions.

The organizations feature, the admin feature and the API-key scopes use this crate. The facade has no feature for it (WS-3).

## What the crate does

- It validates the definitions of the resources and the roles. One error gives all the problems (ARC-10).
- It examines if the roles of a caller give a permission. The default result is deny.
- It compares two sets of permissions. Thus a feature can enforce the rule "cannot grant what you do not hold" (ORG-3, ORG-4, AKY-1).
- It gives the built-in resources as two separate lists: `ORGANIZATION_RESOURCES` and `ADMIN_RESOURCES`. Do not put the two lists in one builder.
- It gives the role definitions for the capabilities document (API-9).

## What the crate does not do

- It has no storage, no route and no async code.
- It has no negative grants. A rule `except` makes the set of its own role smaller, and it has no effect on a different role.
- It does not know the user. The caller gives the names of the roles.

## Global roles and roles of an organization

Use two different `AccessControl` values:

- The value for the roles of an organization has `ORGANIZATION_RESOURCES`.
- The value for the global roles has `ADMIN_RESOURCES`.

Thus `all()` for the owner of an organization gives no permission on the users of the deployment.

The two lists define the resource `organization` with different actions. If one builder has the two lists, `build` gives the problem `DuplicateResource`.

## Roles that the code does not have

The database can hold the name of a role that the code does not have now. The crate has two functions for this difference:

- `held_permissions` is for the person who does the action. An unknown role gives no permission.
- `grant_permissions` is for the roles that this person wants to grant. An unknown role is an error.

Do not use `held_permissions` for the roles to grant. An empty set is a subset of each set, and thus each person can grant an unknown role.
