//! The lists of `OrganizationStore` for SQLite and D1 (ORG-1, ORG-2, ORG-4, STO-3, STO-15,
//! STO-18).
//!
//! The feature examines the rules of the roles, and then it calls the store. The first guards of a
//! list compare the roles that the feature read (ORG-4). Thus no different change can come between
//! the read and the write.
//!
//! The macro [`organization_store!`](crate::organization_store) makes the implementation of the
//! trait for a store that runs lists.

use core::fmt::Write as _;

use pqauth_core::store::StoreError;
use pqauth_core::user::{TableRows, User};
#[doc(hidden)]
pub use pqauth_organizations::store as types;
use pqauth_organizations::store::{
    Authority, Created, MemberPosition, MemberUpdate, Membership, OWNER, OrganizationChanges,
    StoredMember, StoredOrganization, Written,
};
use pqauth_types::{Email, OrganizationId, SessionId, Timestamp, UserId};

use crate::convert::{flag, id, optional_micros, optional_timestamp, text, timestamp};
use crate::list::{List, ListStore, changes_one, row, statement, write};
#[cfg(feature = "api-keys")]
use crate::purge_plan::ApiKeyCounts;

// The columns of the statements that give an organization. Each row has one role.
row! { OrganizationRow {
    id: String,
    name: String,
    slug: String,
    logo_url: Option<String>,
    created_at: i64,
    updated_at: i64,
    role: Option<String>,
} }
// The columns of the statements that give a member. Each row has one role.
row! { MemberRow {
    id: String,
    name: Option<String>,
    email: Option<String>,
    created_at: i64,
    role: Option<String>,
} }
row! { OwnerRow {
    id: String,
    name: Option<String>,
    email: Option<String>,
    email_verified_at: Option<i64>,
} }
row! { ExistsRow { exists: i64 } }
row! { ActiveRow { active: i64 } }
row! { MembersRow { members: i64 } }
row! { IdRow { id: String } }
row! { PreferenceRow { organization_id: String } }
row! { PurgeRow {
    organizations: i64,
    memberships: i64,
    membership_roles: i64,
    session_organizations: i64,
    invitations: i64,
    invitation_roles: i64,
} }

/// Gives each organization of `rows` with its roles. The rows of one organization are together.
fn memberships(rows: Vec<OrganizationRow>) -> Result<Vec<Membership>, StoreError> {
    let mut found: Vec<Membership> = Vec::new();
    for row in rows {
        let organization: OrganizationId = id(&row.id)?;
        match found.last_mut() {
            Some(last) if last.organization.id == organization => last.roles.extend(row.role),
            _ => found.push(Membership {
                organization: StoredOrganization {
                    id: organization,
                    name: row.name,
                    slug: row.slug,
                    logo_url: row.logo_url,
                    created_at: timestamp(row.created_at)?,
                    updated_at: timestamp(row.updated_at)?,
                },
                roles: row.role.into_iter().collect(),
            }),
        }
    }
    Ok(found)
}

/// Gives each member of `rows` with the roles. The rows of one member are together.
fn members(rows: Vec<MemberRow>) -> Result<Vec<StoredMember>, StoreError> {
    let mut found: Vec<StoredMember> = Vec::new();
    for row in rows {
        let user_id: UserId = id(&row.id)?;
        match found.last_mut() {
            Some(last) if last.user_id == user_id => last.roles.extend(row.role),
            _ => found.push(StoredMember {
                user_id,
                name: row.name,
                email: row.email.map(Email::new),
                roles: row.role.into_iter().collect(),
                created_at: timestamp(row.created_at)?,
            }),
        }
    }
    Ok(found)
}

/// Adds the guard that `user` is a member of the active organization with exactly the roles that
/// the feature examined (ORG-4).
pub(crate) fn compare_roles<T>(
    list: &mut List<T>,
    organization: OrganizationId,
    user: UserId,
    roles: &[String],
    otherwise: Result<T, StoreError>,
) {
    // The form of the roles in member_has_roles.sql.
    let mut expected = String::new();
    for (index, role) in roles.iter().enumerate() {
        if index > 0 {
            expected.push(',');
        }
        for byte in role.bytes() {
            // A write to a text gives no error.
            let _ = write!(expected, "{byte:02X}");
        }
    }
    list.must_exist(
        statement!(
            "sql/organizations/member_has_roles.sql" => exists,
            text(organization),
            text(user),
            expected.as_str()
        ),
        otherwise,
    );
}

/// Adds one owner to the count of an organization (ORG-4).
pub(crate) fn add_one_owner<T>(list: &mut List<T>, organization: OrganizationId) {
    list.write(statement!(
        "sql/organizations/owner_count_increase.sql",
        text(organization)
    ));
}

/// Writes the roles of a member (STO-11).
pub(crate) fn insert_roles<T>(
    list: &mut List<T>,
    organization: OrganizationId,
    user: UserId,
    roles: &[String],
) {
    for role in roles {
        list.write(statement!(
            "sql/organizations/member_role_create.sql",
            text(organization),
            text(user),
            role.as_str()
        ));
    }
}

pub async fn create_organization(
    store: &impl ListStore,
    organization: &StoredOrganization,
    owner: UserId,
    max_owned: u32,
) -> Result<Created, StoreError> {
    // The guards of the user, of the count and of the slug, with the principal, the organization
    // and its first owner (ORG-4).
    let at = organization.created_at.unix_micros();
    let mut list = List::default();
    list.must_exist(
        statement!("sql/organizations/owner_find.sql" => exists, text(owner)),
        Err(StoreError::Deleted),
    );
    list.must_exist(
        statement!(
            "sql/organizations/owned_below_maximum.sql" => exists,
            text(owner),
            i64::from(max_owned)
        ),
        Ok(Created::MaximumOwned),
    );
    list.write(statement!(
        "sql/organizations/principal_create.sql",
        text(organization.id),
        at
    ));
    list.write_one(
        statement!(
            "sql/organizations/organization_create.sql",
            text(organization.id),
            organization.name.as_str(),
            organization.slug.as_str(),
            organization.logo_url.as_deref(),
            at,
            at,
        ),
        Ok(Created::SlugTaken),
    );
    list.write(statement!(
        "sql/organizations/member_create.sql",
        text(organization.id),
        text(owner),
        at
    ));
    insert_roles(&mut list, organization.id, owner, &[OWNER.to_owned()]);
    list.run(store, |_| Ok(Created::Done)).await
}

pub async fn slug_exists(store: &impl ListStore, slug: &str) -> Result<bool, StoreError> {
    let mut list = List::default();
    let rows = list.read(statement!("sql/organizations/slug_exists.sql" => ExistsRow, slug));
    list.run(store, |mut results| {
        flag(results.first(&rows)?.ok_or(StoreError::InvalidRow)?.exists)
    })
    .await
}

pub async fn list_organizations(
    store: &impl ListStore,
    user: UserId,
    after: Option<OrganizationId>,
    limit: u32,
) -> Result<Vec<Membership>, StoreError> {
    let mut list = List::default();
    let rows = list.read(statement!(
        "sql/organizations/organizations_list.sql" => OrganizationRow,
        text(user),
        after.map_or_else(String::new, text),
        i64::from(limit),
    ));
    list.run(store, |mut results| memberships(results.all(&rows)?))
        .await
}

pub async fn find_membership(
    store: &impl ListStore,
    organization: OrganizationId,
    user: UserId,
) -> Result<Option<Membership>, StoreError> {
    let mut list = List::default();
    let rows = list.read(statement!(
        "sql/organizations/membership_find.sql" => OrganizationRow,
        text(organization),
        text(user),
    ));
    list.run(store, |mut results| {
        Ok(memberships(results.all(&rows)?)?.pop())
    })
    .await
}

pub async fn list_members(
    store: &impl ListStore,
    organization: OrganizationId,
    after: Option<MemberPosition>,
    limit: u32,
) -> Result<Vec<StoredMember>, StoreError> {
    let mut list = List::default();
    let rows = list.read(statement!(
        "sql/organizations/members_list.sql" => MemberRow,
        text(organization),
        optional_micros(after.map(|after| after.created_at)),
        after.map_or_else(String::new, |after| text(after.user_id)),
        i64::from(limit),
    ));
    list.run(store, |mut results| members(results.all(&rows)?))
        .await
}

pub async fn count_members(
    store: &impl ListStore,
    organization: OrganizationId,
) -> Result<u64, StoreError> {
    let mut list = List::default();
    let rows = list.read(statement!(
        "sql/organizations/members_count.sql" => MembersRow,
        text(organization)
    ));
    list.run(store, |mut results| {
        let row = results.first(&rows)?.ok_or(StoreError::InvalidRow)?;
        u64::try_from(row.members).map_err(|_| StoreError::InvalidRow)
    })
    .await
}

pub async fn find_member(
    store: &impl ListStore,
    organization: OrganizationId,
    user: UserId,
) -> Result<Option<StoredMember>, StoreError> {
    let mut list = List::default();
    let rows = list.read(statement!(
        "sql/organizations/member_find.sql" => MemberRow,
        text(organization),
        text(user),
    ));
    list.run(store, |mut results| Ok(members(results.all(&rows)?)?.pop()))
        .await
}

pub async fn list_owners(
    store: &impl ListStore,
    organization: OrganizationId,
) -> Result<Vec<User>, StoreError> {
    let mut list = List::default();
    let rows = list.read(statement!(
        "sql/organizations/owners_list.sql" => OwnerRow,
        text(organization)
    ));
    list.run(store, |mut results| {
        let rows = results.all(&rows)?.into_iter();
        rows.map(|row| {
            Ok(User {
                id: id(&row.id)?,
                email: row.email.map(Email::new),
                email_verified_at: optional_timestamp(row.email_verified_at)?,
                name: row.name,
            })
        })
        .collect()
    })
    .await
}

pub async fn update_organization(
    store: &impl ListStore,
    organization: OrganizationId,
    authority: Authority<'_>,
    changes: &OrganizationChanges,
    now: Timestamp,
) -> Result<Written, StoreError> {
    let Authority { caller, roles } = authority;
    let mut list = List::default();
    compare_roles(&mut list, organization, caller, roles, Ok(Written::Stale));
    list.write(statement!(
        "sql/organizations/organization_update.sql",
        changes.name.as_deref(),
        i64::from(changes.logo_url.is_some()),
        changes.logo_url.as_ref().and_then(Option::as_deref),
        now.unix_micros(),
        text(organization),
    ));
    // The guard is false if a different organization has the slug (ORG-4).
    if let Some(slug) = changes.slug.as_deref() {
        list.write_one(
            statement!(
                "sql/organizations/organization_slug_update.sql",
                slug,
                text(organization),
                slug
            ),
            Ok(Written::SlugTaken),
        );
    }
    list.run(store, |_| Ok(Written::Done)).await
}

pub async fn update_member(
    store: &impl ListStore,
    update: &MemberUpdate<'_>,
) -> Result<Written, StoreError> {
    let MemberUpdate {
        organization,
        authority,
        member,
        roles,
        new_roles,
    } = *update;
    // Compare the roles of the caller and of the member, change the count of the owners, and then
    // write the member (ORG-4).
    let mut list = List::default();
    for (user, roles) in [(authority.caller, authority.roles), (member, roles)] {
        compare_roles(&mut list, organization, user, roles, Ok(Written::Stale));
    }
    // The change of the count comes from the input, and the guards compared the input.
    match update.owner_change() {
        0 => {}
        1.. => add_one_owner(&mut list, organization),
        ..0 => list.write_one(
            statement!(
                "sql/organizations/owner_count_decrease.sql",
                text(organization)
            ),
            Ok(Written::LastOwner),
        ),
    }
    if let Some(roles) = new_roles {
        list.write(statement!(
            "sql/organizations/member_roles_delete.sql",
            text(organization),
            text(member)
        ));
        insert_roles(&mut list, organization, member, roles);
    } else {
        list.write(statement!(
            "sql/organizations/member_delete.sql",
            text(organization),
            text(member)
        ));
    }
    list.run(store, |_| Ok(Written::Done)).await
}

pub async fn delete_organization(
    store: &impl ListStore,
    organization: OrganizationId,
    authority: Option<Authority<'_>>,
    now: Timestamp,
) -> Result<Written, StoreError> {
    let mut list = List::default();
    if let Some(Authority { caller, roles }) = authority {
        compare_roles(&mut list, organization, caller, roles, Ok(Written::Stale));
    }
    // The guard is false for an unknown and for a deleted organization (STO-19).
    list.write_one(
        statement!(
            "sql/organizations/organization_delete.sql",
            now.unix_micros(),
            text(organization),
        ),
        Ok(Written::Stale),
    );
    list.run(store, |_| Ok(Written::Done)).await
}

pub async fn restore_organization(
    store: &impl ListStore,
    organization: OrganizationId,
) -> Result<bool, StoreError> {
    // The principal, then the guard of the owners (ORG-4).
    let mut list = List::default();
    list.write_one(
        statement!(
            "sql/organizations/organization_restore.sql",
            text(organization)
        ),
        Ok(false),
    );
    list.must_exist(
        statement!(
            "sql/organizations/organization_has_owner.sql" => exists,
            text(organization)
        ),
        Err(StoreError::LastOwner),
    );
    list.run(store, |_| Ok(true)).await
}

pub async fn organization_is_active(
    store: &impl ListStore,
    organization: OrganizationId,
) -> Result<bool, StoreError> {
    let mut list = List::default();
    let rows = list.read(statement!(
        "sql/organizations/organization_is_active.sql" => ActiveRow,
        text(organization)
    ));
    list.run(store, |mut results| {
        flag(results.first(&rows)?.ok_or(StoreError::InvalidRow)?.active)
    })
    .await
}

pub async fn count_organization_purge(
    store: &impl ListStore,
    organization: OrganizationId,
) -> Result<Option<Vec<TableRows>>, StoreError> {
    let mut list = List::default();
    let counts = list.read(statement!(
        "sql/organizations/organization_count_purge.sql" => PurgeRow,
        text(organization)
    ));
    #[cfg(feature = "api-keys")]
    let api_keys = ApiKeyCounts::read(&mut list, organization.into());
    list.run(store, |mut results| {
        let Some(row) = results.first(&counts)? else {
            return Ok(None);
        };
        #[cfg(feature = "api-keys")]
        let (api_keys, api_key_scopes) = api_keys.counts(&mut results)?;
        let rows = [
            ("pqauth_principals", 1),
            ("pqauth_organizations", row.organizations),
            ("pqauth_memberships", row.memberships),
            ("pqauth_membership_roles", row.membership_roles),
            ("pqauth_session_organizations", row.session_organizations),
            ("pqauth_invitations", row.invitations),
            ("pqauth_invitation_roles", row.invitation_roles),
            #[cfg(feature = "api-keys")]
            ("pqauth_api_keys", api_keys),
            #[cfg(feature = "api-keys")]
            ("pqauth_api_key_scopes", api_key_scopes),
        ];
        let rows = rows.into_iter().map(|(table, rows)| {
            let rows = u64::try_from(rows).map_err(|_| StoreError::InvalidRow)?;
            Ok(TableRows { table, rows })
        });
        rows.collect::<Result<_, _>>().map(Some)
    })
    .await
}

pub async fn purge_organization(
    store: &impl ListStore,
    organization: OrganizationId,
    deleted_before: Option<Timestamp>,
) -> Result<bool, StoreError> {
    let purge = statement!(
        "sql/organizations/organization_purge.sql",
        text(organization),
        optional_micros(deleted_before),
    );
    changes_one(store, purge).await
}

pub async fn list_deleted_organizations(
    store: &impl ListStore,
    before: Timestamp,
    after: Option<OrganizationId>,
    limit: u32,
) -> Result<Vec<OrganizationId>, StoreError> {
    let mut list = List::default();
    let rows = list.read(statement!(
        "sql/organizations/organizations_list_deleted.sql" => IdRow,
        before.unix_micros(),
        after.map_or_else(String::new, text),
        i64::from(limit),
    ));
    list.run(store, |mut results| {
        results.all(&rows)?.iter().map(|row| id(&row.id)).collect()
    })
    .await
}

pub async fn set_session_organization(
    store: &impl ListStore,
    session: SessionId,
    organization: OrganizationId,
) -> Result<bool, StoreError> {
    let set = statement!(
        "sql/organizations/session_organization_set.sql",
        text(session),
        text(organization),
    );
    changes_one(store, set).await
}

pub async fn clear_session_organization(
    store: &impl ListStore,
    session: SessionId,
) -> Result<(), StoreError> {
    let clear = statement!(
        "sql/organizations/session_organization_clear.sql",
        text(session)
    );
    write(store, clear).await
}

pub async fn find_session_organization(
    store: &impl ListStore,
    session: SessionId,
) -> Result<Option<OrganizationId>, StoreError> {
    let mut list = List::default();
    let rows = list.read(statement!(
        "sql/organizations/session_organization_find.sql" => PreferenceRow,
        text(session)
    ));
    list.run(store, |mut results| {
        let row = results.first(&rows)?;
        row.map(|row| id(&row.organization_id)).transpose()
    })
    .await
}

/// Implements `OrganizationStore` for a store that implements
/// [`ListStore`](crate::list::ListStore) (STO-2, STO-18).
#[doc(hidden)]
#[macro_export]
macro_rules! organization_store {
    ($store:ty) => {
        const _: () = {
            use $crate::organizations as lists;
            use $crate::organizations::reexport::{
                BoxFuture, OrganizationId, SessionId, StoreError, TableRows, Timestamp, User,
                UserId,
            };
            use $crate::organizations::types::{
                Authority, Created, MemberPosition, MemberUpdate, Membership, OrganizationChanges,
                OrganizationStore, StoredMember, StoredOrganization, Written,
            };

            impl OrganizationStore for $store {
                fn create_organization<'a>(
                    &'a self,
                    organization: &'a StoredOrganization,
                    owner: UserId,
                    max_owned: u32,
                ) -> BoxFuture<'a, Result<Created, StoreError>> {
                    Box::pin(lists::create_organization(
                        self,
                        organization,
                        owner,
                        max_owned,
                    ))
                }

                fn slug_exists<'a>(
                    &'a self,
                    slug: &'a str,
                ) -> BoxFuture<'a, Result<bool, StoreError>> {
                    Box::pin(lists::slug_exists(self, slug))
                }

                fn list_organizations(
                    &self,
                    user: UserId,
                    after: Option<OrganizationId>,
                    limit: u32,
                ) -> BoxFuture<'_, Result<Vec<Membership>, StoreError>> {
                    Box::pin(lists::list_organizations(self, user, after, limit))
                }

                fn find_membership(
                    &self,
                    organization: OrganizationId,
                    user: UserId,
                ) -> BoxFuture<'_, Result<Option<Membership>, StoreError>> {
                    Box::pin(lists::find_membership(self, organization, user))
                }

                fn list_members(
                    &self,
                    organization: OrganizationId,
                    after: Option<MemberPosition>,
                    limit: u32,
                ) -> BoxFuture<'_, Result<Vec<StoredMember>, StoreError>> {
                    Box::pin(lists::list_members(self, organization, after, limit))
                }

                fn count_members(
                    &self,
                    organization: OrganizationId,
                ) -> BoxFuture<'_, Result<u64, StoreError>> {
                    Box::pin(lists::count_members(self, organization))
                }

                fn find_member(
                    &self,
                    organization: OrganizationId,
                    user: UserId,
                ) -> BoxFuture<'_, Result<Option<StoredMember>, StoreError>> {
                    Box::pin(lists::find_member(self, organization, user))
                }

                fn list_owners(
                    &self,
                    organization: OrganizationId,
                ) -> BoxFuture<'_, Result<Vec<User>, StoreError>> {
                    Box::pin(lists::list_owners(self, organization))
                }

                fn update_organization<'a>(
                    &'a self,
                    organization: OrganizationId,
                    authority: Authority<'a>,
                    changes: &'a OrganizationChanges,
                    now: Timestamp,
                ) -> BoxFuture<'a, Result<Written, StoreError>> {
                    Box::pin(lists::update_organization(
                        self,
                        organization,
                        authority,
                        changes,
                        now,
                    ))
                }

                fn update_member<'a>(
                    &'a self,
                    update: &'a MemberUpdate<'a>,
                ) -> BoxFuture<'a, Result<Written, StoreError>> {
                    Box::pin(lists::update_member(self, update))
                }

                fn delete_organization<'a>(
                    &'a self,
                    organization: OrganizationId,
                    authority: Option<Authority<'a>>,
                    now: Timestamp,
                ) -> BoxFuture<'a, Result<Written, StoreError>> {
                    Box::pin(lists::delete_organization(
                        self,
                        organization,
                        authority,
                        now,
                    ))
                }

                fn restore_organization(
                    &self,
                    organization: OrganizationId,
                ) -> BoxFuture<'_, Result<bool, StoreError>> {
                    Box::pin(lists::restore_organization(self, organization))
                }

                fn organization_is_active(
                    &self,
                    organization: OrganizationId,
                ) -> BoxFuture<'_, Result<bool, StoreError>> {
                    Box::pin(lists::organization_is_active(self, organization))
                }

                fn count_organization_purge(
                    &self,
                    organization: OrganizationId,
                ) -> BoxFuture<'_, Result<Option<Vec<TableRows>>, StoreError>> {
                    Box::pin(lists::count_organization_purge(self, organization))
                }

                fn purge_organization(
                    &self,
                    organization: OrganizationId,
                    deleted_before: Option<Timestamp>,
                ) -> BoxFuture<'_, Result<bool, StoreError>> {
                    Box::pin(lists::purge_organization(
                        self,
                        organization,
                        deleted_before,
                    ))
                }

                fn list_deleted_organizations(
                    &self,
                    before: Timestamp,
                    after: Option<OrganizationId>,
                    limit: u32,
                ) -> BoxFuture<'_, Result<Vec<OrganizationId>, StoreError>> {
                    Box::pin(lists::list_deleted_organizations(
                        self, before, after, limit,
                    ))
                }

                fn set_session_organization(
                    &self,
                    session: SessionId,
                    organization: OrganizationId,
                ) -> BoxFuture<'_, Result<bool, StoreError>> {
                    Box::pin(lists::set_session_organization(self, session, organization))
                }

                fn clear_session_organization(
                    &self,
                    session: SessionId,
                ) -> BoxFuture<'_, Result<(), StoreError>> {
                    Box::pin(lists::clear_session_organization(self, session))
                }

                fn find_session_organization(
                    &self,
                    session: SessionId,
                ) -> BoxFuture<'_, Result<Option<OrganizationId>, StoreError>> {
                    Box::pin(lists::find_session_organization(self, session))
                }
            }
        };
    };
}

/// The types of the signatures, for the macro `organization_store!`.
#[doc(hidden)]
pub mod reexport {
    pub use pqauth_core::ports::BoxFuture;
    pub use pqauth_core::store::StoreError;
    pub use pqauth_core::user::{TableRows, User};
    pub use pqauth_types::{OrganizationId, SessionId, Timestamp, UserId};
}

#[cfg(not(target_arch = "wasm32"))]
organization_store!(crate::SqliteStore);
