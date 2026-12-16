//! `OrganizationStore` on SQLite (ORG-1, ORG-2, ORG-4, STO-3, STO-15).
//!
//! Each batch has the write lock of the database from its start (`BEGIN IMMEDIATE`). Thus no
//! different change can come between the compare of the roles and the write (ORG-4).

use pqauth_core::ports::BoxFuture;
use pqauth_core::store::StoreError;
use pqauth_core::user::{TableRows, User};
use pqauth_organizations::store::{
    Authority, Created, MemberPosition, MemberUpdate, Membership, OWNER, OrganizationChanges,
    OrganizationStore, StoredMember, StoredOrganization, Written,
};
use pqauth_types::{Email, OrganizationId, SessionId, Timestamp, UserId};
use sqlx::{Sqlite, SqliteConnection, Transaction};

use crate::convert::{flag, id, optional_timestamp, text, timestamp};
use crate::error::store_error;
use crate::store::SqliteStore;

/// The columns of the statements that give an organization. Each row has one role.
struct OrganizationRow {
    id: String,
    name: String,
    slug: String,
    logo_url: Option<String>,
    created_at: i64,
    updated_at: i64,
    role: Option<String>,
}

/// The columns of the statements that give a member. Each row has one role.
struct MemberRow {
    id: String,
    name: Option<String>,
    email: Option<String>,
    created_at: i64,
    role: Option<String>,
}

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

/// Gives `true` if the organization is active and each user of `expected` is a member with
/// exactly the roles that the feature examined (ORG-4).
pub(crate) async fn has_roles(
    transaction: &mut SqliteConnection,
    organization: OrganizationId,
    expected: &[(UserId, &[String])],
) -> Result<bool, StoreError> {
    for (user, roles) in expected {
        let rows = sqlx::query_file_scalar!(
            "sql/organizations/member_roles.sql",
            text(organization),
            text(user)
        )
        .fetch_all(&mut *transaction)
        .await
        .map_err(|e| store_error(&e))?;
        // A user who is not a member has no row.
        if rows.is_empty() || !rows.iter().flatten().eq(*roles) {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Adds one owner to the count of an organization (ORG-4).
pub(crate) async fn add_one_owner(
    transaction: &mut SqliteConnection,
    organization: &str,
) -> Result<(), StoreError> {
    sqlx::query_file!("sql/organizations/owner_count_increase.sql", organization)
        .execute(transaction)
        .await
        .map_err(|e| store_error(&e))?;
    Ok(())
}

pub(crate) async fn insert_roles(
    transaction: &mut SqliteConnection,
    organization: OrganizationId,
    user: UserId,
    roles: &[String],
) -> Result<(), StoreError> {
    for role in roles {
        sqlx::query_file!(
            "sql/organizations/member_role_create.sql",
            text(organization),
            text(user),
            role
        )
        .execute(&mut *transaction)
        .await
        .map_err(|e| store_error(&e))?;
    }
    Ok(())
}

pub(crate) async fn commit(transaction: Transaction<'static, Sqlite>) -> Result<(), StoreError> {
    transaction.commit().await.map_err(|e| store_error(&e))
}

impl OrganizationStore for SqliteStore {
    fn create_organization<'a>(
        &'a self,
        organization: &'a StoredOrganization,
        owner: UserId,
        max_owned: u32,
    ) -> BoxFuture<'a, Result<Created, StoreError>> {
        Box::pin(async move {
            // One batch: the check of the user, the count, the principal, the organization, and
            // its first owner (ORG-4, STO-3). An early return drops the transaction.
            let mut transaction = self.begin().await.map_err(|e| store_error(&e))?;
            let found = sqlx::query_file_scalar!("sql/organizations/owner_find.sql", text(owner))
                .fetch_optional(&mut *transaction)
                .await
                .map_err(|e| store_error(&e))?;
            if found.is_none() {
                return Err(StoreError::Deleted);
            }
            let organizations =
                sqlx::query_file_scalar!("sql/organizations/owned_count.sql", text(owner))
                    .fetch_one(&mut *transaction)
                    .await
                    .map_err(|e| store_error(&e))?;
            if organizations >= i64::from(max_owned) {
                return Ok(Created::MaximumOwned);
            }
            let id = text(organization.id);
            let at = organization.created_at.unix_micros();
            sqlx::query_file!("sql/organizations/principal_create.sql", id, at)
                .execute(&mut *transaction)
                .await
                .map_err(|e| store_error(&e))?;
            let written = sqlx::query_file!(
                "sql/organizations/organization_create.sql",
                id,
                organization.name,
                organization.slug,
                organization.logo_url.as_deref(),
                at,
                at,
            )
            .execute(&mut *transaction)
            .await
            .map_err(|e| store_error(&e))?;
            if written.rows_affected() != 1 {
                return Ok(Created::SlugTaken);
            }
            sqlx::query_file!("sql/organizations/member_create.sql", id, text(owner), at)
                .execute(&mut *transaction)
                .await
                .map_err(|e| store_error(&e))?;
            insert_roles(
                &mut transaction,
                organization.id,
                owner,
                &[OWNER.to_owned()],
            )
            .await?;
            commit(transaction).await?;
            Ok(Created::Done)
        })
    }

    fn slug_exists<'a>(&'a self, slug: &'a str) -> BoxFuture<'a, Result<bool, StoreError>> {
        Box::pin(async move {
            let exists = sqlx::query_file_scalar!("sql/organizations/slug_exists.sql", slug)
                .fetch_one(&self.pool)
                .await
                .map_err(|e| store_error(&e))?;
            flag(exists)
        })
    }

    fn list_organizations(
        &self,
        user: UserId,
        after: Option<OrganizationId>,
        limit: u32,
    ) -> BoxFuture<'_, Result<Vec<Membership>, StoreError>> {
        Box::pin(async move {
            let rows = sqlx::query_file_as!(
                OrganizationRow,
                "sql/organizations/organizations_list.sql",
                text(user),
                after.map_or_else(String::new, text),
                i64::from(limit),
            )
            .fetch_all(&self.pool)
            .await
            .map_err(|e| store_error(&e))?;
            memberships(rows)
        })
    }

    fn find_membership(
        &self,
        organization: OrganizationId,
        user: UserId,
    ) -> BoxFuture<'_, Result<Option<Membership>, StoreError>> {
        Box::pin(async move {
            let rows = sqlx::query_file_as!(
                OrganizationRow,
                "sql/organizations/membership_find.sql",
                text(organization),
                text(user),
            )
            .fetch_all(&self.pool)
            .await
            .map_err(|e| store_error(&e))?;
            Ok(memberships(rows)?.pop())
        })
    }

    fn list_members(
        &self,
        organization: OrganizationId,
        after: Option<MemberPosition>,
        limit: u32,
    ) -> BoxFuture<'_, Result<Vec<StoredMember>, StoreError>> {
        Box::pin(async move {
            let rows = sqlx::query_file_as!(
                MemberRow,
                "sql/organizations/members_list.sql",
                text(organization),
                after.map_or(i64::MIN, |after| after.created_at.unix_micros()),
                after.map_or_else(String::new, |after| text(after.user_id)),
                i64::from(limit),
            )
            .fetch_all(&self.pool)
            .await
            .map_err(|e| store_error(&e))?;
            members(rows)
        })
    }

    fn count_members(
        &self,
        organization: OrganizationId,
    ) -> BoxFuture<'_, Result<u64, StoreError>> {
        Box::pin(async move {
            let count =
                sqlx::query_file_scalar!("sql/organizations/members_count.sql", text(organization))
                    .fetch_one(&self.pool)
                    .await
                    .map_err(|e| store_error(&e))?;
            u64::try_from(count).map_err(|_| StoreError::InvalidRow)
        })
    }

    fn find_member(
        &self,
        organization: OrganizationId,
        user: UserId,
    ) -> BoxFuture<'_, Result<Option<StoredMember>, StoreError>> {
        Box::pin(async move {
            let rows = sqlx::query_file_as!(
                MemberRow,
                "sql/organizations/member_find.sql",
                text(organization),
                text(user),
            )
            .fetch_all(&self.pool)
            .await
            .map_err(|e| store_error(&e))?;
            Ok(members(rows)?.pop())
        })
    }

    fn list_owners(
        &self,
        organization: OrganizationId,
    ) -> BoxFuture<'_, Result<Vec<User>, StoreError>> {
        Box::pin(async move {
            let rows = sqlx::query_file!("sql/organizations/owners_list.sql", text(organization))
                .fetch_all(&self.pool)
                .await
                .map_err(|e| store_error(&e))?;
            rows.into_iter()
                .map(|row| {
                    Ok(User {
                        id: id(&row.id)?,
                        email: row.email.map(Email::new),
                        email_verified_at: optional_timestamp(row.email_verified_at)?,
                        name: row.name,
                    })
                })
                .collect()
        })
    }

    fn update_organization<'a>(
        &'a self,
        organization: OrganizationId,
        authority: Authority<'a>,
        changes: &'a OrganizationChanges,
        now: Timestamp,
    ) -> BoxFuture<'a, Result<Written, StoreError>> {
        Box::pin(async move {
            let mut transaction = self.begin().await.map_err(|e| store_error(&e))?;
            let expected = [(authority.caller, authority.roles)];
            if !has_roles(&mut transaction, organization, &expected).await? {
                return Ok(Written::Stale);
            }
            let written = sqlx::query_file!(
                "sql/organizations/organization_update.sql",
                changes.name.as_deref(),
                changes.slug.as_deref(),
                changes.logo_url.is_some(),
                changes.logo_url.as_ref().and_then(Option::as_deref),
                now.unix_micros(),
                text(organization),
            )
            .execute(&mut *transaction)
            .await;
            match written {
                // The slug is the only unique value that the statement writes.
                Err(sqlx::Error::Database(error)) if error.is_unique_violation() => {
                    return Ok(Written::SlugTaken);
                }
                written => written.map_err(|e| store_error(&e))?,
            };
            commit(transaction).await?;
            Ok(Written::Done)
        })
    }

    fn update_member<'a>(
        &'a self,
        update: &'a MemberUpdate<'a>,
    ) -> BoxFuture<'a, Result<Written, StoreError>> {
        Box::pin(async move {
            // One batch: the compare of the roles, the count of the owners, and then
            // the member (ORG-4, STO-3). An early return drops the transaction.
            let mut transaction = self.begin().await.map_err(|e| store_error(&e))?;
            let expected = [
                (update.authority.caller, update.authority.roles),
                (update.member, update.roles),
            ];
            if !has_roles(&mut transaction, update.organization, &expected).await? {
                return Ok(Written::Stale);
            }
            let organization = text(update.organization);
            let member = text(update.member);
            match update.owner_change() {
                0 => {}
                1.. => {
                    add_one_owner(&mut transaction, &organization).await?;
                }
                ..0 => {
                    let decreased = sqlx::query_file!(
                        "sql/organizations/owner_count_decrease.sql",
                        organization
                    )
                    .execute(&mut *transaction)
                    .await
                    .map_err(|e| store_error(&e))?;
                    if decreased.rows_affected() != 1 {
                        return Ok(Written::LastOwner);
                    }
                }
            }
            if let Some(roles) = update.new_roles {
                sqlx::query_file!(
                    "sql/organizations/member_roles_delete.sql",
                    organization,
                    member
                )
                .execute(&mut *transaction)
                .await
                .map_err(|e| store_error(&e))?;
                insert_roles(&mut transaction, update.organization, update.member, roles).await?;
            } else {
                sqlx::query_file!("sql/organizations/member_delete.sql", organization, member)
                    .execute(&mut *transaction)
                    .await
                    .map_err(|e| store_error(&e))?;
            }
            commit(transaction).await?;
            Ok(Written::Done)
        })
    }

    fn delete_organization<'a>(
        &'a self,
        organization: OrganizationId,
        authority: Option<Authority<'a>>,
        now: Timestamp,
    ) -> BoxFuture<'a, Result<Written, StoreError>> {
        Box::pin(async move {
            let mut transaction = self.begin().await.map_err(|e| store_error(&e))?;
            let expected: Vec<_> = authority.iter().map(|by| (by.caller, by.roles)).collect();
            if !has_roles(&mut transaction, organization, &expected).await? {
                return Ok(Written::Stale);
            }
            let deleted = sqlx::query_file!(
                "sql/organizations/organization_delete.sql",
                now.unix_micros(),
                text(organization),
            )
            .execute(&mut *transaction)
            .await
            .map_err(|e| store_error(&e))?;
            // An unknown and a deleted organization (STO-19).
            if deleted.rows_affected() != 1 {
                return Ok(Written::Stale);
            }
            commit(transaction).await?;
            Ok(Written::Done)
        })
    }

    fn restore_organization(
        &self,
        organization: OrganizationId,
    ) -> BoxFuture<'_, Result<bool, StoreError>> {
        Box::pin(async move {
            // One batch: the principal, then the count of the owners (ORG-4, STO-3).
            let organization = text(organization);
            let mut transaction = self.begin().await.map_err(|e| store_error(&e))?;
            let restored =
                sqlx::query_file!("sql/organizations/organization_restore.sql", organization)
                    .execute(&mut *transaction)
                    .await
                    .map_err(|e| store_error(&e))?;
            if restored.rows_affected() != 1 {
                return Ok(false);
            }
            let owners =
                sqlx::query_file_scalar!("sql/organizations/owner_count_find.sql", organization)
                    .fetch_optional(&mut *transaction)
                    .await
                    .map_err(|e| store_error(&e))?;
            if owners.is_none_or(|owners| owners < 1) {
                return Err(StoreError::LastOwner);
            }
            commit(transaction).await?;
            Ok(true)
        })
    }

    fn organization_is_active(
        &self,
        organization: OrganizationId,
    ) -> BoxFuture<'_, Result<bool, StoreError>> {
        Box::pin(async move {
            let active = sqlx::query_file_scalar!(
                "sql/organizations/organization_is_active.sql",
                text(organization)
            )
            .fetch_one(&self.pool)
            .await
            .map_err(|e| store_error(&e))?;
            flag(active)
        })
    }

    fn count_organization_purge(
        &self,
        organization: OrganizationId,
    ) -> BoxFuture<'_, Result<Option<Vec<TableRows>>, StoreError>> {
        Box::pin(async move {
            let found = sqlx::query_file!(
                "sql/organizations/organization_count_purge.sql",
                text(organization)
            )
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| store_error(&e))?;
            let Some(row) = found else {
                return Ok(None);
            };
            #[cfg(feature = "api-keys")]
            let (api_keys, api_key_scopes) =
                crate::api_keys::count_purge(self, organization).await?;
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
    }

    fn purge_organization(
        &self,
        organization: OrganizationId,
        deleted_before: Option<Timestamp>,
    ) -> BoxFuture<'_, Result<bool, StoreError>> {
        Box::pin(async move {
            let result = sqlx::query_file!(
                "sql/organizations/organization_purge.sql",
                text(organization),
                deleted_before.map_or(i64::MAX, Timestamp::unix_micros),
            )
            .execute(&self.pool)
            .await
            .map_err(|e| store_error(&e))?;
            Ok(result.rows_affected() == 1)
        })
    }

    fn list_deleted_organizations(
        &self,
        before: Timestamp,
        after: Option<OrganizationId>,
        limit: u32,
    ) -> BoxFuture<'_, Result<Vec<OrganizationId>, StoreError>> {
        Box::pin(async move {
            let rows = sqlx::query_file_scalar!(
                "sql/organizations/organizations_list_deleted.sql",
                before.unix_micros(),
                after.map_or_else(String::new, text),
                i64::from(limit),
            )
            .fetch_all(&self.pool)
            .await
            .map_err(|e| store_error(&e))?;
            rows.iter().map(|row| id(row)).collect()
        })
    }

    fn set_session_organization(
        &self,
        session: SessionId,
        organization: OrganizationId,
    ) -> BoxFuture<'_, Result<bool, StoreError>> {
        Box::pin(async move {
            let result = sqlx::query_file!(
                "sql/organizations/session_organization_set.sql",
                text(session),
                text(organization),
            )
            .execute(&self.pool)
            .await
            .map_err(|e| store_error(&e))?;
            Ok(result.rows_affected() == 1)
        })
    }

    fn clear_session_organization(
        &self,
        session: SessionId,
    ) -> BoxFuture<'_, Result<(), StoreError>> {
        Box::pin(async move {
            sqlx::query_file!(
                "sql/organizations/session_organization_clear.sql",
                text(session)
            )
            .execute(&self.pool)
            .await
            .map_err(|e| store_error(&e))?;
            Ok(())
        })
    }

    fn find_session_organization(
        &self,
        session: SessionId,
    ) -> BoxFuture<'_, Result<Option<OrganizationId>, StoreError>> {
        Box::pin(async move {
            let found = sqlx::query_file_scalar!(
                "sql/organizations/session_organization_find.sql",
                text(session)
            )
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| store_error(&e))?;
            found.as_deref().map(id).transpose()
        })
    }
}

/// Removes `user` from the counts of the owners, in the batch that deletes the user (ORG-4).
///
/// # Errors
///
/// [`StoreError::LastOwner`] if the user is the last owner of an active organization. The batch
/// must then stop.
pub(crate) async fn remove_owner(
    transaction: &mut SqliteConnection,
    user: UserId,
) -> Result<(), StoreError> {
    let user = text(user);
    let last = sqlx::query_file_scalar!("sql/organizations/user_is_last_owner.sql", user)
        .fetch_one(&mut *transaction)
        .await
        .map_err(|e| store_error(&e))?;
    if flag(last)? {
        return Err(StoreError::LastOwner);
    }
    sqlx::query_file!("sql/organizations/user_owned_decrease.sql", user)
        .execute(transaction)
        .await
        .map_err(|e| store_error(&e))?;
    Ok(())
}

/// Adds `user` to the counts of the owners, in the batch that restores the user (ORG-4).
pub(crate) async fn add_owner(
    transaction: &mut SqliteConnection,
    user: UserId,
) -> Result<(), StoreError> {
    let user = text(user);
    sqlx::query_file!("sql/organizations/user_owned_increase.sql", user)
        .execute(transaction)
        .await
        .map_err(|e| store_error(&e))?;
    Ok(())
}

/// Counts the rows of `pqauth_memberships`, `pqauth_membership_roles` and
/// `pqauth_session_organizations` that a purge of `user` removes (STO-2, STO-19).
pub(crate) async fn count_purge(
    store: &SqliteStore,
    user: UserId,
) -> Result<(i64, i64, i64), StoreError> {
    let user = text(user);
    let row = sqlx::query_file!(
        "sql/organizations/memberships_count_purge.sql",
        user,
        user,
        user
    )
    .fetch_one(&store.pool)
    .await
    .map_err(|e| store_error(&e))?;
    Ok((
        row.memberships,
        row.membership_roles,
        row.session_organizations,
    ))
}
