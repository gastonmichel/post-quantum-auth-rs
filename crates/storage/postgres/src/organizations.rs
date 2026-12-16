//! `OrganizationStore` on Postgres (ORG-1, ORG-2, ORG-4, STO-3, STO-15).
//!
//! Each batch that changes an organization or a member takes the locks in this sequence: the
//! principals in the sequence of their identifiers, and then the row of the organization. Each
//! statement after the locks gets a new snapshot. Thus it sees the rows of each change that
//! committed before, and no different change can write them before the batch ends (ORG-4).

use pqauth_core::ports::BoxFuture;
use pqauth_core::store::StoreError;
use pqauth_core::user::{TableRows, User};
use pqauth_organizations::store::{
    Authority, Created, MemberPosition, MemberUpdate, Membership, OWNER, OrganizationChanges,
    OrganizationStore, StoredMember, StoredOrganization, Written,
};
use pqauth_types::{Email, OrganizationId, SessionId, Timestamp, UserId};
use sqlx::types::Uuid;
use sqlx::{PgConnection, Postgres, Transaction};
use time::OffsetDateTime;

use crate::convert::{id, optional_time, optional_timestamp, time as time_value, timestamp, uuid};
use crate::error::store_error;
use crate::store::PgStore;

/// The columns of the statements that give an organization. Each row has one role.
struct OrganizationRow {
    id: Uuid,
    name: String,
    slug: String,
    logo_url: Option<String>,
    created_at: OffsetDateTime,
    updated_at: OffsetDateTime,
    role: Option<String>,
}

/// The columns of the statements that give a member. Each row has one role.
struct MemberRow {
    id: Uuid,
    name: Option<String>,
    email: Option<String>,
    created_at: OffsetDateTime,
    role: Option<String>,
}

/// Gives each organization of `rows` with its roles. The rows of one organization are together.
fn memberships(rows: Vec<OrganizationRow>) -> Result<Vec<Membership>, StoreError> {
    let mut found: Vec<Membership> = Vec::new();
    for row in rows {
        let organization: OrganizationId = id(row.id)?;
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
        let user_id: UserId = id(row.id)?;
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

/// Locks the principal of `organization` and of each user of `expected`, and then the
/// organization. Gives `true` if each of them is active and each user has exactly the roles
/// that the feature examined (ORG-4).
pub(crate) async fn lock_and_compare(
    transaction: &mut PgConnection,
    organization: OrganizationId,
    expected: &[(UserId, &[String])],
) -> Result<bool, StoreError> {
    lock_all_and_compare(transaction, organization, expected, &[]).await
}

/// Does the work of [`lock_and_compare`], and also locks the principal of each user of `others`.
/// Each of them must be active. The function does not examine their roles (ORG-3).
pub(crate) async fn lock_all_and_compare(
    transaction: &mut PgConnection,
    organization: OrganizationId,
    expected: &[(UserId, &[String])],
    others: &[UserId],
) -> Result<bool, StoreError> {
    let mut users = Vec::new();
    for user in expected.iter().map(|(user, _)| user).chain(others) {
        users.push(uuid(*user)?);
    }
    users.sort_unstable();
    users.dedup();
    let organization = uuid(organization)?;
    let mut principals = users.clone();
    principals.push(organization);
    let locked = sqlx::query_file!("sql/organizations/principals_lock.sql", &principals)
        .fetch_all(&mut *transaction)
        .await
        .map_err(|e| store_error(&e))?;
    if locked.len() != principals.len() {
        return Ok(false);
    }
    if lock_organization(transaction, organization)
        .await?
        .is_none()
    {
        return Ok(false);
    }
    let rows = sqlx::query_file!("sql/organizations/members_roles.sql", organization, &users)
        .fetch_all(&mut *transaction)
        .await
        .map_err(|e| store_error(&e))?;
    for (user, roles) in expected {
        let user = uuid(*user)?;
        let mut rows = rows.iter().filter(|row| row.user_id == user).peekable();
        // A user who is not a member has no row.
        if rows.peek().is_none() || !rows.filter_map(|row| row.role.as_ref()).eq(*roles) {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Locks the row of an organization, and gives the count of its owners.
async fn lock_organization(
    transaction: &mut PgConnection,
    organization: Uuid,
) -> Result<Option<i64>, StoreError> {
    sqlx::query_file_scalar!("sql/organizations/organization_lock.sql", organization)
        .fetch_optional(transaction)
        .await
        .map_err(|e| store_error(&e))
}

/// Adds one owner to the count of an organization (ORG-4).
pub(crate) async fn add_one_owner(
    transaction: &mut PgConnection,
    organization: Uuid,
) -> Result<(), StoreError> {
    sqlx::query_file!("sql/organizations/owner_count_increase.sql", organization)
        .execute(transaction)
        .await
        .map_err(|e| store_error(&e))?;
    Ok(())
}

pub(crate) async fn insert_roles(
    transaction: &mut PgConnection,
    organization: Uuid,
    user: Uuid,
    roles: &[String],
) -> Result<(), StoreError> {
    sqlx::query_file!(
        "sql/organizations/member_roles_create.sql",
        organization,
        user,
        roles
    )
    .execute(transaction)
    .await
    .map_err(|e| store_error(&e))?;
    Ok(())
}

impl PgStore {
    pub(crate) async fn begin(&self) -> Result<Transaction<'static, Postgres>, StoreError> {
        self.pool.begin().await.map_err(|e| store_error(&e))
    }
}

pub(crate) async fn commit(transaction: Transaction<'static, Postgres>) -> Result<(), StoreError> {
    transaction.commit().await.map_err(|e| store_error(&e))
}

impl OrganizationStore for PgStore {
    fn create_organization<'a>(
        &'a self,
        organization: &'a StoredOrganization,
        owner: UserId,
        max_owned: u32,
    ) -> BoxFuture<'a, Result<Created, StoreError>> {
        Box::pin(async move {
            // One batch: the lock of the user, the count, the principal, the organization, and
            // its first owner (ORG-4, STO-3). An early return drops the transaction.
            let mut transaction = self.begin().await?;
            let user = uuid(owner)?;
            let locked = sqlx::query_file_scalar!("sql/organizations/owner_lock.sql", user)
                .fetch_optional(&mut *transaction)
                .await
                .map_err(|e| store_error(&e))?;
            if locked.is_none() {
                return Err(StoreError::Deleted);
            }
            let organizations = sqlx::query_file_scalar!("sql/organizations/owned_count.sql", user)
                .fetch_one(&mut *transaction)
                .await
                .map_err(|e| store_error(&e))?;
            if organizations >= i64::from(max_owned) {
                return Ok(Created::MaximumOwned);
            }
            let id = uuid(organization.id)?;
            let at = time_value(organization.created_at)?;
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
            )
            .execute(&mut *transaction)
            .await
            .map_err(|e| store_error(&e))?;
            if written.rows_affected() != 1 {
                return Ok(Created::SlugTaken);
            }
            sqlx::query_file!("sql/organizations/member_create.sql", id, user, at)
                .execute(&mut *transaction)
                .await
                .map_err(|e| store_error(&e))?;
            insert_roles(&mut transaction, id, user, &[OWNER.to_owned()]).await?;
            commit(transaction).await?;
            Ok(Created::Done)
        })
    }

    fn slug_exists<'a>(&'a self, slug: &'a str) -> BoxFuture<'a, Result<bool, StoreError>> {
        Box::pin(async move {
            sqlx::query_file_scalar!("sql/organizations/slug_exists.sql", slug)
                .fetch_one(&self.pool)
                .await
                .map_err(|e| store_error(&e))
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
                uuid(user)?,
                after.map(uuid).transpose()?,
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
                uuid(organization)?,
                uuid(user)?,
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
                uuid(organization)?,
                optional_time(after.map(|after| after.created_at))?,
                after.map(|after| uuid(after.user_id)).transpose()?,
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
            let count = sqlx::query_file_scalar!(
                "sql/organizations/members_count.sql",
                uuid(organization)?
            )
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
                uuid(organization)?,
                uuid(user)?,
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
            let rows = sqlx::query_file!("sql/organizations/owners_list.sql", uuid(organization)?)
                .fetch_all(&self.pool)
                .await
                .map_err(|e| store_error(&e))?;
            rows.into_iter()
                .map(|row| {
                    Ok(User {
                        id: id(row.id)?,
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
            let mut transaction = self.begin().await?;
            let expected = [(authority.caller, authority.roles)];
            if !lock_and_compare(&mut transaction, organization, &expected).await? {
                return Ok(Written::Stale);
            }
            let written = sqlx::query_file!(
                "sql/organizations/organization_update.sql",
                uuid(organization)?,
                changes.name.as_deref(),
                changes.slug.as_deref(),
                changes.logo_url.is_some(),
                changes.logo_url.as_ref().and_then(Option::as_deref),
                time_value(now)?,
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
            // One batch: the locks, the compare of the roles, the count of the owners, and then
            // the member (ORG-4, STO-3). An early return drops the transaction.
            let mut transaction = self.begin().await?;
            let expected = [
                (update.authority.caller, update.authority.roles),
                (update.member, update.roles),
            ];
            if !lock_and_compare(&mut transaction, update.organization, &expected).await? {
                return Ok(Written::Stale);
            }
            let organization = uuid(update.organization)?;
            let member = uuid(update.member)?;
            match update.owner_change() {
                0 => {}
                1.. => {
                    add_one_owner(&mut transaction, organization).await?;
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
                insert_roles(&mut transaction, organization, member, roles).await?;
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
            let mut transaction = self.begin().await?;
            let expected: Vec<_> = authority.iter().map(|by| (by.caller, by.roles)).collect();
            if !lock_and_compare(&mut transaction, organization, &expected).await? {
                return Ok(Written::Stale);
            }
            sqlx::query_file!(
                "sql/organizations/organization_delete.sql",
                uuid(organization)?,
                time_value(now)?,
            )
            .execute(&mut *transaction)
            .await
            .map_err(|e| store_error(&e))?;
            commit(transaction).await?;
            Ok(Written::Done)
        })
    }

    fn restore_organization(
        &self,
        organization: OrganizationId,
    ) -> BoxFuture<'_, Result<bool, StoreError>> {
        Box::pin(async move {
            // One batch: the principal, the lock of the organization, then the count. The
            // deletion of an owner also locks the organization. Thus the count is correct.
            let organization = uuid(organization)?;
            let mut transaction = self.begin().await?;
            let restored =
                sqlx::query_file!("sql/organizations/organization_restore.sql", organization)
                    .execute(&mut *transaction)
                    .await
                    .map_err(|e| store_error(&e))?;
            if restored.rows_affected() != 1 {
                return Ok(false);
            }
            let owners = lock_organization(&mut transaction, organization).await?;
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
            sqlx::query_file_scalar!(
                "sql/organizations/organization_is_active.sql",
                uuid(organization)?
            )
            .fetch_one(&self.pool)
            .await
            .map_err(|e| store_error(&e))
        })
    }

    fn count_organization_purge(
        &self,
        organization: OrganizationId,
    ) -> BoxFuture<'_, Result<Option<Vec<TableRows>>, StoreError>> {
        Box::pin(async move {
            let found = sqlx::query_file!(
                "sql/organizations/organization_count_purge.sql",
                uuid(organization)?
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
            let organization = uuid(organization)?;
            let mut transaction = self.begin().await?;
            // The same sequence as the deletion of a user: the preferences of the sessions, and
            // then the organization.
            sqlx::query_file!(
                "sql/organizations/session_organizations_lock.sql",
                organization,
            )
            .fetch_all(&mut *transaction)
            .await
            .map_err(|e| store_error(&e))?;
            let result = sqlx::query_file!(
                "sql/organizations/organization_purge.sql",
                organization,
                optional_time(deleted_before)?,
            )
            .execute(&mut *transaction)
            .await
            .map_err(|e| store_error(&e))?;
            commit(transaction).await?;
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
                time_value(before)?,
                after.map(uuid).transpose()?,
                i64::from(limit),
            )
            .fetch_all(&self.pool)
            .await
            .map_err(|e| store_error(&e))?;
            rows.into_iter().map(id).collect()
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
                uuid(session)?,
                uuid(organization)?,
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
                uuid(session)?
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
                uuid(session)?
            )
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| store_error(&e))?;
            found.map(id).transpose()
        })
    }
}

/// Removes `user` from the counts of the owners, in the batch that deletes the user (ORG-4).
///
/// The locks come after the locks of the principal, the sessions and the devices.
///
/// # Errors
///
/// [`StoreError::LastOwner`] if the user is the last owner of an active organization. The batch
/// must then stop.
pub(crate) async fn remove_owner(
    transaction: &mut PgConnection,
    user: UserId,
) -> Result<(), StoreError> {
    let user = uuid(user)?;
    if lock_owned(transaction, user).await? == 0 {
        return Ok(());
    }
    let last = sqlx::query_file_scalar!("sql/organizations/user_is_last_owner.sql", user)
        .fetch_one(&mut *transaction)
        .await
        .map_err(|e| store_error(&e))?;
    if last {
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
    transaction: &mut PgConnection,
    user: UserId,
) -> Result<(), StoreError> {
    let user = uuid(user)?;
    if lock_owned(transaction, user).await? == 0 {
        return Ok(());
    }
    sqlx::query_file!("sql/organizations/user_owned_increase.sql", user)
        .execute(transaction)
        .await
        .map_err(|e| store_error(&e))?;
    Ok(())
}

/// Locks each organization where the user has the role owner, and gives their count.
async fn lock_owned(transaction: &mut PgConnection, user: Uuid) -> Result<usize, StoreError> {
    let locked = sqlx::query_file!("sql/organizations/user_owned_lock.sql", user)
        .fetch_all(transaction)
        .await
        .map_err(|e| store_error(&e))?;
    Ok(locked.len())
}

/// Counts the rows of `pqauth_memberships`, `pqauth_membership_roles` and
/// `pqauth_session_organizations` that a purge of `user` removes (STO-2, STO-19).
pub(crate) async fn count_purge(
    store: &PgStore,
    user: UserId,
) -> Result<(i64, i64, i64), StoreError> {
    let row = sqlx::query_file!("sql/organizations/memberships_count_purge.sql", uuid(user)?)
        .fetch_one(&store.pool)
        .await
        .map_err(|e| store_error(&e))?;
    Ok((
        row.memberships,
        row.membership_roles,
        row.session_organizations,
    ))
}
