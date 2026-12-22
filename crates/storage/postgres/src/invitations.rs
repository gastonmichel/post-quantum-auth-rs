//! `InvitationStore` on Postgres (ORG-3, STO-3, STO-15).
//!
//! The batches take the locks in the sequence of `organizations.rs`: the principals in the
//! sequence of their identifiers, and then the row of the organization. The statements that
//! change an invitation come after these locks.

use pqauth_core::ports::BoxFuture;
use pqauth_core::store::{Committed, StoreError};
use pqauth_organizations::store::{
    Acceptance, Answered, Authority, InvitationKey, InvitationStatus, InvitationStore, Invited,
    NewInvitation, OWNER, OpenInvitation, StoredInvitation, StoredOrganization,
};
use pqauth_store_sql::rules::normalized_email;
use pqauth_types::{Email, InvitationId, OrganizationId, Timestamp, UserId};
use sqlx::PgConnection;
use sqlx::types::Uuid;
use time::OffsetDateTime;

use crate::convert::{id, time as time_value, timestamp, uuid};
use crate::error::store_error;
use crate::organizations::{
    add_one_owner, commit, insert_roles, lock_all_and_compare, lock_and_compare,
};
use crate::store::PgStore;

/// The columns of the statements that give an invitation to a member. Each row has one role.
struct InvitationRow {
    id: Uuid,
    organization_id: Uuid,
    email_normalized: String,
    inviter_id: Option<Uuid>,
    status: String,
    created_at: OffsetDateTime,
    expires_at: OffsetDateTime,
    role: Option<String>,
}

/// The columns of the statements that give an open invitation. Each row has one role of the
/// invitation and one role of the inviter.
struct OpenRow {
    id: Uuid,
    email_normalized: String,
    created_at: OffsetDateTime,
    expires_at: OffsetDateTime,
    organization_id: Uuid,
    organization_name: String,
    slug: String,
    logo_url: Option<String>,
    organization_created_at: OffsetDateTime,
    organization_updated_at: OffsetDateTime,
    inviter_id: Uuid,
    inviter_name: Option<String>,
    role: Option<String>,
    inviter_role: Option<String>,
}

/// Gives each invitation of `rows` with its roles. The rows of one invitation are together.
fn invitations(rows: Vec<InvitationRow>) -> Result<Vec<StoredInvitation>, StoreError> {
    let mut found: Vec<StoredInvitation> = Vec::new();
    for row in rows {
        let invitation: InvitationId = id(row.id)?;
        match found.last_mut() {
            Some(last) if last.id == invitation => last.roles.extend(row.role),
            _ => found.push(StoredInvitation {
                id: invitation,
                organization_id: id(row.organization_id)?,
                email: Email::new(row.email_normalized),
                roles: row.role.into_iter().collect(),
                inviter_id: row.inviter_id.map(id).transpose()?,
                status: InvitationStatus::parse(&row.status).ok_or(StoreError::InvalidRow)?,
                created_at: timestamp(row.created_at)?,
                expires_at: timestamp(row.expires_at)?,
            }),
        }
    }
    Ok(found)
}

/// Adds `role`, if the list does not have it. The list stays in the sequence of the rows.
fn add(roles: &mut Vec<String>, role: Option<String>) {
    if let Some(role) = role.filter(|role| !roles.contains(role)) {
        roles.push(role);
    }
}

/// Gives each open invitation of `rows` with the two lists of roles. The rows of one invitation
/// are together, and they have each pair of a role and a role of the inviter.
fn open_invitations(rows: Vec<OpenRow>) -> Result<Vec<OpenInvitation>, StoreError> {
    let mut found: Vec<OpenInvitation> = Vec::new();
    for row in rows {
        let invitation: InvitationId = id(row.id)?;
        match found.last_mut() {
            Some(last) if last.id == invitation => {
                add(&mut last.roles, row.role);
                add(&mut last.inviter_roles, row.inviter_role);
            }
            _ => found.push(OpenInvitation {
                id: invitation,
                organization: StoredOrganization {
                    id: id(row.organization_id)?,
                    name: row.organization_name,
                    slug: row.slug,
                    logo_url: row.logo_url,
                    created_at: timestamp(row.organization_created_at)?,
                    updated_at: timestamp(row.organization_updated_at)?,
                },
                email: Email::new(row.email_normalized),
                roles: row.role.into_iter().collect(),
                inviter_id: id(row.inviter_id)?,
                inviter_name: row.inviter_name,
                inviter_roles: row.inviter_role.into_iter().collect(),
                created_at: timestamp(row.created_at)?,
                expires_at: timestamp(row.expires_at)?,
            }),
        }
    }
    Ok(found)
}

async fn insert_invitation_roles(
    transaction: &mut PgConnection,
    invitation: Uuid,
    roles: &[String],
) -> Result<(), StoreError> {
    sqlx::query_file!(
        "sql/organizations/invitation_roles_create.sql",
        invitation,
        roles
    )
    .execute(transaction)
    .await
    .map_err(|e| store_error(&e))?;
    Ok(())
}

impl InvitationStore for PgStore {
    fn create_invitation<'a>(
        &'a self,
        new: &'a NewInvitation<'a>,
    ) -> BoxFuture<'a, Result<Invited, StoreError>> {
        Box::pin(async move { self.create_invitation_committed(new).await?.into_result() })
    }

    fn create_invitation_committed<'a>(
        &'a self,
        new: &'a NewInvitation<'a>,
    ) -> BoxFuture<'a, Result<Committed<Invited>, StoreError>> {
        Box::pin(async move {
            // One batch: the locks, the compare of the roles, the member, the earlier
            // invitation, the count, and then the invitation (ORG-3, STO-3). An early return drops
            // the transaction.
            let mut transaction = self.begin().await?;
            let expected = [(new.inviter.caller, new.inviter.roles)];
            if !lock_and_compare(&mut transaction, new.organization, &expected).await? {
                return Ok(Committed::readable(Invited::Stale));
            }
            let organization = uuid(new.organization)?;
            let email = normalized_email(new.email);
            if new.can_read_members {
                let member = sqlx::query_file_scalar!(
                    "sql/organizations/invitation_address_is_member.sql",
                    organization,
                    email
                )
                .fetch_one(&mut *transaction)
                .await
                .map_err(|e| store_error(&e))?;
                if member {
                    return Ok(Committed::readable(Invited::AlreadyMember));
                }
            }
            let replaced = sqlx::query_file_scalar!(
                "sql/organizations/invitation_replace.sql",
                organization,
                email
            )
            .fetch_optional(&mut *transaction)
            .await
            .map_err(|e| store_error(&e))?;
            let open = sqlx::query_file_scalar!(
                "sql/organizations/invitations_open_count.sql",
                organization,
                time_value(new.created_at)?,
            )
            .fetch_one(&mut *transaction)
            .await
            .map_err(|e| store_error(&e))?;
            if open >= i64::from(new.max_open) {
                return Ok(Committed::readable(Invited::MaximumOpen));
            }
            let id = uuid(new.id)?;
            sqlx::query_file!(
                "sql/organizations/invitation_create.sql",
                id,
                organization,
                email,
                uuid(new.inviter.caller)?,
                new.token_digest.as_bytes().as_slice(),
                time_value(new.created_at)?,
                time_value(new.expires_at)?,
            )
            .execute(&mut *transaction)
            .await
            .map_err(|e| store_error(&e))?;
            insert_invitation_roles(&mut transaction, id, new.roles).await?;
            commit(transaction).await?;
            // The store committed. Thus an identifier that is not readable does not hide the new
            // invitation (STO-3).
            Ok(match replaced.map(crate::convert::id).transpose() {
                Ok(replaced) => Committed::readable(Invited::Done { replaced }),
                Err(error) => Committed::new(Invited::Done { replaced: None }, Err(error)),
            })
        })
    }

    fn list_invitations(
        &self,
        organization: OrganizationId,
        after: Option<InvitationId>,
        limit: u32,
    ) -> BoxFuture<'_, Result<Vec<StoredInvitation>, StoreError>> {
        Box::pin(async move {
            let rows = sqlx::query_file_as!(
                InvitationRow,
                "sql/organizations/invitations_list.sql",
                uuid(organization)?,
                after.map(uuid).transpose()?,
                i64::from(limit),
            )
            .fetch_all(&self.pool)
            .await
            .map_err(|e| store_error(&e))?;
            invitations(rows)
        })
    }

    fn find_invitation(
        &self,
        organization: OrganizationId,
        invitation: InvitationId,
    ) -> BoxFuture<'_, Result<Option<StoredInvitation>, StoreError>> {
        Box::pin(async move {
            let rows = sqlx::query_file_as!(
                InvitationRow,
                "sql/organizations/invitation_find.sql",
                uuid(organization)?,
                uuid(invitation)?,
            )
            .fetch_all(&self.pool)
            .await
            .map_err(|e| store_error(&e))?;
            Ok(invitations(rows)?.pop())
        })
    }

    fn cancel_invitation<'a>(
        &'a self,
        organization: OrganizationId,
        invitation: InvitationId,
        authority: Authority<'a>,
    ) -> BoxFuture<'a, Result<Answered, StoreError>> {
        Box::pin(async move {
            let mut transaction = self.begin().await?;
            let expected = [(authority.caller, authority.roles)];
            if !lock_and_compare(&mut transaction, organization, &expected).await? {
                return Ok(Answered::Stale);
            }
            let canceled = sqlx::query_file!(
                "sql/organizations/invitation_cancel.sql",
                uuid(organization)?,
                uuid(invitation)?,
            )
            .execute(&mut *transaction)
            .await
            .map_err(|e| store_error(&e))?;
            if canceled.rows_affected() != 1 {
                return Ok(Answered::Closed);
            }
            commit(transaction).await?;
            Ok(Answered::Done)
        })
    }

    fn find_open_invitation<'a>(
        &'a self,
        key: InvitationKey<'a>,
        now: Timestamp,
    ) -> BoxFuture<'a, Result<Option<OpenInvitation>, StoreError>> {
        Box::pin(async move {
            let (invitation, digest) = match key {
                InvitationKey::Token(digest) => (None, Some(digest.as_bytes().as_slice())),
                InvitationKey::Id(invitation) => (Some(uuid(invitation)?), None),
            };
            let rows = sqlx::query_file_as!(
                OpenRow,
                "sql/organizations/invitation_find_open.sql",
                invitation,
                digest,
                time_value(now)?,
            )
            .fetch_all(&self.pool)
            .await
            .map_err(|e| store_error(&e))?;
            Ok(open_invitations(rows)?.pop())
        })
    }

    fn list_open_invitations<'a>(
        &'a self,
        email: &'a Email,
        now: Timestamp,
        after: Option<InvitationId>,
        limit: u32,
    ) -> BoxFuture<'a, Result<Vec<OpenInvitation>, StoreError>> {
        Box::pin(async move {
            let rows = sqlx::query_file_as!(
                OpenRow,
                "sql/organizations/invitations_list_open.sql",
                normalized_email(email),
                time_value(now)?,
                after.map(uuid).transpose()?,
                i64::from(limit),
            )
            .fetch_all(&self.pool)
            .await
            .map_err(|e| store_error(&e))?;
            open_invitations(rows)
        })
    }

    fn accept_invitation<'a>(
        &'a self,
        acceptance: &'a Acceptance<'a>,
    ) -> BoxFuture<'a, Result<Answered, StoreError>> {
        Box::pin(async move {
            // One batch: the locks, the compare of the roles of the inviter, the claim, the member, the
            // roles, and the count of the owners (ORG-3, STO-3). An early return drops the
            // transaction.
            let mut transaction = self.begin().await?;
            let inviter = acceptance.inviter;
            // The lock of the principal of the user: a deletion of the user waits for the batch.
            let expected = [(inviter.caller, inviter.roles)];
            let users = [acceptance.user];
            if !lock_all_and_compare(&mut transaction, acceptance.organization, &expected, &users)
                .await?
            {
                return Ok(Answered::Stale);
            }
            let organization = uuid(acceptance.organization)?;
            let user = uuid(acceptance.user)?;
            let now = time_value(acceptance.now)?;
            let claimed = sqlx::query_file!(
                "sql/organizations/invitation_accept.sql",
                uuid(acceptance.invitation)?,
                organization,
                now,
                user,
            )
            .execute(&mut *transaction)
            .await
            .map_err(|e| store_error(&e))?;
            if claimed.rows_affected() != 1 {
                return Ok(Answered::Closed);
            }
            let written = sqlx::query_file!(
                "sql/organizations/invitation_member_create.sql",
                organization,
                user,
                now
            )
            .execute(&mut *transaction)
            .await
            .map_err(|e| store_error(&e))?;
            if written.rows_affected() != 1 {
                return Ok(Answered::AlreadyMember);
            }
            insert_roles(&mut transaction, organization, user, acceptance.roles).await?;
            if acceptance.roles.iter().any(|role| role == OWNER) {
                add_one_owner(&mut transaction, organization).await?;
            }
            commit(transaction).await?;
            Ok(Answered::Done)
        })
    }

    fn reject_invitation(
        &self,
        invitation: InvitationId,
        user: UserId,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<bool, StoreError>> {
        Box::pin(async move {
            let result = sqlx::query_file!(
                "sql/organizations/invitation_reject.sql",
                uuid(invitation)?,
                time_value(now)?,
                uuid(user)?,
            )
            .execute(&self.pool)
            .await
            .map_err(|e| store_error(&e))?;
            Ok(result.rows_affected() == 1)
        })
    }

    fn delete_expired_invitations(
        &self,
        before: Timestamp,
        limit: u32,
    ) -> BoxFuture<'_, Result<u64, StoreError>> {
        Box::pin(async move {
            let result = sqlx::query_file!(
                "sql/organizations/invitations_delete_expired.sql",
                time_value(before)?,
                i64::from(limit),
            )
            .execute(&self.pool)
            .await
            .map_err(|e| store_error(&e))?;
            Ok(result.rows_affected())
        })
    }
}
