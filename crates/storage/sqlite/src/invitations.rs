//! The lists of `InvitationStore` for SQLite and D1 (ORG-3, STO-3, STO-15, STO-18).
//!
//! The macro [`invitation_store!`](crate::invitation_store) makes the implementation of the trait
//! for a store that runs lists.

use pqauth_core::store::{Committed, StoreError};
#[doc(hidden)]
pub use pqauth_organizations::store as types;
use pqauth_organizations::store::{
    Acceptance, Answered, Authority, InvitationKey, InvitationStatus, Invited, NewInvitation,
    OWNER, OpenInvitation, StoredInvitation, StoredOrganization,
};
use pqauth_store_sql::rules::normalized_email;
use pqauth_types::{Email, InvitationId, OrganizationId, Timestamp, UserId};

use crate::convert::{id, text, timestamp};
use crate::list::{List, ListStore, changes_one, row, statement};
use crate::maintenance::count_changes;
use crate::organizations::{add_one_owner, compare_roles, insert_roles};

// The columns of the statements that give an invitation to a member. Each row has one role.
row! { InvitationRow {
    id: String,
    organization_id: String,
    email_normalized: String,
    inviter_id: Option<String>,
    status: String,
    created_at: i64,
    expires_at: i64,
    role: Option<String>,
} }
// The columns of the statements that give an open invitation. Each row has one role of the
// invitation and one role of the inviter.
row! { OpenRow {
    id: String,
    email_normalized: String,
    created_at: i64,
    expires_at: i64,
    organization_id: String,
    organization_name: String,
    slug: String,
    logo_url: Option<String>,
    organization_created_at: i64,
    organization_updated_at: i64,
    inviter_id: String,
    inviter_name: Option<String>,
    role: Option<String>,
    inviter_role: Option<String>,
} }
row! { ReplacedRow { id: String } }

/// Gives each invitation of `rows` with its roles. The rows of one invitation are together.
fn invitations(rows: Vec<InvitationRow>) -> Result<Vec<StoredInvitation>, StoreError> {
    let mut found: Vec<StoredInvitation> = Vec::new();
    for row in rows {
        let invitation: InvitationId = id(&row.id)?;
        match found.last_mut() {
            Some(last) if last.id == invitation => last.roles.extend(row.role),
            _ => found.push(StoredInvitation {
                id: invitation,
                organization_id: id(&row.organization_id)?,
                email: Email::new(row.email_normalized),
                roles: row.role.into_iter().collect(),
                inviter_id: row.inviter_id.as_deref().map(id).transpose()?,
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
        let invitation: InvitationId = id(&row.id)?;
        match found.last_mut() {
            Some(last) if last.id == invitation => {
                add(&mut last.roles, row.role);
                add(&mut last.inviter_roles, row.inviter_role);
            }
            _ => found.push(OpenInvitation {
                id: invitation,
                organization: StoredOrganization {
                    id: id(&row.organization_id)?,
                    name: row.organization_name,
                    slug: row.slug,
                    logo_url: row.logo_url,
                    created_at: timestamp(row.organization_created_at)?,
                    updated_at: timestamp(row.organization_updated_at)?,
                },
                email: Email::new(row.email_normalized),
                roles: row.role.into_iter().collect(),
                inviter_id: id(&row.inviter_id)?,
                inviter_name: row.inviter_name,
                inviter_roles: row.inviter_role.into_iter().collect(),
                created_at: timestamp(row.created_at)?,
                expires_at: timestamp(row.expires_at)?,
            }),
        }
    }
    Ok(found)
}

pub async fn create_invitation(
    store: &impl ListStore,
    new: &NewInvitation<'_>,
) -> Result<Invited, StoreError> {
    create_invitation_committed(store, new).await?.into_result()
}

pub async fn create_invitation_committed(
    store: &impl ListStore,
    new: &NewInvitation<'_>,
) -> Result<Committed<Invited>, StoreError> {
    // Compare the roles, examine the member, cancel the earlier invitation, examine the count,
    // and then write the invitation (ORG-3).
    let organization = new.organization;
    let Authority { caller, roles } = new.inviter;
    let email = normalized_email(new.email);
    let now = new.created_at.unix_micros();
    let mut list = List::default();
    compare_roles(&mut list, organization, caller, roles, Ok(Invited::Stale));
    if new.can_read_members {
        list.must_exist(
            statement!(
                "sql/organizations/invitation_address_is_not_member.sql" => exists,
                text(organization),
                email.as_str()
            ),
            Ok(Invited::AlreadyMember),
        );
    }
    let replaced = list.read(statement!(
        "sql/organizations/invitation_replace.sql" => ReplacedRow,
        text(organization),
        email.as_str()
    ));
    // The replaced invitation does not count.
    list.must_exist(
        statement!(
            "sql/organizations/invitations_open_below_maximum.sql" => exists,
            text(organization),
            now,
            i64::from(new.max_open),
        ),
        Ok(Invited::MaximumOpen),
    );
    list.write(statement!(
        "sql/organizations/invitation_create.sql",
        text(new.id),
        text(organization),
        email.as_str(),
        text(caller),
        new.token_digest.as_bytes().as_slice(),
        now,
        new.expires_at.unix_micros(),
    ));
    for role in new.roles {
        list.write(statement!(
            "sql/organizations/invitation_role_create.sql",
            text(new.id),
            role.as_str()
        ));
    }
    list.run_committed(store, |results| {
        let replaced = results.readable(&replaced).pop();
        let replaced = replaced.and_then(|row| results.keep(id(&row.id)));
        Invited::Done { replaced }
    })
    .await
}

pub async fn list_invitations(
    store: &impl ListStore,
    organization: OrganizationId,
    after: Option<InvitationId>,
    limit: u32,
) -> Result<Vec<StoredInvitation>, StoreError> {
    let mut list = List::default();
    let rows = list.read(statement!(
        "sql/organizations/invitations_list.sql" => InvitationRow,
        text(organization),
        after.map_or_else(String::new, text),
        i64::from(limit),
    ));
    list.run(store, |mut results| invitations(results.all(&rows)?))
        .await
}

pub async fn find_invitation(
    store: &impl ListStore,
    organization: OrganizationId,
    invitation: InvitationId,
) -> Result<Option<StoredInvitation>, StoreError> {
    let mut list = List::default();
    let rows = list.read(statement!(
        "sql/organizations/invitation_find.sql" => InvitationRow,
        text(organization),
        text(invitation),
    ));
    list.run(store, |mut results| {
        Ok(invitations(results.all(&rows)?)?.pop())
    })
    .await
}

pub async fn cancel_invitation(
    store: &impl ListStore,
    organization: OrganizationId,
    invitation: InvitationId,
    authority: Authority<'_>,
) -> Result<Answered, StoreError> {
    let Authority { caller, roles } = authority;
    let mut list = List::default();
    compare_roles(&mut list, organization, caller, roles, Ok(Answered::Stale));
    list.write_one(
        statement!(
            "sql/organizations/invitation_cancel.sql",
            text(organization),
            text(invitation),
        ),
        Ok(Answered::Closed),
    );
    list.run(store, |_| Ok(Answered::Done)).await
}

pub async fn find_open_invitation(
    store: &impl ListStore,
    key: InvitationKey<'_>,
    now: Timestamp,
) -> Result<Option<OpenInvitation>, StoreError> {
    let (invitation, digest) = match key {
        InvitationKey::Token(digest) => (None, Some(digest.as_bytes().as_slice())),
        InvitationKey::Id(invitation) => (Some(invitation), None),
    };
    let mut list = List::default();
    let rows = list.read(statement!(
        "sql/organizations/invitation_find_open.sql" => OpenRow,
        invitation.map(text),
        digest,
        now.unix_micros(),
    ));
    list.run(store, |mut results| {
        Ok(open_invitations(results.all(&rows)?)?.pop())
    })
    .await
}

pub async fn list_open_invitations(
    store: &impl ListStore,
    email: &Email,
    now: Timestamp,
    after: Option<InvitationId>,
    limit: u32,
) -> Result<Vec<OpenInvitation>, StoreError> {
    let mut list = List::default();
    let rows = list.read(statement!(
        "sql/organizations/invitations_list_open.sql" => OpenRow,
        normalized_email(email),
        now.unix_micros(),
        after.map_or_else(String::new, text),
        i64::from(limit),
    ));
    list.run(store, |mut results| open_invitations(results.all(&rows)?))
        .await
}

pub async fn accept_invitation(
    store: &impl ListStore,
    acceptance: &Acceptance<'_>,
) -> Result<Answered, StoreError> {
    // Compare the roles of the inviter, claim the invitation, and then write the member, the
    // roles and the count of the owners (ORG-3).
    let Acceptance {
        organization, user, ..
    } = *acceptance;
    let Authority { caller, roles } = acceptance.inviter;
    let now = acceptance.now.unix_micros();
    let mut list = List::default();
    compare_roles(&mut list, organization, caller, roles, Ok(Answered::Stale));
    list.write_one(
        statement!(
            "sql/organizations/invitation_accept.sql",
            text(acceptance.invitation),
            text(organization),
            now,
            text(user),
        ),
        Ok(Answered::Closed),
    );
    // The guard is false for a user who is a member. Then the invitation stays open.
    list.write_one(
        statement!(
            "sql/organizations/invitation_member_create.sql",
            text(organization),
            text(user),
            now
        ),
        Ok(Answered::AlreadyMember),
    );
    insert_roles(&mut list, organization, user, acceptance.roles);
    if acceptance.roles.iter().any(|role| role == OWNER) {
        add_one_owner(&mut list, organization);
    }
    list.run(store, |_| Ok(Answered::Done)).await
}

pub async fn reject_invitation(
    store: &impl ListStore,
    invitation: InvitationId,
    user: UserId,
    now: Timestamp,
) -> Result<bool, StoreError> {
    let reject = statement!(
        "sql/organizations/invitation_reject.sql",
        text(invitation),
        now.unix_micros(),
        text(user),
    );
    changes_one(store, reject).await
}

pub async fn delete_expired_invitations(
    store: &impl ListStore,
    before: Timestamp,
    limit: u32,
) -> Result<u64, StoreError> {
    let delete = statement!(
        "sql/organizations/invitations_delete_expired.sql",
        before.unix_micros(),
        before.unix_micros(),
        i64::from(limit),
    );
    count_changes(store, delete).await
}

/// Implements `InvitationStore` for a store that implements
/// [`ListStore`](crate::list::ListStore) (STO-2, STO-18).
#[doc(hidden)]
#[macro_export]
macro_rules! invitation_store {
    ($store:ty) => {
        const _: () = {
            use $crate::invitations as lists;
            use $crate::invitations::reexport::{
                BoxFuture, Committed, Email, InvitationId, OrganizationId, StoreError, Timestamp,
                UserId,
            };
            use $crate::invitations::types::{
                Acceptance, Answered, Authority, InvitationKey, InvitationStore, Invited,
                NewInvitation, OpenInvitation, StoredInvitation,
            };

            impl InvitationStore for $store {
                fn create_invitation<'a>(
                    &'a self,
                    new: &'a NewInvitation<'a>,
                ) -> BoxFuture<'a, Result<Invited, StoreError>> {
                    Box::pin(lists::create_invitation(self, new))
                }

                fn create_invitation_committed<'a>(
                    &'a self,
                    new: &'a NewInvitation<'a>,
                ) -> BoxFuture<'a, Result<Committed<Invited>, StoreError>> {
                    Box::pin(lists::create_invitation_committed(self, new))
                }

                fn list_invitations(
                    &self,
                    organization: OrganizationId,
                    after: Option<InvitationId>,
                    limit: u32,
                ) -> BoxFuture<'_, Result<Vec<StoredInvitation>, StoreError>> {
                    Box::pin(lists::list_invitations(self, organization, after, limit))
                }

                fn find_invitation(
                    &self,
                    organization: OrganizationId,
                    invitation: InvitationId,
                ) -> BoxFuture<'_, Result<Option<StoredInvitation>, StoreError>> {
                    Box::pin(lists::find_invitation(self, organization, invitation))
                }

                fn cancel_invitation<'a>(
                    &'a self,
                    organization: OrganizationId,
                    invitation: InvitationId,
                    authority: Authority<'a>,
                ) -> BoxFuture<'a, Result<Answered, StoreError>> {
                    Box::pin(lists::cancel_invitation(
                        self,
                        organization,
                        invitation,
                        authority,
                    ))
                }

                fn find_open_invitation<'a>(
                    &'a self,
                    key: InvitationKey<'a>,
                    now: Timestamp,
                ) -> BoxFuture<'a, Result<Option<OpenInvitation>, StoreError>> {
                    Box::pin(lists::find_open_invitation(self, key, now))
                }

                fn list_open_invitations<'a>(
                    &'a self,
                    email: &'a Email,
                    now: Timestamp,
                    after: Option<InvitationId>,
                    limit: u32,
                ) -> BoxFuture<'a, Result<Vec<OpenInvitation>, StoreError>> {
                    Box::pin(lists::list_open_invitations(self, email, now, after, limit))
                }

                fn accept_invitation<'a>(
                    &'a self,
                    acceptance: &'a Acceptance<'a>,
                ) -> BoxFuture<'a, Result<Answered, StoreError>> {
                    Box::pin(lists::accept_invitation(self, acceptance))
                }

                fn reject_invitation(
                    &self,
                    invitation: InvitationId,
                    user: UserId,
                    now: Timestamp,
                ) -> BoxFuture<'_, Result<bool, StoreError>> {
                    Box::pin(lists::reject_invitation(self, invitation, user, now))
                }

                fn delete_expired_invitations(
                    &self,
                    before: Timestamp,
                    limit: u32,
                ) -> BoxFuture<'_, Result<u64, StoreError>> {
                    Box::pin(lists::delete_expired_invitations(self, before, limit))
                }
            }
        };
    };
}

/// The types of the signatures, for the macro `invitation_store!`.
#[doc(hidden)]
pub mod reexport {
    pub use pqauth_core::ports::BoxFuture;
    pub use pqauth_core::store::{Committed, StoreError};
    pub use pqauth_types::{Email, InvitationId, OrganizationId, Timestamp, UserId};
}

#[cfg(not(target_arch = "wasm32"))]
invitation_store!(crate::SqliteStore);
