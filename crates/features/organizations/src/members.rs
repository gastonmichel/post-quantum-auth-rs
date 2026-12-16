//! The members and their roles (ORG-1, ORG-4).
//!
//! The rules of a role change are in [`Service::examine_update`]. The store writes a change only
//! if the caller and the member have the roles that this function examined.

use pqauth_core::events::{EventKind, MemberChange};
use pqauth_core::route::Requirement;
use pqauth_core::sessions::require;
use pqauth_core::{AuthError, Cx};
use pqauth_types::UserId;

use crate::organizations::{ATTEMPTS, Service, busy, organization_id, session};
use crate::page::Page;
use crate::store::{MemberPosition, MemberUpdate, Membership, OWNER, Written};
use crate::support::{denied, invalid, last_owner, malformed, not_found};
use crate::types::{
    ChangeMemberInput, MemberCount, MemberInput, MemberList, MemberListInput, MemberOutput,
};

fn user_id(text: &str) -> Result<UserId, AuthError> {
    text.parse().map_err(|_| malformed())
}

impl Service {
    /// Lists the members, for a caller with `member:read` (ORG-1, API-8).
    pub(crate) async fn list_members(
        &self,
        cx: &Cx<'_>,
        input: &MemberListInput,
    ) -> Result<MemberList, AuthError> {
        let user = session(cx, Requirement::Session)?.user.id;
        let organization = organization_id(&input.org)?;
        let found = self.membership(organization, user).await?;
        self.need(&found, "member:read")?;
        let page = Page::new(input.limit.as_ref(), input.cursor.as_deref())?;
        let rows = self
            .store
            .list_members(organization, page.after, page.rows());
        let mut rows = rows.await?;
        let next_cursor = page.cut(&mut rows, |row| MemberPosition {
            created_at: row.created_at,
            user_id: row.user_id,
        });
        Ok(MemberList {
            items: rows.into_iter().map(MemberOutput::from).collect(),
            next_cursor,
        })
    }

    /// Counts the members, for a caller with `member:read` (API-8).
    pub(crate) async fn count_members(
        &self,
        cx: &Cx<'_>,
        org: &str,
    ) -> Result<MemberCount, AuthError> {
        let user = session(cx, Requirement::Session)?.user.id;
        let organization = organization_id(org)?;
        let found = self.membership(organization, user).await?;
        self.need(&found, "member:read")?;
        let count = self.store.count_members(organization).await?;
        Ok(MemberCount { count })
    }

    /// Gives one member. Each member can read the row of that same user (ORG-1).
    pub(crate) async fn get_member(
        &self,
        cx: &Cx<'_>,
        input: &MemberInput,
    ) -> Result<MemberOutput, AuthError> {
        let caller = session(cx, Requirement::Session)?.user.id;
        let organization = organization_id(&input.org)?;
        let member = user_id(&input.user)?;
        let found = self.membership(organization, caller).await?;
        if member != caller {
            self.need(&found, "member:read")?;
        }
        let member = self.store.find_member(organization, member).await?;
        member.map(MemberOutput::from).ok_or_else(not_found)
    }

    /// Changes the roles of a member (ORG-4).
    pub(crate) async fn change_member(
        &self,
        cx: &Cx<'_>,
        input: &ChangeMemberInput,
    ) -> Result<MemberOutput, AuthError> {
        let member = MemberInput {
            org: input.org.clone(),
            user: input.user.clone(),
        };
        self.update_member(cx, &member, Some("member:update"), Some(&input.roles))
            .await?;
        // The caller can read this row: it is the own row, or the caller has `member:read`.
        let organization = organization_id(&input.org)?;
        let found = self.store.find_member(organization, user_id(&input.user)?);
        found.await?.map(MemberOutput::from).ok_or_else(not_found)
    }

    /// Removes a member (ORG-4).
    pub(crate) async fn remove_member(
        &self,
        cx: &Cx<'_>,
        input: &MemberInput,
    ) -> Result<(), AuthError> {
        self.update_member(cx, input, Some("member:delete"), None)
            .await
    }

    /// Removes the membership of the caller. No permission is necessary (ORG-4).
    pub(crate) async fn leave(&self, cx: &Cx<'_>, org: String) -> Result<(), AuthError> {
        let user = session(cx, Requirement::Session)?.user.id.to_string();
        self.update_member(cx, &MemberInput { org, user }, None, None)
            .await
    }

    /// Changes or removes a member, and emits the event (ORG-4, PLT-2).
    ///
    /// `permission` is the permission that the caller must have, or `None` for a member who
    /// leaves. `asked` has the new roles, or `None` to remove the member.
    async fn update_member(
        &self,
        cx: &Cx<'_>,
        input: &MemberInput,
        permission: Option<&str>,
        asked: Option<&[String]>,
    ) -> Result<(), AuthError> {
        let caller = session(cx, Requirement::Session)?.user.id;
        let organization = organization_id(&input.org)?;
        let member = user_id(&input.user)?;
        for _ in 0..ATTEMPTS {
            let found = self.membership(organization, caller).await?;
            if let Some(permission) = permission {
                self.need(&found, permission)?;
            }
            // ORG-1: the answer of a role change has the row of the member.
            if asked.is_some() && member != caller {
                self.need(&found, "member:read")?;
            }
            let roles = if member == caller {
                found.roles.clone()
            } else {
                let row = self.store.find_member(organization, member).await?;
                row.ok_or_else(not_found)?.roles
            };
            let new_roles = asked.map(|asked| self.checked_roles(asked)).transpose()?;
            let update = MemberUpdate {
                organization,
                authority: found.authority(caller),
                member,
                roles: &roles,
                new_roles: new_roles.as_deref(),
            };
            if permission.is_some() {
                self.examine_update(&found, &update)?;
            }
            // ORG-4: the session must be fresh to give or to remove the role owner.
            if update.owner_change() != 0 {
                require(cx, Requirement::FreshSession)?;
            }
            if new_roles.as_ref() == Some(&roles) {
                return Ok(());
            }
            match self.store.update_member(&update).await? {
                Written::Done => {
                    let member = MemberChange { user_id: member };
                    let kind = match new_roles {
                        Some(_) => EventKind::MemberRolesChanged(member),
                        None => EventKind::MemberRemoved(member),
                    };
                    self.record(cx, kind, organization).await;
                    return Ok(());
                }
                Written::LastOwner => return Err(last_owner()),
                // The roles changed after the read. The rules apply to the new roles.
                Written::Stale | Written::SlugTaken => {}
            }
        }
        Err(busy())
    }

    /// Gives the new roles in alphabetical sequence, one time each (ACC-1, ORG-4).
    pub(crate) fn checked_roles(&self, asked: &[String]) -> Result<Vec<String>, AuthError> {
        if asked.is_empty() {
            return Err(invalid("roles", "required"));
        }
        // ACC-1: an unknown role gives no permission. To grant it is an error.
        if self.config.access.grant_permissions(asked).is_err() {
            return Err(invalid("roles", "unknown"));
        }
        let mut roles = asked.to_vec();
        roles.sort_unstable();
        roles.dedup();
        Ok(roles)
    }

    /// Makes sure that the caller holds each permission of the roles that the member has now and
    /// of the new roles (ORG-4). Only an owner can give or remove the role owner, or change a
    /// member who is an owner, because a different role can also have all permissions.
    fn examine_update(
        &self,
        caller: &Membership,
        update: &MemberUpdate<'_>,
    ) -> Result<(), AuthError> {
        let access = &self.config.access;
        let held = self.held(caller);
        let given = update.new_roles.unwrap_or_default();
        let is_owner = |roles: &[String]| roles.iter().any(|role| role == OWNER);
        if (is_owner(update.roles) || is_owner(given)) && !is_owner(&caller.roles) {
            return Err(denied());
        }
        if access.held_permissions(update.roles).is_subset(&held)
            && access.held_permissions(given).is_subset(&held)
        {
            Ok(())
        } else {
            Err(denied())
        }
    }
}
