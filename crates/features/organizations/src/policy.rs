//! The policy for the API keys of an organization (AKY-3).

use pqauth_core::contracts::{KeyAction, KeyOwner, KeyOwnerPolicy};
use pqauth_core::ports::BoxFuture;
use pqauth_core::user::User;
use pqauth_core::{AuthError, Cx};
use pqauth_types::{OrganizationId, PrincipalKind, UserId};

use crate::organizations::Service;

/// Gives the organization of a principal of the kind `organization`.
fn organization(owner: &KeyOwner) -> Option<OrganizationId> {
    if owner.kind != PrincipalKind::ORGANIZATION {
        return None;
    }
    // The identifier of an organization is the identifier of its principal (STO-20).
    owner.id.to_string().parse().ok()
}

impl KeyOwnerPolicy for Service {
    fn kind(&self) -> PrincipalKind {
        PrincipalKind::ORGANIZATION
    }

    /// A member with the permission `api_key` and the action manages the keys.
    fn can_manage<'a>(
        &'a self,
        _cx: &'a Cx<'a>,
        caller: UserId,
        owner: &'a KeyOwner,
        action: KeyAction,
    ) -> BoxFuture<'a, Result<bool, AuthError>> {
        Box::pin(async move {
            let Some(organization) = organization(owner) else {
                return Ok(false);
            };
            let Some(found) = self.store.find_membership(organization, caller).await? else {
                return Ok(false);
            };
            let permission = match action {
                KeyAction::Create => "api_key:create",
                KeyAction::Read => "api_key:read",
                KeyAction::Update => "api_key:update",
                KeyAction::Delete => "api_key:delete",
                // A new action of the kernel gets no permission before this feature knows it.
                _ => return Ok(false),
            };
            Ok(self.need(&found, permission).is_ok())
        })
    }

    /// A member can give only the scopes that the member holds in this organization.
    fn grantable<'a>(
        &'a self,
        _cx: &'a Cx<'a>,
        caller: UserId,
        owner: &'a KeyOwner,
        scopes: &'a [String],
    ) -> BoxFuture<'a, Result<Vec<String>, AuthError>> {
        Box::pin(async move {
            let Some(organization) = organization(owner) else {
                return Ok(Vec::new());
            };
            let Some(found) = self.store.find_membership(organization, caller).await? else {
                return Ok(Vec::new());
            };
            let held = scopes
                .iter()
                .filter(|scope| self.need(&found, scope).is_ok());
            Ok(held.cloned().collect())
        })
    }

    /// The scopes are fixed at the creation of the key. The store gives no key of a deleted
    /// organization (STO-19). Thus this function reads nothing.
    fn effective<'a>(
        &'a self,
        _cx: &'a Cx<'a>,
        _owner: &'a KeyOwner,
        scopes: &'a [String],
    ) -> BoxFuture<'a, Result<Vec<String>, AuthError>> {
        Box::pin(async move { Ok(scopes.to_vec()) })
    }

    /// The creator gets the notice. If the creator is deleted or is not a member now, the owners
    /// of the organization get it.
    fn notice_recipients<'a>(
        &'a self,
        cx: &'a Cx<'a>,
        owner: &'a KeyOwner,
        created_by: Option<UserId>,
    ) -> BoxFuture<'a, Result<Vec<User>, AuthError>> {
        Box::pin(async move {
            let Some(organization) = organization(owner) else {
                return Ok(Vec::new());
            };
            if let Some(creator) = created_by {
                let member = self.store.find_member(organization, creator).await?;
                let user = cx.auth().store().find_user(creator).await?;
                if let (Some(_), Some(user)) = (member, user) {
                    return Ok(vec![user]);
                }
            }
            Ok(self.store.list_owners(organization).await?)
        })
    }
}
