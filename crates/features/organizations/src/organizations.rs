//! The organizations: creation, read, change and deletion by a member (ORG-1, ORG-4).

use core::future::poll_fn;
use core::net::Ipv6Addr;
use core::task::Poll;
use std::sync::Arc;

use pqauth_access::{Permission, PermissionSet};
use pqauth_core::events::{Event, EventKind, MemberChange, Outcome, record};
use pqauth_core::route::Requirement;
use pqauth_core::session::ResolvedSession;
use pqauth_core::sessions::require;
use pqauth_core::store::StoreError;
use pqauth_core::user::User;
use pqauth_core::{AuthError, Cx, ErrorCode};
use pqauth_types::{OrganizationId, UserId};

use crate::config::{Creators, GlobalPermissionsError, OrganizationsConfig, has_slug_form};
use crate::page::Page;
use crate::store::{
    Authority, Created, Membership, OrganizationChanges, OrganizationStore, StoredOrganization,
    Written,
};
use crate::support::{denied, internal, invalid, malformed, new_id, not_found, now, slug_taken};
use crate::types::{
    Change, ChangeOrganizationInput, CreateOrganizationInput, Given, ListInput, OrganizationList,
    OrganizationOutput, PermissionsInput, PermissionsOutput, SlugCheckInput, SlugCheckOutput,
};

/// The maximum count of characters in a name (ORG-1).
const MAX_NAME_LEN: usize = 100;
/// The maximum count of characters in the address of a logo (ORG-1).
const MAX_LOGO_LEN: usize = 2_048;
/// The maximum count of permissions in one check.
const MAX_PERMISSIONS: usize = 100;
/// The count of times that a change reads the roles again after a different change (ORG-4).
pub(crate) const ATTEMPTS: usize = 3;

/// The store and the configuration of the feature. A clone shares them.
#[derive(Clone)]
pub(crate) struct Service {
    pub(crate) store: Arc<dyn OrganizationStore>,
    pub(crate) config: Arc<OrganizationsConfig>,
}

/// Examines the session, and gives it.
pub(crate) fn session<'a>(
    cx: &'a Cx<'_>,
    requires: Requirement,
) -> Result<&'a ResolvedSession, AuthError> {
    require(cx, requires)?;
    cx.session()
        .ok_or_else(|| AuthError::new(ErrorCode::Unauthenticated))
}

pub(crate) fn organization_id(text: &str) -> Result<OrganizationId, AuthError> {
    text.parse().map_err(|_| malformed())
}

/// The error when the roles changed at each attempt (ORG-4).
pub(crate) fn busy() -> AuthError {
    AuthError::new(ErrorCode::Conflict)
        .with_detail("a different change of the organization occurred at the same time")
}

impl Membership {
    pub(crate) fn authority(&self, caller: UserId) -> Authority<'_> {
        Authority {
            caller,
            roles: &self.roles,
        }
    }
}

impl Service {
    /// Finds the organization with the roles of `user`. An unknown organization, a deleted
    /// organization and a user who is not a member give the same `not_found` (ORG-1).
    pub(crate) async fn membership(
        &self,
        organization: OrganizationId,
        user: UserId,
    ) -> Result<Membership, AuthError> {
        let found = self.store.find_membership(organization, user).await?;
        found.ok_or_else(not_found)
    }

    /// Gives each permission of the roles of `membership` (ACC-1).
    pub(crate) fn held(&self, membership: &Membership) -> PermissionSet {
        self.config.access.held_permissions(&membership.roles)
    }

    /// Gives `permission_denied` if no role of `membership` has `permission` (ORG-1).
    pub(crate) fn need(&self, membership: &Membership, permission: &str) -> Result<(), AuthError> {
        let permission: Permission = permission.parse().map_err(|_| internal())?;
        if self.held(membership).contains(&permission) {
            Ok(())
        } else {
            Err(denied())
        }
    }

    /// Emits the event `kind` of the organization (PLT-2).
    pub(crate) async fn record(&self, cx: &Cx<'_>, kind: EventKind, organization: OrganizationId) {
        let event = Event::new(kind, Outcome::Success).subject(organization);
        record(cx, event).await;
    }

    /// Creates an organization. The user of the session is its first owner (ORG-4).
    pub(crate) async fn create(
        &self,
        cx: &Cx<'_>,
        input: CreateOrganizationInput,
    ) -> Result<OrganizationOutput, AuthError> {
        let user = &session(cx, Requirement::Session)?.user;
        self.examine_creator(cx, user).await?;
        let at = now(cx.auth())?;
        let organization = StoredOrganization {
            id: new_id(cx.auth(), at, OrganizationId::new)?,
            name: checked_name(input.name)?,
            slug: self.checked_slug(input.slug)?,
            logo_url: input.logo_url.map(checked_logo).transpose()?,
            created_at: at,
            updated_at: at,
        };
        let max = self.config.max_owned;
        let created = self.store.create_organization(&organization, user.id, max);
        match created.await {
            Ok(Created::Done) => {}
            Ok(Created::SlugTaken) => return Err(slug_taken()),
            Ok(Created::MaximumOwned) => {
                return Err(AuthError::new(ErrorCode::Conflict)
                    .with_detail("the user owns the maximum count of organizations"));
            }
            // The user was deleted after the request started.
            Err(StoreError::Deleted) => return Err(AuthError::new(ErrorCode::Unauthenticated)),
            Err(error) => return Err(error.into()),
        }
        let id = organization.id;
        self.record(cx, EventKind::OrganizationCreated, id).await;
        let member = MemberChange { user_id: user.id };
        self.record(cx, EventKind::MemberAdded(member), id).await;
        let membership = Membership {
            organization,
            roles: vec![crate::store::OWNER.to_owned()],
        };
        Ok(membership.into())
    }

    /// Makes sure that `user` can create an organization (ORG-4).
    async fn examine_creator(&self, cx: &Cx<'_>, user: &User) -> Result<(), AuthError> {
        match &self.config.creators {
            Creators::AnyUser => Ok(()),
            Creators::VerifiedUsers if user.email_verified_at.is_some() => Ok(()),
            Creators::VerifiedUsers => Err(AuthError::new(ErrorCode::EmailNotVerified)),
            Creators::WithPermission { permission, source } => {
                let auth = cx.auth();
                let mut call = source.has_permission(user.id, permission);
                let mut limit = auth.timer().sleep(auth.hook_time_limit());
                let permitted = poll_fn(|context| {
                    if let Poll::Ready(answer) = call.as_mut().poll(context) {
                        return Poll::Ready(answer);
                    }
                    let limit = limit.as_mut().poll(context);
                    limit.map(|()| Err(GlobalPermissionsError))
                })
                .await
                .map_err(|error| AuthError::new(ErrorCode::Unavailable).with_source(error))?;
                if permitted { Ok(()) } else { Err(denied()) }
            }
        }
    }

    /// Lists the organizations of the caller (ORG-1, API-8).
    pub(crate) async fn list(
        &self,
        cx: &Cx<'_>,
        input: &ListInput,
    ) -> Result<OrganizationList, AuthError> {
        let user = session(cx, Requirement::Session)?.user.id;
        let page = Page::new(input.limit.as_ref(), input.cursor.as_deref())?;
        let rows = self.store.list_organizations(user, page.after, page.rows());
        let mut rows = rows.await?;
        let next_cursor = page.cut(&mut rows, |row| row.organization.id);
        Ok(OrganizationList {
            items: rows.into_iter().map(OrganizationOutput::from).collect(),
            next_cursor,
        })
    }

    /// Gives one organization of the caller. Each member can read it (ORG-1).
    pub(crate) async fn get(
        &self,
        cx: &Cx<'_>,
        org: &str,
    ) -> Result<OrganizationOutput, AuthError> {
        let user = session(cx, Requirement::Session)?.user.id;
        Ok(self.membership(organization_id(org)?, user).await?.into())
    }

    /// Changes the name, the slug or the logo (ORG-1).
    pub(crate) async fn change(
        &self,
        cx: &Cx<'_>,
        input: ChangeOrganizationInput,
    ) -> Result<OrganizationOutput, AuthError> {
        let user = session(cx, Requirement::Session)?.user.id;
        let organization = organization_id(&input.org)?;
        let at = now(cx.auth())?;
        let mut changes = None;
        for _ in 0..ATTEMPTS {
            let found = self.membership(organization, user).await?;
            self.need(&found, "organization:update")?;
            // A caller with no permission gets no problem of a field.
            let changes = match &changes {
                Some(changes) => changes,
                None => changes.insert(self.checked_changes(&input)?),
            };
            let changes = different(changes, &found.organization);
            if changes == OrganizationChanges::default() {
                return Ok(found.into());
            }
            let authority = found.authority(user);
            let written = self
                .store
                .update_organization(organization, authority, &changes, at);
            match written.await? {
                Written::Done => {
                    self.record(cx, EventKind::OrganizationChanged, organization)
                        .await;
                    return Ok(self.membership(organization, user).await?.into());
                }
                Written::SlugTaken => return Err(slug_taken()),
                Written::Stale | Written::LastOwner => {}
            }
        }
        Err(busy())
    }

    fn checked_changes(
        &self,
        input: &ChangeOrganizationInput,
    ) -> Result<OrganizationChanges, AuthError> {
        let Given(name) = input.name.clone();
        let Given(slug) = input.slug.clone();
        Ok(OrganizationChanges {
            name: name.map(checked_name).transpose()?,
            slug: slug.map(|slug| self.checked_slug(slug)).transpose()?,
            logo_url: match input.logo_url.clone() {
                Change::Keep => None,
                Change::Clear => Some(None),
                Change::Set(logo) => Some(Some(checked_logo(logo)?)),
            },
        })
    }

    /// Deletes the organization: a soft delete, with a fresh session (ORG-4, STO-19).
    pub(crate) async fn delete(&self, cx: &Cx<'_>, org: &str) -> Result<(), AuthError> {
        let user = session(cx, Requirement::FreshSession)?.user.id;
        let organization = organization_id(org)?;
        let at = now(cx.auth())?;
        for _ in 0..ATTEMPTS {
            let found = self.membership(organization, user).await?;
            self.need(&found, "organization:delete")?;
            let authority = Some(found.authority(user));
            let written = self.store.delete_organization(organization, authority, at);
            if written.await? == Written::Done {
                self.record(cx, EventKind::OrganizationDeleted, organization)
                    .await;
                return Ok(());
            }
        }
        Err(busy())
    }

    /// Tells if an organization can get the slug. It does not tell who has it (ORG-4).
    pub(crate) async fn check_slug(
        &self,
        cx: &Cx<'_>,
        input: &SlugCheckInput,
    ) -> Result<SlugCheckOutput, AuthError> {
        session(cx, Requirement::Session)?;
        if !has_slug_form(&input.slug) {
            return Err(invalid("slug", "invalid"));
        }
        let free = !self.is_reserved(&input.slug) && !self.store.slug_exists(&input.slug).await?;
        Ok(SlugCheckOutput { free })
    }

    /// Shows which of the permissions the caller has in the organization (ACC-1).
    pub(crate) async fn check_permissions(
        &self,
        cx: &Cx<'_>,
        input: &PermissionsInput,
    ) -> Result<PermissionsOutput, AuthError> {
        let user = session(cx, Requirement::Session)?.user.id;
        let found = self.membership(organization_id(&input.org)?, user).await?;
        if input.permissions.is_empty() {
            return Err(invalid("permissions", "required"));
        }
        if input.permissions.len() > MAX_PERMISSIONS {
            return Err(invalid("permissions", "too_many"));
        }
        let asked = input.permissions.iter().map(|text| text.parse());
        let asked: Result<Vec<Permission>, _> = asked.collect();
        let asked = asked.map_err(|_| invalid("permissions", "invalid"))?;
        let held = self.held(&found);
        let granted = asked.iter().filter(|permission| held.contains(permission));
        let mut granted: Vec<_> = granted.map(ToString::to_string).collect();
        granted.sort_unstable();
        granted.dedup();
        Ok(PermissionsOutput {
            allowed: asked.iter().all(|permission| held.contains(permission)),
            granted,
        })
    }

    fn is_reserved(&self, slug: &str) -> bool {
        self.config.reserved_slugs.iter().any(|text| text == slug)
    }

    /// Examines a slug: its form and the reserved list (ORG-4).
    fn checked_slug(&self, slug: String) -> Result<String, AuthError> {
        if !has_slug_form(&slug) {
            return Err(invalid("slug", "invalid"));
        }
        if self.is_reserved(&slug) {
            return Err(invalid("slug", "reserved"));
        }
        Ok(slug)
    }
}

/// Gives the values of `changes` that `organization` does not have (ORG-1).
fn different(
    changes: &OrganizationChanges,
    organization: &StoredOrganization,
) -> OrganizationChanges {
    let mut changes = changes.clone();
    changes.name = changes.name.filter(|name| *name != organization.name);
    changes.slug = changes.slug.filter(|slug| *slug != organization.slug);
    changes.logo_url = changes
        .logo_url
        .filter(|logo| *logo != organization.logo_url);
    changes
}

/// Examines a name: 1 to 100 characters, not only spaces, and no control character (ORG-1).
fn checked_name(name: String) -> Result<String, AuthError> {
    if name.trim().is_empty() {
        return Err(invalid("name", "required"));
    }
    if name.chars().count() > MAX_NAME_LEN {
        return Err(invalid("name", "too_long"));
    }
    // An invitation message has the name. A control character could add a line to a message.
    if name.chars().any(char::is_control) {
        return Err(invalid("name", "invalid"));
    }
    Ok(name)
}

/// Examines if the authority of a URL has a host: a name, or an IPv6 address in brackets
/// (API-9, ORG-1). A port can follow the host.
fn has_host(authority: &str) -> bool {
    match authority.strip_prefix('[') {
        Some(rest) => rest.split_once(']').is_some_and(|(address, port)| {
            address.parse::<Ipv6Addr>().is_ok() && (port.is_empty() || port.starts_with(':'))
        }),
        None => authority
            .split(':')
            .next()
            .is_some_and(|host| !host.is_empty() && !host.contains(['[', ']'])),
    }
}

/// Examines the address of a logo: `https`, a host, and 2,048 characters at maximum (ORG-1).
///
/// The server does not fetch the address. A page shows it as the source of an image.
fn checked_logo(url: String) -> Result<String, AuthError> {
    if url.len() > MAX_LOGO_LEN {
        return Err(invalid("logo_url", "too_long"));
    }
    let host = url
        .strip_prefix("https://")
        .and_then(|rest| rest.split(['/', '?', '#']).next());
    // A URL has only visible ASCII characters (RFC 3986). These marks could end an attribute of
    // a page.
    let is_visible = url
        .bytes()
        .all(|b| b.is_ascii_graphic() && !matches!(b, b'"' | b'\'' | b'<' | b'>' | b'\\' | b'`'));
    // A user name in the address can show a false host.
    if !is_visible || host.is_none_or(|host| !has_host(host) || host.contains('@')) {
        return Err(invalid("logo_url", "invalid"));
    }
    Ok(url)
}
