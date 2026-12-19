//! The users: the list, the count, one user, the changes and the global roles (ADM-1).

use pqauth_access::RoleName;
use pqauth_core::contracts::has_second_factor;
use pqauth_core::deletion::set_email_with;
use pqauth_core::events::{Event, EventKind, GlobalRolesChange, Outcome, UserChange, record};
use pqauth_core::store::StoreError;
use pqauth_core::users::parse_email;
use pqauth_core::{AuthError, Cx, ErrorCode};
use pqauth_types::UserId;

use crate::access::{ATTEMPTS, By, OwnAccount, busy};
use crate::feature::Service;
use crate::page::Page;
use crate::store::{StoredUser, Target, UserFilter, UserUpdate, Written};
use crate::support::{invalid, not_found, now, user_id};
use crate::types::{
    Change, ChangeUserInput, CountUsersInput, Flag, Given, ListUsersInput, SetRolesInput,
    UserCount, UserDetails, UserInput, UserItem, UserList,
};

/// The maximum count of characters in a name (ADM-1).
const MAX_NAME_LEN: usize = 100;
/// The maximum count of characters in the filter for the address. No address is longer (CRD-1).
const MAX_EMAIL_LEN: usize = 254;

/// Reads a boolean of the query string.
fn flag(field: &'static str, text: Option<Flag>) -> Result<Option<bool>, AuthError> {
    let text = text.map(|Flag(text)| text);
    match text.as_deref() {
        None => Ok(None),
        Some("true") => Ok(Some(true)),
        Some("false") => Ok(Some(false)),
        Some(_) => Err(invalid(field, "invalid")),
    }
}

/// Gives the filter for the address in the form of the stored addresses (ADM-1, CRD-1).
///
/// An international domain gets its ASCII form. Thus it must be complete. A different text is the
/// usual start of an address.
fn address_start(text: &str) -> Result<String, AuthError> {
    let domain = text.split_once('@').map(|(_, domain)| domain);
    if domain.is_some_and(|domain| !domain.is_ascii()) {
        return Ok(parse_email(text)?.as_str().to_lowercase());
    }
    Ok(text.to_lowercase())
}

fn filter(input: CountUsersInput) -> Result<UserFilter, AuthError> {
    if let Some(email) = &input.email {
        if email.is_empty() || email.chars().any(char::is_control) {
            return Err(invalid("email", "invalid"));
        }
        if email.chars().count() > MAX_EMAIL_LEN {
            return Err(invalid("email", "too_long"));
        }
    }
    // A role that is not in the configuration can still have rows. Thus only its form counts.
    if let Some(role) = &input.role {
        role.parse::<RoleName>()
            .map_err(|_| invalid("role", "invalid"))?;
    }
    Ok(UserFilter {
        email: input.email.as_deref().map(address_start).transpose()?,
        role: input.role,
        banned: flag("banned", input.banned)?,
        deleted: flag("deleted", input.deleted)?.unwrap_or(false),
    })
}

/// Examines a new name: 1 to 100 characters, not blank, and no control character (ADM-1).
pub(crate) fn checked_name(name: String) -> Result<String, AuthError> {
    if name.trim().is_empty() {
        return Err(invalid("name", "required"));
    }
    if name.chars().count() > MAX_NAME_LEN {
        return Err(invalid("name", "too_long"));
    }
    if name.chars().any(char::is_control) {
        return Err(invalid("name", "invalid"));
    }
    Ok(name)
}

impl Service {
    /// Lists the users (ADM-1, API-8).
    pub(crate) async fn list_users(
        &self,
        cx: &Cx<'_>,
        input: ListUsersInput,
    ) -> Result<UserList, AuthError> {
        let page = Page::new(input.limit.as_ref(), input.cursor.as_deref())?;
        let filter = filter(CountUsersInput {
            email: input.email,
            role: input.role,
            banned: input.banned,
            deleted: input.deleted,
        })?;
        let now = now(cx.auth())?;
        let rows = self.store.list_users(&filter, now, page.after, page.rows());
        let mut rows = rows.await?;
        let next_cursor = page.cut(&mut rows, |row| row.user.id);
        Ok(UserList {
            items: rows.into_iter().map(UserItem::from).collect(),
            next_cursor,
        })
    }

    /// Counts the users (ADM-1, API-8).
    pub(crate) async fn count_users(
        &self,
        cx: &Cx<'_>,
        input: CountUsersInput,
    ) -> Result<UserCount, AuthError> {
        let filter = filter(input)?;
        let count = self.store.count_users(&filter, now(cx.auth())?).await?;
        Ok(UserCount { count })
    }

    /// Gives one user, also a deleted user (ADM-1).
    pub(crate) async fn get_user(
        &self,
        cx: &Cx<'_>,
        input: &UserInput,
    ) -> Result<UserDetails, AuthError> {
        let user = user_id(&input.id)?;
        let found = self.store.find_any_user(user, now(cx.auth())?).await?;
        let found = found.ok_or_else(not_found)?;
        Ok(UserDetails {
            user: UserItem::from(found),
            second_factor: has_second_factor(cx, user).await?,
        })
    }

    /// Finds the user of a change. A deleted user gives `not_found`.
    pub(crate) async fn active(&self, cx: &Cx<'_>, user: UserId) -> Result<StoredUser, AuthError> {
        let found = self.store.find_any_user(user, now(cx.auth())?).await?;
        found
            .filter(|found| found.deleted_at.is_none())
            .ok_or_else(not_found)
    }

    /// Changes the name and the address of a user (ADM-1).
    pub(crate) async fn change_user(
        &self,
        cx: &Cx<'_>,
        mut by: By,
        input: ChangeUserInput,
    ) -> Result<(), AuthError> {
        let Given(email) = input.email;
        if email.is_some() {
            self.need(&by, "user:set_email")?;
        }
        let user = user_id(&input.id)?;
        let name = match input.name {
            Change::Keep => None,
            Change::Clear => Some(None),
            Change::Set(name) => Some(Some(checked_name(name)?)),
        };
        let email = email.as_deref().map(parse_email).transpose()?;
        for _ in 0..ATTEMPTS {
            if email.is_some() {
                self.need(&by, "user:set_email")?;
            }
            let found = self.active(cx, user).await?;
            self.examine(&by, &found, &[], OwnAccount::Permitted)?;
            // An equal value is not a change. An address that is not verified is a change.
            let name = name.as_ref().filter(|name| **name != found.user.name);
            let email = email.as_ref().filter(|email| {
                found.user.email.as_ref() != Some(*email) || found.user.email_verified_at.is_none()
            });
            let update = UserUpdate {
                name: name.map(Option::as_deref),
                email: None,
            };
            // The request drops an equal value. Thus the batch compares the stored values again.
            let target = Target {
                seen: Some(&found.user),
                ..by.target(&found)
            };
            let action = by.cx(cx);
            // STO-3: the error of the rows, if the batch is committed.
            let mut rows = None;
            let mut steps = Ok(());
            let written = if let Some(email) = email {
                let (store, read) = (&self.store, &mut rows);
                let write = |email, at| async move {
                    let update = UserUpdate {
                        email: Some(&email),
                        ..update
                    };
                    let written = store.update_user_committed(target, update, at).await?;
                    let (written, invalid) = written.into_parts();
                    match written {
                        Written::Done(replaced) => {
                            *read = Some(invalid);
                            Ok::<_, StoreError>(Some(replaced))
                        }
                        Written::Stale => Ok(None),
                    }
                };
                let result = set_email_with(&action, user, email.clone(), write).await;
                match result {
                    _ if rows.is_some() => {
                        // The batch is committed. Thus the event of the change follows also after
                        // a notice that failed.
                        steps = result;
                        true
                    }
                    Ok(()) => true,
                    // The batch was stale, or the user is deleted. The next read shows which.
                    Err(error) if error.code() == ErrorCode::NotFound => false,
                    Err(error) => return Err(error),
                }
            } else if name.is_some() {
                let at = now(cx.auth())?;
                let written = self.store.update_user(target, update, at).await?;
                matches!(written, Written::Done(_))
            } else {
                return Ok(());
            };
            if written {
                let fields = [("name", name.is_some()), ("email", email.is_some())];
                let fields = fields.into_iter().filter(|(_, changed)| *changed);
                let change = UserChange {
                    fields: fields.map(|(field, _)| field).collect(),
                };
                let event = Event::new(EventKind::UserChanged(change), Outcome::Success);
                record(&action, event.subject(user)).await;
                // STO-3: the error of a corrupt row is the first error. It comes after the steps.
                rows.unwrap_or(Ok(()))?;
                return steps;
            }
            by = self.again(cx, by).await?;
        }
        Err(busy())
    }

    /// Gives `roles` in alphabetical sequence with no duplicate. Each role must be in the
    /// configuration (ADM-1).
    pub(crate) fn checked_roles(&self, mut roles: Vec<String>) -> Result<Vec<String>, AuthError> {
        roles.sort_unstable();
        roles.dedup();
        if self.config.access.grant_permissions(&roles).is_err() {
            return Err(invalid("roles", "unknown"));
        }
        Ok(roles)
    }

    /// Replaces the global roles of a user (ADM-1).
    pub(crate) async fn set_roles(
        &self,
        cx: &Cx<'_>,
        mut by: By,
        input: SetRolesInput,
    ) -> Result<(), AuthError> {
        let user = user_id(&input.id)?;
        let roles = self.checked_roles(input.roles)?;
        for _ in 0..ATTEMPTS {
            let found = self.active(cx, user).await?;
            self.examine(&by, &found, &roles, OwnAccount::Refused)?;
            if self.write_roles(cx, &by, by.target(&found), &roles).await? {
                return Ok(());
            }
            by = self.again(cx, by).await?;
        }
        Err(busy())
    }

    /// Writes the roles of `target`, and emits the event (ADM-1, PLT-2). Equal roles cause no
    /// write. Gives `false`, and writes nothing, if the batch was stale.
    pub(crate) async fn write_roles(
        &self,
        cx: &Cx<'_>,
        by: &By,
        target: Target<'_>,
        roles: &[String],
    ) -> Result<bool, AuthError> {
        if roles == target.roles {
            return Ok(true);
        }
        let written = self.store.set_global_roles(target, roles, now(cx.auth())?);
        if written.await? == Written::Stale {
            return Ok(false);
        }
        let change = GlobalRolesChange {
            before: target.roles.to_vec(),
            after: roles.to_vec(),
        };
        let event = Event::new(EventKind::GlobalRolesChanged(change), Outcome::Success);
        record(&by.cx(cx), event.subject(target.user)).await;
        Ok(true)
    }
}
