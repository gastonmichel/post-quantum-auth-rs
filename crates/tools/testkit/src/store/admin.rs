//! `AdminStore` in memory (ADM-1, ADM-2).

use pqauth_admin::store::{
    AdminStore, NewAccount, StoredBan, StoredUser, Target, UserFilter, UserUpdate, Written,
};
use pqauth_core::challenge::Challenge;
use pqauth_core::ports::BoxFuture;
use pqauth_core::store::StoreError;
use pqauth_core::user::EmailReplaced;
use pqauth_types::{Email, PrincipalId, SessionId, Timestamp, UserId};

use super::{MemoryStore, State, count, deny_user_sign_ins, normalized, ready, replace_user_email};

fn in_effect(ban: &StoredBan, now: Timestamp) -> bool {
    ban.expires_at.is_none_or(|at| at > now)
}

impl State {
    /// Deletes the roles and the ban of `user`, and clears `banned_by`, as the foreign keys do
    /// (STO-14).
    pub(super) fn delete_admin_rows_of(&mut self, user: UserId) {
        self.user_created_at.remove(&user);
        self.global_roles.remove(&user);
        self.bans.remove(&user);
        for ban in self.bans.values_mut() {
            if ban.banned_by == Some(user) {
                ban.banned_by = None;
            }
        }
    }

    pub(super) fn global_role_count(&self, user: UserId) -> usize {
        self.global_roles.get(&user).map_or(0, Vec::len)
    }

    /// Gives the global roles of a user who is not deleted, or `None`.
    fn active_roles(&self, user: UserId) -> Option<&[String]> {
        self.live_user(user)?;
        Some(self.global_roles.get(&user).map_or(&[], Vec::as_slice))
    }

    fn ban_in_effect(&self, user: UserId, now: Timestamp) -> Option<&StoredBan> {
        self.bans.get(&user).filter(|ban| in_effect(ban, now))
    }

    /// Gives `true` if the two users have the roles that the feature examined, and the user is the
    /// same as `target.seen` (ADM-1, ADM-4).
    fn is_current(&self, target: Target<'_>, now: Timestamp) -> bool {
        self.active_roles(target.user) == Some(target.roles)
            && target
                .seen
                .is_none_or(|seen| self.live_user(target.user) == Some(seen))
            && target.authority.is_none_or(|by| {
                let banned = self.ban_in_effect(by.caller, now).is_some();
                !banned && self.active_roles(by.caller) == Some(by.roles)
            })
    }

    fn any_user(&self, id: UserId, now: Timestamp) -> Option<StoredUser> {
        let row = self.users.get(&id)?;
        let principal = self.principals.get(&PrincipalId::from(id))?;
        // A user of a test fixture has no time.
        let unknown = || Timestamp::from_unix_micros(0).ok();
        Some(StoredUser {
            user: row.user.clone(),
            created_at: self.user_created_at.get(&id).copied().or_else(unknown)?,
            deleted_at: principal
                .deleted
                .then(|| principal.deleted_at.or_else(unknown))
                .flatten(),
            roles: self.global_roles.get(&id).cloned().unwrap_or_default(),
            ban: self.ban_in_effect(id, now).cloned(),
        })
    }

    /// Gives each user of `filter`, in the sequence of the identifiers.
    fn filtered(&self, filter: &UserFilter, now: Timestamp) -> Vec<StoredUser> {
        let users = self.users.keys().filter_map(|id| self.any_user(*id, now));
        users
            .filter(|found| {
                let email = normalized(found.user.email.as_ref());
                let has_email =
                    |start: &String| email.as_ref().is_some_and(|e| e.starts_with(start));
                found.deleted_at.is_some() == filter.deleted
                    && filter.email.as_ref().is_none_or(has_email)
                    && filter
                        .role
                        .as_ref()
                        .is_none_or(|role| found.roles.contains(role))
                    && filter
                        .banned
                        .is_none_or(|banned| found.ban.is_some() == banned)
            })
            .collect()
    }
}

impl AdminStore for MemoryStore {
    fn find_global_roles(&self, user: UserId) -> BoxFuture<'_, Result<Vec<String>, StoreError>> {
        let state = self.lock();
        ready(Ok(state.active_roles(user).unwrap_or_default().to_vec()))
    }

    fn list_users<'a>(
        &'a self,
        filter: &'a UserFilter,
        now: Timestamp,
        after: Option<UserId>,
        limit: u32,
    ) -> BoxFuture<'a, Result<Vec<StoredUser>, StoreError>> {
        let rows = self.lock().filtered(filter, now).into_iter();
        let limit = usize::try_from(limit).unwrap_or(usize::MAX);
        let page = rows.filter(|row| after.is_none_or(|after| row.user.id > after));
        ready(Ok(page.take(limit).collect()))
    }

    fn count_users<'a>(
        &'a self,
        filter: &'a UserFilter,
        now: Timestamp,
    ) -> BoxFuture<'a, Result<u64, StoreError>> {
        ready(Ok(count(self.lock().filtered(filter, now).len())))
    }

    fn find_any_user(
        &self,
        user: UserId,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<Option<StoredUser>, StoreError>> {
        ready(Ok(self.lock().any_user(user, now)))
    }

    fn find_user_id_by_email<'a>(
        &'a self,
        email: &'a Email,
    ) -> BoxFuture<'a, Result<Option<UserId>, StoreError>> {
        let state = self.lock();
        let wanted = normalized(Some(email));
        let mut users = state.users.values();
        let found = users.find(|row| normalized(row.user.email.as_ref()) == wanted);
        let found = found.map(|row| row.user.id);
        ready(Ok(found.filter(|id| state.live_user(*id).is_some())))
    }

    fn find_deleted_user_id_by_email<'a>(
        &'a self,
        email: &'a Email,
    ) -> BoxFuture<'a, Result<Option<UserId>, StoreError>> {
        let state = self.lock();
        let wanted = normalized(Some(email));
        let mut users = state.users.values();
        let found = users.find(|row| normalized(row.user.email.as_ref()) == wanted);
        let found = found.map(|row| row.user.id);
        ready(Ok(found.filter(|id| state.live_user(*id).is_none())))
    }

    fn create_account<'a>(
        &'a self,
        new: NewAccount<'a>,
        at: Timestamp,
    ) -> BoxFuture<'a, Result<Written<()>, StoreError>> {
        let mut state = self.lock();
        let current = new.authority.is_none_or(|by| {
            let caller = Target {
                user: by.caller,
                roles: by.roles,
                authority: Some(by),
                seen: None,
            };
            state.is_current(caller, at)
        });
        if !current {
            return ready(Ok(Written::Stale));
        }
        // STO-3: each check comes before the first write. The user of the link is not in the
        // store before the batch.
        let valid = new.link.is_none_or(|link| {
            let row = Challenge {
                user_id: None,
                ..link.clone()
            };
            link.user_id == Some(new.user.id) && state.challenge_is_valid(&row)
        });
        if state.user_is_duplicate(new.user) || !valid {
            return ready(Err(StoreError::Constraint));
        }
        state.insert_user_rows(new.user.clone());
        state.user_created_at.insert(new.user.id, at);
        let mut roles = new.roles.to_vec();
        roles.sort_unstable();
        state.global_roles.insert(new.user.id, roles);
        if let Some(link) = new.link {
            state.challenges.insert(link.id, link.clone());
        }
        ready(Ok(Written::Done(())))
    }

    fn set_global_roles<'a>(
        &'a self,
        target: Target<'a>,
        roles: &'a [String],
        now: Timestamp,
    ) -> BoxFuture<'a, Result<Written<()>, StoreError>> {
        let mut state = self.lock();
        if !state.is_current(target, now) {
            return ready(Ok(Written::Stale));
        }
        let mut roles = roles.to_vec();
        roles.sort_unstable();
        state.global_roles.insert(target.user, roles);
        ready(Ok(Written::Done(())))
    }

    fn update_user<'a>(
        &'a self,
        target: Target<'a>,
        update: UserUpdate<'a>,
        at: Timestamp,
    ) -> BoxFuture<'a, Result<Written<EmailReplaced>, StoreError>> {
        let mut state = self.lock();
        if !state.is_current(target, at) {
            return ready(Ok(Written::Stale));
        }
        let mut replaced = (None, Vec::new());
        if let Some(email) = update.email {
            match replace_user_email(&mut state, target.user, email, at) {
                Ok(Some(written)) => replaced = written,
                Ok(None) => return ready(Ok(Written::Stale)),
                Err(error) => return ready(Err(error)),
            }
        }
        if let Some(name) = update.name
            && let Some(row) = state.users.get_mut(&target.user)
        {
            row.user.name = name.map(str::to_owned);
            state.user_updated_at.insert(target.user, at);
        }
        ready(Ok(Written::Done(replaced)))
    }

    fn ban_user<'a>(
        &'a self,
        target: Target<'a>,
        ban: &'a StoredBan,
    ) -> BoxFuture<'a, Result<Written<Vec<SessionId>>, StoreError>> {
        let mut state = self.lock();
        if !state.is_current(target, ban.created_at) {
            return ready(Ok(Written::Stale));
        }
        deny_user_sign_ins(&mut state, target.user, ban.created_at);
        let sessions = state.sessions.iter();
        let revoked: Vec<SessionId> = sessions
            .filter(|(_, row)| row.session.user_id == target.user)
            .map(|(id, _)| *id)
            .collect();
        state.sessions.retain(|id, _| !revoked.contains(id));
        state.bans.insert(target.user, ban.clone());
        ready(Ok(Written::Done(revoked)))
    }

    fn unban_user<'a>(
        &'a self,
        target: Target<'a>,
        now: Timestamp,
    ) -> BoxFuture<'a, Result<Written<bool>, StoreError>> {
        let mut state = self.lock();
        if !state.is_current(target, now) {
            return ready(Ok(Written::Stale));
        }
        let found = state.ban_in_effect(target.user, now).is_some();
        if found {
            state.bans.remove(&target.user);
        }
        ready(Ok(Written::Done(found)))
    }

    fn find_ban(
        &self,
        user: UserId,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<Option<StoredBan>, StoreError>> {
        ready(Ok(self.lock().ban_in_effect(user, now).cloned()))
    }
}
