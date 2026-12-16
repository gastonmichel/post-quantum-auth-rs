//! The store in memory, with a change that a different request does between the read and the
//! write of a request, and with reads that fail (ADM-1, ADM-2).

use std::sync::{Arc, Mutex};

use pqauth_admin::store::{
    AdminStore, NewAccount, StoredBan, StoredUser, Target, UserFilter, UserUpdate, Written,
};
use pqauth_core::ports::BoxFuture;
use pqauth_core::store::StoreError;
use pqauth_core::user::EmailReplaced;
use pqauth_testkit::{MemoryStore, now_or_never};
use pqauth_types::{Email, SessionId, Timestamp, UserId};

type Change = Box<dyn FnMut(&MemoryStore) + Send>;
type Stored<'a, T> = BoxFuture<'a, Result<T, StoreError>>;

#[derive(Clone)]
pub struct Racing {
    pub store: MemoryStore,
    before_write: Arc<Mutex<Option<Change>>>,
    /// The results of the next reads of a ban: `true` makes the read fail. After the last one,
    /// each read operates.
    failed_bans: Arc<Mutex<Vec<bool>>>,
    failed_roles: Arc<Mutex<bool>>,
    after_ban_read: Arc<Mutex<Option<Change>>>,
    after_email_search: Arc<Mutex<Option<Change>>>,
}

impl Racing {
    pub fn new(store: MemoryStore) -> Self {
        Self {
            store,
            before_write: Arc::default(),
            failed_bans: Arc::default(),
            failed_roles: Arc::default(),
            after_ban_read: Arc::default(),
            after_email_search: Arc::default(),
        }
    }

    /// Runs `change` before each write, after the read of the feature.
    pub fn before_write(&self, change: impl FnMut(&MemoryStore) + Send + 'static) {
        *self.before_write.lock().unwrap() = Some(Box::new(change));
    }

    /// Runs `change` one time, after the next read of a ban.
    pub fn after_ban_read(&self, change: impl FnMut(&MemoryStore) + Send + 'static) {
        *self.after_ban_read.lock().unwrap() = Some(Box::new(change));
    }

    /// Runs `change` one time, after the next search of a user by the address.
    pub fn after_email_search(&self, change: impl FnMut(&MemoryStore) + Send + 'static) {
        *self.after_email_search.lock().unwrap() = Some(Box::new(change));
    }

    pub fn fail_bans(&self, reads: &[bool]) {
        let mut reads = reads.to_vec();
        reads.reverse();
        *self.failed_bans.lock().unwrap() = reads;
    }

    pub fn fail_roles(&self, fail: bool) {
        *self.failed_roles.lock().unwrap() = fail;
    }

    fn run_change(&self) {
        if let Some(change) = self.before_write.lock().unwrap().as_mut() {
            change(&self.store);
        }
    }
}

impl AdminStore for Racing {
    fn find_global_roles(&self, user: UserId) -> Stored<'_, Vec<String>> {
        if *self.failed_roles.lock().unwrap() {
            return Box::pin(async { Err(StoreError::Unavailable) });
        }
        self.store.find_global_roles(user)
    }
    fn list_users<'a>(
        &'a self,
        filter: &'a UserFilter,
        now: Timestamp,
        after: Option<UserId>,
        limit: u32,
    ) -> Stored<'a, Vec<StoredUser>> {
        self.store.list_users(filter, now, after, limit)
    }
    fn count_users<'a>(&'a self, filter: &'a UserFilter, now: Timestamp) -> Stored<'a, u64> {
        self.store.count_users(filter, now)
    }
    fn find_any_user(&self, user: UserId, now: Timestamp) -> Stored<'_, Option<StoredUser>> {
        self.store.find_any_user(user, now)
    }
    fn find_user_id_by_email<'a>(&'a self, email: &'a Email) -> Stored<'a, Option<UserId>> {
        let found = now_or_never(self.store.find_user_id_by_email(email)).unwrap();
        if let Some(mut change) = self.after_email_search.lock().unwrap().take() {
            change(&self.store);
        }
        Box::pin(async move { found })
    }
    fn find_deleted_user_id_by_email<'a>(&'a self, email: &'a Email) -> Stored<'a, Option<UserId>> {
        self.store.find_deleted_user_id_by_email(email)
    }
    fn create_account<'a>(&'a self, new: NewAccount<'a>, at: Timestamp) -> Stored<'a, Written<()>> {
        self.run_change();
        self.store.create_account(new, at)
    }
    fn set_global_roles<'a>(
        &'a self,
        target: Target<'a>,
        roles: &'a [String],
        now: Timestamp,
    ) -> Stored<'a, Written<()>> {
        self.run_change();
        self.store.set_global_roles(target, roles, now)
    }
    fn update_user<'a>(
        &'a self,
        target: Target<'a>,
        update: UserUpdate<'a>,
        at: Timestamp,
    ) -> Stored<'a, Written<EmailReplaced>> {
        self.run_change();
        self.store.update_user(target, update, at)
    }
    fn ban_user<'a>(
        &'a self,
        target: Target<'a>,
        ban: &'a StoredBan,
    ) -> Stored<'a, Written<Vec<SessionId>>> {
        self.run_change();
        self.store.ban_user(target, ban)
    }
    fn unban_user<'a>(&'a self, target: Target<'a>, now: Timestamp) -> Stored<'a, Written<bool>> {
        self.run_change();
        self.store.unban_user(target, now)
    }
    fn find_ban(&self, user: UserId, now: Timestamp) -> Stored<'_, Option<StoredBan>> {
        if self.failed_bans.lock().unwrap().pop() == Some(true) {
            return Box::pin(async { Err(StoreError::Unavailable) });
        }
        let found = now_or_never(self.store.find_ban(user, now)).unwrap();
        if let Some(mut change) = self.after_ban_read.lock().unwrap().take() {
            change(&self.store);
        }
        Box::pin(async move { found })
    }
}
