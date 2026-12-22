//! A kernel store that stops each request before the store counts its wrong answer. Thus a
//! test can start many answers before the store counts the first one, with no thread.

use core::net::IpAddr;
use core::pin::Pin;
use core::task::{Context, Poll};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use pqauth_core::challenge::{Challenge, ChallengeStore, PendingSignIn};
use pqauth_core::device::{DeviceStore, KnownDevice};
use pqauth_core::maintenance::MaintenanceStore;
use pqauth_core::ports::BoxFuture;
use pqauth_core::session::{MethodRecord, Rotation, Session, SessionRows, SessionStore};
use pqauth_core::store::{StoreError, TokenDigest};
use pqauth_core::user::{EmailReplaced, TableRows, User, UserStore};
use pqauth_testkit::MemoryStore;
use pqauth_types::{ChallengeId, DeviceId, Email, SessionId, Timestamp, UserId};

/// The controls of a [`Held`] store.
#[derive(Clone, Default)]
pub struct Gate {
    /// When `true`, each request waits one time before the store counts its wrong answer.
    pub armed: Arc<AtomicBool>,
    /// When `true`, the store cannot read a user.
    pub down: Arc<AtomicBool>,
    /// The count of the wrong answers that the server examined and gave to the store.
    pub failures: Arc<AtomicUsize>,
    /// When `true`, the store cannot count a wrong answer.
    pub broken: Arc<AtomicBool>,
}

/// A future that is pending one time when its value is `true`.
struct OneTurn(bool);

impl Future for OneTurn {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<()> {
        if core::mem::replace(&mut self.0, false) {
            Poll::Pending
        } else {
            Poll::Ready(())
        }
    }
}

/// The kernel store in memory, with the controls of the test.
#[derive(Clone)]
pub struct Held {
    pub inner: MemoryStore,
    pub gate: Gate,
}

impl UserStore for Held {
    fn find_user_profile(
        &self,
        id: UserId,
    ) -> BoxFuture<'_, Result<Option<pqauth_core::user::UserProfile>, StoreError>> {
        self.inner.find_user_profile(id)
    }

    fn change_user_profile<'a>(
        &'a self,
        id: UserId,
        update: pqauth_core::user::ProfileUpdate<'a>,
        at: Timestamp,
    ) -> BoxFuture<'a, Result<Option<pqauth_core::user::ProfileChange>, StoreError>> {
        self.inner.change_user_profile(id, update, at)
    }

    fn update_user_profile<'a>(
        &'a self,
        id: UserId,
        update: pqauth_core::user::ProfileUpdate<'a>,
        at: Timestamp,
    ) -> BoxFuture<'a, Result<Option<pqauth_core::user::UserProfile>, StoreError>> {
        self.inner.update_user_profile(id, update, at)
    }

    fn find_user(&self, id: UserId) -> BoxFuture<'_, Result<Option<User>, StoreError>> {
        Box::pin(async move {
            if self.gate.down.load(Ordering::SeqCst) {
                return Err(StoreError::Unavailable);
            }
            self.inner.find_user(id).await
        })
    }

    fn create_user<'a>(
        &'a self,
        user: &'a User,
        created_at: Timestamp,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        self.inner.create_user(user, created_at)
    }

    fn delete_user(&self, id: UserId, at: Timestamp) -> BoxFuture<'_, Result<bool, StoreError>> {
        self.inner.delete_user(id, at)
    }

    fn restore_user(&self, id: UserId) -> BoxFuture<'_, Result<bool, StoreError>> {
        self.inner.restore_user(id)
    }

    fn count_purge(&self, id: UserId) -> BoxFuture<'_, Result<Option<Vec<TableRows>>, StoreError>> {
        self.inner.count_purge(id)
    }

    fn purge_user(&self, id: UserId) -> BoxFuture<'_, Result<bool, StoreError>> {
        self.inner.purge_user(id)
    }

    fn set_user_email<'a>(
        &'a self,
        id: UserId,
        email: &'a Email,
        at: Timestamp,
    ) -> BoxFuture<'a, Result<Option<EmailReplaced>, StoreError>> {
        self.inner.set_user_email(id, email, at)
    }
}

impl SessionStore for Held {
    fn find_session<'a>(
        &'a self,
        digest: &'a TokenDigest,
        now: Timestamp,
    ) -> BoxFuture<'a, Result<Option<(Session, User)>, StoreError>> {
        self.inner.find_session(digest, now)
    }

    fn find_session_by_id(
        &self,
        id: SessionId,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<Option<(Session, User, TokenDigest)>, StoreError>> {
        self.inner.find_session_by_id(id, now)
    }

    fn create_session<'a>(
        &'a self,
        rows: &'a SessionRows,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        self.inner.create_session(rows)
    }

    fn touch_session(
        &self,
        id: SessionId,
        seen_at: Timestamp,
        idle_expires_at: Timestamp,
        older_than: Timestamp,
    ) -> BoxFuture<'_, Result<bool, StoreError>> {
        self.inner
            .touch_session(id, seen_at, idle_expires_at, older_than)
    }

    fn rotate_session<'a>(
        &'a self,
        id: SessionId,
        old: &'a TokenDigest,
        rotation: &'a Rotation,
    ) -> BoxFuture<'a, Result<bool, StoreError>> {
        self.inner.rotate_session(id, old, rotation)
    }

    fn list_sessions(
        &self,
        user: UserId,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<Vec<(Session, Vec<MethodRecord>)>, StoreError>> {
        self.inner.list_sessions(user, now)
    }

    fn delete_session(
        &self,
        user: UserId,
        id: SessionId,
    ) -> BoxFuture<'_, Result<bool, StoreError>> {
        self.inner.delete_session(user, id)
    }

    fn delete_sessions(
        &self,
        user: UserId,
        except: Option<SessionId>,
    ) -> BoxFuture<'_, Result<Vec<SessionId>, StoreError>> {
        self.inner.delete_sessions(user, except)
    }
}

impl ChallengeStore for Held {
    fn replace_challenge<'a>(
        &'a self,
        challenge: &'a Challenge,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        self.inner.replace_challenge(challenge)
    }

    fn create_challenge<'a>(
        &'a self,
        challenge: &'a Challenge,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        self.inner.create_challenge(challenge)
    }

    fn create_pending_sign_in<'a>(
        &'a self,
        challenge: &'a Challenge,
        pending: &'a PendingSignIn,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        self.inner.create_pending_sign_in(challenge, pending)
    }

    fn find_pending_sign_in(
        &self,
        id: ChallengeId,
    ) -> BoxFuture<'_, Result<Option<(Challenge, PendingSignIn)>, StoreError>> {
        self.inner.find_pending_sign_in(id)
    }

    fn claim_challenge(
        &self,
        id: ChallengeId,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<bool, StoreError>> {
        self.inner.claim_challenge(id, now)
    }

    fn count_failure(
        &self,
        id: ChallengeId,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<bool, StoreError>> {
        Box::pin(async move {
            self.gate.failures.fetch_add(1, Ordering::SeqCst);
            OneTurn(self.gate.armed.load(Ordering::SeqCst)).await;
            if self.gate.broken.load(Ordering::SeqCst) {
                return Err(StoreError::Unavailable);
            }
            self.inner.count_failure(id, now).await
        })
    }

    fn expire_challenge(
        &self,
        id: ChallengeId,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<bool, StoreError>> {
        self.inner.expire_challenge(id, now)
    }

    fn deny_challenge(
        &self,
        id: ChallengeId,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<Option<bool>, StoreError>> {
        self.inner.deny_challenge(id, now)
    }

    fn deny_sign_ins(&self, user: UserId, now: Timestamp) -> BoxFuture<'_, Result<(), StoreError>> {
        self.inner.deny_sign_ins(user, now)
    }

    fn deny_email_sign_ins(
        &self,
        user: UserId,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<(), StoreError>> {
        self.inner.deny_email_sign_ins(user, now)
    }
}

impl DeviceStore for Held {
    fn find_device<'a>(
        &'a self,
        user: UserId,
        digest: &'a TokenDigest,
        now: Timestamp,
    ) -> BoxFuture<'a, Result<Option<KnownDevice>, StoreError>> {
        self.inner.find_device(user, digest, now)
    }

    fn create_device<'a>(
        &'a self,
        device: &'a KnownDevice,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        self.inner.create_device(device)
    }

    fn touch_device(
        &self,
        id: DeviceId,
        used_at: Timestamp,
        expires_at: Timestamp,
        ip: Option<IpAddr>,
    ) -> BoxFuture<'_, Result<(), StoreError>> {
        self.inner.touch_device(id, used_at, expires_at, ip)
    }

    fn delete_devices(&self, user: UserId) -> BoxFuture<'_, Result<(), StoreError>> {
        self.inner.delete_devices(user)
    }

    fn set_device_skip(
        &self,
        user: UserId,
        device: DeviceId,
        sign_in: ChallengeId,
        until: Timestamp,
    ) -> BoxFuture<'_, Result<bool, StoreError>> {
        self.inner.set_device_skip(user, device, sign_in, until)
    }

    fn clear_device_skip(
        &self,
        user: UserId,
        device: DeviceId,
    ) -> BoxFuture<'_, Result<bool, StoreError>> {
        self.inner.clear_device_skip(user, device)
    }

    fn list_devices(
        &self,
        user: UserId,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<Vec<KnownDevice>, StoreError>> {
        self.inner.list_devices(user, now)
    }

    fn delete_device(&self, user: UserId, id: DeviceId) -> BoxFuture<'_, Result<bool, StoreError>> {
        self.inner.delete_device(user, id)
    }
}

impl MaintenanceStore for Held {
    fn delete_expired_sessions(
        &self,
        now: Timestamp,
        limit: u32,
    ) -> BoxFuture<'_, Result<u64, StoreError>> {
        self.inner.delete_expired_sessions(now, limit)
    }

    fn delete_expired_challenges(
        &self,
        now: Timestamp,
        limit: u32,
    ) -> BoxFuture<'_, Result<u64, StoreError>> {
        self.inner.delete_expired_challenges(now, limit)
    }

    fn delete_expired_counters(
        &self,
        now: Timestamp,
        limit: u32,
    ) -> BoxFuture<'_, Result<u64, StoreError>> {
        self.inner.delete_expired_counters(now, limit)
    }

    fn list_deleted_users(
        &self,
        before: Timestamp,
        after: Option<UserId>,
        limit: u32,
    ) -> BoxFuture<'_, Result<Vec<UserId>, StoreError>> {
        self.inner.list_deleted_users(before, after, limit)
    }

    fn purge_deleted_user(
        &self,
        id: UserId,
        before: Timestamp,
    ) -> BoxFuture<'_, Result<bool, StoreError>> {
        self.inner.purge_deleted_user(id, before)
    }
}
