//! A store double: the memory store with hooks. A test uses it to change the rows between
//! two calls of the feature, or to make a call fail.

use std::sync::{Arc, Mutex, PoisonError};

use pqauth_core::ports::BoxFuture;
use pqauth_core::store::StoreError;
use pqauth_crypto::mac::Tag;
use pqauth_testkit::MemoryStore;
use pqauth_two_factor::store::{
    FactorRemoval, NewRecoveryCode, PasskeyFactorEnabled, StoredTotp, TwoFactorStore,
};
use pqauth_types::{EnrollmentId, Timestamp, UserId};

/// A hook that runs one time after a call of `find_totp`.
pub type AfterFind = Box<dyn FnOnce(&MemoryStore) + Send>;

/// The memory store with hooks.
#[derive(Clone, Default)]
pub struct Hooked {
    pub inner: MemoryStore,
    after_find: Arc<Mutex<Option<AfterFind>>>,
    after_use: Arc<Mutex<Option<AfterFind>>>,
    after_activate: Arc<Mutex<Option<AfterFind>>>,
    failing: Arc<Mutex<Vec<&'static str>>>,
}

impl Hooked {
    /// A double over `inner`.
    pub fn new(inner: MemoryStore) -> Self {
        Self {
            inner,
            after_find: Arc::default(),
            after_use: Arc::default(),
            after_activate: Arc::default(),
            failing: Arc::default(),
        }
    }

    /// Runs `hook` one time after the next call of `find_totp`.
    pub fn after_find(&self, hook: impl FnOnce(&MemoryStore) + Send + 'static) {
        *self
            .after_find
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(Box::new(hook));
    }

    /// Runs `hook` one time after the next call of `use_recovery_code`.
    pub fn after_use(&self, hook: impl FnOnce(&MemoryStore) + Send + 'static) {
        *self
            .after_use
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(Box::new(hook));
    }

    /// Runs `hook` one time after the next call of `activate_totp`.
    pub fn after_activate(&self, hook: impl FnOnce(&MemoryStore) + Send + 'static) {
        *self
            .after_activate
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(Box::new(hook));
    }

    /// Makes each call of the method `name` fail with `StoreError::Unavailable`.
    pub fn fail(&self, name: &'static str) {
        self.failing
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(name);
    }

    fn fails(&self, name: &str) -> bool {
        self.failing
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .contains(&name)
    }
}

/// Gives the future of `call`, or a failure if the method `name` must fail.
macro_rules! call {
    ($self:ident, $name:literal, $call:expr) => {
        if $self.fails($name) {
            Box::pin(async { Err(StoreError::Unavailable) })
        } else {
            $call
        }
    };
}

impl TwoFactorStore for Hooked {
    fn find_totp(&self, user: UserId) -> BoxFuture<'_, Result<Option<StoredTotp>, StoreError>> {
        if self.fails("find_totp") {
            return Box::pin(async { Err(StoreError::Unavailable) });
        }
        let found = pqauth_testkit::now_or_never(self.inner.find_totp(user));
        let hook = self
            .after_find
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some(hook) = hook {
            hook(&self.inner);
        }
        let found = found.unwrap_or(Err(StoreError::Unavailable));
        Box::pin(async move { found })
    }

    fn write_pending_totp<'a>(
        &'a self,
        totp: &'a StoredTotp,
    ) -> BoxFuture<'a, Result<bool, StoreError>> {
        call!(
            self,
            "write_pending_totp",
            self.inner.write_pending_totp(totp)
        )
    }

    fn activate_totp<'a>(
        &'a self,
        totp: &'a StoredTotp,
        step: u64,
        now: Timestamp,
        created_after: Timestamp,
        codes: &'a [NewRecoveryCode],
    ) -> BoxFuture<'a, Result<bool, StoreError>> {
        if self.fails("activate_totp") {
            return Box::pin(async { Err(StoreError::Unavailable) });
        }
        let call = self
            .inner
            .activate_totp(totp, step, now, created_after, codes);
        let result = pqauth_testkit::now_or_never(call);
        let hook = self
            .after_activate
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some(hook) = hook {
            hook(&self.inner);
        }
        let result = result.unwrap_or(Err(StoreError::Unavailable));
        Box::pin(async move { result })
    }

    fn import_totp<'a>(
        &'a self,
        totp: &'a StoredTotp,
        codes: &'a [NewRecoveryCode],
    ) -> BoxFuture<'a, Result<bool, StoreError>> {
        call!(self, "import_totp", self.inner.import_totp(totp, codes))
    }

    fn accept_totp_step<'a>(
        &'a self,
        totp: &'a StoredTotp,
        step: u64,
    ) -> BoxFuture<'a, Result<bool, StoreError>> {
        call!(
            self,
            "accept_totp_step",
            self.inner.accept_totp_step(totp, step)
        )
    }

    fn delete_totp(&self, user: UserId) -> BoxFuture<'_, Result<bool, StoreError>> {
        call!(self, "delete_totp", self.inner.delete_totp(user))
    }

    fn delete_enrollment(
        &self,
        user: UserId,
        enrollment: EnrollmentId,
    ) -> BoxFuture<'_, Result<bool, StoreError>> {
        call!(
            self,
            "delete_enrollment",
            self.inner.delete_enrollment(user, enrollment)
        )
    }

    fn remove_factors(
        &self,
        user: UserId,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<bool, StoreError>> {
        call!(self, "remove_factors", self.inner.remove_factors(user, now))
    }

    fn replace_recovery_codes<'a>(
        &'a self,
        user: UserId,
        codes: &'a [NewRecoveryCode],
    ) -> BoxFuture<'a, Result<bool, StoreError>> {
        call!(
            self,
            "replace_recovery_codes",
            self.inner.replace_recovery_codes(user, codes)
        )
    }

    fn use_recovery_code<'a>(
        &'a self,
        user: UserId,
        mac: &'a Tag,
        now: Timestamp,
    ) -> BoxFuture<'a, Result<Option<u32>, StoreError>> {
        if self.fails("use_recovery_code") {
            return Box::pin(async { Err(StoreError::Unavailable) });
        }
        let result = pqauth_testkit::now_or_never(self.inner.use_recovery_code(user, mac, now));
        let hook = self
            .after_use
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some(hook) = hook {
            hook(&self.inner);
        }
        let result = result.unwrap_or(Err(StoreError::Unavailable));
        Box::pin(async move { result })
    }

    fn has_passkey_factor(&self, user: UserId) -> BoxFuture<'_, Result<bool, StoreError>> {
        call!(
            self,
            "has_passkey_factor",
            self.inner.has_passkey_factor(user)
        )
    }

    fn enable_passkey_factor<'a>(
        &'a self,
        user: UserId,
        now: Timestamp,
        codes: &'a [NewRecoveryCode],
    ) -> BoxFuture<'a, Result<PasskeyFactorEnabled, StoreError>> {
        call!(
            self,
            "enable_passkey_factor",
            self.inner.enable_passkey_factor(user, now, codes)
        )
    }

    fn disable_passkey_factor(&self, user: UserId) -> BoxFuture<'_, Result<bool, StoreError>> {
        call!(
            self,
            "disable_passkey_factor",
            self.inner.disable_passkey_factor(user)
        )
    }

    fn delete_totp_if_passkey_factor(
        &self,
        user: UserId,
    ) -> BoxFuture<'_, Result<FactorRemoval, StoreError>> {
        call!(
            self,
            "delete_totp_if_passkey_factor",
            self.inner.delete_totp_if_passkey_factor(user)
        )
    }

    fn disable_passkey_factor_if_totp(
        &self,
        user: UserId,
    ) -> BoxFuture<'_, Result<FactorRemoval, StoreError>> {
        call!(
            self,
            "disable_passkey_factor_if_totp",
            self.inner.disable_passkey_factor_if_totp(user)
        )
    }

    fn count_recovery_codes(&self, user: UserId) -> BoxFuture<'_, Result<u32, StoreError>> {
        call!(
            self,
            "count_recovery_codes",
            self.inner.count_recovery_codes(user)
        )
    }

    fn count_totp_with_key_version(&self, version: u32) -> BoxFuture<'_, Result<u64, StoreError>> {
        self.inner.count_totp_with_key_version(version)
    }

    fn count_recovery_codes_with_key_version(
        &self,
        version: u32,
    ) -> BoxFuture<'_, Result<u64, StoreError>> {
        self.inner.count_recovery_codes_with_key_version(version)
    }
}

/// An entropy double: the fake entropy, but the `n`-th fill of 10 bytes after
/// [`FailingEntropy::arm`] fails one time. A new identifier takes 10 bytes (STO-5). Thus a
/// test can make the identifier of a message fail.
#[derive(Clone)]
pub struct FailingEntropy {
    inner: Arc<pqauth_testkit::FakeEntropy>,
    countdown: Arc<Mutex<Option<usize>>>,
    fired: Arc<std::sync::atomic::AtomicBool>,
}

impl FailingEntropy {
    pub fn new() -> Self {
        Self {
            inner: Arc::new(pqauth_testkit::FakeEntropy::with_seed(77)),
            countdown: Arc::default(),
            fired: Arc::default(),
        }
    }

    /// Makes the `n`-th fill of 10 bytes from now fail one time.
    pub fn arm(&self, n: usize) {
        *self
            .countdown
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(n);
    }

    /// Gives `true` if a fill failed.
    pub fn fired(&self) -> bool {
        self.fired.load(std::sync::atomic::Ordering::SeqCst)
    }
}

impl pqauth_core::ports::Entropy for FailingEntropy {
    fn fill(&self, dest: &mut [u8]) -> Result<(), pqauth_core::ports::EntropyError> {
        if dest.len() == 10 {
            let mut countdown = self
                .countdown
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if let Some(n) = countdown.as_mut() {
                *n -= 1;
                if *n == 0 {
                    *countdown = None;
                    self.fired.store(true, std::sync::atomic::Ordering::SeqCst);
                    return Err(pqauth_core::ports::EntropyError);
                }
            }
        }
        self.inner.fill(dest)
    }
}
