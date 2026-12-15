//! A store that runs a step of the test between two calls of the feature. Thus a test can
//! put a concurrent operation at an exact place in a request, with no thread.

use std::sync::{Arc, Mutex};

use pqauth_core::challenge::Challenge;
use pqauth_core::ports::BoxFuture;
use pqauth_core::session::{Rotation, Session, SessionRows};
use pqauth_core::store::{StoreError, TokenDigest};
use pqauth_core::user::User;
use pqauth_passwordless::store::{
    Handoff, OpenHandoff, PasswordlessStore, PendingEmailSignIn, StoredCode,
};
use pqauth_testkit::MemoryStore;
use pqauth_types::{ChallengeId, Email, SessionId, Timestamp, UserId};

/// A step of the test. It runs one time.
pub type Step = Box<dyn FnOnce() + Send>;

/// The place of a step: one step for each place.
#[derive(Clone, Default)]
pub struct Steps {
    /// Runs after the feature reads the challenge, before the claim.
    pub after_find: Arc<Mutex<Option<Step>>>,
    /// Runs after the feature marks the address as verified, before the session.
    pub after_verify: Arc<Mutex<Option<Step>>>,
}

fn run(place: &Mutex<Option<Step>>) {
    let step = place.lock().unwrap().take();
    if let Some(step) = step {
        step();
    }
}

/// The memory store of the feature, with the steps of the test.
pub struct Hooked {
    pub inner: MemoryStore,
    pub steps: Steps,
}

impl PasswordlessStore for Hooked {
    fn find_user_by_email<'a>(
        &'a self,
        email: &'a Email,
    ) -> BoxFuture<'a, Result<Option<User>, StoreError>> {
        self.inner.find_user_by_email(email)
    }

    fn find_deleted_user_by_email<'a>(
        &'a self,
        email: &'a Email,
    ) -> BoxFuture<'a, Result<Option<UserId>, StoreError>> {
        self.inner.find_deleted_user_by_email(email)
    }

    fn replace_email_sign_in<'a>(
        &'a self,
        challenge: &'a Challenge,
        pending: &'a PendingEmailSignIn,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        self.inner.replace_email_sign_in(challenge, pending)
    }

    fn find_email_sign_in_by_token<'a>(
        &'a self,
        digest: &'a TokenDigest,
    ) -> BoxFuture<'a, Result<Option<(Challenge, PendingEmailSignIn)>, StoreError>> {
        Box::pin(async move {
            let found = self.inner.find_email_sign_in_by_token(digest).await;
            run(&self.steps.after_find);
            found
        })
    }

    fn find_email_sign_in(
        &self,
        id: ChallengeId,
    ) -> BoxFuture<'_, Result<Option<(Challenge, PendingEmailSignIn)>, StoreError>> {
        Box::pin(async move {
            let found = self.inner.find_email_sign_in(id).await;
            run(&self.steps.after_find);
            found
        })
    }

    fn mark_email_verified<'a>(
        &'a self,
        user: UserId,
        email: &'a Email,
        at: Timestamp,
    ) -> BoxFuture<'a, Result<bool, StoreError>> {
        Box::pin(async move {
            let verified = self.inner.mark_email_verified(user, email, at).await;
            run(&self.steps.after_verify);
            verified
        })
    }

    fn replace_handoff<'a>(
        &'a self,
        challenge: &'a Challenge,
        handoff: &'a Handoff,
    ) -> BoxFuture<'a, Result<bool, StoreError>> {
        self.inner.replace_handoff(challenge, handoff)
    }

    fn find_handoff<'a>(
        &'a self,
        digest: &'a TokenDigest,
        now: Timestamp,
    ) -> BoxFuture<'a, Result<Option<OpenHandoff>, StoreError>> {
        Box::pin(async move {
            let found = self.inner.find_handoff(digest, now).await;
            run(&self.steps.after_find);
            found
        })
    }

    fn exchange_handoff<'a>(
        &'a self,
        challenge: ChallengeId,
        source: SessionId,
        rows: &'a SessionRows,
        now: Timestamp,
    ) -> BoxFuture<'a, Result<bool, StoreError>> {
        self.inner.exchange_handoff(challenge, source, rows, now)
    }

    fn replace_step_up<'a>(
        &'a self,
        challenge: &'a Challenge,
        session: SessionId,
        email: &'a Email,
    ) -> BoxFuture<'a, Result<bool, StoreError>> {
        self.inner.replace_step_up(challenge, session, email)
    }

    fn find_step_up<'a>(
        &'a self,
        digest: &'a TokenDigest,
    ) -> BoxFuture<'a, Result<Option<(Challenge, SessionId)>, StoreError>> {
        Box::pin(async move {
            let found = self.inner.find_step_up(digest).await;
            run(&self.steps.after_find);
            found
        })
    }

    fn complete_step_up<'a>(
        &'a self,
        challenge: ChallengeId,
        session: &'a Session,
        old: &'a TokenDigest,
        rotation: &'a Rotation,
        now: Timestamp,
    ) -> BoxFuture<'a, Result<bool, StoreError>> {
        self.inner
            .complete_step_up(challenge, session, old, rotation, now)
    }

    fn replace_sign_in_code<'a>(
        &'a self,
        challenge: ChallengeId,
        user: UserId,
        code: &'a StoredCode,
        now: Timestamp,
    ) -> BoxFuture<'a, Result<bool, StoreError>> {
        self.inner.replace_sign_in_code(challenge, user, code, now)
    }

    fn find_sign_in_code(
        &self,
        challenge: ChallengeId,
    ) -> BoxFuture<'_, Result<Option<StoredCode>, StoreError>> {
        Box::pin(async move {
            let found = self.inner.find_sign_in_code(challenge).await;
            run(&self.steps.after_find);
            found
        })
    }

    fn replace_step_up_code<'a>(
        &'a self,
        challenge: &'a Challenge,
        session: SessionId,
        code: &'a StoredCode,
    ) -> BoxFuture<'a, Result<bool, StoreError>> {
        self.inner.replace_step_up_code(challenge, session, code)
    }

    fn find_step_up_code(
        &self,
        session: SessionId,
    ) -> BoxFuture<'_, Result<Option<(Challenge, StoredCode)>, StoreError>> {
        Box::pin(async move {
            let found = self.inner.find_step_up_code(session).await;
            run(&self.steps.after_find);
            found
        })
    }
}
