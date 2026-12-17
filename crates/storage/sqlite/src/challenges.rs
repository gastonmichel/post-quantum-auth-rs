//! The lists of `ChallengeStore` for SQLite and D1 (ARC-6, CRY-7, STO-3, STO-12, STO-18).
//!
//! The macro [`challenge_store!`](crate::challenge_store) makes the implementation of the trait
//! for a store that runs lists.

use pqauth_core::challenge::{Challenge, ChallengePurpose, PendingSignIn};
use pqauth_core::session::MethodRecord;
use pqauth_core::store::StoreError;
use pqauth_store_sql::rules::{
    factors_from_text, factors_text, method_from_text, method_text, purpose_from_text,
    strength_from_text, strength_text,
};
use pqauth_types::{ChallengeId, Timestamp, UserId};

use crate::convert::{
    count, digest, flag, id, optional_micros, optional_timestamp, text, timestamp,
};
use crate::list::{List, ListStore, Statement, changes_one, row, statement, write};

row! { PendingRow {
    id: String,
    purpose: String,
    user_id: Option<String>,
    secret_digest: Option<Vec<u8>>,
    attempts: i64,
    max_attempts: i64,
    created_at: i64,
    expires_at: i64,
    consumed_at: Option<i64>,
    denied_after_sign_in: Option<i64>,
    first_method: String,
    first_strength: String,
    first_at: i64,
    persistent: i64,
    known_device_id: Option<String>,
    binding_digest: Vec<u8>,
    factors: String,
    identity_id: Option<String>,
} }
row! { MarkRow { denied_after_sign_in: i64 } }

pub async fn create_challenge(
    store: &impl ListStore,
    challenge: &Challenge,
) -> Result<(), StoreError> {
    write(store, insert_challenge(challenge)).await
}

pub async fn replace_challenge(
    store: &impl ListStore,
    challenge: &Challenge,
) -> Result<(), StoreError> {
    // End the earlier challenges of the user with the same purpose, then write the challenge
    // (CRD-4, CRD-5, SES-11).
    let Some(user) = challenge.user_id else {
        return Err(StoreError::Constraint);
    };
    let mut list = List::default();
    list.write(expire_user_challenges(
        user,
        challenge.purpose,
        challenge.created_at,
    ));
    list.write(insert_challenge(challenge));
    list.run(store, |_| Ok(())).await
}

pub async fn create_pending_sign_in(
    store: &impl ListStore,
    challenge: &Challenge,
    pending: &PendingSignIn,
) -> Result<(), StoreError> {
    // The challenge row, then its flow row (STO-2, STO-12).
    let mut list = List::default();
    list.write(insert_challenge(challenge));
    list.write(statement!(
        "sql/kernel/pending_sign_in_create.sql",
        text(challenge.id),
        method_text(pending.first.method)?,
        strength_text(pending.first.strength)?,
        pending.first.at.unix_micros(),
        i64::from(pending.persistent),
        pending.known_device.map(text),
        pending.binding_digest.as_bytes().as_slice(),
        factors_text(&pending.factors)?,
        pending.identity.map(text),
    ));
    list.run(store, |_| Ok(())).await
}

pub async fn find_pending_sign_in(
    store: &impl ListStore,
    challenge: ChallengeId,
) -> Result<Option<(Challenge, PendingSignIn)>, StoreError> {
    let mut list = List::default();
    let rows =
        list.read(statement!("sql/kernel/pending_sign_in_find.sql" => PendingRow, text(challenge)));
    list.run(store, |mut results| {
        let Some(row) = results.first(&rows)? else {
            return Ok(None);
        };
        let challenge = Challenge {
            id: id(&row.id)?,
            purpose: purpose_from_text(&row.purpose)?,
            user_id: row.user_id.as_deref().map(id).transpose()?,
            secret_digest: row.secret_digest.as_deref().map(digest).transpose()?,
            attempts: count(row.attempts)?,
            max_attempts: count(row.max_attempts)?,
            created_at: timestamp(row.created_at)?,
            expires_at: timestamp(row.expires_at)?,
            consumed_at: optional_timestamp(row.consumed_at)?,
            denied_after_sign_in: row.denied_after_sign_in.map(flag).transpose()?,
        };
        let pending = PendingSignIn {
            first: MethodRecord {
                method: method_from_text(&row.first_method)?,
                strength: strength_from_text(&row.first_strength)?,
                at: timestamp(row.first_at)?,
            },
            persistent: flag(row.persistent)?,
            known_device: row.known_device_id.as_deref().map(id).transpose()?,
            binding_digest: digest(&row.binding_digest)?,
            factors: factors_from_text(&row.factors)?,
            identity: row.identity_id.as_deref().map(id).transpose()?,
        };
        Ok(Some((challenge, pending)))
    })
    .await
}

pub async fn claim_challenge(
    store: &impl ListStore,
    challenge: ChallengeId,
    now: Timestamp,
) -> Result<bool, StoreError> {
    changes_one(store, claim(challenge, now)).await
}

pub async fn expire_challenge(
    store: &impl ListStore,
    challenge: ChallengeId,
    now: Timestamp,
) -> Result<bool, StoreError> {
    let now = now.unix_micros();
    let expire = statement!("sql/kernel/challenge_expire.sql", now, text(challenge), now);
    changes_one(store, expire).await
}

pub async fn deny_challenge(
    store: &impl ListStore,
    challenge: ChallengeId,
    now: Timestamp,
) -> Result<Option<bool>, StoreError> {
    let now = now.unix_micros();
    let mut list = List::default();
    let mark = list
        .read(statement!("sql/kernel/challenge_deny.sql" => MarkRow, now, text(challenge), now));
    list.run(store, |mut results| {
        let mark = results.first(&mark)?;
        mark.map(|row| flag(row.denied_after_sign_in)).transpose()
    })
    .await
}

pub async fn deny_sign_ins(
    store: &impl ListStore,
    user: UserId,
    now: Timestamp,
) -> Result<(), StoreError> {
    write(store, deny_user_sign_ins(user, now)).await
}

pub async fn deny_email_sign_ins(
    store: &impl ListStore,
    user: UserId,
    now: Timestamp,
) -> Result<(), StoreError> {
    let now = now.unix_micros();
    let deny = statement!("sql/kernel/challenges_deny_email.sql", now, text(user), now);
    write(store, deny).await
}

pub async fn count_failure(
    store: &impl ListStore,
    challenge: ChallengeId,
    now: Timestamp,
) -> Result<bool, StoreError> {
    let now = now.unix_micros();
    let count = statement!(
        "sql/kernel/challenge_count_failure.sql",
        now,
        text(challenge),
        now
    );
    changes_one(store, count).await
}

/// Writes the challenge row (STO-12).
pub(crate) fn insert_challenge(challenge: &Challenge) -> Statement {
    statement!(
        "sql/kernel/challenge_create.sql",
        text(challenge.id),
        challenge.purpose.as_str(),
        challenge.user_id.map(text),
        challenge
            .secret_digest
            .as_ref()
            .map(|d| d.as_bytes().as_slice()),
        i64::from(challenge.attempts),
        i64::from(challenge.max_attempts),
        challenge.created_at.unix_micros(),
        challenge.expires_at.unix_micros(),
        optional_micros(challenge.consumed_at),
    )
}

/// Claims the challenge `challenge` at `now` with one conditional update (ARC-6, STO-3). The
/// statement changes one row if this call won the claim.
pub(crate) fn claim(challenge: ChallengeId, now: Timestamp) -> Statement {
    let now = now.unix_micros();
    statement!("sql/kernel/challenge_claim.sql", now, text(challenge), now)
}

/// Writes the deny mark on each sign-in challenge of `user` at `now` (SES-11).
pub(crate) fn deny_user_sign_ins(user: UserId, now: Timestamp) -> Statement {
    let now = now.unix_micros();
    statement!("sql/kernel/challenges_deny_user.sql", now, text(user), now)
}

/// Ends at `now` each challenge of `user` with the purpose `purpose` (CRD-4, CRD-5, SES-11).
pub(crate) fn expire_user_challenges(
    user: UserId,
    purpose: ChallengePurpose,
    now: Timestamp,
) -> Statement {
    let now = now.unix_micros();
    statement!(
        "sql/kernel/user_challenges_expire.sql",
        now,
        text(user),
        purpose.as_str(),
        now,
    )
}

/// Implements `ChallengeStore` for a store that implements
/// [`ListStore`](crate::list::ListStore) (STO-2, STO-18).
#[doc(hidden)]
#[macro_export]
macro_rules! challenge_store {
    ($store:ty) => {
        const _: () = {
            use $crate::challenges as lists;
            use $crate::challenges::reexport::{
                BoxFuture, Challenge, ChallengeId, ChallengeStore, PendingSignIn, StoreError,
                Timestamp, UserId,
            };

            impl ChallengeStore for $store {
                fn create_challenge<'a>(
                    &'a self,
                    challenge: &'a Challenge,
                ) -> BoxFuture<'a, Result<(), StoreError>> {
                    Box::pin(lists::create_challenge(self, challenge))
                }

                fn replace_challenge<'a>(
                    &'a self,
                    challenge: &'a Challenge,
                ) -> BoxFuture<'a, Result<(), StoreError>> {
                    Box::pin(lists::replace_challenge(self, challenge))
                }

                fn create_pending_sign_in<'a>(
                    &'a self,
                    challenge: &'a Challenge,
                    pending: &'a PendingSignIn,
                ) -> BoxFuture<'a, Result<(), StoreError>> {
                    Box::pin(lists::create_pending_sign_in(self, challenge, pending))
                }

                fn find_pending_sign_in(
                    &self,
                    challenge: ChallengeId,
                ) -> BoxFuture<'_, Result<Option<(Challenge, PendingSignIn)>, StoreError>> {
                    Box::pin(lists::find_pending_sign_in(self, challenge))
                }

                fn claim_challenge(
                    &self,
                    challenge: ChallengeId,
                    now: Timestamp,
                ) -> BoxFuture<'_, Result<bool, StoreError>> {
                    Box::pin(lists::claim_challenge(self, challenge, now))
                }

                fn expire_challenge(
                    &self,
                    challenge: ChallengeId,
                    now: Timestamp,
                ) -> BoxFuture<'_, Result<bool, StoreError>> {
                    Box::pin(lists::expire_challenge(self, challenge, now))
                }

                fn deny_challenge(
                    &self,
                    challenge: ChallengeId,
                    now: Timestamp,
                ) -> BoxFuture<'_, Result<Option<bool>, StoreError>> {
                    Box::pin(lists::deny_challenge(self, challenge, now))
                }

                fn deny_sign_ins(
                    &self,
                    user: UserId,
                    now: Timestamp,
                ) -> BoxFuture<'_, Result<(), StoreError>> {
                    Box::pin(lists::deny_sign_ins(self, user, now))
                }

                fn deny_email_sign_ins(
                    &self,
                    user: UserId,
                    now: Timestamp,
                ) -> BoxFuture<'_, Result<(), StoreError>> {
                    Box::pin(lists::deny_email_sign_ins(self, user, now))
                }

                fn count_failure(
                    &self,
                    challenge: ChallengeId,
                    now: Timestamp,
                ) -> BoxFuture<'_, Result<bool, StoreError>> {
                    Box::pin(lists::count_failure(self, challenge, now))
                }
            }
        };
    };
}

/// The types of the signatures, for the macro `challenge_store!`.
#[doc(hidden)]
pub mod reexport {
    pub use pqauth_core::challenge::{Challenge, ChallengeStore, PendingSignIn};
    pub use pqauth_core::ports::BoxFuture;
    pub use pqauth_core::store::StoreError;
    pub use pqauth_types::{ChallengeId, Timestamp, UserId};
}

#[cfg(not(target_arch = "wasm32"))]
challenge_store!(crate::SqliteStore);
