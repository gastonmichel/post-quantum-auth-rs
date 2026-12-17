//! The repository trait of the API keys (STO-2, STO-11, STO-15, AKY-1, AKY-3).
//!
//! The feature holds no SQL. Each store crate implements this trait with its own SQL files.
//! Each method is one statement or one batch (STO-3).
//!
//! Each method that reads a key also examines the owner. A key of a deleted owner does not
//! come back (STO-19). The row stays, thus a restored owner has the key again.

use pqauth_core::contracts::KeyOwner;
use pqauth_core::ports::{BoxFuture, MaybeSend, MaybeSync};
use pqauth_core::store::{StoreError, TokenDigest};
use pqauth_types::{ApiKeyId, PrincipalId, Timestamp, UserId};

/// A row of the table `pqauth_api_keys` with its scopes (AKY-1).
///
/// The row never has the secret. The store writes only the digest, and no method gives it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredApiKey {
    /// The identifier.
    pub id: ApiKeyId,
    /// The principal that owns the key.
    pub owner_id: PrincipalId,
    /// The user who made the key. `None` after the purge of that user.
    pub created_by: Option<UserId>,
    /// The name.
    pub name: String,
    /// The eight characters after `pqk_`.
    pub display_prefix: String,
    /// The scopes, in alphabetical sequence.
    pub scopes: Vec<String>,
    /// The maximum count of requests in one minute, if the key has a limit.
    pub rate_limit: Option<u32>,
    /// The expiry time, or `None` for a key with no expiry.
    pub expires_at: Option<Timestamp>,
    /// The last use that the server wrote.
    pub last_used_at: Option<Timestamp>,
    /// The time of creation.
    pub created_at: Timestamp,
}

/// The changes of one `update_api_key` call. `None` keeps the value of the row.
///
/// The store writes only the fields that the caller changed. Thus a change of the name at the
/// same time as a change of the scopes never gives a removed scope back to the key.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KeyChanges {
    /// The new name.
    pub name: Option<String>,
    /// The new scopes. They replace each scope of the key.
    pub scopes: Option<Vec<String>>,
    /// The new limit. `Some(None)` removes the limit.
    pub rate_limit: Option<Option<u32>>,
    /// The new expiry time. `Some(None)` removes the expiry.
    pub expires_at: Option<Option<Timestamp>>,
}

/// A key that expires soon, for the notice (AKY-1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExpiringKey {
    /// The identifier.
    pub id: ApiKeyId,
    /// The owner.
    pub owner: KeyOwner,
    /// The user who made the key, if that user is not purged.
    pub created_by: Option<UserId>,
    /// The name.
    pub name: String,
    /// The display prefix.
    pub display_prefix: String,
    /// The expiry time.
    pub expires_at: Timestamp,
}

/// The repository trait of the API keys (STO-2).
pub trait ApiKeyStore: MaybeSend + MaybeSync {
    /// Finds the kind of the principal `id`. One statement. Gives `None` for an unknown
    /// principal and for a deleted principal.
    fn find_key_owner(
        &self,
        id: PrincipalId,
    ) -> BoxFuture<'_, Result<Option<KeyOwner>, StoreError>>;

    /// Writes `key`, its `digest` and its scopes if the owner has fewer than `max` keys. One
    /// batch (AKY-1).
    ///
    /// The statement that writes the key also counts the keys of the owner. The batch first
    /// locks the owner. Thus two calls at the same time do not pass the maximum. An expired
    /// key that is still in the table counts. Gives `false`, and writes nothing, if the owner
    /// has `max` keys. Gives [`StoreError::Deleted`], and writes nothing, if the owner does not
    /// exist or is deleted.
    fn create_api_key<'a>(
        &'a self,
        key: &'a StoredApiKey,
        digest: &'a TokenDigest,
        max: u32,
    ) -> BoxFuture<'a, Result<bool, StoreError>>;

    /// Finds the key of `digest`, its scopes and its owner. One statement (STO-15).
    ///
    /// Gives an expired key also. The caller examines the expiry.
    fn find_api_key_by_digest<'a>(
        &'a self,
        digest: &'a TokenDigest,
    ) -> BoxFuture<'a, Result<Option<(StoredApiKey, KeyOwner)>, StoreError>>;

    /// Writes `now` as the last use of the key `id`, if the last use is not after
    /// `older_than`. One statement. Gives `false` if it wrote nothing.
    fn touch_api_key(
        &self,
        id: ApiKeyId,
        now: Timestamp,
        older_than: Timestamp,
    ) -> BoxFuture<'_, Result<bool, StoreError>>;

    /// Lists the keys of `owner` with their scopes, from the oldest to the newest. One
    /// statement.
    fn list_api_keys(
        &self,
        owner: PrincipalId,
    ) -> BoxFuture<'_, Result<Vec<StoredApiKey>, StoreError>>;

    /// Finds the key `id` of `owner` with its scopes. One statement. Gives `None` for a key of
    /// a different owner.
    fn find_api_key(
        &self,
        owner: PrincipalId,
        id: ApiKeyId,
    ) -> BoxFuture<'_, Result<Option<StoredApiKey>, StoreError>>;

    /// Writes `changes` to the key `id` of `owner`. One batch.
    ///
    /// A different expiry time also clears the mark of the notice. Thus a new notice is
    /// possible. Gives `false`, and writes nothing, for a key of a different owner, a key of a
    /// deleted owner and a key that is expired at `now`.
    fn update_api_key<'a>(
        &'a self,
        owner: PrincipalId,
        id: ApiKeyId,
        changes: &'a KeyChanges,
        now: Timestamp,
    ) -> BoxFuture<'a, Result<bool, StoreError>>;

    /// Deletes the key `id` of `owner`. One statement. Gives `false` for a key that does not
    /// exist, a key of a different owner and a key of a deleted owner.
    fn delete_api_key(
        &self,
        owner: PrincipalId,
        id: ApiKeyId,
    ) -> BoxFuture<'_, Result<bool, StoreError>>;

    /// Counts the keys of `owner` that are not expired at `now`. One statement.
    fn count_active_api_keys(
        &self,
        owner: PrincipalId,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<u64, StoreError>>;

    /// Lists at most `limit` keys that must get the expiry notice, in the sequence of their
    /// identifiers, after the key `after`. One statement.
    ///
    /// These keys expire after `now` and not after `until`. They have no mark of a notice, and
    /// their life is longer than the time from `now` to `until`. The life is the time from the
    /// creation to the expiry. A key of a deleted owner is not in the list.
    fn list_expiring_api_keys(
        &self,
        now: Timestamp,
        until: Timestamp,
        after: Option<ApiKeyId>,
        limit: u32,
    ) -> BoxFuture<'_, Result<Vec<ExpiringKey>, StoreError>>;

    /// Writes the mark of the notice for the expiry time `expires_at` of the key `id`. One
    /// conditional statement (ARC-6).
    ///
    /// Only one caller gets `true` for each expiry time. Gives `false` if the key has the mark,
    /// if it has a different expiry time now, if its owner is deleted (STO-19), or if it does not
    /// exist.
    fn claim_expiry_notice(
        &self,
        id: ApiKeyId,
        expires_at: Timestamp,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<bool, StoreError>>;

    /// Deletes at most `limit` keys that expired at `before` or earlier. One statement. Gives
    /// the count of the deleted keys (STO-9).
    fn delete_expired_api_keys(
        &self,
        before: Timestamp,
        limit: u32,
    ) -> BoxFuture<'_, Result<u64, StoreError>>;
}
