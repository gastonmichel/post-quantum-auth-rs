//! The lists of `ApiKeyStore` for SQLite and D1 (AKY-1, AKY-3, STO-3, STO-15, STO-18).
//!
//! The macro [`api_key_store!`](crate::api_key_store) makes the implementation of the trait for a
//! store that runs lists.

#[doc(hidden)]
pub use pqauth_api_keys::store as types;
use pqauth_api_keys::store::{ExpiringKey, KeyChanges, StoredApiKey};
use pqauth_core::contracts::KeyOwner;
use pqauth_core::store::{StoreError, TokenDigest};
use pqauth_types::{ApiKeyId, PrincipalId, Timestamp};

use crate::convert::{count, id, optional_micros, optional_timestamp, text, timestamp};
use crate::list::{List, ListStore, Query, changes_one, row, statement};
use crate::maintenance::count_changes;

row! {
    /// The columns of the two find statements and of the list statement. Each row has one scope.
    KeyRow {
        id: String,
        owner_id: String,
        kind: String,
        created_by: Option<String>,
        name: String,
        display_prefix: String,
        rate_limit: Option<i64>,
        expires_at: Option<i64>,
        last_used_at: Option<i64>,
        created_at: i64,
        scope: Option<String>,
    }
}
row! { ExpiringRow {
    id: String,
    owner_id: String,
    kind: String,
    created_by: Option<String>,
    name: String,
    display_prefix: String,
    expires_at: i64,
} }
row! { KindRow { kind: String } }
row! { CountRow { keys: i64 } }

/// Gives the owner of the columns `owner_id` and `kind`.
fn owner(owner: &str, kind: &str) -> Result<KeyOwner, StoreError> {
    Ok(KeyOwner {
        id: id(owner)?,
        kind: kind.parse().map_err(|_| StoreError::InvalidRow)?,
    })
}

/// Gives each key of `rows` with its owner and its scopes. The rows of one key are together.
fn keys(rows: Vec<KeyRow>) -> Result<Vec<(StoredApiKey, KeyOwner)>, StoreError> {
    let mut keys: Vec<(StoredApiKey, KeyOwner)> = Vec::new();
    for mut row in rows {
        let key: ApiKeyId = id(&row.id)?;
        let scope = row.scope.take();
        match keys.last_mut() {
            Some((last, _)) if last.id == key => last.scopes.extend(scope),
            _ => {
                let owner = owner(&row.owner_id, &row.kind)?;
                let key = StoredApiKey {
                    id: key,
                    owner_id: owner.id,
                    created_by: row.created_by.as_deref().map(id).transpose()?,
                    name: row.name,
                    display_prefix: row.display_prefix,
                    scopes: scope.into_iter().collect(),
                    rate_limit: row.rate_limit.map(count).transpose()?,
                    expires_at: optional_timestamp(row.expires_at)?,
                    last_used_at: optional_timestamp(row.last_used_at)?,
                    created_at: timestamp(row.created_at)?,
                };
                keys.push((key, owner));
            }
        }
    }
    Ok(keys)
}

/// Reads the keys of one statement, each one with its owner and its scopes.
async fn read_keys(
    store: &impl ListStore,
    query: Query<KeyRow>,
) -> Result<Vec<(StoredApiKey, KeyOwner)>, StoreError> {
    let mut list = List::default();
    let rows = list.read(query);
    list.run(store, |mut results| keys(results.all(&rows)?))
        .await
}

pub async fn find_key_owner(
    store: &impl ListStore,
    principal: PrincipalId,
) -> Result<Option<KeyOwner>, StoreError> {
    let mut list = List::default();
    let rows = list.read(statement!("sql/api_keys/owner_find.sql" => KindRow, text(principal)));
    list.run(store, |mut results| {
        let row = results.first(&rows)?;
        row.map(|row| {
            Ok(KeyOwner {
                id: principal,
                kind: row.kind.parse().map_err(|_| StoreError::InvalidRow)?,
            })
        })
        .transpose()
    })
    .await
}

pub async fn create_api_key(
    store: &impl ListStore,
    key: &StoredApiKey,
    digest: &TokenDigest,
    max: u32,
) -> Result<bool, StoreError> {
    // Find the owner, write the key with the count, then write the scopes (AKY-1, STO-19). The
    // second guard is false for an owner that has `max` keys.
    let mut list = List::default();
    list.must_exist(
        statement!("sql/api_keys/owner_is_active.sql" => exists, text(key.owner_id)),
        Err(StoreError::Deleted),
    );
    list.write_one(
        statement!(
            "sql/api_keys/key_create.sql",
            text(key.id),
            text(key.owner_id),
            key.created_by.map(text),
            key.name.as_str(),
            key.display_prefix.as_str(),
            digest.as_bytes().as_slice(),
            key.rate_limit.map(i64::from),
            optional_micros(key.expires_at),
            key.created_at.unix_micros(),
            text(key.owner_id),
            i64::from(max),
        ),
        Ok(false),
    );
    write_scopes(&mut list, key.id, &key.scopes);
    list.run(store, |_| Ok(true)).await
}

pub async fn find_api_key_by_digest(
    store: &impl ListStore,
    digest: &TokenDigest,
) -> Result<Option<(StoredApiKey, KeyOwner)>, StoreError> {
    let find = statement!(
        "sql/api_keys/key_find_by_digest.sql" => KeyRow,
        digest.as_bytes().as_slice()
    );
    Ok(read_keys(store, find).await?.pop())
}

pub async fn touch_api_key(
    store: &impl ListStore,
    key: ApiKeyId,
    now: Timestamp,
    older_than: Timestamp,
) -> Result<bool, StoreError> {
    let touch = statement!(
        "sql/api_keys/key_touch.sql",
        now.unix_micros(),
        text(key),
        older_than.unix_micros(),
    );
    changes_one(store, touch).await
}

pub async fn list_api_keys(
    store: &impl ListStore,
    owner: PrincipalId,
) -> Result<Vec<StoredApiKey>, StoreError> {
    let keys = statement!("sql/api_keys/keys_list.sql" => KeyRow, text(owner));
    let keys = read_keys(store, keys).await?;
    Ok(keys.into_iter().map(|(key, _)| key).collect())
}

pub async fn find_api_key(
    store: &impl ListStore,
    owner: PrincipalId,
    key: ApiKeyId,
) -> Result<Option<StoredApiKey>, StoreError> {
    let find = statement!("sql/api_keys/key_find.sql" => KeyRow, text(owner), text(key));
    Ok(read_keys(store, find).await?.pop().map(|(key, _)| key))
}

pub async fn update_api_key(
    store: &impl ListStore,
    owner: PrincipalId,
    key: ApiKeyId,
    changes: &KeyChanges,
    now: Timestamp,
) -> Result<bool, StoreError> {
    // Change the key row, then replace the scopes (AKY-1). The guard is false for a key of a
    // different owner, a key of a deleted owner and an expired key.
    let expires_at = optional_micros(changes.expires_at.flatten());
    let has_expires_at = i64::from(changes.expires_at.is_some());
    let mut list = List::default();
    list.write_one(
        statement!(
            "sql/api_keys/key_update.sql",
            changes.name.as_deref(),
            i64::from(changes.rate_limit.is_some()),
            changes.rate_limit.flatten().map(i64::from),
            has_expires_at,
            expires_at,
            has_expires_at,
            expires_at,
            text(owner),
            text(key),
            now.unix_micros(),
        ),
        Ok(false),
    );
    if let Some(scopes) = &changes.scopes {
        list.write(statement!("sql/api_keys/scopes_delete.sql", text(key)));
        write_scopes(&mut list, key, scopes);
    }
    list.run(store, |_| Ok(true)).await
}

pub async fn delete_api_key(
    store: &impl ListStore,
    owner: PrincipalId,
    key: ApiKeyId,
) -> Result<bool, StoreError> {
    let delete = statement!("sql/api_keys/key_delete.sql", text(owner), text(key));
    changes_one(store, delete).await
}

pub async fn count_active_api_keys(
    store: &impl ListStore,
    owner: PrincipalId,
    now: Timestamp,
) -> Result<u64, StoreError> {
    let mut list = List::default();
    let rows = list.read(statement!(
        "sql/api_keys/keys_count_active.sql" => CountRow,
        text(owner),
        now.unix_micros(),
    ));
    list.run(store, |mut results| {
        let row = results.first(&rows)?.ok_or(StoreError::InvalidRow)?;
        u64::try_from(row.keys).map_err(|_| StoreError::InvalidRow)
    })
    .await
}

pub async fn list_expiring_api_keys(
    store: &impl ListStore,
    now: Timestamp,
    until: Timestamp,
    after: Option<ApiKeyId>,
    limit: u32,
) -> Result<Vec<ExpiringKey>, StoreError> {
    let mut list = List::default();
    let rows = list.read(statement!(
        "sql/api_keys/keys_list_expiring.sql" => ExpiringRow,
        now.unix_micros(),
        until.unix_micros(),
        until.unix_micros().saturating_sub(now.unix_micros()),
        after.map_or_else(String::new, text),
        i64::from(limit),
    ));
    list.run(store, |mut results| {
        let rows = results.all(&rows)?;
        rows.into_iter()
            .map(|row| {
                Ok(ExpiringKey {
                    id: id(&row.id)?,
                    owner: owner(&row.owner_id, &row.kind)?,
                    created_by: row.created_by.as_deref().map(id).transpose()?,
                    name: row.name,
                    display_prefix: row.display_prefix,
                    expires_at: timestamp(row.expires_at)?,
                })
            })
            .collect()
    })
    .await
}

pub async fn claim_expiry_notice(
    store: &impl ListStore,
    key: ApiKeyId,
    expires_at: Timestamp,
    now: Timestamp,
) -> Result<bool, StoreError> {
    let claim = statement!(
        "sql/api_keys/notice_claim.sql",
        now.unix_micros(),
        text(key),
        expires_at.unix_micros(),
    );
    changes_one(store, claim).await
}

pub async fn delete_expired_api_keys(
    store: &impl ListStore,
    before: Timestamp,
    limit: u32,
) -> Result<u64, StoreError> {
    let delete = statement!(
        "sql/api_keys/keys_delete_expired.sql",
        before.unix_micros(),
        before.unix_micros(),
        i64::from(limit),
    );
    count_changes(store, delete).await
}

/// Writes the scopes of the key `key` (STO-11).
fn write_scopes<T>(list: &mut List<T>, key: ApiKeyId, scopes: &[String]) {
    for scope in scopes {
        list.write(statement!(
            "sql/api_keys/scope_create.sql",
            text(key),
            scope.as_str()
        ));
    }
}

/// Implements `ApiKeyStore` for a store that implements [`ListStore`](crate::list::ListStore)
/// (STO-2, STO-18).
#[doc(hidden)]
#[macro_export]
macro_rules! api_key_store {
    ($store:ty) => {
        const _: () = {
            use $crate::api_keys as lists;
            use $crate::api_keys::reexport::{
                ApiKeyId, BoxFuture, KeyOwner, PrincipalId, StoreError, Timestamp, TokenDigest,
            };
            use $crate::api_keys::types::{ApiKeyStore, ExpiringKey, KeyChanges, StoredApiKey};

            impl ApiKeyStore for $store {
                fn find_key_owner(
                    &self,
                    principal: PrincipalId,
                ) -> BoxFuture<'_, Result<Option<KeyOwner>, StoreError>> {
                    Box::pin(lists::find_key_owner(self, principal))
                }

                fn create_api_key<'a>(
                    &'a self,
                    key: &'a StoredApiKey,
                    digest: &'a TokenDigest,
                    max: u32,
                ) -> BoxFuture<'a, Result<bool, StoreError>> {
                    Box::pin(lists::create_api_key(self, key, digest, max))
                }

                fn find_api_key_by_digest<'a>(
                    &'a self,
                    digest: &'a TokenDigest,
                ) -> BoxFuture<'a, Result<Option<(StoredApiKey, KeyOwner)>, StoreError>> {
                    Box::pin(lists::find_api_key_by_digest(self, digest))
                }

                fn touch_api_key(
                    &self,
                    id: ApiKeyId,
                    now: Timestamp,
                    older_than: Timestamp,
                ) -> BoxFuture<'_, Result<bool, StoreError>> {
                    Box::pin(lists::touch_api_key(self, id, now, older_than))
                }

                fn list_api_keys(
                    &self,
                    owner: PrincipalId,
                ) -> BoxFuture<'_, Result<Vec<StoredApiKey>, StoreError>> {
                    Box::pin(lists::list_api_keys(self, owner))
                }

                fn find_api_key(
                    &self,
                    owner: PrincipalId,
                    id: ApiKeyId,
                ) -> BoxFuture<'_, Result<Option<StoredApiKey>, StoreError>> {
                    Box::pin(lists::find_api_key(self, owner, id))
                }

                fn update_api_key<'a>(
                    &'a self,
                    owner: PrincipalId,
                    id: ApiKeyId,
                    changes: &'a KeyChanges,
                    now: Timestamp,
                ) -> BoxFuture<'a, Result<bool, StoreError>> {
                    Box::pin(lists::update_api_key(self, owner, id, changes, now))
                }

                fn delete_api_key(
                    &self,
                    owner: PrincipalId,
                    id: ApiKeyId,
                ) -> BoxFuture<'_, Result<bool, StoreError>> {
                    Box::pin(lists::delete_api_key(self, owner, id))
                }

                fn count_active_api_keys(
                    &self,
                    owner: PrincipalId,
                    now: Timestamp,
                ) -> BoxFuture<'_, Result<u64, StoreError>> {
                    Box::pin(lists::count_active_api_keys(self, owner, now))
                }

                fn list_expiring_api_keys(
                    &self,
                    now: Timestamp,
                    until: Timestamp,
                    after: Option<ApiKeyId>,
                    limit: u32,
                ) -> BoxFuture<'_, Result<Vec<ExpiringKey>, StoreError>> {
                    Box::pin(lists::list_expiring_api_keys(
                        self, now, until, after, limit,
                    ))
                }

                fn claim_expiry_notice(
                    &self,
                    id: ApiKeyId,
                    expires_at: Timestamp,
                    now: Timestamp,
                ) -> BoxFuture<'_, Result<bool, StoreError>> {
                    Box::pin(lists::claim_expiry_notice(self, id, expires_at, now))
                }

                fn delete_expired_api_keys(
                    &self,
                    before: Timestamp,
                    limit: u32,
                ) -> BoxFuture<'_, Result<u64, StoreError>> {
                    Box::pin(lists::delete_expired_api_keys(self, before, limit))
                }
            }
        };
    };
}

/// The types of the signatures, for the macro `api_key_store!`.
#[doc(hidden)]
pub mod reexport {
    pub use pqauth_core::contracts::KeyOwner;
    pub use pqauth_core::ports::BoxFuture;
    pub use pqauth_core::store::{StoreError, TokenDigest};
    pub use pqauth_types::{ApiKeyId, PrincipalId, Timestamp};
}

#[cfg(not(target_arch = "wasm32"))]
api_key_store!(crate::SqliteStore);
