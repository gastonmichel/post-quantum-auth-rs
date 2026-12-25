//! The lists of `PasskeyStore` for SQLite and D1 (PKY-4, STO-3, STO-11, STO-15, STO-18).
//!
//! The macro [`passkey_store!`](crate::passkey_store) makes the implementation of the trait for a
//! store that runs lists.

use pqauth_core::challenge::Challenge;
use pqauth_core::store::{Committed, StoreError, TokenDigest};
use pqauth_core::user::User;
#[doc(hidden)]
pub use pqauth_passkeys::store as types;
use pqauth_passkeys::store::{
    PasskeyCreated, PasskeySignUp, PasskeyUse, Revoked, RevokedPasskey, StoredPasskey, name_fits,
};
use pqauth_types::{ChallengeId, PasskeyId, Timestamp, UserId};

use pqauth_store_sql::rules::purpose_from_text;

use crate::challenges::{claim as claim_challenge, deny_user_sign_ins};
use crate::convert::{
    count, deny_mark, digest, flag, id, optional_micros, optional_timestamp, text, timestamp,
};
use crate::list::{List, ListStore, Query, Statement, changes_one, row, statement};
use crate::sessions::{delete_user_sessions, deleted_ids};
use crate::users::insert_user;

row! {
    /// The columns of the find statement and of the list statement. Each row has one transport.
    PasskeyRow {
        id: String,
        user_id: String,
        credential_id: Vec<u8>,
        public_key: Vec<u8>,
        algorithm: i64,
        sign_count: i64,
        user_verified_at_registration: i64,
        backup_eligible: i64,
        backed_up: i64,
        aaguid: Vec<u8>,
        name: String,
        created_at: i64,
        last_used_at: Option<i64>,
        transport: Option<String>,
    }
}

row! {
    /// The columns of the find statement of a registration challenge (PKY-9) and of a sign-in
    /// challenge (PKY-10).
    ChallengeRow {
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
    }
}

row! {
    /// The columns of the statement that deletes the new passkeys of a user (PKY-11).
    RevokedRow {
        id: String,
        algorithm: i64,
        name: String,
        created_at: i64,
    }
}

/// Gives the challenge of the row `row`.
fn challenge(row: &ChallengeRow) -> Result<Challenge, StoreError> {
    Ok(Challenge {
        id: id(&row.id)?,
        purpose: purpose_from_text(&row.purpose)?,
        user_id: row.user_id.as_deref().map(id).transpose()?,
        secret_digest: row.secret_digest.as_deref().map(digest).transpose()?,
        attempts: count(row.attempts)?,
        max_attempts: count(row.max_attempts)?,
        created_at: timestamp(row.created_at)?,
        expires_at: timestamp(row.expires_at)?,
        consumed_at: optional_timestamp(row.consumed_at)?,
        denied_after_sign_in: row.denied_after_sign_in.map(deny_mark),
    })
}

/// Gives each passkey of `rows` with its transports. The rows of one passkey are together.
fn passkeys(rows: Vec<PasskeyRow>) -> Result<Vec<StoredPasskey>, StoreError> {
    let mut passkeys: Vec<StoredPasskey> = Vec::new();
    for mut row in rows {
        let passkey: PasskeyId = id(&row.id)?;
        let transport = row.transport.take();
        match passkeys.last_mut() {
            Some(last) if last.id == passkey => last.transports.extend(transport),
            _ => passkeys.push(StoredPasskey {
                id: passkey,
                user_id: id(&row.user_id)?,
                credential_id: row.credential_id,
                public_key: row.public_key,
                algorithm: i32::try_from(row.algorithm).map_err(|_| StoreError::InvalidRow)?,
                sign_count: u32::try_from(row.sign_count).map_err(|_| StoreError::InvalidRow)?,
                user_verified_at_registration: flag(row.user_verified_at_registration)?,
                backup_eligible: flag(row.backup_eligible)?,
                backed_up: flag(row.backed_up)?,
                aaguid: row.aaguid.try_into().map_err(|_| StoreError::InvalidRow)?,
                name: row.name,
                transports: transport.into_iter().collect(),
                created_at: timestamp(row.created_at)?,
                last_used_at: optional_timestamp(row.last_used_at)?,
            }),
        }
    }
    Ok(passkeys)
}

/// Reads the passkeys of one statement, each one with its transports.
async fn read_passkeys(
    store: &impl ListStore,
    query: Query<PasskeyRow>,
) -> Result<Vec<StoredPasskey>, StoreError> {
    let mut list = List::default();
    let rows = list.read(query);
    list.run(store, |mut results| passkeys(results.all(&rows)?))
        .await
}

pub async fn create_passkey(
    store: &impl ListStore,
    passkey: &StoredPasskey,
    max: u32,
) -> Result<PasskeyCreated, StoreError> {
    create(store, passkey, max, None).await
}

pub async fn register_passkey(
    store: &impl ListStore,
    passkey: &StoredPasskey,
    max: u32,
    challenge: ChallengeId,
    now: Timestamp,
) -> Result<PasskeyCreated, StoreError> {
    create(store, passkey, max, Some((challenge, now))).await
}

/// Writes the passkey `passkey` in one list (PKY-4, PKY-9, STO-3). With `claim`, the list also
/// claims the challenge at the time, after the find of the user.
async fn create(
    store: &impl ListStore,
    passkey: &StoredPasskey,
    max: u32,
    claim: Option<(ChallengeId, Timestamp)>,
) -> Result<PasskeyCreated, StoreError> {
    // An incorrect value comes before each other result (STO-13).
    if !passkey.fits_the_columns() {
        return Err(StoreError::Constraint);
    }
    // Find the user, claim the challenge, examine the credential and the count, write the
    // passkey, then write the transports (PKY-4, PKY-9, STO-19). The last guard is false for a
    // credential that exists.
    let mut list = List::default();
    list.must_exist(live_user(passkey.user_id), Err(StoreError::Deleted));
    if let Some((challenge, now)) = claim {
        list.write_one(
            claim_challenge(challenge, now),
            Ok(PasskeyCreated::ChallengeNotClaimed),
        );
    }
    list.must_exist(
        credential_free(passkey),
        Ok(PasskeyCreated::CredentialTaken),
    );
    list.must_exist(
        statement!(
            "sql/passkeys/passkeys_below_max.sql" => exists,
            text(passkey.user_id),
            i64::from(max),
        ),
        Ok(PasskeyCreated::LimitReached),
    );
    insert_passkey(&mut list, passkey, Ok(PasskeyCreated::CredentialTaken));
    list.run(store, |_| Ok(PasskeyCreated::Created)).await
}

/// The statement that finds no passkey with the credential identifier of `passkey` (PKY-4).
fn credential_free(passkey: &StoredPasskey) -> Statement {
    statement!(
        "sql/passkeys/credential_free.sql" => exists,
        passkey.credential_id.as_slice()
    )
}

/// Adds the write of the passkey `passkey` and of its transports to `list` (PKY-4). If the
/// passkey row is not written, the list gives `taken`.
fn insert_passkey<T>(list: &mut List<T>, passkey: &StoredPasskey, taken: Result<T, StoreError>) {
    list.write_one(
        statement!(
            "sql/passkeys/passkey_create.sql",
            text(passkey.id),
            text(passkey.user_id),
            passkey.credential_id.as_slice(),
            passkey.public_key.as_slice(),
            i64::from(passkey.algorithm),
            i64::from(passkey.sign_count),
            i64::from(passkey.user_verified_at_registration),
            i64::from(passkey.backup_eligible),
            i64::from(passkey.backed_up),
            passkey.aaguid.as_slice(),
            passkey.name.as_str(),
            passkey.created_at.unix_micros(),
            optional_micros(passkey.last_used_at),
        ),
        taken,
    );
    for transport in &passkey.transports {
        list.write(statement!(
            "sql/passkeys/passkey_transport_create.sql",
            text(passkey.id),
            transport.as_str(),
        ));
    }
}

/// Claims the link and the challenge, and writes the user and the passkey in one list (PKY-13,
/// STO-3).
pub async fn sign_up_with_passkey(
    store: &impl ListStore,
    user: &User,
    passkey: &StoredPasskey,
    link: ChallengeId,
    challenge: ChallengeId,
    now: Timestamp,
) -> Result<PasskeySignUp, StoreError> {
    // An incorrect value comes before each other result (STO-13).
    if !passkey.fits_the_columns() || passkey.user_id != user.id {
        return Err(StoreError::Constraint);
    }
    // Claim the link, claim the challenge, write the principal and the user, examine the
    // credential, write the passkey, then write the transports (PKY-13, STO-20). A user with the
    // identifier or the address of an existing user stops the list with a constraint error.
    let mut list = List::default();
    list.write_one(
        claim_challenge(link, now),
        Ok(PasskeySignUp::LinkNotClaimed),
    );
    list.write_one(
        claim_challenge(challenge, now),
        Ok(PasskeySignUp::ChallengeNotClaimed),
    );
    insert_user(&mut list, user, now);
    list.must_exist(credential_free(passkey), Ok(PasskeySignUp::CredentialTaken));
    insert_passkey(&mut list, passkey, Ok(PasskeySignUp::CredentialTaken));
    list.run(store, |_| Ok(PasskeySignUp::Created)).await
}

pub async fn find_passkey(
    store: &impl ListStore,
    credential_id: &[u8],
) -> Result<Option<StoredPasskey>, StoreError> {
    let find = statement!("sql/passkeys/passkey_find.sql" => PasskeyRow, credential_id);
    Ok(read_passkeys(store, find).await?.pop())
}

pub async fn list_passkeys(
    store: &impl ListStore,
    user: UserId,
) -> Result<Vec<StoredPasskey>, StoreError> {
    let list = statement!("sql/passkeys/passkeys_list.sql" => PasskeyRow, text(user));
    read_passkeys(store, list).await
}

pub async fn rename_passkey(
    store: &impl ListStore,
    user: UserId,
    passkey: PasskeyId,
    name: &str,
) -> Result<bool, StoreError> {
    // An incorrect name comes before each other result (STO-13).
    if !name_fits(name) {
        return Err(StoreError::Constraint);
    }
    let rename = statement!(
        "sql/passkeys/passkey_rename.sql",
        name,
        text(passkey),
        text(user),
    );
    changes_one(store, rename).await
}

pub async fn delete_passkey(
    store: &impl ListStore,
    user: UserId,
    passkey: PasskeyId,
) -> Result<bool, StoreError> {
    let delete = statement!("sql/passkeys/passkey_delete.sql", text(passkey), text(user));
    changes_one(store, delete).await
}

/// Finds the user `user` if it is not deleted (PKY-4, PKY-11, STO-19). The list of a creation and
/// the list of a deny run it first.
fn live_user(user: UserId) -> Statement {
    statement!("sql/passkeys/user_find.sql" => exists, text(user))
}

/// Finds the passkey `passkey` of a user that is not deleted (PKY-4, STO-19). Each list that
/// records a use runs it first.
fn live_passkey(passkey: PasskeyId) -> Statement {
    statement!("sql/passkeys/passkey_use_find.sql" => exists, text(passkey))
}

pub async fn record_passkey_use(
    store: &impl ListStore,
    passkey: PasskeyId,
    sign_count: u32,
    backed_up: bool,
    now: Timestamp,
) -> Result<PasskeyUse, StoreError> {
    // Find the passkey, then write the use if the counter is accepted (PKY-4, STO-19).
    let count = i64::from(sign_count);
    let mut list = List::default();
    list.must_exist(live_passkey(passkey), Ok(PasskeyUse::NotFound));
    list.write_one(
        statement!(
            "sql/passkeys/passkey_use_record.sql",
            count,
            i64::from(backed_up),
            now.unix_micros(),
            text(passkey),
            count,
            count,
        ),
        Ok(PasskeyUse::PossibleClone),
    );
    list.run(store, |_| Ok(PasskeyUse::Accepted)).await
}

pub async fn record_passkey_use_keeping_counter(
    store: &impl ListStore,
    passkey: PasskeyId,
    backed_up: bool,
    now: Timestamp,
) -> Result<bool, StoreError> {
    // Find the passkey, then write the use with no change of the counter (PKY-10, STO-19).
    let mut list = List::default();
    list.must_exist(live_passkey(passkey), Ok(false));
    list.write_one(
        statement!(
            "sql/passkeys/passkey_use_record_keep_counter.sql",
            i64::from(backed_up),
            now.unix_micros(),
            text(passkey),
        ),
        Ok(false),
    );
    list.run(store, |_| Ok(true)).await
}

pub async fn find_registration_challenge(
    store: &impl ListStore,
    secret: &TokenDigest,
) -> Result<Option<Challenge>, StoreError> {
    let mut list = List::default();
    let rows = list.read(statement!(
        "sql/passkeys/registration_challenge_find.sql" => ChallengeRow,
        secret.as_bytes().as_slice(),
    ));
    list.run(store, |mut results| {
        let Some(row) = results.first(&rows)? else {
            return Ok(None);
        };
        Ok(Some(Challenge {
            id: id(&row.id)?,
            purpose: purpose_from_text(&row.purpose)?,
            user_id: row.user_id.as_deref().map(id).transpose()?,
            secret_digest: row.secret_digest.as_deref().map(digest).transpose()?,
            attempts: count(row.attempts)?,
            max_attempts: count(row.max_attempts)?,
            created_at: timestamp(row.created_at)?,
            expires_at: timestamp(row.expires_at)?,
            consumed_at: optional_timestamp(row.consumed_at)?,
            denied_after_sign_in: row.denied_after_sign_in.map(deny_mark),
        }))
    })
    .await
}

pub async fn find_factor_challenge(
    store: &impl ListStore,
    secret: &TokenDigest,
) -> Result<Option<Challenge>, StoreError> {
    let mut list = List::default();
    let rows = list.read(statement!(
        "sql/passkeys/factor_challenge_find.sql" => ChallengeRow,
        secret.as_bytes().as_slice(),
    ));
    list.run(store, |mut results| {
        let Some(row) = results.first(&rows)? else {
            return Ok(None);
        };
        Ok(Some(Challenge {
            id: id(&row.id)?,
            purpose: purpose_from_text(&row.purpose)?,
            user_id: row.user_id.as_deref().map(id).transpose()?,
            secret_digest: row.secret_digest.as_deref().map(digest).transpose()?,
            attempts: count(row.attempts)?,
            max_attempts: count(row.max_attempts)?,
            created_at: timestamp(row.created_at)?,
            expires_at: timestamp(row.expires_at)?,
            consumed_at: optional_timestamp(row.consumed_at)?,
            denied_after_sign_in: row.denied_after_sign_in.map(deny_mark),
        }))
    })
    .await
}

pub async fn find_sign_in_challenge(
    store: &impl ListStore,
    secret: &TokenDigest,
) -> Result<Option<Challenge>, StoreError> {
    let mut list = List::default();
    let rows = list.read(statement!(
        "sql/passkeys/sign_in_challenge_find.sql" => ChallengeRow,
        secret.as_bytes().as_slice(),
    ));
    list.run(store, |mut results| {
        let Some(row) = results.first(&rows)? else {
            return Ok(None);
        };
        challenge(&row).map(Some)
    })
    .await
}

pub async fn find_sign_up_challenge(
    store: &impl ListStore,
    secret: &TokenDigest,
) -> Result<Option<Challenge>, StoreError> {
    let mut list = List::default();
    let rows = list.read(statement!(
        "sql/passkeys/sign_up_challenge_find.sql" => ChallengeRow,
        secret.as_bytes().as_slice(),
    ));
    list.run(store, |mut results| {
        let Some(row) = results.first(&rows)? else {
            return Ok(None);
        };
        challenge(&row).map(Some)
    })
    .await
}

pub async fn delete_passkey_if_other(
    store: &impl ListStore,
    user: UserId,
    passkey: PasskeyId,
) -> Result<bool, StoreError> {
    let delete = statement!(
        "sql/passkeys/passkey_delete_if_other.sql",
        text(passkey),
        text(user),
    );
    changes_one(store, delete).await
}

pub async fn delete_passkey_if_any_other(
    store: &impl ListStore,
    user: UserId,
    passkey: PasskeyId,
) -> Result<bool, StoreError> {
    let delete = statement!(
        "sql/passkeys/passkey_delete_if_any_other.sql",
        text(passkey),
        text(user),
    );
    changes_one(store, delete).await
}

pub async fn revoke_passkeys_added_since(
    store: &impl ListStore,
    user: UserId,
    since: Timestamp,
    now: Timestamp,
) -> Result<Committed<Revoked>, StoreError> {
    // Find the user, mark the open sign-ins and registrations, delete the new passkeys, then
    // delete the sessions (PKY-11, SES-11, STO-19). A deleted user changes nothing.
    let mut list = List::default();
    list.must_exist(live_user(user), Ok(Revoked::default()));
    list.write(deny_user_sign_ins(user, now));
    let passkeys = list.read(statement!(
        "sql/passkeys/passkeys_revoke.sql" => RevokedRow,
        text(user),
        since.unix_micros(),
    ));
    let sessions = list.read(delete_user_sessions(user, None));
    list.run_committed(store, |results| {
        let rows = results.readable(&passkeys).into_iter();
        let mut passkeys: Vec<(i64, RevokedPasskey)> = rows
            .filter_map(|row| {
                let passkey = revoked(&row);
                results
                    .keep(passkey)
                    .map(|passkey| (row.created_at, passkey))
            })
            .collect();
        // RETURNING gives no sequence. The first registered passkey is first.
        passkeys.sort_by_key(|(created_at, passkey)| (*created_at, passkey.id));
        Revoked {
            passkeys: passkeys.into_iter().map(|(_, passkey)| passkey).collect(),
            sessions: deleted_ids(results, &sessions),
        }
    })
    .await
}

/// Gives the deleted passkey of the row `row` (PKY-11).
fn revoked(row: &RevokedRow) -> Result<RevokedPasskey, StoreError> {
    Ok(RevokedPasskey {
        id: id(&row.id)?,
        algorithm: i32::try_from(row.algorithm).map_err(|_| StoreError::InvalidRow)?,
        name: row.name.clone(),
    })
}

/// Implements `PasskeyStore` for a store that implements [`ListStore`](crate::list::ListStore)
/// (STO-2, STO-18).
#[doc(hidden)]
#[macro_export]
macro_rules! passkey_store {
    ($store:ty) => {
        const _: () = {
            use $crate::passkeys as lists;
            use $crate::passkeys::reexport::{
                BoxFuture, Challenge, ChallengeId, Committed, PasskeyId, StoreError, Timestamp,
                TokenDigest, User, UserId,
            };
            use $crate::passkeys::types::{
                PasskeyCreated, PasskeySignUp, PasskeyStore, PasskeyUse, Revoked, StoredPasskey,
            };

            impl PasskeyStore for $store {
                fn create_passkey<'a>(
                    &'a self,
                    passkey: &'a StoredPasskey,
                    max: u32,
                ) -> BoxFuture<'a, Result<PasskeyCreated, StoreError>> {
                    Box::pin(lists::create_passkey(self, passkey, max))
                }

                fn register_passkey<'a>(
                    &'a self,
                    passkey: &'a StoredPasskey,
                    max: u32,
                    challenge: ChallengeId,
                    now: Timestamp,
                ) -> BoxFuture<'a, Result<PasskeyCreated, StoreError>> {
                    Box::pin(lists::register_passkey(self, passkey, max, challenge, now))
                }

                fn sign_up_with_passkey<'a>(
                    &'a self,
                    user: &'a User,
                    passkey: &'a StoredPasskey,
                    link: ChallengeId,
                    challenge: ChallengeId,
                    now: Timestamp,
                ) -> BoxFuture<'a, Result<PasskeySignUp, StoreError>> {
                    Box::pin(lists::sign_up_with_passkey(
                        self, user, passkey, link, challenge, now,
                    ))
                }

                fn find_passkey<'a>(
                    &'a self,
                    credential_id: &'a [u8],
                ) -> BoxFuture<'a, Result<Option<StoredPasskey>, StoreError>> {
                    Box::pin(lists::find_passkey(self, credential_id))
                }

                fn list_passkeys(
                    &self,
                    user: UserId,
                ) -> BoxFuture<'_, Result<Vec<StoredPasskey>, StoreError>> {
                    Box::pin(lists::list_passkeys(self, user))
                }

                fn rename_passkey<'a>(
                    &'a self,
                    user: UserId,
                    id: PasskeyId,
                    name: &'a str,
                ) -> BoxFuture<'a, Result<bool, StoreError>> {
                    Box::pin(lists::rename_passkey(self, user, id, name))
                }

                fn delete_passkey(
                    &self,
                    user: UserId,
                    id: PasskeyId,
                ) -> BoxFuture<'_, Result<bool, StoreError>> {
                    Box::pin(lists::delete_passkey(self, user, id))
                }

                fn record_passkey_use(
                    &self,
                    id: PasskeyId,
                    sign_count: u32,
                    backed_up: bool,
                    now: Timestamp,
                ) -> BoxFuture<'_, Result<PasskeyUse, StoreError>> {
                    Box::pin(lists::record_passkey_use(
                        self, id, sign_count, backed_up, now,
                    ))
                }

                fn record_passkey_use_keeping_counter(
                    &self,
                    id: PasskeyId,
                    backed_up: bool,
                    now: Timestamp,
                ) -> BoxFuture<'_, Result<bool, StoreError>> {
                    Box::pin(lists::record_passkey_use_keeping_counter(
                        self, id, backed_up, now,
                    ))
                }

                fn find_registration_challenge<'a>(
                    &'a self,
                    secret: &'a TokenDigest,
                ) -> BoxFuture<'a, Result<Option<Challenge>, StoreError>> {
                    Box::pin(lists::find_registration_challenge(self, secret))
                }

                fn find_factor_challenge<'a>(
                    &'a self,
                    secret: &'a TokenDigest,
                ) -> BoxFuture<'a, Result<Option<Challenge>, StoreError>> {
                    Box::pin(lists::find_factor_challenge(self, secret))
                }

                fn find_sign_in_challenge<'a>(
                    &'a self,
                    secret: &'a TokenDigest,
                ) -> BoxFuture<'a, Result<Option<Challenge>, StoreError>> {
                    Box::pin(lists::find_sign_in_challenge(self, secret))
                }

                fn find_sign_up_challenge<'a>(
                    &'a self,
                    secret: &'a TokenDigest,
                ) -> BoxFuture<'a, Result<Option<Challenge>, StoreError>> {
                    Box::pin(lists::find_sign_up_challenge(self, secret))
                }

                fn delete_passkey_if_other(
                    &self,
                    user: UserId,
                    id: PasskeyId,
                ) -> BoxFuture<'_, Result<bool, StoreError>> {
                    Box::pin(lists::delete_passkey_if_other(self, user, id))
                }

                fn delete_passkey_if_any_other(
                    &self,
                    user: UserId,
                    id: PasskeyId,
                ) -> BoxFuture<'_, Result<bool, StoreError>> {
                    Box::pin(lists::delete_passkey_if_any_other(self, user, id))
                }

                fn revoke_passkeys_added_since(
                    &self,
                    user: UserId,
                    since: Timestamp,
                    now: Timestamp,
                ) -> BoxFuture<'_, Result<Committed<Revoked>, StoreError>> {
                    Box::pin(lists::revoke_passkeys_added_since(self, user, since, now))
                }
            }
        };
    };
}

/// The types of the signatures, for the macro `passkey_store!`.
#[doc(hidden)]
pub mod reexport {
    pub use pqauth_core::challenge::Challenge;
    pub use pqauth_core::ports::BoxFuture;
    pub use pqauth_core::store::{Committed, StoreError, TokenDigest};
    pub use pqauth_core::user::User;
    pub use pqauth_types::{ChallengeId, PasskeyId, Timestamp, UserId};
}

#[cfg(not(target_arch = "wasm32"))]
passkey_store!(crate::SqliteStore);
