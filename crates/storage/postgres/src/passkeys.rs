//! `PasskeyStore` on Postgres (PKY-4, STO-3, STO-11, STO-15).

use pqauth_core::challenge::Challenge;
use pqauth_core::ports::BoxFuture;
use pqauth_core::store::{Committed, StoreError, TokenDigest};
use pqauth_core::user::User;
use pqauth_passkeys::store::{
    PasskeyCreated, PasskeySignUp, PasskeyStore, PasskeyUse, Revoked, RevokedPasskey,
    StoredPasskey, name_fits,
};
use pqauth_types::{ChallengeId, PasskeyId, Timestamp, UserId};
use sqlx::types::Uuid;
use sqlx::{Postgres, Transaction};
use time::OffsetDateTime;

use pqauth_store_sql::rules::purpose_from_text;

use crate::challenges::{claim as claim_challenge, deny_user_sign_ins};
use crate::convert::{count, digest, id, optional_time, optional_timestamp, time, timestamp, uuid};
use crate::error::store_error;
use crate::sessions::{delete_user_sessions, lock_user_sessions};
use crate::store::PgStore;
use crate::users::insert_user;

/// The columns of the find statement and of the list statement. Each row has one transport.
struct Row {
    id: Uuid,
    user_id: Uuid,
    credential_id: Vec<u8>,
    public_key: Vec<u8>,
    algorithm: i16,
    sign_count: i64,
    user_verified_at_registration: bool,
    backup_eligible: bool,
    backed_up: bool,
    aaguid: Vec<u8>,
    name: String,
    created_at: OffsetDateTime,
    last_used_at: Option<OffsetDateTime>,
    transport: Option<String>,
}

/// Gives each passkey of `rows` with its transports. The rows of one passkey are together.
fn passkeys(rows: Vec<Row>) -> Result<Vec<StoredPasskey>, StoreError> {
    let mut passkeys: Vec<StoredPasskey> = Vec::new();
    for mut row in rows {
        let passkey: PasskeyId = id(row.id)?;
        let transport = row.transport.take();
        match passkeys.last_mut() {
            Some(last) if last.id == passkey => last.transports.extend(transport),
            _ => passkeys.push(StoredPasskey {
                id: passkey,
                user_id: id(row.user_id)?,
                credential_id: row.credential_id,
                public_key: row.public_key,
                algorithm: i32::from(row.algorithm),
                sign_count: u32::try_from(row.sign_count).map_err(|_| StoreError::InvalidRow)?,
                user_verified_at_registration: row.user_verified_at_registration,
                backup_eligible: row.backup_eligible,
                backed_up: row.backed_up,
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

impl PasskeyStore for PgStore {
    fn create_passkey<'a>(
        &'a self,
        passkey: &'a StoredPasskey,
        max: u32,
    ) -> BoxFuture<'a, Result<PasskeyCreated, StoreError>> {
        Box::pin(create(self, passkey, max, None))
    }

    fn register_passkey<'a>(
        &'a self,
        passkey: &'a StoredPasskey,
        max: u32,
        challenge: ChallengeId,
        now: Timestamp,
    ) -> BoxFuture<'a, Result<PasskeyCreated, StoreError>> {
        Box::pin(create(self, passkey, max, Some((challenge, now))))
    }

    fn sign_up_with_passkey<'a>(
        &'a self,
        user: &'a User,
        passkey: &'a StoredPasskey,
        link: ChallengeId,
        challenge: ChallengeId,
        now: Timestamp,
    ) -> BoxFuture<'a, Result<PasskeySignUp, StoreError>> {
        Box::pin(sign_up(self, user, passkey, (link, challenge), now))
    }

    fn find_passkey<'a>(
        &'a self,
        credential_id: &'a [u8],
    ) -> BoxFuture<'a, Result<Option<StoredPasskey>, StoreError>> {
        Box::pin(async move {
            let rows = sqlx::query_file_as!(Row, "sql/passkeys/passkey_find.sql", credential_id)
                .fetch_all(&self.pool)
                .await
                .map_err(|e| store_error(&e))?;
            Ok(passkeys(rows)?.pop())
        })
    }

    fn list_passkeys(&self, user: UserId) -> BoxFuture<'_, Result<Vec<StoredPasskey>, StoreError>> {
        Box::pin(async move {
            let rows = sqlx::query_file_as!(Row, "sql/passkeys/passkeys_list.sql", uuid(user)?)
                .fetch_all(&self.pool)
                .await
                .map_err(|e| store_error(&e))?;
            passkeys(rows)
        })
    }

    fn rename_passkey<'a>(
        &'a self,
        user: UserId,
        id: PasskeyId,
        name: &'a str,
    ) -> BoxFuture<'a, Result<bool, StoreError>> {
        Box::pin(async move {
            // An incorrect name comes before each other result (STO-13).
            if !name_fits(name) {
                return Err(StoreError::Constraint);
            }
            let result = sqlx::query_file!(
                "sql/passkeys/passkey_rename.sql",
                name,
                uuid(id)?,
                uuid(user)?
            )
            .execute(&self.pool)
            .await
            .map_err(|e| store_error(&e))?;
            Ok(result.rows_affected() == 1)
        })
    }

    fn delete_passkey(
        &self,
        user: UserId,
        id: PasskeyId,
    ) -> BoxFuture<'_, Result<bool, StoreError>> {
        Box::pin(async move {
            let result =
                sqlx::query_file!("sql/passkeys/passkey_delete.sql", uuid(id)?, uuid(user)?)
                    .execute(&self.pool)
                    .await
                    .map_err(|e| store_error(&e))?;
            Ok(result.rows_affected() == 1)
        })
    }

    fn record_passkey_use(
        &self,
        id: PasskeyId,
        sign_count: u32,
        backed_up: bool,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<PasskeyUse, StoreError>> {
        Box::pin(async move {
            // One batch: the lock of the user, the lock of the passkey, then the conditional
            // write (PKY-4, STO-3, STO-19).
            let mut transaction = self.pool.begin().await.map_err(|e| store_error(&e))?;
            if !lock_passkey_user(&mut transaction, id).await? {
                return Ok(PasskeyUse::NotFound);
            }
            let locked = sqlx::query_file_scalar!("sql/passkeys/passkey_use_lock.sql", uuid(id)?)
                .fetch_optional(&mut *transaction)
                .await
                .map_err(|e| store_error(&e))?;
            if locked.is_none() {
                return Ok(PasskeyUse::NotFound);
            }
            let result = sqlx::query_file!(
                "sql/passkeys/passkey_use_record.sql",
                i64::from(sign_count),
                backed_up,
                time(now)?,
                uuid(id)?,
            )
            .execute(&mut *transaction)
            .await
            .map_err(|e| store_error(&e))?;
            if result.rows_affected() != 1 {
                return Ok(PasskeyUse::PossibleClone);
            }
            transaction.commit().await.map_err(|e| store_error(&e))?;
            Ok(PasskeyUse::Accepted)
        })
    }

    fn record_passkey_use_keeping_counter(
        &self,
        id: PasskeyId,
        backed_up: bool,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<bool, StoreError>> {
        Box::pin(async move {
            // One batch: the lock of the user, then the write with no change of the counter
            // (PKY-10, STO-3, STO-19).
            let mut transaction = self.pool.begin().await.map_err(|e| store_error(&e))?;
            if !lock_passkey_user(&mut transaction, id).await? {
                return Ok(false);
            }
            let result = sqlx::query_file!(
                "sql/passkeys/passkey_use_record_keep_counter.sql",
                backed_up,
                time(now)?,
                uuid(id)?,
            )
            .execute(&mut *transaction)
            .await
            .map_err(|e| store_error(&e))?;
            transaction.commit().await.map_err(|e| store_error(&e))?;
            Ok(result.rows_affected() == 1)
        })
    }

    fn find_registration_challenge<'a>(
        &'a self,
        secret: &'a TokenDigest,
    ) -> BoxFuture<'a, Result<Option<Challenge>, StoreError>> {
        Box::pin(async move {
            let secret = secret.as_bytes().as_slice();
            let row = sqlx::query_file!("sql/passkeys/registration_challenge_find.sql", secret)
                .fetch_optional(&self.pool)
                .await
                .map_err(|e| store_error(&e))?;
            row.map(|row| {
                Ok(Challenge {
                    id: id(row.id)?,
                    purpose: purpose_from_text(&row.purpose)?,
                    user_id: row.user_id.map(id).transpose()?,
                    secret_digest: row.secret_digest.as_deref().map(digest).transpose()?,
                    attempts: count(row.attempts)?,
                    max_attempts: count(row.max_attempts)?,
                    created_at: timestamp(row.created_at)?,
                    expires_at: timestamp(row.expires_at)?,
                    consumed_at: optional_timestamp(row.consumed_at)?,
                    denied_after_sign_in: row.denied_after_sign_in,
                })
            })
            .transpose()
        })
    }

    fn find_factor_challenge<'a>(
        &'a self,
        secret: &'a TokenDigest,
    ) -> BoxFuture<'a, Result<Option<Challenge>, StoreError>> {
        Box::pin(async move {
            let secret = secret.as_bytes().as_slice();
            let row = sqlx::query_file!("sql/passkeys/factor_challenge_find.sql", secret)
                .fetch_optional(&self.pool)
                .await
                .map_err(|e| store_error(&e))?;
            row.map(|row| {
                Ok(Challenge {
                    id: id(row.id)?,
                    purpose: purpose_from_text(&row.purpose)?,
                    user_id: row.user_id.map(id).transpose()?,
                    secret_digest: row.secret_digest.as_deref().map(digest).transpose()?,
                    attempts: count(row.attempts)?,
                    max_attempts: count(row.max_attempts)?,
                    created_at: timestamp(row.created_at)?,
                    expires_at: timestamp(row.expires_at)?,
                    consumed_at: optional_timestamp(row.consumed_at)?,
                    denied_after_sign_in: row.denied_after_sign_in,
                })
            })
            .transpose()
        })
    }

    fn find_sign_in_challenge<'a>(
        &'a self,
        secret: &'a TokenDigest,
    ) -> BoxFuture<'a, Result<Option<Challenge>, StoreError>> {
        Box::pin(async move {
            let secret = secret.as_bytes().as_slice();
            let row = sqlx::query_file!("sql/passkeys/sign_in_challenge_find.sql", secret)
                .fetch_optional(&self.pool)
                .await
                .map_err(|e| store_error(&e))?;
            row.map(|row| {
                Ok(Challenge {
                    id: id(row.id)?,
                    purpose: purpose_from_text(&row.purpose)?,
                    user_id: row.user_id.map(id).transpose()?,
                    secret_digest: row.secret_digest.as_deref().map(digest).transpose()?,
                    attempts: count(row.attempts)?,
                    max_attempts: count(row.max_attempts)?,
                    created_at: timestamp(row.created_at)?,
                    expires_at: timestamp(row.expires_at)?,
                    consumed_at: optional_timestamp(row.consumed_at)?,
                    denied_after_sign_in: row.denied_after_sign_in,
                })
            })
            .transpose()
        })
    }

    fn find_sign_up_challenge<'a>(
        &'a self,
        secret: &'a TokenDigest,
    ) -> BoxFuture<'a, Result<Option<Challenge>, StoreError>> {
        Box::pin(async move {
            let secret = secret.as_bytes().as_slice();
            let row = sqlx::query_file!("sql/passkeys/sign_up_challenge_find.sql", secret)
                .fetch_optional(&self.pool)
                .await
                .map_err(|e| store_error(&e))?;
            row.map(|row| {
                Ok(Challenge {
                    id: id(row.id)?,
                    purpose: purpose_from_text(&row.purpose)?,
                    user_id: row.user_id.map(id).transpose()?,
                    secret_digest: row.secret_digest.as_deref().map(digest).transpose()?,
                    attempts: count(row.attempts)?,
                    max_attempts: count(row.max_attempts)?,
                    created_at: timestamp(row.created_at)?,
                    expires_at: timestamp(row.expires_at)?,
                    consumed_at: optional_timestamp(row.consumed_at)?,
                    denied_after_sign_in: row.denied_after_sign_in,
                })
            })
            .transpose()
        })
    }

    fn delete_passkey_if_other(
        &self,
        user: UserId,
        id: PasskeyId,
    ) -> BoxFuture<'_, Result<bool, StoreError>> {
        Box::pin(async move {
            // One batch: the lock of the user, then the conditional delete (PKY-10, STO-3).
            let mut transaction = self.pool.begin().await.map_err(|e| store_error(&e))?;
            let locked =
                sqlx::query_file_scalar!("sql/passkeys/passkey_delete_user_lock.sql", uuid(user)?)
                    .fetch_optional(&mut *transaction)
                    .await
                    .map_err(|e| store_error(&e))?;
            if locked.is_none() {
                return Ok(false);
            }
            let result = sqlx::query_file!(
                "sql/passkeys/passkey_delete_if_other.sql",
                uuid(id)?,
                uuid(user)?
            )
            .execute(&mut *transaction)
            .await
            .map_err(|e| store_error(&e))?;
            transaction.commit().await.map_err(|e| store_error(&e))?;
            Ok(result.rows_affected() == 1)
        })
    }

    fn delete_passkey_if_any_other(
        &self,
        user: UserId,
        id: PasskeyId,
    ) -> BoxFuture<'_, Result<bool, StoreError>> {
        Box::pin(async move {
            // One batch: the lock of the user, then the conditional delete (PKY-14, STO-3).
            let mut transaction = self.pool.begin().await.map_err(|e| store_error(&e))?;
            let locked = sqlx::query_file_scalar!(
                "sql/passkeys/passkey_delete_any_user_lock.sql",
                uuid(user)?
            )
            .fetch_optional(&mut *transaction)
            .await
            .map_err(|e| store_error(&e))?;
            if locked.is_none() {
                return Ok(false);
            }
            let result = sqlx::query_file!(
                "sql/passkeys/passkey_delete_if_any_other.sql",
                uuid(id)?,
                uuid(user)?
            )
            .execute(&mut *transaction)
            .await
            .map_err(|e| store_error(&e))?;
            transaction.commit().await.map_err(|e| store_error(&e))?;
            Ok(result.rows_affected() == 1)
        })
    }

    fn revoke_passkeys_added_since(
        &self,
        user: UserId,
        since: Timestamp,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<Committed<Revoked>, StoreError>> {
        Box::pin(async move { Ok(Committed::readable(revoke(self, user, since, now).await?)) })
    }
}

/// The batch of a deny (PKY-11, SES-11, STO-3): the lock of the user row, the mark of the open
/// sign-ins and registrations, the deletion of the new passkeys, then the deletion of the
/// sessions.
///
/// The batch locks only the user row, and then rows of the user. A registration locks the
/// principal row and then the user row (`create`). A write of a session locks the two rows with
/// FOR SHARE (`session_create.sql`). Thus each one waits for the batch, or the batch waits for
/// it, and no cycle occurs. After the wait, the statements of the batch see the passkey of the
/// registration. A registration after the batch finds its challenge ended. Postgres reads the
/// rows before its commit. Thus a row that pqauth cannot read drops the transaction.
async fn revoke(
    store: &PgStore,
    user: UserId,
    since: Timestamp,
    now: Timestamp,
) -> Result<Revoked, StoreError> {
    let mut transaction = store.pool.begin().await.map_err(|e| store_error(&e))?;
    if !lock_user_sessions(&mut *transaction, user).await? {
        return Ok(Revoked::default());
    }
    deny_user_sign_ins(&mut *transaction, user, now).await?;
    let rows = sqlx::query_file!(
        "sql/passkeys/passkeys_revoke.sql",
        uuid(user)?,
        time(since)?
    )
    .fetch_all(&mut *transaction)
    .await
    .map_err(|e| store_error(&e))?;
    let mut passkeys = Vec::with_capacity(rows.len());
    for row in rows {
        let passkey = RevokedPasskey {
            id: id(row.id)?,
            algorithm: i32::from(row.algorithm),
            name: row.name,
        };
        passkeys.push((timestamp(row.created_at)?, passkey));
    }
    // RETURNING gives no sequence. The first registered passkey is first.
    passkeys.sort_by_key(|(created_at, passkey)| (*created_at, passkey.id));
    let sessions = delete_user_sessions(&mut *transaction, user, None).await?;
    transaction.commit().await.map_err(|e| store_error(&e))?;
    Ok(Revoked {
        passkeys: passkeys.into_iter().map(|(_, passkey)| passkey).collect(),
        sessions,
    })
}

/// Locks the principal of the user of the passkey `id` in `transaction`, if the user is not
/// deleted (PKY-4, STO-19). Each batch that records a use runs it first. Gives `false` for an
/// unknown passkey and for a deleted user.
async fn lock_passkey_user(
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    id: PasskeyId,
) -> Result<bool, StoreError> {
    let user = sqlx::query_file_scalar!("sql/passkeys/passkey_use_user_lock.sql", uuid(id)?)
        .fetch_optional(&mut **transaction)
        .await
        .map_err(|e| store_error(&e))?;
    Ok(user.is_some())
}

/// Counts the passkeys of the deleted user `user` and their transports (STO-19).
pub(crate) async fn count_purge(store: &PgStore, user: UserId) -> Result<(i64, i64), StoreError> {
    let user = uuid(user)?;
    let passkeys = sqlx::query_file_scalar!("sql/passkeys/passkeys_count_purge.sql", user)
        .fetch_one(&store.pool)
        .await
        .map_err(|e| store_error(&e))?;
    let transports =
        sqlx::query_file_scalar!("sql/passkeys/passkey_transports_count_purge.sql", user)
            .fetch_one(&store.pool)
            .await
            .map_err(|e| store_error(&e))?;
    Ok((passkeys, transports))
}

/// Writes the passkey `passkey` in one batch (PKY-4, PKY-9, STO-3). With `claim`, the batch
/// also claims the challenge at the time, after the lock of the user.
///
/// The sequence of the locks is the principal row, the user row, then the challenge row. A
/// deletion of the user locks the principal row and then the user row (`user_delete.sql`). A
/// batch that marks the challenges of the user locks the user row first
/// (`user_sessions_lock.sql`), and `deny_sign_ins` locks only the challenge rows. Thus no batch
/// waits for this batch in a cycle. A batch that waits for this batch runs its next statements
/// after the commit, and these statements see the new passkey.
async fn create(
    store: &PgStore,
    passkey: &StoredPasskey,
    max: u32,
    claim: Option<(ChallengeId, Timestamp)>,
) -> Result<PasskeyCreated, StoreError> {
    // An incorrect value comes before each other result (STO-13).
    if !passkey.fits_the_columns() {
        return Err(StoreError::Constraint);
    }
    // One batch: the lock of the user, the claim, the credential, the count, the passkey,
    // then its transports (PKY-4, PKY-9, STO-3).
    let mut transaction = store.pool.begin().await.map_err(|e| store_error(&e))?;
    let locked = sqlx::query_file_scalar!("sql/passkeys/user_lock.sql", uuid(passkey.user_id)?)
        .fetch_optional(&mut *transaction)
        .await
        .map_err(|e| store_error(&e))?;
    if locked.is_none() {
        return Err(StoreError::Deleted);
    }
    if let Some((challenge, now)) = claim {
        lock_user_sessions(&mut *transaction, passkey.user_id).await?;
        if !claim_challenge(&mut *transaction, challenge, now).await? {
            return Ok(PasskeyCreated::ChallengeNotClaimed);
        }
    }
    if !credential_free(&mut transaction, passkey).await? {
        return Ok(PasskeyCreated::CredentialTaken);
    }
    let below = sqlx::query_file_scalar!(
        "sql/passkeys/passkeys_below_max.sql",
        uuid(passkey.user_id)?,
        i64::from(max),
    )
    .fetch_optional(&mut *transaction)
    .await
    .map_err(|e| store_error(&e))?;
    if below.is_none() {
        return Ok(PasskeyCreated::LimitReached);
    }
    if !insert_passkey(&mut transaction, passkey).await? {
        return Ok(PasskeyCreated::CredentialTaken);
    }
    transaction.commit().await.map_err(|e| store_error(&e))?;
    Ok(PasskeyCreated::Created)
}

/// Gives `true` if no passkey has the credential identifier of `passkey`, in the transaction of
/// the caller (PKY-4).
async fn credential_free(
    transaction: &mut Transaction<'_, Postgres>,
    passkey: &StoredPasskey,
) -> Result<bool, StoreError> {
    let free = sqlx::query_file_scalar!("sql/passkeys/credential_free.sql", passkey.credential_id)
        .fetch_optional(&mut **transaction)
        .await
        .map_err(|e| store_error(&e))?;
    Ok(free.is_some())
}

/// Writes the passkey `passkey` and its transports in the transaction of the caller (PKY-4).
/// Gives `false`, and writes nothing, if the passkey row was not written.
async fn insert_passkey(
    transaction: &mut Transaction<'_, Postgres>,
    passkey: &StoredPasskey,
) -> Result<bool, StoreError> {
    // A value outside i16 is also outside the CHECK of the column (STO-13).
    let algorithm = i16::try_from(passkey.algorithm).map_err(|_| StoreError::Constraint)?;
    let result = sqlx::query_file!(
        "sql/passkeys/passkey_create.sql",
        uuid(passkey.id)?,
        uuid(passkey.user_id)?,
        passkey.credential_id,
        passkey.public_key,
        algorithm,
        i64::from(passkey.sign_count),
        passkey.user_verified_at_registration,
        passkey.backup_eligible,
        passkey.backed_up,
        passkey.aaguid.as_slice(),
        passkey.name,
        time(passkey.created_at)?,
        optional_time(passkey.last_used_at)?,
    )
    .execute(&mut **transaction)
    .await
    .map_err(|e| store_error(&e))?;
    if result.rows_affected() != 1 {
        return Ok(false);
    }
    let transports: Vec<String> = passkey.transports.iter().cloned().collect();
    sqlx::query_file!(
        "sql/passkeys/passkey_transports_create.sql",
        uuid(passkey.id)?,
        &transports,
    )
    .execute(&mut **transaction)
    .await
    .map_err(|e| store_error(&e))?;
    Ok(true)
}

/// Claims the link and the challenge, and writes the user and the passkey in one batch
/// (PKY-13, STO-3).
///
/// The batch locks the two challenge rows first, and then it writes the new rows. No other
/// batch holds a row or a key that this batch writes and then waits for a challenge row of this
/// batch. Thus the order makes no deadlock with the existing batches.
async fn sign_up(
    store: &PgStore,
    user: &User,
    passkey: &StoredPasskey,
    (link, challenge): (ChallengeId, ChallengeId),
    now: Timestamp,
) -> Result<PasskeySignUp, StoreError> {
    // An incorrect value comes before each other result (STO-13).
    if !passkey.fits_the_columns() || passkey.user_id != user.id {
        return Err(StoreError::Constraint);
    }
    // One batch: the claim of the link, the claim of the challenge, the principal and the user,
    // the credential, the passkey, then its transports (PKY-13, STO-20). A result that writes
    // nothing drops the transaction, and no row stays.
    let mut transaction = store.pool.begin().await.map_err(|e| store_error(&e))?;
    if !claim_challenge(&mut *transaction, link, now).await? {
        return Ok(PasskeySignUp::LinkNotClaimed);
    }
    if !claim_challenge(&mut *transaction, challenge, now).await? {
        return Ok(PasskeySignUp::ChallengeNotClaimed);
    }
    insert_user(&mut *transaction, user, now).await?;
    if !credential_free(&mut transaction, passkey).await? {
        return Ok(PasskeySignUp::CredentialTaken);
    }
    if !insert_passkey(&mut transaction, passkey).await? {
        return Ok(PasskeySignUp::CredentialTaken);
    }
    transaction.commit().await.map_err(|e| store_error(&e))?;
    Ok(PasskeySignUp::Created)
}
