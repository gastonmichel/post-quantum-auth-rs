//! The lists of `CredentialStore` for SQLite and D1 (CRD-1, CRD-4, CRD-5, CRD-6, STO-3, STO-12,
//! STO-18).
//!
//! The macro [`credential_store!`](crate::credential_store) makes the implementation of the trait
//! for a store that runs lists.

use pqauth_core::challenge::{Challenge, ChallengePurpose};
use pqauth_core::store::{Committed, StoreError, TokenDigest};
use pqauth_core::user::User;
#[doc(hidden)]
pub use pqauth_credentials::store as types;
use pqauth_credentials::store::{
    CompletedReset, EmailChangeStep, PendingEmailChange, PendingSignUp, StoredPassword,
};
use pqauth_crypto::password::PasswordHash;
use pqauth_store_sql::rules::{normalized_email, purpose_from_text};
use pqauth_types::{ChallengeId, Email, SessionId, Timestamp, UserId};

pub use crate::challenges::replace_challenge as replace_user_challenge;
use crate::challenges::{claim, deny_user_sign_ins, expire_user_challenges, insert_challenge};
use crate::convert::{
    count, digest, flag, id, optional_micros, optional_timestamp, text, timestamp,
};
use crate::devices::delete_user_devices;
use crate::list::{
    ATTEMPTS, List, ListStore, Query, Statement, changes_one, row, statement, write,
};
use crate::sessions::{delete_user_sessions, deleted_ids};
use crate::users::{insert_user, write_user_email};

row! { UserRow {
    id: String,
    email: Option<String>,
    email_verified_at: Option<i64>,
    name: Option<String>,
} }
row! { IdRow { id: String } }
row! { PasswordRow {
    hash: String,
    pepper_version: Option<i64>,
    reset_required_at: Option<i64>,
    updated_at: i64,
} }
row! { PasswordsRow { passwords: i64 } }
row! { ChallengeRow {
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
} }
row! { SignUpRow {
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
    email: String,
    name: Option<String>,
    invitation_digest: Option<Vec<u8>>,
    binding_digest: Vec<u8>,
} }
row! { EmailChangeRow {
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
    pending_user_id: String,
    email: String,
    verify_challenge_id: String,
    approve_challenge_id: Option<String>,
    session_id: Option<String>,
} }
row! { AnswerRow {
    email: String,
    session_id: Option<String>,
    old_email: Option<String>,
    open: i64,
} }

/// Makes the challenge from the challenge columns of a row.
macro_rules! challenge {
    ($row:expr) => {
        Challenge {
            id: id(&$row.id)?,
            purpose: purpose_from_text(&$row.purpose)?,
            user_id: $row.user_id.as_deref().map(id).transpose()?,
            secret_digest: $row.secret_digest.as_deref().map(digest).transpose()?,
            attempts: count($row.attempts)?,
            max_attempts: count($row.max_attempts)?,
            created_at: timestamp($row.created_at)?,
            expires_at: timestamp($row.expires_at)?,
            consumed_at: optional_timestamp($row.consumed_at)?,
            denied_after_sign_in: $row.denied_after_sign_in.map(flag).transpose()?,
        }
    };
}

pub async fn cancel_email_change(
    store: &impl ListStore,
    user: UserId,
    now: Timestamp,
) -> Result<(), StoreError> {
    // Delete the pending change, then end its links (CRD-6).
    let mut list = List::default();
    list.write(delete_email_change(user));
    for purpose in [
        ChallengePurpose::EmailChangeVerify,
        ChallengePurpose::EmailChangeApprove,
    ] {
        list.write(expire_user_challenges(user, purpose, now));
    }
    list.run(store, |_| Ok(())).await
}

pub async fn find_user_by_email(
    store: &impl ListStore,
    email: &Email,
) -> Result<Option<User>, StoreError> {
    let normalized = normalized_email(email);
    let mut list = List::default();
    let rows =
        list.read(statement!("sql/credentials/user_find_by_email.sql" => UserRow, normalized));
    list.run(store, |mut results| {
        let row = results.first(&rows)?;
        row.map(|row| {
            Ok(User {
                id: id(&row.id)?,
                email: row.email.map(Email::new),
                email_verified_at: optional_timestamp(row.email_verified_at)?,
                name: row.name,
            })
        })
        .transpose()
    })
    .await
}

pub async fn find_deleted_user_by_email(
    store: &impl ListStore,
    email: &Email,
) -> Result<Option<UserId>, StoreError> {
    let normalized = normalized_email(email);
    let mut list = List::default();
    let rows = list
        .read(statement!("sql/credentials/user_find_deleted_by_email.sql" => IdRow, normalized));
    list.run(store, |mut results| {
        results.first(&rows)?.map(|row| id(&row.id)).transpose()
    })
    .await
}

pub async fn create_pending_sign_up(
    store: &impl ListStore,
    challenge: &Challenge,
    pending: &PendingSignUp,
) -> Result<(), StoreError> {
    // The challenge row, then its flow row (STO-2, STO-12).
    let mut list = List::default();
    list.write(insert_challenge(challenge));
    list.write(statement!(
        "sql/credentials/pending_sign_up_create.sql",
        text(challenge.id),
        pending.email.as_str(),
        normalized_email(&pending.email),
        pending.name.as_deref(),
        pending
            .invitation_digest
            .as_ref()
            .map(|d| d.as_bytes().as_slice()),
        pending.binding_digest.as_bytes().as_slice(),
    ));
    list.run(store, |_| Ok(())).await
}

pub async fn replace_pending_sign_up(
    store: &impl ListStore,
    challenge: &Challenge,
    pending: &PendingSignUp,
) -> Result<(), StoreError> {
    let mut list = List::default();
    replace_sign_up(&mut list, challenge, pending);
    list.run(store, |_| Ok(())).await
}

pub async fn find_newest_pending_sign_up(
    store: &impl ListStore,
    email: &Email,
) -> Result<Option<(Challenge, PendingSignUp)>, StoreError> {
    let normalized = normalized_email(email);
    read_sign_up(
        store,
        statement!("sql/credentials/pending_sign_up_find_newest.sql" => SignUpRow, normalized),
    )
    .await
}

pub async fn renew_pending_sign_up(
    store: &impl ListStore,
    earlier: ChallengeId,
    challenge: &Challenge,
    pending: &PendingSignUp,
) -> Result<bool, StoreError> {
    // The guard is false if a new link cannot replace the sign-up `earlier` (CRD-4).
    let normalized = normalized_email(&pending.email);
    let mut list = List::default();
    list.must_exist(
        statement!(
            "sql/credentials/pending_sign_up_renewable.sql" => exists,
            normalized.as_str(),
            text(earlier),
            normalized.as_str(),
        ),
        Ok(false),
    );
    replace_sign_up(&mut list, challenge, pending);
    list.run(store, |_| Ok(true)).await
}

pub async fn find_pending_sign_up(
    store: &impl ListStore,
    secret: &TokenDigest,
) -> Result<Option<(Challenge, PendingSignUp)>, StoreError> {
    let secret = secret.as_bytes().as_slice();
    read_sign_up(
        store,
        statement!("sql/credentials/pending_sign_up_find.sql" => SignUpRow, secret),
    )
    .await
}

pub async fn expire_pending_sign_ups(
    store: &impl ListStore,
    email: &Email,
    now: Timestamp,
) -> Result<(), StoreError> {
    write(store, expire_sign_ups(&normalized_email(email), now)).await
}

pub async fn create_user_with_password(
    store: &impl ListStore,
    user: &User,
    password: &StoredPassword,
    created_at: Timestamp,
) -> Result<(), StoreError> {
    // The principal and the user, then the password (STO-20).
    let mut list = List::default();
    insert_user(&mut list, user, created_at);
    list.write(statement!(
        "sql/credentials/password_create.sql",
        text(user.id),
        password.hash.as_str(),
        password.pepper_version.map(i64::from),
        optional_micros(password.reset_required_at),
        password.updated_at.unix_micros(),
    ));
    list.run(store, |_| Ok(())).await
}

pub async fn find_password(
    store: &impl ListStore,
    user: UserId,
) -> Result<Option<StoredPassword>, StoreError> {
    let mut list = List::default();
    let rows =
        list.read(statement!("sql/credentials/password_find.sql" => PasswordRow, text(user)));
    list.run(store, |mut results| {
        let row = results.first(&rows)?;
        row.map(|row| {
            Ok(StoredPassword {
                hash: PasswordHash::from_phc(&row.hash),
                pepper_version: row.pepper_version.map(count).transpose()?,
                reset_required_at: optional_timestamp(row.reset_required_at)?,
                updated_at: timestamp(row.updated_at)?,
            })
        })
        .transpose()
    })
    .await
}

pub async fn create_password(
    store: &impl ListStore,
    user: UserId,
    password: &StoredPassword,
) -> Result<(), StoreError> {
    write(store, add_password(user, password)).await
}

pub async fn require_password_reset(
    store: &impl ListStore,
    user: UserId,
    at: Timestamp,
) -> Result<(), StoreError> {
    let mark = statement!(
        "sql/credentials/password_reset_require.sql",
        at.unix_micros(),
        text(user)
    );
    write(store, mark).await
}

pub async fn rehash_password(
    store: &impl ListStore,
    user: UserId,
    old: &PasswordHash,
    new: &StoredPassword,
) -> Result<bool, StoreError> {
    let rehash = statement!(
        "sql/credentials/password_rehash.sql",
        new.hash.as_str(),
        new.pepper_version.map(i64::from),
        new.updated_at.unix_micros(),
        text(user),
        old.as_str(),
    );
    changes_one(store, rehash).await
}

pub async fn find_user_challenge(
    store: &impl ListStore,
    secret: &TokenDigest,
    purpose: ChallengePurpose,
) -> Result<Option<Challenge>, StoreError> {
    let mut list = List::default();
    let rows = list.read(statement!(
        "sql/credentials/user_challenge_find.sql" => ChallengeRow,
        secret.as_bytes().as_slice(),
        purpose.as_str(),
    ));
    list.run(store, |mut results| {
        let row = results.first(&rows)?;
        row.map(|row| Ok(challenge!(row))).transpose()
    })
    .await
}

pub async fn mark_email_verified(
    store: &impl ListStore,
    user: UserId,
    at: Timestamp,
) -> Result<bool, StoreError> {
    let mut list = List::default();
    let verified = list.read(verify_email(user, at));
    list.run(store, |mut results| Ok(results.first(&verified)?.is_some()))
        .await
}

pub async fn replace_password(
    store: &impl ListStore,
    user: UserId,
    new: &StoredPassword,
) -> Result<bool, StoreError> {
    let replace = statement!(
        "sql/credentials/password_replace.sql",
        new.hash.as_str(),
        new.pepper_version.map(i64::from),
        optional_micros(new.reset_required_at),
        new.updated_at.unix_micros(),
        text(user),
    );
    changes_one(store, replace).await
}

pub async fn replace_unchanged_password(
    store: &impl ListStore,
    user: UserId,
    old: &PasswordHash,
    new: &StoredPassword,
) -> Result<bool, StoreError> {
    changes_one(store, write_unchanged_password(user, old, new)).await
}

pub async fn complete_password_reset(
    store: &impl ListStore,
    challenge: ChallengeId,
    user: UserId,
    password: &StoredPassword,
    now: Timestamp,
) -> Result<Option<CompletedReset>, StoreError> {
    let written = complete_password_reset_committed(store, challenge, user, password, now);
    written.await?.into_result()
}

pub async fn complete_password_reset_committed(
    store: &impl ListStore,
    challenge: ChallengeId,
    user: UserId,
    password: &StoredPassword,
    now: Timestamp,
) -> Result<Committed<Option<CompletedReset>>, StoreError> {
    // Claim the link, write the password, mark the sign-ins, then delete the sessions and the
    // devices (CRD-5, SES-6, SES-11). After an error, the link stays valid.
    let mut list = List::default();
    list.write_one(claim(challenge, now), Ok(None));
    list.write(statement!(
        "sql/credentials/password_write.sql",
        text(user),
        password.hash.as_str(),
        password.pepper_version.map(i64::from),
        optional_micros(password.reset_required_at),
        password.updated_at.unix_micros(),
    ));
    // ADM-4: the link went to the address, thus the reset also verifies it.
    let verified = list.read(verify_email(user, now));
    list.write(deny_user_sign_ins(user, now));
    list.write(expire_user_challenges(
        user,
        ChallengePurpose::PasswordReset,
        now,
    ));
    let revoked = list.read(delete_user_sessions(user, None));
    list.write(delete_user_devices(user));
    list.run_committed(store, |results| {
        Some(CompletedReset {
            revoked: deleted_ids(results, &revoked),
            email_verified: !results.readable(&verified).is_empty(),
        })
    })
    .await
}

pub async fn count_passwords_with_pepper_version(
    store: &impl ListStore,
    version: u32,
) -> Result<u64, StoreError> {
    let mut list = List::default();
    let rows = list.read(statement!(
        "sql/credentials/password_count_pepper_version.sql" => PasswordsRow,
        i64::from(version)
    ));
    list.run(store, |mut results| {
        let row = results.first(&rows)?.ok_or(StoreError::InvalidRow)?;
        u64::try_from(row.passwords).map_err(|_| StoreError::InvalidRow)
    })
    .await
}

pub async fn complete_password_change(
    store: &impl ListStore,
    user: UserId,
    old: &PasswordHash,
    new: &StoredPassword,
    keep: Option<SessionId>,
) -> Result<Option<Vec<SessionId>>, StoreError> {
    let written = complete_password_change_committed(store, user, old, new, keep);
    written.await?.into_result()
}

pub async fn complete_password_change_committed(
    store: &impl ListStore,
    user: UserId,
    old: &PasswordHash,
    new: &StoredPassword,
    keep: Option<SessionId>,
) -> Result<Committed<Option<Vec<SessionId>>>, StoreError> {
    // Write the password if the row did not change, mark the sign-ins, end the reset links,
    // then delete the other sessions (CRD-5, CRD-6, SES-6, SES-11).
    let mut list = List::default();
    list.write_one(write_unchanged_password(user, old, new), Ok(None));
    let now = new.updated_at;
    list.write(deny_user_sign_ins(user, now));
    list.write(expire_user_challenges(
        user,
        ChallengePurpose::PasswordReset,
        now,
    ));
    let revoked = list.read(delete_user_sessions(user, keep));
    list.run_committed(store, |results| Some(deleted_ids(results, &revoked)))
        .await
}

pub async fn complete_first_password(
    store: &impl ListStore,
    user: UserId,
    password: &StoredPassword,
    keep: Option<SessionId>,
) -> Result<Vec<SessionId>, StoreError> {
    let written = complete_first_password_committed(store, user, password, keep);
    written.await?.into_result()
}

pub async fn complete_first_password_committed(
    store: &impl ListStore,
    user: UserId,
    password: &StoredPassword,
    keep: Option<SessionId>,
) -> Result<Committed<Vec<SessionId>>, StoreError> {
    // Write the first password, mark the sign-ins, then delete the other sessions (CRD-6, PWL-1,
    // SES-6, SES-11). The primary key refuses a second password, and then no row changes.
    let now = password.updated_at;
    let mut list = List::default();
    list.write(add_password(user, password));
    list.write(deny_user_sign_ins(user, now));
    // ADM-4, CRD-5: the first password also ends each open link to set a password.
    list.write(expire_user_challenges(
        user,
        ChallengePurpose::PasswordReset,
        now,
    ));
    let revoked = list.read(delete_user_sessions(user, keep));
    list.run_committed(store, |results| deleted_ids(results, &revoked))
        .await
}

pub async fn renew_verification_link(
    store: &impl ListStore,
    challenge: &Challenge,
    email: &Email,
) -> Result<bool, StoreError> {
    // End the earlier links, then write the new link (CRD-4, SES-11). The guard is false if the
    // link is not necessary.
    let Some(user) = challenge.user_id else {
        return Err(StoreError::Constraint);
    };
    let mut list = List::default();
    list.must_exist(
        statement!(
            "sql/credentials/user_email_unverified.sql" => exists,
            text(user),
            email.as_str(),
        ),
        Ok(false),
    );
    list.write(expire_user_challenges(
        user,
        challenge.purpose,
        challenge.created_at,
    ));
    list.write(insert_challenge(challenge));
    list.run(store, |_| Ok(true)).await
}

pub async fn create_email_change(
    store: &impl ListStore,
    pending: &PendingEmailChange,
    verify: &Challenge,
    approve: Option<&Challenge>,
) -> Result<(), StoreError> {
    // Delete the earlier change of the user, write the challenges, then write the new row
    // (CRD-6, STO-12).
    let mut list = List::default();
    list.write(delete_email_change(pending.user_id));
    list.write(insert_challenge(verify));
    if let Some(approve) = approve {
        list.write(insert_challenge(approve));
    }
    list.write(statement!(
        "sql/credentials/email_change_create.sql",
        text(pending.user_id),
        pending.email.as_str(),
        normalized_email(&pending.email),
        text(pending.verify),
        pending.approve.map(text),
        pending.session.map(text),
    ));
    list.run(store, |_| Ok(())).await
}

pub async fn find_email_change(
    store: &impl ListStore,
    secret: &TokenDigest,
) -> Result<Option<(Challenge, PendingEmailChange)>, StoreError> {
    let secret = secret.as_bytes().as_slice();
    let mut list = List::default();
    let rows =
        list.read(statement!("sql/credentials/email_change_find.sql" => EmailChangeRow, secret));
    list.run(store, |mut results| {
        let Some(row) = results.first(&rows)? else {
            return Ok(None);
        };
        let challenge = challenge!(row);
        let pending = PendingEmailChange {
            user_id: id(&row.pending_user_id)?,
            email: Email::new(row.email),
            verify: id(&row.verify_challenge_id)?,
            approve: row.approve_challenge_id.as_deref().map(id).transpose()?,
            session: row.session_id.as_deref().map(id).transpose()?,
        };
        Ok(Some((challenge, pending)))
    })
    .await
}

pub async fn answer_email_change(
    store: &impl ListStore,
    user: UserId,
    challenge: ChallengeId,
    now: Timestamp,
) -> Result<EmailChangeStep, StoreError> {
    let written = answer_email_change_committed(store, user, challenge, now);
    written.await?.into_result()
}

pub async fn answer_email_change_committed(
    store: &impl ListStore,
    user: UserId,
    challenge: ChallengeId,
    now: Timestamp,
) -> Result<Committed<EmailChangeStep>, StoreError> {
    // Read the pending change, then run the list for it (CRD-6, STO-3). If a different call
    // changed the data between the two, the list changes no row, and the loop reads again.
    for _ in 0..ATTEMPTS {
        let Some(row) = read_answer(store, user, challenge).await? else {
            return Ok(Committed::readable(EmailChangeStep::Replaced));
        };
        let applied = apply_answer(store, user, challenge, row, now).await?;
        if let (Some(step), rows) = applied.into_parts() {
            return Ok(Committed::new(step, rows));
        }
    }
    Err(StoreError::Unavailable)
}

/// Reads the pending change of `user`, if `challenge` is one of its links (CRD-6).
async fn read_answer(
    store: &impl ListStore,
    user: UserId,
    challenge: ChallengeId,
) -> Result<Option<AnswerRow>, StoreError> {
    let mut list = List::default();
    let rows = list.read(statement!(
        "sql/credentials/email_change_answer_find.sql" => AnswerRow,
        text(challenge),
        text(user),
        text(challenge),
        text(challenge),
    ));
    list.run(store, |mut results| results.first(&rows)).await
}

/// Claims the link `challenge`. If no other link is open, the list also applies the change
/// (CRD-6, SES-6). Gives `None` if the data of `row` changed.
async fn apply_answer(
    store: &impl ListStore,
    user: UserId,
    challenge: ChallengeId,
    row: AnswerRow,
    now: Timestamp,
) -> Result<Committed<Option<EmailChangeStep>>, StoreError> {
    let keep = row.session_id.as_deref().map(id).transpose()?;
    let mut list = List::default();
    list.must_exist(
        statement!(
            "sql/credentials/email_change_answer_unchanged.sql" => exists,
            text(user),
            text(challenge),
            text(challenge),
            row.email.as_str(),
            row.session_id.as_deref(),
            row.old_email.as_deref(),
            text(challenge),
            row.open,
        ),
        Ok(None),
    );
    list.write_one(claim(challenge, now), Ok(Some(EmailChangeStep::NotClaimed)));
    if row.open > 0 {
        return list
            .run_committed(store, |_| Some(EmailChangeStep::Waiting))
            .await;
    }
    let new = Email::new(row.email);
    // The first guard found the user. Thus this write changes one row, or it gives an error for
    // the address of a different user.
    list.write(write_user_email(user, &new, now));
    list.write(delete_email_change(user));
    let revoked = list.read(delete_user_sessions(user, keep));
    // CRD-5: a reset link from the old mailbox stops in the same batch.
    list.write(expire_user_challenges(
        user,
        ChallengePurpose::PasswordReset,
        now,
    ));
    // SES-11: a pending sign-in or device confirmation stops in the same batch.
    list.write(deny_user_sign_ins(user, now));
    // CRD-4: a verification link from the old mailbox stops in the same batch.
    list.write(expire_user_challenges(
        user,
        ChallengePurpose::EmailVerification,
        now,
    ));
    let old = row.old_email.map(Email::new);
    list.run_committed(store, |results| {
        let revoked = deleted_ids(results, &revoked);
        Some(EmailChangeStep::Applied { old, new, revoked })
    })
    .await
}

pub async fn end_reset_links(
    store: &impl ListStore,
    user: UserId,
    now: Timestamp,
) -> Result<(), StoreError> {
    let expire = expire_user_challenges(user, ChallengePurpose::PasswordReset, now);
    write(store, expire).await
}

/// Runs a statement that gives a pending sign-up and its challenge (STO-12).
async fn read_sign_up(
    store: &impl ListStore,
    find: Query<SignUpRow>,
) -> Result<Option<(Challenge, PendingSignUp)>, StoreError> {
    let mut list = List::default();
    let rows = list.read(find);
    list.run(store, |mut results| {
        let Some(row) = results.first(&rows)? else {
            return Ok(None);
        };
        let challenge = challenge!(row);
        let pending = PendingSignUp {
            email: Email::new(row.email),
            name: row.name,
            invitation_digest: row.invitation_digest.as_deref().map(digest).transpose()?,
            binding_digest: digest(&row.binding_digest)?,
        };
        Ok(Some((challenge, pending)))
    })
    .await
}

/// Makes the challenge and its pending sign-up row the only active sign-up of the address
/// (CRD-4): ends the newest mark of the address, ends the earlier challenges, then writes the new
/// rows. The unique constraint of the newest mark refuses a second one, and then no row changes.
fn replace_sign_up<T>(list: &mut List<T>, challenge: &Challenge, pending: &PendingSignUp) {
    let normalized = normalized_email(&pending.email);
    list.write(statement!(
        "sql/credentials/pending_sign_up_unmark.sql",
        normalized.as_str()
    ));
    list.write(expire_sign_ups(&normalized, challenge.created_at));
    list.write(insert_challenge(challenge));
    list.write(statement!(
        "sql/credentials/pending_sign_up_replace.sql",
        text(challenge.id),
        pending.email.as_str(),
        normalized.as_str(),
        pending.name.as_deref(),
        pending
            .invitation_digest
            .as_ref()
            .map(|d| d.as_bytes().as_slice()),
        pending.binding_digest.as_bytes().as_slice(),
        normalized.as_str(),
    ));
}

/// Deletes the pending email change of `user` (CRD-6).
fn delete_email_change(user: UserId) -> Statement {
    statement!("sql/credentials/email_change_delete.sql", text(user))
}

/// Replaces the password hash `old` of `user` with `new` (CRD-6, SES-11). The statement changes
/// one row if the password did not change and has no reset mark.
fn write_unchanged_password(user: UserId, old: &PasswordHash, new: &StoredPassword) -> Statement {
    statement!(
        "sql/credentials/password_replace_unchanged.sql",
        new.hash.as_str(),
        new.pepper_version.map(i64::from),
        optional_micros(new.reset_required_at),
        new.updated_at.unix_micros(),
        text(user),
        old.as_str(),
    )
}

/// Ends at `now` each challenge of a pending sign-up for the lowercase address `normalized`
/// (CRD-4). The statement changes only a challenge that does not expire before `now`.
fn expire_sign_ups(normalized: &str, now: Timestamp) -> Statement {
    let now = now.unix_micros();
    statement!(
        "sql/credentials/pending_sign_ups_expire.sql",
        now,
        now,
        normalized
    )
}

/// Writes the first password of `user` (CRD-6). The result is [`StoreError::Constraint`] when the
/// user has a password or does not exist.
fn add_password(user: UserId, password: &StoredPassword) -> Statement {
    statement!(
        "sql/credentials/password_add.sql",
        text(user),
        password.hash.as_str(),
        password.pepper_version.map(i64::from),
        optional_micros(password.reset_required_at),
        password.updated_at.unix_micros(),
    )
}

/// Marks the address of `user` as verified (CRD-4, ADM-4). The statement gives a row if it changed
/// the user.
fn verify_email(user: UserId, at: Timestamp) -> Query<IdRow> {
    statement!(
        "sql/credentials/user_email_verify.sql" => IdRow,
        at.unix_micros(),
        text(user)
    )
}

/// Implements `CredentialStore` for a store that implements
/// [`ListStore`](crate::list::ListStore) (STO-2, STO-18).
#[doc(hidden)]
#[macro_export]
macro_rules! credential_store {
    ($store:ty) => {
        const _: () = {
            use $crate::credentials as lists;
            use $crate::credentials::reexport::{
                BoxFuture, Challenge, ChallengeId, ChallengePurpose, Committed, Email,
                PasswordHash, SessionId, StoreError, Timestamp, TokenDigest, User, UserId,
            };
            use $crate::credentials::types::{
                CompletedReset, CredentialStore, EmailChangeStep, PendingEmailChange,
                PendingSignUp, StoredPassword,
            };

            impl CredentialStore for $store {
                fn cancel_email_change(
                    &self,
                    user: UserId,
                    now: Timestamp,
                ) -> BoxFuture<'_, Result<(), StoreError>> {
                    Box::pin(lists::cancel_email_change(self, user, now))
                }

                fn find_user_by_email<'a>(
                    &'a self,
                    email: &'a Email,
                ) -> BoxFuture<'a, Result<Option<User>, StoreError>> {
                    Box::pin(lists::find_user_by_email(self, email))
                }

                fn find_deleted_user_by_email<'a>(
                    &'a self,
                    email: &'a Email,
                ) -> BoxFuture<'a, Result<Option<UserId>, StoreError>> {
                    Box::pin(lists::find_deleted_user_by_email(self, email))
                }

                fn create_pending_sign_up<'a>(
                    &'a self,
                    challenge: &'a Challenge,
                    pending: &'a PendingSignUp,
                ) -> BoxFuture<'a, Result<(), StoreError>> {
                    Box::pin(lists::create_pending_sign_up(self, challenge, pending))
                }

                fn replace_pending_sign_up<'a>(
                    &'a self,
                    challenge: &'a Challenge,
                    pending: &'a PendingSignUp,
                ) -> BoxFuture<'a, Result<(), StoreError>> {
                    Box::pin(lists::replace_pending_sign_up(self, challenge, pending))
                }

                fn find_newest_pending_sign_up<'a>(
                    &'a self,
                    email: &'a Email,
                ) -> BoxFuture<'a, Result<Option<(Challenge, PendingSignUp)>, StoreError>> {
                    Box::pin(lists::find_newest_pending_sign_up(self, email))
                }

                fn renew_pending_sign_up<'a>(
                    &'a self,
                    earlier: ChallengeId,
                    challenge: &'a Challenge,
                    pending: &'a PendingSignUp,
                ) -> BoxFuture<'a, Result<bool, StoreError>> {
                    Box::pin(lists::renew_pending_sign_up(
                        self, earlier, challenge, pending,
                    ))
                }

                fn find_pending_sign_up<'a>(
                    &'a self,
                    secret: &'a TokenDigest,
                ) -> BoxFuture<'a, Result<Option<(Challenge, PendingSignUp)>, StoreError>> {
                    Box::pin(lists::find_pending_sign_up(self, secret))
                }

                fn expire_pending_sign_ups<'a>(
                    &'a self,
                    email: &'a Email,
                    now: Timestamp,
                ) -> BoxFuture<'a, Result<(), StoreError>> {
                    Box::pin(lists::expire_pending_sign_ups(self, email, now))
                }

                fn create_user_with_password<'a>(
                    &'a self,
                    user: &'a User,
                    password: &'a StoredPassword,
                    created_at: Timestamp,
                ) -> BoxFuture<'a, Result<(), StoreError>> {
                    Box::pin(lists::create_user_with_password(
                        self, user, password, created_at,
                    ))
                }

                fn find_password(
                    &self,
                    user: UserId,
                ) -> BoxFuture<'_, Result<Option<StoredPassword>, StoreError>> {
                    Box::pin(lists::find_password(self, user))
                }

                fn create_password<'a>(
                    &'a self,
                    user: UserId,
                    password: &'a StoredPassword,
                ) -> BoxFuture<'a, Result<(), StoreError>> {
                    Box::pin(lists::create_password(self, user, password))
                }

                fn require_password_reset(
                    &self,
                    user: UserId,
                    at: Timestamp,
                ) -> BoxFuture<'_, Result<(), StoreError>> {
                    Box::pin(lists::require_password_reset(self, user, at))
                }

                fn rehash_password<'a>(
                    &'a self,
                    user: UserId,
                    old: &'a PasswordHash,
                    new: &'a StoredPassword,
                ) -> BoxFuture<'a, Result<bool, StoreError>> {
                    Box::pin(lists::rehash_password(self, user, old, new))
                }

                fn find_user_challenge<'a>(
                    &'a self,
                    secret: &'a TokenDigest,
                    purpose: ChallengePurpose,
                ) -> BoxFuture<'a, Result<Option<Challenge>, StoreError>> {
                    Box::pin(lists::find_user_challenge(self, secret, purpose))
                }

                fn mark_email_verified(
                    &self,
                    user: UserId,
                    at: Timestamp,
                ) -> BoxFuture<'_, Result<bool, StoreError>> {
                    Box::pin(lists::mark_email_verified(self, user, at))
                }

                fn replace_password<'a>(
                    &'a self,
                    user: UserId,
                    new: &'a StoredPassword,
                ) -> BoxFuture<'a, Result<bool, StoreError>> {
                    Box::pin(lists::replace_password(self, user, new))
                }

                fn replace_unchanged_password<'a>(
                    &'a self,
                    user: UserId,
                    old: &'a PasswordHash,
                    new: &'a StoredPassword,
                ) -> BoxFuture<'a, Result<bool, StoreError>> {
                    Box::pin(lists::replace_unchanged_password(self, user, old, new))
                }

                fn complete_password_reset<'a>(
                    &'a self,
                    challenge: ChallengeId,
                    user: UserId,
                    password: &'a StoredPassword,
                    now: Timestamp,
                ) -> BoxFuture<'a, Result<Option<CompletedReset>, StoreError>> {
                    Box::pin(lists::complete_password_reset(
                        self, challenge, user, password, now,
                    ))
                }

                fn complete_password_reset_committed<'a>(
                    &'a self,
                    challenge: ChallengeId,
                    user: UserId,
                    password: &'a StoredPassword,
                    now: Timestamp,
                ) -> BoxFuture<'a, Result<Committed<Option<CompletedReset>>, StoreError>> {
                    Box::pin(lists::complete_password_reset_committed(
                        self, challenge, user, password, now,
                    ))
                }

                fn count_passwords_with_pepper_version(
                    &self,
                    version: u32,
                ) -> BoxFuture<'_, Result<u64, StoreError>> {
                    Box::pin(lists::count_passwords_with_pepper_version(self, version))
                }

                fn complete_password_change<'a>(
                    &'a self,
                    user: UserId,
                    old: &'a PasswordHash,
                    new: &'a StoredPassword,
                    keep: Option<SessionId>,
                ) -> BoxFuture<'a, Result<Option<Vec<SessionId>>, StoreError>> {
                    Box::pin(lists::complete_password_change(self, user, old, new, keep))
                }

                fn complete_password_change_committed<'a>(
                    &'a self,
                    user: UserId,
                    old: &'a PasswordHash,
                    new: &'a StoredPassword,
                    keep: Option<SessionId>,
                ) -> BoxFuture<'a, Result<Committed<Option<Vec<SessionId>>>, StoreError>> {
                    Box::pin(lists::complete_password_change_committed(
                        self, user, old, new, keep,
                    ))
                }

                fn complete_first_password<'a>(
                    &'a self,
                    user: UserId,
                    password: &'a StoredPassword,
                    keep: Option<SessionId>,
                ) -> BoxFuture<'a, Result<Vec<SessionId>, StoreError>> {
                    Box::pin(lists::complete_first_password(self, user, password, keep))
                }

                fn complete_first_password_committed<'a>(
                    &'a self,
                    user: UserId,
                    password: &'a StoredPassword,
                    keep: Option<SessionId>,
                ) -> BoxFuture<'a, Result<Committed<Vec<SessionId>>, StoreError>> {
                    Box::pin(lists::complete_first_password_committed(
                        self, user, password, keep,
                    ))
                }

                fn replace_user_challenge<'a>(
                    &'a self,
                    challenge: &'a Challenge,
                ) -> BoxFuture<'a, Result<(), StoreError>> {
                    Box::pin(lists::replace_user_challenge(self, challenge))
                }

                fn renew_verification_link<'a>(
                    &'a self,
                    challenge: &'a Challenge,
                    email: &'a Email,
                ) -> BoxFuture<'a, Result<bool, StoreError>> {
                    Box::pin(lists::renew_verification_link(self, challenge, email))
                }

                fn create_email_change<'a>(
                    &'a self,
                    pending: &'a PendingEmailChange,
                    verify: &'a Challenge,
                    approve: Option<&'a Challenge>,
                ) -> BoxFuture<'a, Result<(), StoreError>> {
                    Box::pin(lists::create_email_change(self, pending, verify, approve))
                }

                fn find_email_change<'a>(
                    &'a self,
                    secret: &'a TokenDigest,
                ) -> BoxFuture<'a, Result<Option<(Challenge, PendingEmailChange)>, StoreError>>
                {
                    Box::pin(lists::find_email_change(self, secret))
                }

                fn answer_email_change(
                    &self,
                    user: UserId,
                    challenge: ChallengeId,
                    now: Timestamp,
                ) -> BoxFuture<'_, Result<EmailChangeStep, StoreError>> {
                    Box::pin(lists::answer_email_change(self, user, challenge, now))
                }

                fn answer_email_change_committed(
                    &self,
                    user: UserId,
                    challenge: ChallengeId,
                    now: Timestamp,
                ) -> BoxFuture<'_, Result<Committed<EmailChangeStep>, StoreError>> {
                    Box::pin(lists::answer_email_change_committed(
                        self, user, challenge, now,
                    ))
                }

                fn end_reset_links(
                    &self,
                    user: UserId,
                    now: Timestamp,
                ) -> BoxFuture<'_, Result<(), StoreError>> {
                    Box::pin(lists::end_reset_links(self, user, now))
                }
            }
        };
    };
}

/// The types of the signatures, for the macro `credential_store!`.
#[doc(hidden)]
pub mod reexport {
    pub use pqauth_core::challenge::{Challenge, ChallengePurpose};
    pub use pqauth_core::ports::BoxFuture;
    pub use pqauth_core::store::{Committed, StoreError, TokenDigest};
    pub use pqauth_core::user::User;
    pub use pqauth_crypto::password::PasswordHash;
    pub use pqauth_types::{ChallengeId, Email, SessionId, Timestamp, UserId};
}

#[cfg(not(target_arch = "wasm32"))]
credential_store!(crate::SqliteStore);
