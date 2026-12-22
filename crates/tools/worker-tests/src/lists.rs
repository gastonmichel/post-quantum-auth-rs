//! The lists of statements on D1 (STO-3, STO-18). The tests of the SQLite store in
//! `crates/storage/sqlite/tests/kernel/lists.rs` give the same results.

use std::sync::Arc;

use pqauth_admin::store::{AdminStore as _, StoredBan, Target, Written};
use pqauth_admin::{AdminConfig, AdminFeature, AuthAdmin as _};
use pqauth_core::challenge::{Challenge, ChallengePurpose, ChallengeStore as _, PendingSignIn};
use pqauth_core::contracts::FactorKind;
use pqauth_core::device::{DeviceStore as _, KnownDevice};
use pqauth_core::events::{EventKind, UserBan};
use pqauth_core::mail::OutboundEmail;
use pqauth_core::session::{AuthMethod, MethodRecord, SessionStore as _, Strength};
use pqauth_core::store::{Committed, StoreError};
use pqauth_core::user::UserStore as _;
use pqauth_core::{Auth, ErrorCode};
use pqauth_crypto::seal::Sealed;
use pqauth_oauth_provider::store::OAuthProviderStore as _;
use pqauth_store_d1::D1Store;
use pqauth_store_sqlite::list::{Columns, List, Query, Row, Statement, Value};
use pqauth_testkit::{MemoryEventSink, MemoryKeyValue, TestPorts, fixtures};
use pqauth_two_factor::store::{StoredTotp, TotpAlgorithm, TotpStatus, TwoFactorStore as _};
use pqauth_two_factor::{TwoFactor, TwoFactorConfig};
use pqauth_types::{ChallengeId, DeviceId, Email, EnrollmentId, SessionId};
use worker::D1Database;

use crate::applied::migrate;
use crate::check::{Check, equal};
use crate::database::{Batch, Value as Parameter, count, message, query};
use crate::kernel_races::{at, digest, given, text, user, user_id};
use crate::serve::{Context, database};

/// The largest integer that a JavaScript number has with no change (STO-4).
const MAXIMUM: i64 = (1 << 53) - 1;

/// Writes the counter `key`. A second write of one key is an error of the database.
fn insert(key: &str) -> Statement {
    Statement {
        sql: include_str!("../../../storage/sqlite/tests/sql/counter_insert.sql"),
        values: vec![key.into(), 7_i64.into()],
    }
}

/// Gives a row if the counter `key` exists.
fn find(key: &str) -> Statement {
    Statement {
        sql: include_str!("../../../storage/sqlite/tests/sql/counter_find.sql"),
        values: vec![key.into()],
    }
}

/// Deletes the counter `key`.
fn delete(key: &str) -> Statement {
    Statement {
        sql: include_str!("../../../storage/sqlite/sql/kernel/counter_delete.sql"),
        values: vec![key.into()],
    }
}

/// Runs a list. It gives `Ok("done")` if it completes. Also gives the count of the counters.
async fn run(
    context: Context,
    list: List<&'static str>,
) -> Check<(Result<&'static str, StoreError>, i64)> {
    migrate(&context.db).await?;
    let store = D1Store::new(database(&context.env, context.index).map_err(message)?);
    let found = list.run(&store, |_| Ok("done")).await;
    Ok((found, count(&context.db, "pqauth_counters").await?))
}

pub(crate) async fn sto_3_a_list_with_no_false_guard_writes_each_row(context: Context) -> Check {
    let mut list = List::default();
    list.write(insert("a"));
    list.must_exist(find("a"), Ok("no row"));
    list.write_one(insert("b"), Ok("no change"));
    equal(&run(context, list).await?, &(Ok("done"), 2))
}

pub(crate) async fn sto_3_a_false_guard_for_a_row_gives_its_result_and_changes_no_row(
    context: Context,
) -> Check {
    let mut list = List::default();
    list.write(insert("a"));
    list.must_exist(find("a"), Ok("a different guard"));
    list.must_exist(find("x"), Ok("no row"));
    list.write(insert("b"));
    equal(&run(context, list).await?, &(Ok("no row"), 0))
}

pub(crate) async fn sto_3_a_false_guard_for_a_change_gives_its_result_and_changes_no_row(
    context: Context,
) -> Check {
    let mut list = List::default();
    list.write(insert("a"));
    list.write_one(delete("x"), Err(StoreError::Deleted));
    list.write(insert("b"));
    equal(&run(context, list).await?, &(Err(StoreError::Deleted), 0))
}

pub(crate) async fn sto_3_an_error_of_the_database_in_a_list_changes_no_row(
    context: Context,
) -> Check {
    let mut list = List::default();
    list.write(insert("a"));
    list.write(insert("a"));
    equal(
        &run(context, list).await?,
        &(Err(StoreError::Constraint), 0),
    )
}

/// D1 refuses an empty batch (`sto_13_d1_refuses_an_empty_batch`). Thus the store sends none.
pub(crate) async fn sto_3_an_empty_list_gives_no_error_and_sends_no_batch(
    context: Context,
) -> Check {
    equal(&run(context, List::default()).await?, &(Ok("done"), 0))
}

/// The drop of the original shows that the clone keeps the binding.
pub(crate) async fn sto_2_a_clone_of_the_d1_store_reads_a_row_that_the_original_wrote(
    context: Context,
) -> Check {
    let store = given(&context).await?;
    let clone = store.clone();
    let second = user(2, "second@example.com")?;
    equal(&store.create_user(&second, at(0)?).await, &Ok(()))?;
    drop(store);
    let found = clone.find_user(user_id(2)?).await;
    let found = found.map(|user| user.and_then(|user| user.email));
    equal(&found, &Ok(second.email))
}

/// A row with a value of each type of SQLite.
#[derive(Debug, PartialEq)]
struct Types {
    number: i64,
    text: String,
    blob: Vec<u8>,
    null: Option<i64>,
}

impl Row for Types {
    fn read(mut columns: Columns) -> Result<Self, StoreError> {
        Ok(Self {
            number: columns.take("number")?,
            text: columns.take("text")?,
            blob: columns.take("blob")?,
            null: columns.take("null")?,
        })
    }
}

async fn types(db: D1Database) -> Result<Option<Types>, StoreError> {
    let mut list = List::default();
    // The guard is one more statement of the batch. Thus the rows have a different index there.
    list.must_exist(find_one(), Err(StoreError::Deleted));
    let rows = list.read(Query::new(Statement {
        sql: include_str!("../../../storage/sqlite/tests/sql/values_give.sql"),
        values: vec![
            MAXIMUM.into(),
            "x".into(),
            Value::Blob(vec![0, 255]),
            Value::Null,
        ],
    }));
    let store = D1Store::new(db);
    list.run(&store, |mut results| results.first(&rows)).await
}

/// A statement that gives one row in each database.
fn find_one() -> Statement {
    Statement {
        sql: include_str!("../../../storage/sqlite/tests/sql/values_give.sql"),
        values: vec![1_i64.into(), Value::Null, Value::Null, Value::Null],
    }
}

pub(crate) async fn sto_4_a_value_of_each_type_binds_and_reads_back(context: Context) -> Check {
    let expected = Types {
        number: MAXIMUM,
        text: "x".to_owned(),
        blob: vec![0, 255],
        null: None,
    };
    equal(&types(context.db).await, &Ok(Some(expected)))
}

pub(crate) async fn sto_4_the_store_writes_no_integer_that_is_not_exact(context: Context) -> Check {
    let mut statement = insert("a");
    statement.values = vec!["a".into(), (MAXIMUM + 1).into()];
    let mut list = List::default();
    list.write(statement);
    equal(
        &run(context, list).await?,
        &(Err(StoreError::InvalidRow), 0),
    )
}

/// Gives an integer as the column `number`, with no large parameter.
fn large() -> Statement {
    Statement {
        sql: include_str!("../sql/integer_large.sql"),
        values: Vec::new(),
    }
}

pub(crate) async fn sto_4_an_integer_that_is_not_exact_is_an_invalid_row(
    context: Context,
) -> Check {
    let mut list = List::default();
    let rows = list.read(Query::<Number>::new(large()));
    let store = D1Store::new(context.db);
    let found = list.run(&store, |mut results| results.first(&rows)).await;
    equal(&found, &Err(StoreError::InvalidRow))
}

/// A row with one integer.
#[derive(Debug, PartialEq)]
struct Number(i64);

impl Row for Number {
    fn read(mut columns: Columns) -> Result<Self, StoreError> {
        columns.take("number").map(Self)
    }
}

/// D1 gives the rows after the commit. Thus an integer that is not exact does not stop the writes.
pub(crate) async fn sto_3_a_row_that_pqauth_cannot_read_gives_invalid_row_and_the_writes_stay(
    context: Context,
) -> Check {
    let mut list = List::default();
    list.write(insert("a"));
    list.read(Query::<Number>::new(large()));
    list.write(insert("b"));
    equal(
        &run(context, list).await?,
        &(Err(StoreError::InvalidRow), 2),
    )
}

/// A row with one text.
struct Text(String);

impl Row for Text {
    fn read(mut columns: Columns) -> Result<Self, StoreError> {
        columns.take("text").map(Self)
    }
}

/// D1 replaces the bytes that are not UTF-8. Thus the decoder of the list gets a usual text, and
/// only a function that parses the text gives the error.
pub(crate) async fn sto_3_d1_gives_a_text_that_is_not_utf_8_with_a_replacement_character(
    context: Context,
) -> Check {
    let mut list = List::default();
    let rows = list.read(Query::<Text>::new(Statement {
        sql: include_str!("../../../storage/sqlite/tests/sql/text_not_utf8.sql"),
        values: Vec::new(),
    }));
    let store = D1Store::new(context.db);
    let found = list.run(&store, |mut results| results.first(&rows)).await;
    let found = found.map(|row| row.map(|row| row.0));
    equal(&found, &Ok(Some("\u{FFFD}".to_owned())))
}

/// Makes a store. Its user 1 has one session that pqauth can read and one session whose identifier
/// is not UTF-8.
async fn given_a_corrupt_session(context: &Context) -> Check<D1Store> {
    let store = given(context).await?;
    write_sessions(context).await?;
    Ok(store)
}

/// Writes the two sessions of [`given_a_corrupt_session`].
async fn write_sessions(context: &Context) -> Check {
    let readable = b"00000000-0000-7000-8000-000000000001".to_vec();
    for (n, id) in [(1_u8, readable), (2, vec![0xFF; 36])] {
        let values = [
            Parameter::Blob(id),
            Parameter::Text(user_id(1)?.to_string()),
            Parameter::Blob(vec![n; 32]),
        ];
        let sql = include_str!("../../../storage/sqlite/tests/sql/session_insert_bytes.sql");
        query(&context.db, sql, values).await?;
    }
    equal(&count(&context.db, "pqauth_sessions").await?, &2)
}

pub(crate) async fn sto_3_delete_sessions_deletes_each_session_also_when_one_row_is_corrupt(
    context: Context,
) -> Check {
    let store = given_a_corrupt_session(&context).await?;
    let found = store.delete_sessions(user_id(1)?, None).await;
    equal(&found.err(), &Some(StoreError::InvalidRow))?;
    equal(&count(&context.db, "pqauth_sessions").await?, &0)
}

pub(crate) async fn sto_3_set_user_email_writes_the_address_also_when_one_session_row_is_corrupt(
    context: Context,
) -> Check {
    let store = given_a_corrupt_session(&context).await?;
    let email = Email::new("new@example.com");
    let found = store.set_user_email(user_id(1)?, &email, at(1)?).await;
    equal(&found.err(), &Some(StoreError::InvalidRow))?;
    equal(&count(&context.db, "pqauth_sessions").await?, &0)?;
    let changed = store.find_user(user_id(1)?).await;
    let changed = changed.map(|user| user.and_then(|user| user.email));
    equal(&changed, &Ok(Some(email)))
}

/// The target and the ban of the user 1, whom the store knows with the roles `roles`.
fn ban_of(roles: &[String]) -> Check<(Target<'_>, StoredBan)> {
    let target = Target {
        user: user_id(1)?,
        roles,
        authority: None,
        seen: None,
    };
    let ban = StoredBan {
        reason: "spam".to_owned(),
        banned_by: None,
        created_at: at(1)?,
        expires_at: None,
    };
    Ok((target, ban))
}

/// The identifier of the session that pqauth can read.
fn readable() -> Check<SessionId> {
    let id = "00000000-0000-7000-8000-000000000001";
    id.parse().map_err(|error| format!("{error:?}"))
}

pub(crate) async fn sto_3_a_committed_list_gives_the_readable_sessions_and_the_error_of_the_row(
    context: Context,
) -> Check {
    let store = given_a_corrupt_session(&context).await?;
    let invalid = Err(StoreError::InvalidRow);
    let (target, ban) = ban_of(&[])?;
    let banned = store.ban_user_committed(target, &ban).await;
    let expected = (Written::Done(vec![readable()?]), invalid);
    equal(&banned.map(Committed::into_parts), &Ok(expected))?;
    equal(&count(&context.db, "pqauth_sessions").await?, &0)?;
    equal(&store.find_ban(user_id(1)?, at(1)?).await, &Ok(Some(ban)))?;

    write_sessions(&context).await?;
    let email = Email::new("new@example.com");
    let changed = store.set_user_email_committed(user_id(1)?, &email, at(2)?);
    let old = Some(Email::new("user@example.com"));
    let expected = (Some((old, vec![readable()?])), invalid);
    equal(&changed.await.map(Committed::into_parts), &Ok(expected))?;

    write_sessions(&context).await?;
    let deleted = store.delete_sessions_committed(user_id(1)?, None).await;
    let expected = (vec![readable()?], invalid);
    equal(&deleted.map(Committed::into_parts), &Ok(expected))?;
    equal(&count(&context.db, "pqauth_sessions").await?, &0)
}

pub(crate) async fn sto_3_a_false_guard_with_a_corrupt_session_row_changes_no_row(
    context: Context,
) -> Check {
    let store = given_a_corrupt_session(&context).await?;
    let roles = ["admin".to_owned()];
    let (target, ban) = ban_of(&roles)?;
    let banned = store.ban_user_committed(target, &ban).await;
    let expected = (Written::Stale, Ok(()));
    equal(&banned.map(Committed::into_parts), &Ok(expected))?;
    equal(&count(&context.db, "pqauth_bans").await?, &0)?;
    equal(&count(&context.db, "pqauth_sessions").await?, &2)
}

/// Makes the server on `store`, with the fake ports `ports` and the event sink `sink`.
fn auth_of(
    context: &Context,
    store: D1Store,
    ports: &TestPorts,
    sink: &MemoryEventSink,
) -> Check<Auth> {
    let other = || database(&context.env, context.index).map(D1Store::new);
    let clock = Arc::new(ports.clock.clone());
    Auth::builder_unchecked()
        .base_url(fixtures::BASE_URL)
        .map_err(|error| format!("{error:?}"))?
        .store(store)
        .keyring(fixtures::keyring())
        .runtime(ports.runtime())
        .entropy(ports.entropy())
        .mailer(ports.outbox.clone())
        .key_value(MemoryKeyValue::new(clock))
        .event_sink(sink.clone())
        .feature(TwoFactor::new(
            TwoFactorConfig::default(),
            other().map_err(message)?,
        ))
        .feature(AdminFeature::new(
            AdminConfig::default(),
            other().map_err(message)?,
        ))
        .build()
        .map_err(|error| format!("{error:?}"))
}

/// D1 has no store of the OAuth provider. Thus the test examines the events and the notices, and the
/// SQLite test `corrupt_rows` also examines the grants.
pub(crate) async fn sto_3_the_steps_run_after_a_commit_with_a_corrupt_session_row(
    context: Context,
) -> Check {
    let store = given_a_corrupt_session(&context).await?;
    let (ports, sink) = (TestPorts::new(), MemoryEventSink::new());
    let auth = auth_of(&context, store, &ports, &sink)?;
    let email = Email::new("new@example.com");
    let changed = auth.users().set_email(user_id(1)?, email).await;
    equal(
        &changed.err().map(|error| error.code()),
        &Some(ErrorCode::Internal),
    )?;
    let revoked = EventKind::SessionRevoked(readable()?);
    let mut events = vec![revoked.clone(), EventKind::EmailChanged];
    let kinds = || sink.events().into_iter().map(|event| event.kind);
    equal(&kinds().collect::<Vec<_>>(), &events)?;
    ports.spawner.run_until_idle();
    equal(&ports.outbox.messages().len(), &2)?;

    write_sessions(&context).await?;
    let banned = auth.admin().ban(user_id(1)?, "spam", None).await;
    equal(
        &banned.err().map(|error| error.code()),
        &Some(ErrorCode::Internal),
    )?;
    let ban = UserBan { expires_at: None };
    events.extend([EventKind::UserBanned(ban), revoked]);
    equal(&kinds().collect::<Vec<_>>(), &events)
}

/// Writes an active TOTP factor of the user 1 with the status `status`, which pqauth cannot read.
async fn write_corrupt_factor(context: &Context, store: &D1Store, status: &[u8]) -> Check {
    let user = user_id(1)?;
    let enrollment = EnrollmentId::new(at(0)?, [1; 10]);
    let totp = StoredTotp {
        user_id: user,
        enrollment: enrollment.map_err(|error| format!("{error:?}"))?,
        secret: Sealed::from_bytes(&[1, 1, 0, 0, 0, 7, 1, 1]),
        algorithm: TotpAlgorithm::Sha256,
        status: TotpStatus::Active,
        last_step: None,
        created_at: at(0)?,
        confirmed_at: Some(at(0)?),
    };
    equal(&store.import_totp(&totp, &[]).await, &Ok(true))?;
    // One batch has one connection. Thus the pragma applies to the update.
    let mut batch = Batch::default();
    let off = include_str!("../../../storage/sqlite/tests/sql/check_constraints_off.sql");
    batch.add(off, []);
    let write = include_str!("../../../storage/sqlite/tests/sql/totp_status_bytes.sql");
    batch.add(write, [Parameter::Blob(status.to_vec())]);
    let on = include_str!("../../../storage/sqlite/tests/sql/check_constraints_on.sql");
    batch.add(on, []);
    batch.run(&context.db).await?;
    equal(&store.find_totp(user).await, &Err(StoreError::InvalidRow))
}

/// A text that is not UTF-8 gets a replacement character from D1. Thus it is an unknown status.
pub(crate) async fn sto_3_tfa_8_the_deletion_of_a_factor_with_a_corrupt_status_gives_the_removal(
    context: Context,
) -> Check {
    let store = given(&context).await?;
    let user = user_id(1)?;
    let removed = Ok((true, Err(StoreError::InvalidRow)));
    for status in [&[0xFF][..], b"unknown"] {
        write_corrupt_factor(&context, &store, status).await?;
        let deleted = store.delete_totp_committed(user).await;
        equal(&deleted.map(Committed::into_parts), &removed)?;
        equal(&store.find_totp(user).await, &Ok(None))?;
        write_corrupt_factor(&context, &store, status).await?;
        let deleted = store.remove_factors_committed(user, at(1)?).await;
        equal(&deleted.map(Committed::into_parts), &removed)?;
        equal(&store.find_totp(user).await, &Ok(None))?;
    }
    Ok(())
}

pub(crate) async fn sto_3_tfa_4_a_removal_of_a_factor_with_a_corrupt_status_does_each_step(
    context: Context,
) -> Check {
    let store = given(&context).await?;
    write_corrupt_factor(&context, &store, b"unknown").await?;
    let (ports, sink) = (TestPorts::new(), MemoryEventSink::new());
    // The notice goes only to a verified address.
    let email = Email::new("user@example.com");
    let verified = store.set_user_email(user_id(1)?, &email, at(1)?).await;
    equal(&verified.is_ok(), &true)?;
    let auth = auth_of(&context, store, &ports, &sink)?;
    let removed = auth.users().remove_factors(user_id(1)?).await;
    equal(
        &removed.err().map(|error| error.code()),
        &Some(ErrorCode::Internal),
    )?;
    let kinds = sink.events().into_iter().map(|event| event.kind);
    equal(
        &kinds.collect::<Vec<_>>(),
        &vec![EventKind::SecondFactorRemoved],
    )?;
    ports.spawner.run_until_idle();
    let messages = ports.outbox.messages();
    let names = messages.iter().map(OutboundEmail::type_name);
    equal(&names.collect::<Vec<_>>(), &vec!["SecondFactorChanged"])
}

/// One second in microseconds.
const SECOND: i64 = 1_000_000;

/// Writes a known device of the user 1 with a skip, and an open second-factor sign-in of the user
/// on that device, with the number `n`. Gives the device and the sign-in.
async fn write_skip_and_sign_in(store: &D1Store, n: u8) -> Check<(DeviceId, ChallengeId)> {
    let device = KnownDevice {
        id: DeviceId::new(at(0)?, [n; 10]).map_err(text)?,
        user_id: user_id(1)?,
        token_digest: digest(90 + n),
        label: None,
        ip: None,
        created_at: at(0)?,
        last_used_at: at(0)?,
        expires_at: at(600 * SECOND)?,
        skip_second_factor_until: Some(at(300 * SECOND)?),
    };
    equal(&store.create_device(&device).await, &Ok(()))?;
    let sign_in = Challenge {
        id: ChallengeId::new(at(0)?, [30 + n; 10]).map_err(text)?,
        purpose: ChallengePurpose::SignInPending,
        user_id: Some(user_id(1)?),
        secret_digest: Some(digest(100 + n)),
        attempts: 0,
        max_attempts: 5,
        created_at: at(0)?,
        expires_at: at(600 * SECOND)?,
        consumed_at: None,
        denied_after_sign_in: None,
    };
    let pending = PendingSignIn {
        first: MethodRecord {
            method: AuthMethod::Password,
            strength: Strength::Symmetric,
            at: at(0)?,
        },
        persistent: true,
        known_device: Some(device.id),
        binding_digest: digest(110 + n),
        factors: vec![FactorKind::Totp],
        identity: None,
    };
    let written = store.create_pending_sign_in(&sign_in, &pending).await;
    equal(&written, &Ok(()))?;
    Ok((device.id, sign_in.id))
}

/// TFA-4, TFA-5: a factor whose status is not readable was possibly active. Thus its removal also
/// ends the second-factor sign-ins and the skips of the user. The SQLite test `corrupt_rows` gives
/// the same results.
pub(crate) async fn sto_3_tfa_5_a_removal_of_a_factor_with_a_corrupt_status_ends_the_sign_ins_and_the_skips(
    context: Context,
) -> Check {
    let store = given(&context).await?;
    let user = user_id(1)?;
    for (n, application) in [(1, false), (2, true)] {
        // The import of the factor ends the skips. Thus the skip comes after it.
        write_corrupt_factor(&context, &store, b"unknown").await?;
        let (device, sign_in) = write_skip_and_sign_in(&store, n).await?;
        let removed = if application {
            store.remove_factors_committed(user, at(SECOND)?).await
        } else {
            store.delete_totp_committed(user).await
        };
        let expected = (true, Err(StoreError::InvalidRow));
        equal(&removed.map(Committed::into_parts), &Ok(expected))?;
        let devices = store.list_devices(user, at(SECOND)?).await.map_err(text)?;
        let skips = devices.into_iter().map(|row| row.skip_second_factor_until);
        equal(&skips.collect::<Vec<_>>(), &vec![None; usize::from(n)])?;
        let found = store.find_pending_sign_in(sign_in).await;
        let found = found.map(|found| found.map(|(challenge, _)| challenge));
        let challenge = found.map_err(text)?.ok_or("no sign-in")?;
        if application {
            // The removal by the application also ends the sign-in (TFA-4, SES-11).
            equal(&challenge.denied_after_sign_in, &Some(false))?;
            equal(&challenge.consumed_at.is_some(), &true)?;
        } else {
            // The sign-in can complete, but it cannot set a skip (TFA-5).
            equal(&challenge.denied_after_sign_in, &None)?;
            let claimed = store.claim_challenge(sign_in, at(2 * SECOND)?).await;
            equal(&claimed, &Ok(true))?;
            let until = at(400 * SECOND)?;
            let set = store.set_device_skip(user, device, sign_in, until).await;
            equal(&set, &Ok(false))?;
        }
    }
    Ok(())
}

/// Integers that are not a deny mark. A different program can write them (STO-3). D1 gives each
/// of them back with no change (STO-4).
const CORRUPT_MARKS: [i64; 2] = [2, -1];

/// Writes the sign-in challenge `n` of the user 1 with the deny mark `mark`, which is not 0 or 1.
async fn write_corrupt_mark(
    context: &Context,
    store: &D1Store,
    n: u8,
    mark: i64,
) -> Check<ChallengeId> {
    let challenge = Challenge {
        id: ChallengeId::new(at(0)?, [40 + n; 10]).map_err(text)?,
        purpose: ChallengePurpose::SignInPending,
        user_id: Some(user_id(1)?),
        secret_digest: Some(digest(140 + n)),
        attempts: 0,
        max_attempts: 5,
        created_at: at(0)?,
        expires_at: at(600 * SECOND)?,
        consumed_at: None,
        denied_after_sign_in: None,
    };
    equal(&store.create_challenge(&challenge).await, &Ok(()))?;
    // One batch has one connection. Thus the pragma applies to the update.
    let mut batch = Batch::default();
    let off = include_str!("../../../storage/sqlite/tests/sql/check_constraints_off.sql");
    batch.add(off, []);
    let write = include_str!("../../../storage/sqlite/tests/sql/challenge_mark_write.sql");
    let id = Parameter::Text(challenge.id.to_string());
    batch.add(write, [Parameter::Integer(mark), id]);
    let on = include_str!("../../../storage/sqlite/tests/sql/check_constraints_on.sql");
    batch.add(on, []);
    batch.run(&context.db).await?;
    equal(&read_mark(context, challenge.id).await?, &Some(mark))?;
    Ok(challenge.id)
}

/// Reads the deny mark of the challenge `id`.
async fn read_mark(context: &Context, id: ChallengeId) -> Check<Option<i64>> {
    let sql = include_str!("../../../storage/sqlite/tests/sql/challenge_mark.sql");
    let rows = query(&context.db, sql, [Parameter::Text(id.to_string())]).await?;
    let row = rows.first().ok_or("the challenge has no row")?;
    Ok(row
        .get("denied_after_sign_in")
        .and_then(serde_json::Value::as_i64))
}

/// SES-11: the deny writes 1 for a corrupt mark. Thus the result is a deny after the sign-in.
pub(crate) async fn sto_3_ses_11_deny_challenge_with_a_corrupt_mark_gives_a_deny_after_the_sign_in(
    context: Context,
) -> Check {
    let store = given(&context).await?;
    for (n, mark) in (1..).zip(CORRUPT_MARKS) {
        let id = write_corrupt_mark(&context, &store, n, mark).await?;
        let denied = store.deny_challenge(id, at(SECOND)?).await;
        equal(&denied, &Ok(Some(true)))?;
        equal(&read_mark(&context, id).await?, &Some(1))?;
    }
    Ok(())
}

/// SES-11: the store reads a corrupt mark of a pending sign-in as a deny. Thus the link "this was
/// not me" does the full deny, and a claim gives no session. The SQLite test `corrupt_rows` gives
/// the same results through the kernel.
pub(crate) async fn ses_11_sto_3_find_pending_sign_in_with_a_corrupt_mark_gives_a_deny(
    context: Context,
) -> Check {
    let store = given(&context).await?;
    for (n, mark) in (1..).zip(CORRUPT_MARKS) {
        let (_, id) = write_skip_and_sign_in(&store, n).await?;
        let mut batch = Batch::default();
        let off = include_str!("../../../storage/sqlite/tests/sql/check_constraints_off.sql");
        batch.add(off, []);
        let write = include_str!("../../../storage/sqlite/tests/sql/challenge_mark_write.sql");
        batch.add(
            write,
            [Parameter::Integer(mark), Parameter::Text(id.to_string())],
        );
        let on = include_str!("../../../storage/sqlite/tests/sql/check_constraints_on.sql");
        batch.add(on, []);
        batch.run(&context.db).await?;
        equal(&read_mark(&context, id).await?, &Some(mark))?;
        let found = store.find_pending_sign_in(id).await.map_err(text)?;
        let (challenge, _) = found.ok_or("no sign-in")?;
        equal(&challenge.denied_after_sign_in, &Some(true))?;
        equal(
            &store.deny_challenge(id, at(SECOND)?).await,
            &Ok(Some(true)),
        )?;
        equal(&read_mark(&context, id).await?, &Some(1))?;
    }
    Ok(())
}

pub(crate) async fn sto_3_ses_11_deny_sign_ins_with_a_corrupt_mark_writes_1(
    context: Context,
) -> Check {
    let store = given(&context).await?;
    for (n, mark) in (1..).zip(CORRUPT_MARKS) {
        let id = write_corrupt_mark(&context, &store, n, mark).await?;
        equal(
            &store.deny_sign_ins(user_id(1)?, at(SECOND)?).await,
            &Ok(()),
        )?;
        equal(&read_mark(&context, id).await?, &Some(1))?;
    }
    Ok(())
}

pub(crate) async fn sto_3_ses_11_set_user_email_with_a_corrupt_mark_writes_the_address(
    context: Context,
) -> Check {
    let store = given(&context).await?;
    for (n, mark) in (1..).zip(CORRUPT_MARKS) {
        let id = write_corrupt_mark(&context, &store, n, mark).await?;
        let email = Email::new(format!("new{n}@example.com"));
        let set = store.set_user_email(user_id(1)?, &email, at(SECOND)?).await;
        equal(&set.map(|replaced| replaced.is_some()), &Ok(true))?;
        let found = store.find_user(user_id(1)?).await.map_err(text)?;
        let address = found.and_then(|user| user.email);
        equal(&address, &Some(email))?;
        equal(&read_mark(&context, id).await?, &Some(1))?;
    }
    Ok(())
}

pub(crate) async fn sto_3_ses_11_delete_user_with_a_corrupt_mark_deletes_the_user(
    context: Context,
) -> Check {
    let store = given(&context).await?;
    for (n, mark) in (1..).zip(CORRUPT_MARKS) {
        let id = write_corrupt_mark(&context, &store, n, mark).await?;
        equal(
            &store.delete_user(user_id(1)?, at(SECOND)?).await,
            &Ok(true),
        )?;
        equal(&store.find_user(user_id(1)?).await, &Ok(None))?;
        equal(&read_mark(&context, id).await?, &Some(1))?;
        // The next mark needs a user that is not deleted.
        equal(&store.restore_user(user_id(1)?).await, &Ok(true))?;
    }
    Ok(())
}

/// Deny marks on a challenge with no `consumed_at`. pqauth never writes such a row, because a
/// deny also consumes the challenge. A different program can write it (SES-11, STO-3).
const MARKS_OF_AN_OPEN_CHALLENGE: [i64; 2] = [2, 0];

/// SES-11: a claim of a challenge with a deny mark fails, also with no `consumed_at`.
pub(crate) async fn sto_3_ses_11_claim_challenge_with_a_mark_and_no_consumed_at_fails(
    context: Context,
) -> Check {
    let store = given(&context).await?;
    for (n, mark) in (1..).zip(MARKS_OF_AN_OPEN_CHALLENGE) {
        let id = write_corrupt_mark(&context, &store, n, mark).await?;
        let claimed = store.claim_challenge(id, at(SECOND)?).await;
        equal(&claimed, &Ok(false))?;
        equal(&read_mark(&context, id).await?, &Some(mark))?;
    }
    Ok(())
}

/// SES-11, OAP-14: a logout request whose challenge has a deny mark ends no session, also with
/// no `consumed_at`.
pub(crate) async fn sto_3_ses_11_oap_14_a_logout_confirmation_with_a_mark_and_no_consumed_at_ends_no_session(
    context: Context,
) -> Check {
    let store = given(&context).await?;
    for (n, mark) in (1..).zip(MARKS_OF_AN_OPEN_CHALLENGE) {
        let challenge = Challenge {
            id: ChallengeId::new(at(0)?, [60 + n; 10]).map_err(text)?,
            purpose: ChallengePurpose::OAuthLogoutRequest,
            user_id: None,
            secret_digest: None,
            attempts: 0,
            max_attempts: 1,
            created_at: at(0)?,
            expires_at: at(600 * SECOND)?,
            consumed_at: None,
            denied_after_sign_in: None,
        };
        let request = pqauth_oauth_provider::store::LogoutRequest {
            has_hint: false,
            session_id: None,
            client_id: None,
            post_logout_redirect_uri: None,
            state: None,
            binding_digest: digest(160 + n),
        };
        let created = store.create_logout_request(&challenge, &request).await;
        equal(&created, &Ok(()))?;
        let mut batch = Batch::default();
        let off = include_str!("../../../storage/sqlite/tests/sql/check_constraints_off.sql");
        batch.add(off, []);
        let write = include_str!("../../../storage/sqlite/tests/sql/challenge_mark_write.sql");
        let id = Parameter::Text(challenge.id.to_string());
        batch.add(write, [Parameter::Integer(mark), id]);
        let on = include_str!("../../../storage/sqlite/tests/sql/check_constraints_on.sql");
        batch.add(on, []);
        batch.run(&context.db).await?;
        equal(&read_mark(&context, challenge.id).await?, &Some(mark))?;
        let confirmed = store.confirm_logout_request(challenge.id, None, at(SECOND)?);
        let gone = pqauth_oauth_provider::store::LogoutConfirmed::Gone;
        equal(&confirmed.await, &Ok(gone))?;
    }
    Ok(())
}
