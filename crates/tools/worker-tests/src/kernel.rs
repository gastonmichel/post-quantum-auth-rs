//! The store of the two-factor cases on D1: the D1 store, and a minimum form of the kernel
//! functions that these cases use (QA-3).
//!
//! The kernel functions are test code. They run the SQL files of the SQLite store, but the
//! compiler does not examine their rows. A function that no case uses gives
//! [`StoreError::Unavailable`].

use core::net::IpAddr;

use pqauth_core::challenge::{Challenge, ChallengeStore, PendingSignIn};
use pqauth_core::device::{DeviceStore, KnownDevice};
use pqauth_core::maintenance::MaintenanceStore;
use pqauth_core::ports::BoxFuture;
use pqauth_core::session::{
    MethodRecord, Rotation, Session, SessionRows, SessionStore, SessionWithMethods,
};
use pqauth_core::store::{StoreError, TokenDigest};
use pqauth_core::user::{
    EmailReplaced, ProfileChange, ProfileUpdate, TableRows, User, UserProfile, UserStore,
};
use pqauth_store_d1::D1Store;
use pqauth_store_sql::rules::{
    factors_from_text, factors_text, method_from_text, method_text, purpose_from_text,
    strength_from_text, strength_text,
};
use pqauth_store_sqlite::list::{Columns, List, ListStore, Query, Results, Row, Statement, Value};
use pqauth_testkit::conformance::{ConformanceStore, RecoveryCodeRow};
use pqauth_types::{
    ChallengeId, DeviceId, Email, PrincipalId, PrincipalKind, SessionId, Timestamp, UserId,
};
use worker::D1Database;

use crate::applied::migrate;
use crate::check::Check;

/// Makes the statement of a `.sql` file of the SQLite store.
macro_rules! statement {
    ($path:literal $(, $value:expr)* $(,)?) => {
        Statement {
            sql: include_str!(concat!("../../../storage/sqlite/", $path)),
            values: vec![$(Value::from($value)),*],
        }
    };
}

/// The store under test. The lists go to [`D1Store`].
pub(crate) struct TestStore(D1Store);

impl TestStore {
    /// Makes the tables and the store.
    pub(crate) async fn new(db: D1Database) -> Check<Self> {
        migrate(&db).await?;
        Ok(Self(D1Store::new(db)))
    }
}

impl ListStore for TestStore {
    fn run_list<'a, T: 'a>(
        &'a self,
        list: List<T>,
    ) -> BoxFuture<'a, Result<Results, Result<T, StoreError>>> {
        self.0.run_list(list)
    }
}

pqauth_store_sqlite::two_factor_store!(TestStore);

/// The columns of a row, with no check of the compiler.
struct Raw(Columns);

impl Row for Raw {
    fn read(columns: Columns) -> Result<Self, StoreError> {
        Ok(Self(columns))
    }
}

/// Reads a value that has a text form.
fn parse<T: core::str::FromStr>(text: &str) -> Result<T, StoreError> {
    text.parse().map_err(|_| StoreError::InvalidRow)
}

fn time(micros: i64) -> Result<Timestamp, StoreError> {
    Timestamp::from_unix_micros(micros).map_err(|_| StoreError::InvalidRow)
}

fn number(value: i64) -> Result<u32, StoreError> {
    u32::try_from(value).map_err(|_| StoreError::InvalidRow)
}

fn digest(bytes: &[u8]) -> Result<TokenDigest, StoreError> {
    let bytes = bytes.try_into().map_err(|_| StoreError::InvalidRow)?;
    Ok(TokenDigest::from_bytes(bytes))
}

impl Raw {
    fn time(&mut self, name: &str) -> Result<Timestamp, StoreError> {
        time(self.0.take(name)?)
    }

    fn optional_time(&mut self, name: &str) -> Result<Option<Timestamp>, StoreError> {
        self.0.take::<Option<i64>>(name)?.map(time).transpose()
    }

    fn parsed<T: core::str::FromStr>(&mut self, name: &str) -> Result<T, StoreError> {
        parse(&self.0.take::<String>(name)?)
    }

    fn optional<T: core::str::FromStr>(&mut self, name: &str) -> Result<Option<T>, StoreError> {
        let text = self.0.take::<Option<String>>(name)?;
        text.as_deref().map(parse).transpose()
    }

    fn device(mut self) -> Result<KnownDevice, StoreError> {
        Ok(KnownDevice {
            id: self.parsed("id")?,
            user_id: self.parsed("user_id")?,
            token_digest: digest(&self.0.take::<Vec<u8>>("token_digest")?)?,
            label: self.0.take("label")?,
            ip: self.optional("ip")?,
            created_at: self.time("created_at")?,
            last_used_at: self.time("last_used_at")?,
            expires_at: self.time("expires_at")?,
            skip_second_factor_until: self.optional_time("skip_second_factor_until")?,
        })
    }

    fn pending(mut self) -> Result<(Challenge, PendingSignIn), StoreError> {
        let secret: Option<Vec<u8>> = self.0.take("secret_digest")?;
        let denied: Option<i64> = self.0.take("denied_after_sign_in")?;
        let challenge = Challenge {
            id: self.parsed("id")?,
            purpose: purpose_from_text(&self.0.take::<String>("purpose")?)?,
            user_id: self.optional("user_id")?,
            secret_digest: secret.as_deref().map(digest).transpose()?,
            attempts: number(self.0.take("attempts")?)?,
            max_attempts: number(self.0.take("max_attempts")?)?,
            created_at: self.time("created_at")?,
            expires_at: self.time("expires_at")?,
            consumed_at: self.optional_time("consumed_at")?,
            denied_after_sign_in: denied.map(|mark| mark == 1),
        };
        let pending = PendingSignIn {
            first: MethodRecord {
                method: method_from_text(&self.0.take::<String>("first_method")?)?,
                strength: strength_from_text(&self.0.take::<String>("first_strength")?)?,
                at: self.time("first_at")?,
            },
            persistent: self.0.take::<i64>("persistent")? == 1,
            known_device: self.optional("known_device_id")?,
            binding_digest: digest(&self.0.take::<Vec<u8>>("binding_digest")?)?,
            factors: factors_from_text(&self.0.take::<String>("factors")?)?,
            identity: self.optional("identity_id")?,
        };
        Ok((challenge, pending))
    }

    fn recovery_code(mut self) -> Result<RecoveryCodeRow, StoreError> {
        let mac: Vec<u8> = self.0.take("mac")?;
        Ok((
            self.parsed("id")?,
            number(self.0.take("mac_key_version")?)?,
            mac.try_into().map_err(|_| StoreError::InvalidRow)?,
            self.time("created_at")?,
            self.optional_time("used_at")?,
        ))
    }
}

impl TestStore {
    /// Runs writes that have no guard.
    async fn write<const N: usize>(&self, statements: [Statement; N]) -> Result<(), StoreError> {
        let mut list = List::default();
        for statement in statements {
            list.write(statement);
        }
        list.run(self, |_| Ok(())).await
    }

    /// Runs one write. Gives `true` if it changed one row.
    async fn changes_one(&self, statement: Statement) -> Result<bool, StoreError> {
        let mut list = List::default();
        list.write_one(statement, Ok(false));
        list.run(self, |_| Ok(true)).await
    }

    async fn rows(&self, statement: Statement) -> Result<Vec<Raw>, StoreError> {
        let mut list = List::default();
        let rows = list.read(Query::new(statement));
        list.run(self, |mut results| results.all(&rows)).await
    }
}

/// A function that no case of the two-factor group uses.
fn absent<'a, T: 'a>() -> BoxFuture<'a, Result<T, StoreError>> {
    Box::pin(async { Err(StoreError::Unavailable) })
}

impl UserStore for TestStore {
    fn find_user(&self, _: UserId) -> BoxFuture<'_, Result<Option<User>, StoreError>> {
        absent()
    }

    fn find_user_profile(
        &self,
        _: UserId,
    ) -> BoxFuture<'_, Result<Option<UserProfile>, StoreError>> {
        absent()
    }

    fn change_user_profile<'a>(
        &'a self,
        _: UserId,
        _: ProfileUpdate<'a>,
        _: Timestamp,
    ) -> BoxFuture<'a, Result<Option<ProfileChange>, StoreError>> {
        absent()
    }

    fn create_user<'a>(
        &'a self,
        user: &'a User,
        created_at: Timestamp,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        let now = created_at.unix_micros();
        let email = user.email.as_ref().map(Email::as_str);
        Box::pin(self.write([
            statement!("sql/kernel/principal_create.sql", user.id.to_string(), now),
            statement!(
                "sql/kernel/user_create.sql",
                user.id.to_string(),
                email,
                email.map(str::to_lowercase),
                user.email_verified_at.map(Timestamp::unix_micros),
                user.name.as_deref(),
                now,
                now,
            ),
        ]))
    }

    fn delete_user(&self, _: UserId, _: Timestamp) -> BoxFuture<'_, Result<bool, StoreError>> {
        absent()
    }

    fn restore_user(&self, id: UserId) -> BoxFuture<'_, Result<bool, StoreError>> {
        Box::pin(self.changes_one(statement!("sql/kernel/user_restore.sql", id.to_string())))
    }

    /// Counts only the rows of the two-factor tables.
    fn count_purge(&self, id: UserId) -> BoxFuture<'_, Result<Option<Vec<TableRows>>, StoreError>> {
        Box::pin(async move {
            let mut counts = Vec::new();
            for (table, column, statement) in [
                (
                    "pqauth_totp",
                    "totp",
                    statement!("sql/two_factor/totp_count_purge.sql", id.to_string()),
                ),
                (
                    "pqauth_recovery_codes",
                    "codes",
                    statement!(
                        "sql/two_factor/recovery_codes_count_purge.sql",
                        id.to_string()
                    ),
                ),
            ] {
                let row = self.rows(statement).await?.pop();
                let count: i64 = row.ok_or(StoreError::InvalidRow)?.0.take(column)?;
                counts.push(TableRows {
                    table,
                    rows: number(count)?.into(),
                });
            }
            Ok(Some(counts))
        })
    }

    fn purge_user(&self, _: UserId) -> BoxFuture<'_, Result<bool, StoreError>> {
        absent()
    }

    fn set_user_email<'a>(
        &'a self,
        _: UserId,
        _: &'a Email,
        _: Timestamp,
    ) -> BoxFuture<'a, Result<Option<EmailReplaced>, StoreError>> {
        absent()
    }
}

impl DeviceStore for TestStore {
    fn find_device<'a>(
        &'a self,
        _: UserId,
        _: &'a TokenDigest,
        _: Timestamp,
    ) -> BoxFuture<'a, Result<Option<KnownDevice>, StoreError>> {
        absent()
    }

    fn create_device<'a>(
        &'a self,
        device: &'a KnownDevice,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        Box::pin(self.write([statement!(
            "sql/kernel/device_create.sql",
            device.id.to_string(),
            device.user_id.to_string(),
            device.token_digest.as_bytes().as_slice(),
            device.label.as_deref(),
            device.ip.map(|ip| ip.to_string()),
            device.created_at.unix_micros(),
            device.last_used_at.unix_micros(),
            device.expires_at.unix_micros(),
            device.skip_second_factor_until.map(Timestamp::unix_micros),
            device.user_id.to_string(),
        )]))
    }

    fn touch_device(
        &self,
        _: DeviceId,
        _: Timestamp,
        _: Timestamp,
        _: Option<IpAddr>,
    ) -> BoxFuture<'_, Result<(), StoreError>> {
        absent()
    }

    fn list_devices(
        &self,
        user: UserId,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<Vec<KnownDevice>, StoreError>> {
        Box::pin(async move {
            let statement = statement!(
                "sql/kernel/devices_list.sql",
                user.to_string(),
                now.unix_micros()
            );
            let rows = self.rows(statement).await?;
            rows.into_iter().map(Raw::device).collect()
        })
    }

    fn delete_device(&self, _: UserId, _: DeviceId) -> BoxFuture<'_, Result<bool, StoreError>> {
        absent()
    }

    fn delete_devices(&self, _: UserId) -> BoxFuture<'_, Result<(), StoreError>> {
        absent()
    }

    fn set_device_skip(
        &self,
        user: UserId,
        device: DeviceId,
        sign_in: ChallengeId,
        until: Timestamp,
    ) -> BoxFuture<'_, Result<bool, StoreError>> {
        Box::pin(self.changes_one(statement!(
            "sql/kernel/device_skip_set.sql",
            until.unix_micros(),
            user.to_string(),
            device.to_string(),
            sign_in.to_string(),
        )))
    }

    fn clear_device_skip(&self, _: UserId, _: DeviceId) -> BoxFuture<'_, Result<bool, StoreError>> {
        absent()
    }
}

impl ChallengeStore for TestStore {
    fn create_challenge<'a>(&'a self, _: &'a Challenge) -> BoxFuture<'a, Result<(), StoreError>> {
        absent()
    }

    fn replace_challenge<'a>(&'a self, _: &'a Challenge) -> BoxFuture<'a, Result<(), StoreError>> {
        absent()
    }

    fn create_pending_sign_in<'a>(
        &'a self,
        challenge: &'a Challenge,
        pending: &'a PendingSignIn,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        Box::pin(async move {
            let secret = challenge.secret_digest.as_ref();
            self.write([
                statement!(
                    "sql/kernel/challenge_create.sql",
                    challenge.id.to_string(),
                    challenge.purpose.as_str(),
                    challenge.user_id.map(|user| user.to_string()),
                    secret.map(|digest| digest.as_bytes().as_slice()),
                    i64::from(challenge.attempts),
                    i64::from(challenge.max_attempts),
                    challenge.created_at.unix_micros(),
                    challenge.expires_at.unix_micros(),
                    challenge.consumed_at.map(Timestamp::unix_micros),
                ),
                statement!(
                    "sql/kernel/pending_sign_in_create.sql",
                    challenge.id.to_string(),
                    method_text(pending.first.method)?,
                    strength_text(pending.first.strength)?,
                    pending.first.at.unix_micros(),
                    i64::from(pending.persistent),
                    pending.known_device.map(|device| device.to_string()),
                    pending.binding_digest.as_bytes().as_slice(),
                    factors_text(&pending.factors)?,
                    pending.identity.map(|identity| identity.to_string()),
                ),
            ])
            .await
        })
    }

    fn find_pending_sign_in(
        &self,
        id: ChallengeId,
    ) -> BoxFuture<'_, Result<Option<(Challenge, PendingSignIn)>, StoreError>> {
        Box::pin(async move {
            let statement = statement!("sql/kernel/pending_sign_in_find.sql", id.to_string());
            let row = self.rows(statement).await?.pop();
            row.map(Raw::pending).transpose()
        })
    }

    fn claim_challenge(
        &self,
        id: ChallengeId,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<bool, StoreError>> {
        let now = now.unix_micros();
        Box::pin(self.changes_one(statement!(
            "sql/kernel/challenge_claim.sql",
            now,
            id.to_string(),
            now
        )))
    }

    fn expire_challenge(
        &self,
        _: ChallengeId,
        _: Timestamp,
    ) -> BoxFuture<'_, Result<bool, StoreError>> {
        absent()
    }

    fn deny_challenge(
        &self,
        _: ChallengeId,
        _: Timestamp,
    ) -> BoxFuture<'_, Result<Option<bool>, StoreError>> {
        absent()
    }

    fn deny_sign_ins(&self, _: UserId, _: Timestamp) -> BoxFuture<'_, Result<(), StoreError>> {
        absent()
    }

    fn deny_email_sign_ins(
        &self,
        _: UserId,
        _: Timestamp,
    ) -> BoxFuture<'_, Result<(), StoreError>> {
        absent()
    }

    fn count_failure(
        &self,
        _: ChallengeId,
        _: Timestamp,
    ) -> BoxFuture<'_, Result<bool, StoreError>> {
        absent()
    }
}

impl SessionStore for TestStore {
    fn find_session<'a>(
        &'a self,
        _: &'a TokenDigest,
        _: Timestamp,
    ) -> BoxFuture<'a, Result<Option<(Session, User)>, StoreError>> {
        absent()
    }

    fn find_session_by_id(
        &self,
        _: SessionId,
        _: Timestamp,
    ) -> BoxFuture<'_, Result<Option<(Session, User, TokenDigest)>, StoreError>> {
        absent()
    }

    fn create_session<'a>(&'a self, _: &'a SessionRows) -> BoxFuture<'a, Result<(), StoreError>> {
        absent()
    }

    fn touch_session(
        &self,
        _: SessionId,
        _: Timestamp,
        _: Timestamp,
        _: Timestamp,
    ) -> BoxFuture<'_, Result<bool, StoreError>> {
        absent()
    }

    fn rotate_session<'a>(
        &'a self,
        _: SessionId,
        _: &'a TokenDigest,
        _: &'a Rotation,
    ) -> BoxFuture<'a, Result<bool, StoreError>> {
        absent()
    }

    fn list_sessions(
        &self,
        _: UserId,
        _: Timestamp,
    ) -> BoxFuture<'_, Result<Vec<SessionWithMethods>, StoreError>> {
        absent()
    }

    fn delete_session(&self, _: UserId, _: SessionId) -> BoxFuture<'_, Result<bool, StoreError>> {
        absent()
    }

    fn delete_sessions(
        &self,
        _: UserId,
        _: Option<SessionId>,
    ) -> BoxFuture<'_, Result<Vec<SessionId>, StoreError>> {
        absent()
    }
}

impl MaintenanceStore for TestStore {
    fn delete_expired_sessions(
        &self,
        _: Timestamp,
        _: u32,
    ) -> BoxFuture<'_, Result<u64, StoreError>> {
        absent()
    }

    fn delete_expired_challenges(
        &self,
        _: Timestamp,
        _: u32,
    ) -> BoxFuture<'_, Result<u64, StoreError>> {
        absent()
    }

    fn delete_expired_counters(
        &self,
        _: Timestamp,
        _: u32,
    ) -> BoxFuture<'_, Result<u64, StoreError>> {
        absent()
    }

    fn list_deleted_users(
        &self,
        _: Timestamp,
        _: Option<UserId>,
        _: u32,
    ) -> BoxFuture<'_, Result<Vec<UserId>, StoreError>> {
        absent()
    }

    fn purge_deleted_user(
        &self,
        _: UserId,
        _: Timestamp,
    ) -> BoxFuture<'_, Result<bool, StoreError>> {
        absent()
    }
}

/// The store of one case.
pub(crate) struct Case(pub(crate) TestStore);

/// A fixture that no case of the two-factor group uses. A case that uses it fails.
fn absent_fixture<'a, T: 'a>() -> BoxFuture<'a, T> {
    Box::pin(async { unimplemented!("the two-factor cases do not use this fixture") })
}

impl ConformanceStore for Case {
    type Store = TestStore;

    fn store(&self) -> &TestStore {
        &self.0
    }

    fn mark_user_deleted(&self, id: UserId, at: Timestamp) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            let statement = statement!(
                "tests/sql/user_mark_deleted.sql",
                at.unix_micros(),
                id.to_string()
            );
            assert_eq!(self.0.changes_one(statement).await, Ok(true));
        })
    }

    fn delete_principal(&self, id: PrincipalId) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            let statement = statement!("tests/sql/principal_delete.sql", id.to_string());
            assert_eq!(self.0.changes_one(statement).await, Ok(true));
        })
    }

    fn set_user_image<'a>(&'a self, _: UserId, _: &'a str) -> BoxFuture<'a, ()> {
        absent_fixture()
    }

    fn principal_kind(&self, _: PrincipalId) -> BoxFuture<'_, Option<PrincipalKind>> {
        absent_fixture()
    }

    fn insert_user_row_of_kind<'a>(
        &'a self,
        _: UserId,
        _: &'a PrincipalKind,
    ) -> BoxFuture<'a, bool> {
        absent_fixture()
    }

    fn challenge_attempts(&self, _: ChallengeId) -> BoxFuture<'_, Option<u32>> {
        absent_fixture()
    }

    fn insert_counter<'a>(&'a self, _: &'a str, _: Timestamp) -> BoxFuture<'a, ()> {
        absent_fixture()
    }

    fn counter_exists<'a>(&'a self, _: &'a str) -> BoxFuture<'a, bool> {
        absent_fixture()
    }

    fn recovery_code_rows(&self, user: UserId) -> BoxFuture<'_, Vec<RecoveryCodeRow>> {
        Box::pin(async move {
            let statement = statement!("tests/sql/recovery_codes_find.sql", user.to_string());
            let rows = self.0.rows(statement).await;
            let rows = rows.and_then(|rows| rows.into_iter().map(Raw::recovery_code).collect());
            assert_eq!(rows.as_ref().err(), None);
            rows.unwrap_or_default()
        })
    }
}
