//! The steps after a committed list with a row that pqauth cannot read (STO-3, OAP-12).
//!
//! Each test makes one session row of a user corrupt. Then the write of the operation stays, its
//! steps run, and the result is the error of the row.

use core::future::Future;
use std::sync::{Arc, Mutex, PoisonError};

use pqauth_admin::store::{AdminStore as _, StoredBan, Target, Written};
use pqauth_admin::{AdminConfig, AdminFeature, AuthAdmin as _, Change, UserChanges};
use pqauth_core::challenge::{Challenge, ChallengePurpose, ChallengeStore as _, PendingSignIn};
use pqauth_core::contracts::{Contracts, FactorKind, KernelEvent, Listener};
use pqauth_core::deletion::remove_factors;
use pqauth_core::device::{DeviceStore as _, KnownDevice};
use pqauth_core::devices::{DenySignInInput, deny_sign_in};
use pqauth_core::events::{Actor, EventKind, UserBan, UserChange};
use pqauth_core::feature::{Feature, FeatureId, RawInput, RawReply};
use pqauth_core::mail::OutboundEmail;
use pqauth_core::operation::{Operation as _, OperationId};
use pqauth_core::ports::{BoxFuture, Clock as _, Entropy, EntropyError};
use pqauth_core::profile::{Change as Field, ChangeUserInput, change_user};
use pqauth_core::route::Route;
use pqauth_core::session::{
    AuthMethod, MethodRecord, Session, SessionRows, SessionStore as _, Strength,
};
use pqauth_core::sessions::{RevokeSessionsInput, revoke_sessions, rotate_token};
use pqauth_core::sign_in::{CHALLENGE_COOKIE, VerifyChallengeInput, verify_challenge};
use pqauth_core::store::{Committed, StoreError};
use pqauth_core::user::{User, UserStore as _};
use pqauth_core::{Auth, AuthError, Caller, Cx, ErrorCode};
use pqauth_credentials::change::{ChangePassword, SetPassword};
use pqauth_credentials::email_change::ConfirmEmailChange;
use pqauth_credentials::reset::ResetPassword;
use pqauth_credentials::sign_in::SignIn;
use pqauth_credentials::store::{CredentialStore as _, PendingEmailChange, StoredPassword};
use pqauth_credentials::{Credentials, CredentialsConfig};
use pqauth_crypto::mac::Tag;
use pqauth_crypto::password::{self, Argon2Params};
use pqauth_crypto::seal::Sealed;
use pqauth_crypto::token::{self, TokenDigest, TokenKind};
use pqauth_oauth_provider::store::{
    ClientAuthMethod, ConsentPolicy, Exchange, Grants, NewRefreshToken, OAuthProviderStore as _,
    Parents, StoredClient, StoredGrant, SubjectType,
};
use pqauth_oauth_provider::{OAuthProviderConfig, OAuthProviderFeature};
use pqauth_store_sqlite::SqliteStore;
use pqauth_testkit::{FakeEntropy, MemoryEventSink, TestPorts, fixtures};
use pqauth_tokens::{TokensConfig, TokensFeature};
use pqauth_two_factor::manage::DeleteTotp;
use pqauth_two_factor::store::{
    NewRecoveryCode, StoredTotp, TotpAlgorithm, TotpStatus, TwoFactorStore as _,
};
use pqauth_two_factor::{TwoFactor, TwoFactorConfig};
use pqauth_types::{
    ChallengeId, DeviceId, Email, EnrollmentId, OAuthClientId, OAuthGrantId, RecoveryCodeId,
    Secret, SessionId, Timestamp,
};
use sqlx::SqlitePool;

use crate::support::{memory_pool, run};

/// The smallest Argon2id parameters that Argon2 accepts.
const SMALL: Argon2Params = Argon2Params {
    memory_kib: 8,
    iterations: 1,
    lanes: 1,
};

const PASSWORD: &str = "correct horse battery staple";
const NEW_PASSWORD: &str = "a different long password";

/// The number of bytes of a token (CRY-5).
const TOKEN: usize = 32;

/// The number of random bytes of an identifier, for example of a message.
const IDENTIFIER: usize = 10;

/// The entropy of the server. It keeps the bytes of the last token, and one call can fail.
#[derive(Clone)]
struct Source {
    inner: Arc<FakeEntropy>,
    token: Arc<Mutex<[u8; TOKEN]>>,
    failing: Arc<Mutex<Option<usize>>>,
}

impl Source {
    fn new() -> Self {
        Self {
            inner: Arc::new(FakeEntropy::with_seed(1)),
            token: Arc::default(),
            failing: Arc::default(),
        }
    }

    /// Makes the next call for `length` bytes fail, one time.
    fn fail_next(&self, length: usize) {
        *lock(&self.failing) = Some(length);
    }

    /// Gives the last token that the server made, as a session token. An error has no reply, thus
    /// a test cannot get the token of a rotation from the reply.
    fn last_session_token(&self) -> String {
        let secret = token::generate(TokenKind::Session, &Last(*lock(&self.token))).unwrap();
        secret.expose_secret().to_owned()
    }
}

impl Entropy for Source {
    fn fill(&self, dest: &mut [u8]) -> Result<(), EntropyError> {
        if lock(&self.failing)
            .take_if(|length| *length == dest.len())
            .is_some()
        {
            return Err(EntropyError);
        }
        self.inner.fill(dest)?;
        if let Ok(token) = <[u8; TOKEN]>::try_from(&*dest) {
            *lock(&self.token) = token;
        }
        Ok(())
    }
}

/// Gives the same token again.
struct Last([u8; TOKEN]);

impl Entropy for Last {
    fn fill(&self, dest: &mut [u8]) -> Result<(), EntropyError> {
        dest.copy_from_slice(&self.0);
        Ok(())
    }
}

/// A feature that keeps each kernel event. The audit events do not have the change of a password.
#[derive(Clone, Default)]
struct Recorder(Arc<Mutex<Vec<KernelEvent>>>);

impl Listener for Recorder {
    fn on<'a>(
        &'a self,
        _cx: &'a Cx<'a>,
        event: &'a KernelEvent,
    ) -> BoxFuture<'a, Result<(), AuthError>> {
        lock(&self.0).push(event.clone());
        Box::pin(async { Ok(()) })
    }
}

impl Feature for Recorder {
    fn id(&self) -> FeatureId {
        FeatureId::Passkeys
    }

    fn routes(&self) -> &'static [Route] {
        &[]
    }

    fn contracts(&self, reg: &mut Contracts) {
        reg.listener(Arc::new(self.clone()));
    }

    fn call<'a>(
        &'a self,
        _cx: &'a Cx<'a>,
        _op: OperationId,
        _input: RawInput<'a>,
    ) -> BoxFuture<'a, Result<RawReply, AuthError>> {
        Box::pin(async { Err(AuthError::new(ErrorCode::NotFound)) })
    }
}

fn lock<T>(value: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    value.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The user 1 with a grant that has `offline_access`, on SQLite with the features that revoke it.
struct World {
    pool: SqlitePool,
    store: SqliteStore,
    ports: TestPorts,
    events: MemoryEventSink,
    kernel: Recorder,
    entropy: Source,
    auth: Auth,
    user: User,
    /// The token of the session 1 of the user.
    session: String,
}

/// Runs `case` in a new world.
fn given<F: Future<Output = ()>>(case: impl FnOnce(World) -> F) {
    run(async { case(World::new().await).await });
}

impl World {
    async fn new() -> Self {
        let pool = memory_pool().await;
        let store = SqliteStore::new(pool.clone());
        let ports = TestPorts::new();
        let events = MemoryEventSink::new();
        let (kernel, entropy) = (Recorder::default(), Source::new());
        let mut credentials = CredentialsConfig::default();
        credentials.argon2 = SMALL;
        let auth = Auth::builder()
            .base_url(fixtures::BASE_URL)
            .unwrap()
            .store(store.clone())
            .keyring(fixtures::keyring())
            .runtime(ports.runtime())
            .entropy(entropy.clone())
            .mailer(ports.outbox.clone())
            .event_sink(events.clone())
            .no_breach_check()
            .key_value(pqauth_testkit::MemoryKeyValue::new(Arc::new(
                ports.clock.clone(),
            )))
            .feature(kernel.clone())
            .feature(Credentials::new(credentials, store.clone()))
            .feature(TwoFactor::new(TwoFactorConfig::default(), store.clone()))
            .feature(TokensFeature::new(TokensConfig::new([]), store.clone()))
            .feature(AdminFeature::new(AdminConfig::default(), store.clone()))
            .feature(OAuthProviderFeature::new(
                OAuthProviderConfig::new("/authorize"),
                store.clone(),
            ))
            .build()
            .unwrap();
        let mut world = Self {
            user: User {
                id: fixtures::user_id(1),
                email: Some(Email::new("ada@example.com")),
                email_verified_at: None,
                name: Some("Ada".to_owned()),
            },
            session: String::new(),
            pool,
            store,
            ports,
            events,
            kernel,
            entropy,
            auth,
        };
        world.user.email_verified_at = Some(world.at(0));
        world.store.migrate(world.at(0)).await.unwrap();
        world
            .store
            .create_user(&world.user, world.at(0))
            .await
            .unwrap();
        world.session = world.write_session().await;
        world.write_grant().await;
        world
    }

    /// Gives the time `seconds` after the start.
    fn at(&self, seconds: i64) -> Timestamp {
        let micros = i64::try_from(self.ports.clock.now().as_micros()).unwrap();
        Timestamp::from_unix_micros(micros + seconds * 1_000_000).unwrap()
    }

    fn session_id(&self) -> SessionId {
        SessionId::new(self.at(0), [1; 10]).unwrap()
    }

    /// Writes the session 1 and gives its token.
    async fn write_session(&self) -> String {
        let secret = token::generate(TokenKind::Session, &FakeEntropy::with_seed(50)).unwrap();
        let now = self.at(0);
        let rows = SessionRows {
            session: Session {
                id: self.session_id(),
                user_id: self.user.id,
                created_at: now,
                last_seen_at: now,
                idle_expires_at: self.at(86_400),
                absolute_expires_at: self.at(86_400),
                authenticated_at: now,
                assurance: 1,
                fresh_assurance: 1,
                classical: false,
                persistent: true,
                ip: None,
                user_agent: None,
            },
            token_digest: token::digest(&secret),
            methods: vec![MethodRecord {
                method: AuthMethod::Password,
                strength: Strength::Symmetric,
                at: now,
            }],
        };
        self.store.create_session(&rows).await.unwrap();
        secret.expose_secret().to_owned()
    }

    /// Writes a challenge of the user with the number `n`, and gives the token of its link.
    async fn write_link(&self, n: u8, purpose: ChallengePurpose) -> String {
        let (challenge, token) = self.link(n, purpose);
        self.store.create_challenge(&challenge).await.unwrap();
        token
    }

    /// Makes a challenge of the user with the number `n`, and the token of its link.
    fn link(&self, n: u8, purpose: ChallengePurpose) -> (Challenge, String) {
        let entropy = FakeEntropy::with_seed(100 + u64::from(n));
        let secret = token::generate(TokenKind::OneTime, &entropy).unwrap();
        let challenge = Challenge {
            id: ChallengeId::new(self.at(0), [n; 10]).unwrap(),
            purpose,
            user_id: Some(self.user.id),
            secret_digest: Some(token::digest(&secret)),
            attempts: 0,
            max_attempts: 5,
            created_at: self.at(0),
            expires_at: self.at(600),
            consumed_at: None,
            denied_after_sign_in: None,
        };
        (challenge, secret.expose_secret().to_owned())
    }

    async fn write_password(&self) {
        let secret = Secret::new(PASSWORD.to_owned());
        let hash = password::hash(&SMALL, &secret, None, &self.ports.entropy()).unwrap();
        let row = StoredPassword {
            hash,
            pepper_version: None,
            reset_required_at: None,
            updated_at: self.at(0),
        };
        let written = self.store.create_password(self.user.id, &row).await;
        written.unwrap();
    }

    /// Writes a grant with `offline_access`. It has no session, thus only a revocation stops it.
    async fn write_grant(&self) {
        let client = StoredClient {
            id: OAuthClientId::new(self.at(0), [1; 10]).unwrap(),
            name: "Client".to_owned(),
            auth_method: ClientAuthMethod::None,
            grants: Grants {
                authorization_code: true,
                refresh_token: true,
                client_credentials: false,
            },
            consent_policy: ConsentPolicy::FirstParty,
            subject_type: SubjectType::Public,
            token_format: None,
            token_lifetime: None,
            redirect_uris: vec!["https://app.example.com/a".to_owned()],
            post_logout_redirect_uris: Vec::new(),
            scopes: vec!["offline_access".to_owned()],
            resources: Vec::new(),
            created_at: self.at(0),
            updated_at: self.at(0),
        };
        assert_eq!(self.store.create_client(&client, None).await, Ok(true));
        let (code, _) = self.link(90, ChallengePurpose::OAuthAuthorizationCode);
        let pending = PendingSignIn {
            first: MethodRecord {
                method: AuthMethod::Password,
                strength: Strength::Symmetric,
                at: self.at(0),
            },
            persistent: true,
            known_device: None,
            binding_digest: digest(91),
            factors: vec![FactorKind::Totp],
            identity: None,
        };
        let written = self.store.create_pending_sign_in(&code, &pending).await;
        written.unwrap();
        let grant = StoredGrant {
            id: OAuthGrantId::new(self.at(0), [1; 10]).unwrap(),
            user_id: self.user.id,
            client_id: client.id,
            resource_id: None,
            session_id: None,
            code_id: code.id,
            scopes: vec!["offline_access".to_owned()],
            authenticated_at: self.at(0),
            created_at: self.at(0),
            revoked_at: None,
        };
        let refresh = NewRefreshToken {
            digest: digest(92),
            created_at: self.at(0),
            expires_at: self.at(86_400),
        };
        let exchange = Exchange {
            parents: Parents {
                client: &client,
                resource: None,
                session: Some(self.session_id()),
                consent: false,
            },
            grant: &grant,
            refresh: Some(&refresh),
            access: None,
        };
        assert_eq!(self.store.exchange_code(exchange).await, Ok(true));
        assert!(!self.grant_is_revoked().await);
    }

    async fn grant_is_revoked(&self) -> bool {
        let found = self.store.find_refresh_token(&digest(92)).await;
        found.unwrap().unwrap().1.revoked_at.is_some()
    }

    /// Writes `count` sessions of the user whose identifiers are not UTF-8.
    async fn write_corrupt_sessions(&self, count: u8) {
        for n in 0..count {
            sqlx::query(include_str!("../sql/session_insert_bytes.sql"))
                .bind(vec![0xFF - n; 36])
                .bind(self.user.id.to_string())
                .bind(vec![200 + n; 32])
                .execute(&self.pool)
                .await
                .unwrap();
        }
    }

    /// Counts the sessions of the user.
    async fn sessions(&self) -> i64 {
        sqlx::query_scalar(include_str!("../sql/sessions_count.sql"))
            .bind(self.user.id.to_string())
            .fetch_one(&self.pool)
            .await
            .unwrap()
    }

    async fn address(&self) -> String {
        let found = self.store.find_user(self.user.id).await.unwrap().unwrap();
        found.email.unwrap().as_str().to_owned()
    }

    /// Gives the context of a request with the session of the user.
    async fn cx(&self) -> Cx<'_> {
        self.cx_with(self.session.clone()).await
    }

    /// Gives the context of a request with the session token `token`.
    async fn cx_with(&self, token: String) -> Cx<'_> {
        let caller = Caller {
            credential: Some(Secret::new(token)),
            ..Caller::default()
        };
        Cx::resolve(&self.auth, caller).await.unwrap()
    }

    /// Gives the identifier of the session of `token`, if the token operates.
    async fn resolved(&self, token: String) -> Option<SessionId> {
        let cx = self.cx_with(token).await;
        cx.session().map(|resolved| resolved.session.id)
    }

    /// Gives the identifier of each session of the user.
    async fn session_ids(&self) -> Vec<SessionId> {
        let found = self.store.list_sessions(self.user.id, self.at(0)).await;
        let found = found.unwrap().into_iter();
        found.map(|(session, _)| session.id).collect()
    }

    /// Calls the operation `op` of the credentials feature.
    async fn call(&self, op: OperationId, body: &str) -> Result<(), AuthError> {
        self.call_with(&self.cx().await, op, body).await
    }

    /// Calls the operation `op` of the credentials feature with the context `cx`.
    async fn call_with(&self, cx: &Cx<'_>, op: OperationId, body: &str) -> Result<(), AuthError> {
        self.call_of(FeatureId::Credentials, cx, op, body).await
    }

    /// Calls the operation `op` of the feature `id` with the context `cx`.
    async fn call_of(
        &self,
        id: FeatureId,
        cx: &Cx<'_>,
        op: OperationId,
        body: &str,
    ) -> Result<(), AuthError> {
        let mut features = self.auth.features();
        let feature = features.find(|feature| feature.id() == id);
        let body = body.as_bytes();
        let reply = feature.unwrap().call(cx, op, RawInput { body }).await;
        reply.map(|_| ())
    }

    /// Runs the spawned tasks, and gives the messages of the outbox.
    async fn messages(&self) -> Vec<OutboundEmail> {
        loop {
            self.ports.spawner.run_until_idle();
            if self.ports.spawner.pending() == 0 {
                return self.ports.outbox.messages();
            }
            tokio::task::yield_now().await;
        }
    }

    /// Gives the audit events. Each event but the end of a session has the user as its subject.
    fn audit(&self) -> Vec<EventKind> {
        let events = self.events.events().into_iter();
        let kinds = events.map(|event| {
            let session = matches!(event.kind, EventKind::SessionRevoked(_));
            let subject = (!session).then(|| self.user.id.into());
            assert_eq!(event.subject, subject, "{:?}", event.kind);
            event.kind
        });
        kinds.collect()
    }

    /// Gives the events that the listeners got.
    fn kernel(&self) -> Vec<KernelEvent> {
        lock(&self.kernel.0).clone()
    }

    /// The audit event of the end of the session 1, whose row is readable.
    fn revoked(&self) -> EventKind {
        EventKind::SessionRevoked(self.session_id())
    }

    /// The kernel event of the end of the session 1.
    fn revoked_session(&self) -> KernelEvent {
        KernelEvent::SessionRevoked(self.session_id())
    }

    /// Makes sure that the steps ran one time: the audit events `audit`, the events of the
    /// listeners `kernel`, the messages `messages`, and the revocation of the grant. The result is the error of the row.
    async fn assert_steps(
        &self,
        result: Result<(), AuthError>,
        audit: &[EventKind],
        kernel: &[KernelEvent],
        messages: &[(&str, &str)],
    ) {
        assert_invalid_row(result);
        self.assert_steps_ran(audit, kernel, messages).await;
    }

    /// Makes sure that the steps of [`World::assert_steps`] ran one time, for each result.
    async fn assert_steps_ran(
        &self,
        audit: &[EventKind],
        kernel: &[KernelEvent],
        messages: &[(&str, &str)],
    ) {
        assert_eq!(self.audit(), audit);
        assert_eq!(self.kernel(), kernel);
        self.assert_messages(messages).await;
        assert!(self.grant_is_revoked().await);
    }

    /// Makes sure that the server sent the messages `messages`, each with its recipient.
    async fn assert_messages(&self, messages: &[(&str, &str)]) {
        let found = self.messages().await;
        let found = found
            .iter()
            .map(|message| (message.type_name(), recipient(message)));
        assert_eq!(found.collect::<Vec<_>>(), messages);
    }

    /// Makes sure that no step ran, and that the two sessions stay.
    async fn assert_no_step(&self) {
        assert_eq!(self.audit(), []);
        assert_eq!(self.kernel(), []);
        assert_eq!(self.messages().await.len(), 0);
        assert!(!self.grant_is_revoked().await);
        assert_eq!(self.sessions().await, 2);
    }
}

fn digest(n: u8) -> TokenDigest {
    TokenDigest::from_bytes([n; 32])
}

/// Gives the address of a notice of these tests.
fn recipient(message: &OutboundEmail) -> &str {
    match message {
        OutboundEmail::EmailChanged(message) => message.to.as_str(),
        OutboundEmail::PasswordChanged(message) => message.to.as_str(),
        OutboundEmail::SecondFactorChanged(message) => message.to.as_str(),
        other => panic!("the test does not send {}", other.type_name()),
    }
}

fn assert_invalid_row(result: Result<(), AuthError>) {
    let error = result.unwrap_err();
    assert_eq!(error.code(), ErrorCode::Internal);
    let source = std::error::Error::source(&error).unwrap();
    assert_eq!(source.downcast_ref(), Some(&StoreError::InvalidRow));
}

/// Makes sure that `result` is the first error: the error of the row if a row is corrupt, or else
/// the error `code` of the step that failed.
fn assert_first_error(result: Result<(), AuthError>, corrupt: u8, code: ErrorCode) {
    if corrupt > 0 {
        return assert_invalid_row(result);
    }
    let error = result.unwrap_err();
    assert_eq!(error.code(), code);
    let source = std::error::Error::source(&error);
    let invalid = source.and_then(|source| source.downcast_ref::<StoreError>());
    assert_eq!(invalid, None);
}

/// Runs `case` in a new world with no corrupt session row, and in a new world with one.
fn given_each<F: Future<Output = ()>>(case: impl Fn(World, u8) -> F) {
    for corrupt in [0, 1] {
        given(|world| async {
            world.write_corrupt_sessions(corrupt).await;
            case(world, corrupt).await;
        });
    }
}

/// A ban of the user with the roles `roles` by the application.
fn ban_of<'a>(world: &World, roles: &'a [String]) -> (Target<'a>, StoredBan) {
    let target = Target {
        user: world.user.id,
        roles,
        authority: None,
        seen: None,
    };
    let ban = StoredBan {
        reason: "spam".to_owned(),
        banned_by: None,
        created_at: world.at(1),
        expires_at: None,
    };
    (target, ban)
}

#[test]
fn sto_3_ban_user_with_two_corrupt_session_rows_writes_the_ban_and_gives_the_readable_session() {
    given(|world| async move {
        world.write_corrupt_sessions(2).await;
        let (target, ban) = ban_of(&world, &[]);
        let written = world.store.ban_user_committed(target, &ban).await.unwrap();
        let readable = Written::Done(vec![world.session_id()]);
        assert_eq!(
            written.into_parts(),
            (readable, Err(StoreError::InvalidRow))
        );
        assert_eq!(world.sessions().await, 0);
        let found = world.store.find_ban(world.user.id, world.at(1)).await;
        assert_eq!(found, Ok(Some(ban.clone())));
        // The function with the plain result gives only the error, and its write also stays.
        world.write_corrupt_sessions(2).await;
        let ban = StoredBan {
            reason: "more spam".to_owned(),
            ..ban
        };
        let written = world.store.ban_user(target, &ban).await;
        assert_eq!(written, Err(StoreError::InvalidRow));
        let found = world.store.find_ban(world.user.id, world.at(1)).await;
        assert_eq!(found, Ok(Some(ban)));
    });
}

#[test]
fn sto_3_a_stale_ban_with_a_corrupt_session_row_gives_no_error_and_changes_no_row() {
    given(|world| async move {
        world.write_corrupt_sessions(1).await;
        let roles = ["admin".to_owned()];
        let (target, ban) = ban_of(&world, &roles);
        let written = world.store.ban_user_committed(target, &ban).await.unwrap();
        assert_eq!(written.into_parts(), (Written::Stale, Ok(())));
        world.assert_no_step().await;
        let found = world.store.find_ban(world.user.id, world.at(1)).await;
        assert_eq!(found, Ok(None));
    });
}

/// The notice of a change of the address, to the old and to the new address.
const ADDRESS_NOTICES: &[(&str, &str)] = &[
    ("EmailChanged", "ada@example.com"),
    ("EmailChanged", "new@example.com"),
];

#[test]
fn sto_3_oap_12_a_ban_with_a_corrupt_session_row_does_each_step() {
    given(|world| async move {
        world.write_corrupt_sessions(1).await;
        let result = world.auth.admin().ban(world.user.id, "spam", None).await;
        let ban = EventKind::UserBanned(UserBan { expires_at: None });
        let audit = [ban, world.revoked()];
        let kernel = [
            world.revoked_session(),
            KernelEvent::UserBanned(world.user.id),
        ];
        world.assert_steps(result, &audit, &kernel, &[]).await;
        assert_eq!(world.sessions().await, 0);
        let ban = world.store.find_ban(world.user.id, world.at(1));
        assert!(ban.await.unwrap().is_some());
    });
}

#[test]
fn sto_3_oap_12_set_email_with_a_corrupt_session_row_does_each_step() {
    given(|world| async move {
        world.write_corrupt_sessions(1).await;
        let email = Email::new("new@example.com");
        let result = world.auth.users().set_email(world.user.id, email).await;
        let audit = [world.revoked(), EventKind::EmailChanged];
        let kernel = [
            world.revoked_session(),
            KernelEvent::EmailChanged(world.user.id),
        ];
        world
            .assert_steps(result, &audit, &kernel, ADDRESS_NOTICES)
            .await;
        assert_eq!(world.sessions().await, 0);
        assert_eq!(world.address().await, "new@example.com");
    });
}

#[test]
fn sto_3_oap_12_a_change_of_the_address_by_an_administrator_with_a_corrupt_session_row_does_each_step()
 {
    given(|world| async move {
        world.write_corrupt_sessions(1).await;
        let changes = UserChanges {
            name: Change::Keep,
            email: Some(Email::new("new@example.com")),
        };
        let result = world.auth.admin().change(world.user.id, changes).await;
        let change = EventKind::UserChanged(UserChange {
            fields: vec!["email"],
        });
        let audit = [world.revoked(), EventKind::EmailChanged, change];
        let kernel = [
            world.revoked_session(),
            KernelEvent::EmailChanged(world.user.id),
        ];
        world
            .assert_steps(result, &audit, &kernel, ADDRESS_NOTICES)
            .await;
        assert_eq!(world.sessions().await, 0);
        assert_eq!(world.address().await, "new@example.com");
    });
}

#[test]
fn sto_3_oap_12_a_change_of_the_address_by_the_user_with_a_corrupt_session_row_does_each_step() {
    given(|world| async move {
        let (verify, token) = world.link(1, ChallengePurpose::EmailChangeVerify);
        let pending = PendingEmailChange {
            user_id: world.user.id,
            email: Email::new("new@example.com"),
            verify: verify.id,
            approve: None,
            session: None,
        };
        let written = world.store.create_email_change(&pending, &verify, None);
        written.await.unwrap();
        world.write_corrupt_sessions(1).await;
        let body = format!(r#"{{"token":"{token}"}}"#);
        let result = world.call(ConfirmEmailChange::ID, &body).await;
        let audit = [world.revoked(), EventKind::EmailChanged];
        let kernel = [
            world.revoked_session(),
            KernelEvent::EmailChanged(world.user.id),
        ];
        world
            .assert_steps(result, &audit, &kernel, ADDRESS_NOTICES)
            .await;
        assert_eq!(world.sessions().await, 0);
        assert_eq!(world.address().await, "new@example.com");
    });
}

#[test]
fn sto_3_oap_12_the_end_of_all_sessions_by_an_administrator_with_a_corrupt_row_does_each_step() {
    given(|world| async move {
        world.write_corrupt_sessions(1).await;
        let result = world.auth.admin().revoke_sessions(world.user.id).await;
        let audit = [world.revoked(), EventKind::UserSessionsRevoked];
        let kernel = [
            world.revoked_session(),
            KernelEvent::UserSessionsRevoked(world.user.id),
        ];
        world.assert_steps(result, &audit, &kernel, &[]).await;
        assert_eq!(world.sessions().await, 0);
    });
}

#[test]
fn sto_3_oap_12_a_password_change_with_a_corrupt_session_row_does_each_step() {
    given(|world| async move {
        world.write_password().await;
        world.write_corrupt_sessions(1).await;
        let body =
            format!(r#"{{"current_password":"{PASSWORD}","new_password":"{NEW_PASSWORD}"}}"#);
        let result = world.call(ChangePassword::ID, &body).await;
        let messages = [("PasswordChanged", "ada@example.com")];
        let kernel = [KernelEvent::PasswordChanged(world.user.id)];
        world.assert_steps(result, &[], &kernel, &messages).await;
        // The session of the request stays, and it has a new token (SES-3).
        assert_eq!(world.sessions().await, 1);
        assert_eq!(world.session_ids().await, [world.session_id()]);
        assert_eq!(world.resolved(world.session.clone()).await, None);
        let rotated = world.entropy.last_session_token();
        assert_eq!(world.resolved(rotated).await, Some(world.session_id()));
    });
}

#[test]
fn sto_3_oap_12_a_first_password_with_a_corrupt_session_row_does_each_step() {
    given(|world| async move {
        world.write_corrupt_sessions(1).await;
        let body = format!(r#"{{"password":"{NEW_PASSWORD}"}}"#);
        let result = world.call(SetPassword::ID, &body).await;
        let messages = [("PasswordChanged", "ada@example.com")];
        let kernel = [KernelEvent::PasswordChanged(world.user.id)];
        world.assert_steps(result, &[], &kernel, &messages).await;
        // The session of the request stays with its token.
        assert_eq!(world.sessions().await, 1);
        assert_eq!(world.session_ids().await, [world.session_id()]);
        let stays = world.resolved(world.session.clone()).await;
        assert_eq!(stays, Some(world.session_id()));
    });
}

#[test]
fn sto_3_oap_12_a_password_reset_with_a_corrupt_session_row_does_each_step() {
    given(|world| async move {
        world.write_password().await;
        let token = world.write_link(1, ChallengePurpose::PasswordReset).await;
        world.write_corrupt_sessions(1).await;
        let body = format!(r#"{{"token":"{token}","password":"{NEW_PASSWORD}"}}"#);
        let result = world.call(ResetPassword::ID, &body).await;
        let messages = [("PasswordChanged", "ada@example.com")];
        let audit = [world.revoked()];
        let kernel = [
            world.revoked_session(),
            KernelEvent::PasswordChanged(world.user.id),
        ];
        world.assert_steps(result, &audit, &kernel, &messages).await;
        assert_eq!(world.sessions().await, 0);
    });
}

/// OAP-12: a grant with `offline_access` continues if the user ends the sessions.
#[test]
fn sto_3_the_end_of_all_sessions_by_the_user_with_a_corrupt_row_emits_each_event() {
    given(|world| async move {
        world.write_corrupt_sessions(1).await;
        let cx = world.cx().await;
        let input = RevokeSessionsInput {
            keep_current: false,
        };
        let result = revoke_sessions(&cx, &input).await;
        assert_invalid_row(result.map(|_| ()));
        assert_eq!(world.audit(), [world.revoked()]);
        assert_eq!(world.kernel(), [world.revoked_session()]);
        assert!(!world.grant_is_revoked().await);
        assert_eq!(world.sessions().await, 0);
    });
}

/// Gives the value of the query parameter `name` of `link`.
fn query(link: &str, name: &str) -> String {
    let (_, query) = link.split_once('?').unwrap();
    let name = format!("{name}=");
    let mut pairs = query.split('&');
    let value = pairs.find_map(|pair| pair.strip_prefix(&name));
    value.unwrap().to_owned()
}

impl World {
    /// Signs the user in on a new browser and confirms the sign-in. Gives the challenge and the
    /// token of its link "this was not me".
    async fn confirmed_sign_in(&self) -> (ChallengeId, String) {
        self.write_password().await;
        let anonymous = Cx::resolve(&self.auth, Caller::default()).await.unwrap();
        let features: Vec<_> = self.auth.features().collect();
        let feature = features.iter().find(|f| f.id() == FeatureId::Credentials);
        let body = format!(r#"{{"email":"ada@example.com","password":"{PASSWORD}"}}"#);
        let body = body.as_bytes();
        let reply = feature
            .unwrap()
            .call(&anonymous, SignIn::ID, RawInput { body });
        let state = reply.await.unwrap().effects.client_state;
        let binding = state.iter().find(|state| state.name == CHALLENGE_COOKIE);
        let messages = self.messages().await;
        let [OutboundEmail::DeviceConfirmation(message)] = messages.as_slice() else {
            panic!("the sign-in sends one link");
        };
        let id: ChallengeId = query(&message.link, "challenge").parse().unwrap();
        let token = query(&message.link, "token");
        let input = VerifyChallengeInput {
            method: FactorKind::DeviceConfirmation,
            token: Some(token.clone()),
            trust_device: false,
        };
        let answer = format!(r#"{{"method":"device_confirmation","token":"{token}"}}"#);
        let body = answer.as_bytes();
        let caller = Caller {
            challenge_binding: binding.unwrap().value.clone().map(Secret::new),
            ..Caller::default()
        };
        let confirming = Cx::resolve(&self.auth, caller).await.unwrap();
        let confirmed = verify_challenge(&confirming, id, &input, RawInput { body }).await;
        confirmed.unwrap();
        (id, token)
    }
}

#[test]
fn sto_3_oap_12_a_deny_after_the_sign_in_with_a_corrupt_session_row_does_each_step() {
    given(|world| async move {
        let (id, token) = world.confirmed_sign_in().await;
        let anonymous = Cx::resolve(&world.auth, Caller::default()).await.unwrap();
        let sessions = world.session_ids().await;
        world.write_corrupt_sessions(1).await;
        assert_eq!(world.sessions().await, 3);
        let before = (world.audit().len(), world.kernel().len());
        let sent = world.messages().await.len();

        let denied = deny_sign_in(&anonymous, id, &DenySignInInput { token }).await;
        assert_invalid_row(denied.map(|_| ()));
        let [first, second] = sessions[..] else {
            panic!("the user has the session 1 and the session of the sign-in");
        };
        let audit = &world.audit()[before.0..];
        let ended = [first, second].map(EventKind::SessionRevoked);
        assert_eq!(audit[..2], ended);
        assert_eq!(audit[2..], [EventKind::SignInDenied]);
        let kernel = &world.kernel()[before.1..];
        let ended = [first, second].map(KernelEvent::SessionRevoked);
        assert_eq!(kernel[..2], ended);
        assert_eq!(kernel[2..], [KernelEvent::SignInDenied(world.user.id)]);
        let messages = world.messages().await;
        let messages = messages[sent..].iter().map(OutboundEmail::type_name);
        assert_eq!(messages.collect::<Vec<_>>(), ["ForcedPasswordReset"]);
        assert!(world.grant_is_revoked().await);
        assert_eq!(world.sessions().await, 0);
        let devices = world.store.list_devices(world.user.id, world.at(1)).await;
        assert!(devices.unwrap().is_empty());
        // The steps are complete. Thus the link expires, and a later deny sends no message.
        let link = world.store.find_pending_sign_in(id).await.unwrap().unwrap();
        assert!(link.0.expires_at <= world.at(0));
    });
}

/// The list of a deletion gives no row. Thus a corrupt session row gives no error.
#[test]
fn sto_3_oap_12_a_deletion_with_a_corrupt_session_row_is_a_success_with_each_step() {
    given(|world| async move {
        world.write_corrupt_sessions(1).await;
        let result = world.auth.users().delete(world.user.id).await;
        result.unwrap();
        assert_eq!(world.audit(), [EventKind::UserDeleted]);
        assert_eq!(world.kernel(), [KernelEvent::UserDeleted(world.user.id)]);
        assert_eq!(world.sessions().await, 0);
        assert_eq!(world.store.find_user(world.user.id).await, Ok(None));
        // The store gives no grant of a deleted user. A restore does not bring the grant back.
        world.auth.users().restore(world.user.id).await.unwrap();
        assert!(world.grant_is_revoked().await);
    });
}

#[test]
fn sto_3_an_error_of_the_database_in_a_ban_with_a_corrupt_session_row_starts_no_step() {
    given(|world| async move {
        world.write_corrupt_sessions(1).await;
        let trigger = sqlx::query(include_str!("../sql/ban_refused_trigger.sql"));
        trigger.execute(&world.pool).await.unwrap();
        let result = world.auth.admin().ban(world.user.id, "spam", None).await;
        let error = result.unwrap_err();
        assert_eq!(error.code(), ErrorCode::Internal);
        let source = std::error::Error::source(&error).unwrap();
        assert_ne!(source.downcast_ref(), Some(&StoreError::InvalidRow));
        world.assert_no_step().await;
    });
}

#[test]
fn sto_3_an_address_of_a_different_user_with_a_corrupt_session_row_starts_no_step() {
    given(|world| async move {
        world.write_corrupt_sessions(1).await;
        let email = Email::new("other@example.com");
        let other = User {
            id: fixtures::user_id(2),
            email: Some(email.clone()),
            email_verified_at: None,
            name: None,
        };
        world.store.create_user(&other, world.at(0)).await.unwrap();
        let result = world.auth.users().set_email(world.user.id, email).await;
        assert_eq!(result.unwrap_err().code(), ErrorCode::AlreadyExists);
        world.assert_no_step().await;
        assert_eq!(world.address().await, "ada@example.com");
    });
}

/// The notice of a change of the password.
const PASSWORD_NOTICE: &[(&str, &str)] = &[("PasswordChanged", "ada@example.com")];

/// A request at the same time rotates the token of the session. Then the rotation of the change
/// fails after the commit (SES-3).
#[test]
fn sto_3_crd_6_a_password_change_whose_rotation_fails_sends_the_notice_and_gives_the_first_error() {
    given_each(|world, corrupt| async move {
        world.write_password().await;
        let cx = world.cx().await;
        rotate_token(&world.cx().await).await.unwrap();
        let body =
            format!(r#"{{"current_password":"{PASSWORD}","new_password":"{NEW_PASSWORD}"}}"#);
        let result = world.call_with(&cx, ChangePassword::ID, &body).await;
        assert_first_error(result, corrupt, ErrorCode::Unauthenticated);
        let kernel = [KernelEvent::PasswordChanged(world.user.id)];
        world.assert_steps_ran(&[], &kernel, PASSWORD_NOTICE).await;
        assert_eq!(world.session_ids().await, [world.session_id()]);
    });
}

#[test]
fn sto_3_crd_6_a_password_change_whose_notice_fails_gives_the_first_error() {
    given_each(|world, corrupt| async move {
        world.write_password().await;
        world.entropy.fail_next(IDENTIFIER);
        let body =
            format!(r#"{{"current_password":"{PASSWORD}","new_password":"{NEW_PASSWORD}"}}"#);
        let result = world.call(ChangePassword::ID, &body).await;
        assert_first_error(result, corrupt, ErrorCode::Internal);
        let kernel = [KernelEvent::PasswordChanged(world.user.id)];
        world.assert_steps_ran(&[], &kernel, &[]).await;
        let rotated = world.entropy.last_session_token();
        assert_eq!(world.resolved(rotated).await, Some(world.session_id()));
    });
}

#[test]
fn sto_3_crd_6_a_first_password_whose_notice_fails_gives_the_first_error() {
    given_each(|world, corrupt| async move {
        world.entropy.fail_next(IDENTIFIER);
        let body = format!(r#"{{"password":"{NEW_PASSWORD}"}}"#);
        let result = world.call(SetPassword::ID, &body).await;
        assert_first_error(result, corrupt, ErrorCode::Internal);
        let kernel = [KernelEvent::PasswordChanged(world.user.id)];
        world.assert_steps_ran(&[], &kernel, &[]).await;
    });
}

#[test]
fn sto_3_crd_5_a_reset_whose_known_device_fails_sends_the_notice_and_gives_the_first_error() {
    given_each(|world, corrupt| async move {
        world.write_password().await;
        let token = world.write_link(1, ChallengePurpose::PasswordReset).await;
        let cx = world.cx().await;
        world.entropy.fail_next(TOKEN);
        let body = format!(r#"{{"token":"{token}","password":"{NEW_PASSWORD}"}}"#);
        let result = world.call_with(&cx, ResetPassword::ID, &body).await;
        assert_first_error(result, corrupt, ErrorCode::Internal);
        let kernel = [
            world.revoked_session(),
            KernelEvent::PasswordChanged(world.user.id),
        ];
        let audit = [world.revoked()];
        world
            .assert_steps_ran(&audit, &kernel, PASSWORD_NOTICE)
            .await;
        assert_eq!(world.sessions().await, 0);
    });
}

/// The notice to the new address. The notice to the old address failed.
const NEW_ADDRESS_NOTICE: &[(&str, &str)] = &[("EmailChanged", "new@example.com")];

#[test]
fn sto_3_crd_6_set_email_whose_first_notice_fails_sends_the_second_one() {
    given_each(|world, corrupt| async move {
        world.entropy.fail_next(IDENTIFIER);
        let email = Email::new("new@example.com");
        let result = world.auth.users().set_email(world.user.id, email).await;
        assert_first_error(result, corrupt, ErrorCode::Internal);
        let audit = [world.revoked(), EventKind::EmailChanged];
        let kernel = [
            world.revoked_session(),
            KernelEvent::EmailChanged(world.user.id),
        ];
        world
            .assert_steps_ran(&audit, &kernel, NEW_ADDRESS_NOTICE)
            .await;
        assert_eq!(world.address().await, "new@example.com");
    });
}

#[test]
fn sto_3_adm_4_a_change_by_an_administrator_whose_first_notice_fails_does_the_other_steps() {
    given_each(|world, corrupt| async move {
        world.entropy.fail_next(IDENTIFIER);
        let changes = UserChanges {
            name: Change::Keep,
            email: Some(Email::new("new@example.com")),
        };
        let result = world.auth.admin().change(world.user.id, changes).await;
        assert_first_error(result, corrupt, ErrorCode::Internal);
        let change = EventKind::UserChanged(UserChange {
            fields: vec!["email"],
        });
        let audit = [world.revoked(), EventKind::EmailChanged, change];
        let kernel = [
            world.revoked_session(),
            KernelEvent::EmailChanged(world.user.id),
        ];
        world
            .assert_steps_ran(&audit, &kernel, NEW_ADDRESS_NOTICE)
            .await;
        assert_eq!(world.address().await, "new@example.com");
    });
}

impl World {
    /// Writes an open change of the address with one link, and gives the body of its answer.
    async fn write_email_change(&self) -> String {
        let (verify, token) = self.link(1, ChallengePurpose::EmailChangeVerify);
        let pending = PendingEmailChange {
            user_id: self.user.id,
            email: Email::new("new@example.com"),
            verify: verify.id,
            approve: None,
            session: None,
        };
        let written = self.store.create_email_change(&pending, &verify, None);
        written.await.unwrap();
        format!(r#"{{"token":"{token}"}}"#)
    }
}

#[test]
fn sto_3_crd_6_a_change_by_the_user_whose_first_notice_fails_sends_the_second_one() {
    given_each(|world, corrupt| async move {
        let body = world.write_email_change().await;
        world.entropy.fail_next(IDENTIFIER);
        let result = world.call(ConfirmEmailChange::ID, &body).await;
        assert_first_error(result, corrupt, ErrorCode::Internal);
        let audit = [world.revoked(), EventKind::EmailChanged];
        let kernel = [
            world.revoked_session(),
            KernelEvent::EmailChanged(world.user.id),
        ];
        world
            .assert_steps_ran(&audit, &kernel, NEW_ADDRESS_NOTICE)
            .await;
        assert_eq!(world.address().await, "new@example.com");
    });
}

/// The notices read the name of the user after the commit.
#[test]
fn sto_3_crd_6_a_change_by_a_user_with_a_corrupt_name_sends_the_two_notices() {
    given(|world| async move {
        let body = world.write_email_change().await;
        sqlx::query(include_str!("../sql/user_name_bytes.sql"))
            .bind(vec![0xFF_u8])
            .bind(world.user.id.to_string())
            .execute(&world.pool)
            .await
            .unwrap();
        let anonymous = Cx::resolve(&world.auth, Caller::default()).await.unwrap();
        let result = world
            .call_with(&anonymous, ConfirmEmailChange::ID, &body)
            .await;
        let audit = [world.revoked(), EventKind::EmailChanged];
        let kernel = [
            world.revoked_session(),
            KernelEvent::EmailChanged(world.user.id),
        ];
        world
            .assert_steps(result, &audit, &kernel, ADDRESS_NOTICES)
            .await;
    });
}

/// SES-11: the link expires only after the message. Thus the client can send the deny again.
#[test]
fn sto_3_ses_11_a_deny_whose_message_fails_gives_the_first_error_and_can_be_sent_again() {
    given_each(|world, corrupt| async move {
        let (id, token) = world.confirmed_sign_in().await;
        let anonymous = Cx::resolve(&world.auth, Caller::default()).await.unwrap();
        let sessions = world.session_ids().await;
        let [first, second] = sessions[..] else {
            panic!("the user has the session 1 and the session of the sign-in");
        };
        let before = (world.audit().len(), world.kernel().len());
        let sent = world.messages().await.len();
        let input = DenySignInInput { token };
        world.entropy.fail_next(TOKEN);
        let denied = deny_sign_in(&anonymous, id, &input).await;
        assert_first_error(denied.map(|_| ()), corrupt, ErrorCode::Internal);
        assert_eq!(world.sessions().await, 0);
        let audit = [
            EventKind::SessionRevoked(first),
            EventKind::SessionRevoked(second),
            EventKind::SignInDenied,
        ];
        assert_eq!(world.audit()[before.0..], audit);
        let denial = KernelEvent::SignInDenied(world.user.id);
        let kernel = [
            KernelEvent::SessionRevoked(first),
            KernelEvent::SessionRevoked(second),
            denial.clone(),
        ];
        assert_eq!(world.kernel()[before.1..], kernel);
        assert_eq!(world.messages().await.len(), sent);

        let before = (world.audit().len(), world.kernel().len());
        deny_sign_in(&anonymous, id, &input).await.unwrap();
        assert_eq!(world.audit()[before.0..], [EventKind::SignInDenied]);
        assert_eq!(world.kernel()[before.1..], [denial]);
        let messages = world.messages().await;
        let messages = messages[sent..].iter().map(OutboundEmail::type_name);
        assert_eq!(messages.collect::<Vec<_>>(), ["ForcedPasswordReset"]);
    });
}

/// A text that is not UTF-8, and a readable text that is not a status.
const CORRUPT_STATUSES: [&[u8]; 2] = [&[0xFF], b"unknown"];

impl World {
    /// Writes an active TOTP factor of the user with one recovery code, whose status is `status`.
    async fn write_corrupt_factor(&self, status: &[u8]) {
        let totp = StoredTotp {
            user_id: self.user.id,
            enrollment: EnrollmentId::new(self.at(0), [1; 10]).unwrap(),
            secret: Sealed::from_bytes(&[1, 1, 0, 0, 0, 7, 1, 1]),
            algorithm: TotpAlgorithm::Sha256,
            status: TotpStatus::Active,
            last_step: None,
            created_at: self.at(0),
            confirmed_at: Some(self.at(0)),
        };
        let code = NewRecoveryCode {
            id: RecoveryCodeId::new(self.at(0), [1; 10]).unwrap(),
            mac: Tag::new(1, [1; 32]),
            created_at: self.at(0),
        };
        assert_eq!(self.store.import_totp(&totp, &[code]).await, Ok(true));
        let mut connection = self.pool.acquire().await.unwrap();
        for (sql, value) in [
            (include_str!("../sql/check_constraints_off.sql"), None),
            (include_str!("../sql/totp_status_bytes.sql"), Some(status)),
            (include_str!("../sql/check_constraints_on.sql"), None),
        ] {
            let query = match value {
                Some(value) => sqlx::query(sql).bind(value.to_vec()),
                None => sqlx::query(sql),
            };
            query.execute(&mut *connection).await.unwrap();
        }
        drop(connection);
        let found = self.store.find_totp(self.user.id).await;
        assert_eq!(found, Err(StoreError::InvalidRow));
    }

    /// Makes sure that the user has no factor and no recovery code.
    async fn assert_no_factor(&self) {
        assert_eq!(self.store.find_totp(self.user.id).await, Ok(None));
        assert_eq!(self.store.count_recovery_codes(self.user.id).await, Ok(0));
    }
}

#[test]
fn sto_3_tfa_8_the_deletion_of_a_factor_with_a_corrupt_status_gives_the_removal_and_the_error() {
    for status in CORRUPT_STATUSES {
        given(|world| async move {
            let user = world.user.id;
            let removed = Ok((true, Err(StoreError::InvalidRow)));
            world.write_corrupt_factor(status).await;
            let deleted = world.store.delete_totp_committed(user).await;
            assert_eq!(deleted.map(Committed::into_parts), removed);
            world.assert_no_factor().await;
            // No factor is there now. Thus no row is corrupt.
            let deleted = world.store.delete_totp_committed(user).await;
            assert_eq!(deleted.map(Committed::into_parts), Ok((false, Ok(()))));

            world.write_corrupt_factor(status).await;
            let deleted = world
                .store
                .remove_factors_committed(user, world.at(1))
                .await;
            assert_eq!(deleted.map(Committed::into_parts), removed);
            world.assert_no_factor().await;

            // The functions with the plain result give only the error.
            world.write_corrupt_factor(status).await;
            let deleted = world.store.delete_totp(user).await;
            assert_eq!(deleted, Err(StoreError::InvalidRow));
            world.write_corrupt_factor(status).await;
            let deleted = world.store.remove_factors(user, world.at(1)).await;
            assert_eq!(deleted, Err(StoreError::InvalidRow));
            world.assert_no_factor().await;
        });
    }
}

/// The notice of a change of the second factors.
const FACTOR_NOTICE: &[(&str, &str)] = &[("SecondFactorChanged", "ada@example.com")];

#[test]
fn sto_3_tfa_8_a_removal_by_the_user_of_a_factor_with_a_corrupt_status_sends_the_notice() {
    for status in CORRUPT_STATUSES {
        given(|world| async move {
            world.write_corrupt_factor(status).await;
            let cx = world.cx().await;
            let call = world.call_of(FeatureId::TwoFactor, &cx, DeleteTotp::ID, "");
            assert_invalid_row(call.await);
            world.assert_messages(FACTOR_NOTICE).await;
            world.assert_no_factor().await;
        });
    }
}

#[test]
fn sto_3_tfa_4_a_removal_of_factors_with_a_corrupt_status_records_the_event_and_sends_the_notice() {
    for status in CORRUPT_STATUSES {
        for administrator in [false, true] {
            given(|world| async move {
                world.write_corrupt_factor(status).await;
                let (result, actor) = if administrator {
                    // The route of an administrator calls this function with this context (ADM-4).
                    let cx = world.cx().await;
                    let id = fixtures::user_id(2);
                    let action = Cx::administrator(&cx, id);
                    let result = remove_factors(&action, world.user.id).await;
                    (result, Actor::Administrator(id))
                } else {
                    let result = world.auth.users().remove_factors(world.user.id).await;
                    (result, Actor::System)
                };
                assert_invalid_row(result);
                assert_eq!(world.audit(), [EventKind::SecondFactorRemoved]);
                assert_eq!(world.events.events()[0].actor, actor);
                world.assert_messages(FACTOR_NOTICE).await;
                world.assert_no_factor().await;
            });
        }
    }
}

/// API-9, PLT-2: the batch writes the profile also when the stored image is not readable. Then the
/// server records the change before it gives the error of the row.
#[test]
fn sto_3_plt_2_a_change_of_the_profile_with_a_corrupt_image_records_the_change() {
    let set = |value: &str| Field::Set(value.to_owned());
    // The input, the changed fields, and the name after the change.
    for (name, image_url, fields, after) in [
        (set("Grace"), Field::Keep, vec!["name"], "Grace"),
        (
            Field::Keep,
            set("https://example.com/a.png"),
            vec!["image_url"],
            "Ada",
        ),
        (set("Ada"), Field::Keep, vec![], "Ada"),
    ] {
        given(|world| async move {
            sqlx::query(include_str!("../sql/user_image_bytes.sql"))
                .bind(vec![0xFF_u8])
                .bind(world.user.id.to_string())
                .execute(&world.pool)
                .await
                .unwrap();
            let input = ChangeUserInput { name, image_url };
            let result = change_user(&world.cx().await, input).await;
            assert_invalid_row(result.map(|_| ()));
            let audit = if fields.is_empty() {
                vec![]
            } else {
                vec![EventKind::UserChanged(UserChange { fields })]
            };
            assert_eq!(world.audit(), audit);
            let found = world.store.find_user(world.user.id).await.unwrap();
            assert_eq!(found.unwrap().name.as_deref(), Some(after));
        });
    }
}

impl World {
    /// Writes a known device of the user with a skip, and an open second-factor sign-in of the
    /// user on that device. Gives the device and the sign-in.
    async fn write_skip_and_sign_in(&self) -> (DeviceId, ChallengeId) {
        let device = KnownDevice {
            id: DeviceId::new(self.at(0), [3; 10]).unwrap(),
            user_id: self.user.id,
            token_digest: digest(93),
            label: None,
            ip: None,
            created_at: self.at(0),
            last_used_at: self.at(0),
            expires_at: self.at(600),
            skip_second_factor_until: Some(self.at(300)),
        };
        self.store.create_device(&device).await.unwrap();
        let (sign_in, _) = self.link(30, ChallengePurpose::SignInPending);
        let pending = PendingSignIn {
            first: MethodRecord {
                method: AuthMethod::Password,
                strength: Strength::Symmetric,
                at: self.at(0),
            },
            persistent: true,
            known_device: Some(device.id),
            binding_digest: digest(94),
            factors: vec![FactorKind::Totp],
            identity: None,
        };
        let written = self.store.create_pending_sign_in(&sign_in, &pending).await;
        written.unwrap();
        (device.id, sign_in.id)
    }
}

/// TFA-4, TFA-5: a factor whose status is not readable was possibly active. Thus its removal also
/// ends the second-factor sign-ins and the skips of the user.
#[test]
fn sto_3_tfa_5_a_removal_of_a_factor_with_a_corrupt_status_ends_the_sign_ins_and_the_skips() {
    for status in CORRUPT_STATUSES {
        for application in [false, true] {
            given(|world| async move {
                // The import of the factor ends the skips. Thus the skip comes after it.
                world.write_corrupt_factor(status).await;
                let (device, sign_in) = world.write_skip_and_sign_in().await;
                let user = world.user.id;
                let removed = if application {
                    world
                        .store
                        .remove_factors_committed(user, world.at(1))
                        .await
                } else {
                    world.store.delete_totp_committed(user).await
                };
                let expected = (true, Err(StoreError::InvalidRow));
                assert_eq!(removed.map(Committed::into_parts), Ok(expected));
                let devices = world.store.list_devices(user, world.at(1)).await.unwrap();
                assert_eq!(devices[0].skip_second_factor_until, None);
                let found = world.store.find_pending_sign_in(sign_in).await;
                let (challenge, _) = found.unwrap().unwrap();
                if application {
                    // The removal by the application also ends the sign-in (TFA-4, SES-11).
                    assert_eq!(challenge.denied_after_sign_in, Some(false));
                    assert!(challenge.consumed_at.is_some());
                } else {
                    // The sign-in can complete, but it cannot set a skip (TFA-5).
                    assert_eq!(challenge.denied_after_sign_in, None);
                    let claimed = world.store.claim_challenge(sign_in, world.at(2)).await;
                    assert_eq!(claimed, Ok(true));
                    let until = world.at(400);
                    let set = world.store.set_device_skip(user, device, sign_in, until);
                    assert_eq!(set.await, Ok(false));
                }
            });
        }
    }
}

/// Integers that are not a deny mark. A different program can write them, because the column is
/// INTEGER (STO-3).
const CORRUPT_MARKS: [i64; 3] = [2, -1, i64::MAX];

impl World {
    /// The identifier of the challenge of the user with the number `n`.
    fn challenge_id(&self, n: u8) -> ChallengeId {
        ChallengeId::new(self.at(0), [n; 10]).unwrap()
    }

    /// Writes the deny mark of a challenge with no CHECK constraint. `values` are the mark and the
    /// identifier of the challenge. Gives `false` if the database refuses the mark.
    async fn write_mark(&self, values: sqlx::sqlite::SqliteArguments) -> bool {
        let mut connection = self.pool.acquire().await.unwrap();
        let off = sqlx::query(include_str!("../sql/check_constraints_off.sql"));
        off.execute(&mut *connection).await.unwrap();
        let sql = include_str!("../sql/challenge_mark_write.sql");
        let written = sqlx::query_with(sql, values)
            .execute(&mut *connection)
            .await;
        let on = sqlx::query(include_str!("../sql/check_constraints_on.sql"));
        on.execute(&mut *connection).await.unwrap();
        written.is_ok()
    }

    /// Writes the challenge `n` with the purpose `purpose` and the corrupt mark `mark`.
    async fn write_corrupt_mark(&self, n: u8, purpose: ChallengePurpose, mark: i64) {
        self.write_link(n, purpose).await;
        let mut values = sqlx::sqlite::SqliteArguments::default();
        sqlx::Arguments::add(&mut values, mark).unwrap();
        sqlx::Arguments::add(&mut values, self.challenge_id(n).to_string()).unwrap();
        assert!(self.write_mark(values).await);
        assert_eq!(self.mark(n).await, Some(mark));
    }

    /// Reads the deny mark of the challenge `n`.
    async fn mark(&self, n: u8) -> Option<i64> {
        sqlx::query_scalar(include_str!("../sql/challenge_mark.sql"))
            .bind(self.challenge_id(n).to_string())
            .fetch_one(&self.pool)
            .await
            .unwrap()
    }
}

/// The table is STRICT (STO-13). Thus only an integer can be a corrupt mark: the column refuses a
/// text, a real number and a blob, also with no CHECK constraint.
#[test]
fn sto_3_ses_11_a_corrupt_mark_can_only_be_an_integer() {
    given(|world| async move {
        world.write_link(1, ChallengePurpose::SignInPending).await;
        let id = world.challenge_id(1).to_string();
        let mut text = sqlx::sqlite::SqliteArguments::default();
        sqlx::Arguments::add(&mut text, "yes").unwrap();
        sqlx::Arguments::add(&mut text, id.clone()).unwrap();
        let mut real = sqlx::sqlite::SqliteArguments::default();
        sqlx::Arguments::add(&mut real, 0.5_f64).unwrap();
        sqlx::Arguments::add(&mut real, id.clone()).unwrap();
        let mut blob = sqlx::sqlite::SqliteArguments::default();
        sqlx::Arguments::add(&mut blob, vec![1_u8]).unwrap();
        sqlx::Arguments::add(&mut blob, id).unwrap();
        for values in [text, real, blob] {
            assert!(!world.write_mark(values).await);
            assert_eq!(world.mark(1).await, None);
        }
    });
}

/// SES-11: the deny writes 1 for a corrupt mark. Thus the result is a deny after the sign-in.
#[test]
fn sto_3_ses_11_deny_challenge_with_a_corrupt_mark_gives_a_deny_after_the_sign_in() {
    for mark in CORRUPT_MARKS {
        given(|world| async move {
            world
                .write_corrupt_mark(1, ChallengePurpose::SignInPending, mark)
                .await;
            let denied = world
                .store
                .deny_challenge(world.challenge_id(1), world.at(1));
            assert_eq!(denied.await, Ok(Some(true)));
            assert_eq!(world.mark(1).await, Some(1));
        });
    }
}

#[test]
fn sto_3_ses_11_deny_sign_ins_with_a_corrupt_mark_writes_1() {
    for mark in CORRUPT_MARKS {
        given(|world| async move {
            world
                .write_corrupt_mark(1, ChallengePurpose::SignInPending, mark)
                .await;
            let denied = world.store.deny_sign_ins(world.user.id, world.at(1));
            assert_eq!(denied.await, Ok(()));
            assert_eq!(world.mark(1).await, Some(1));
        });
    }
}

#[test]
fn sto_3_ses_11_deny_email_sign_ins_with_a_corrupt_mark_writes_1() {
    for mark in CORRUPT_MARKS {
        given(|world| async move {
            world
                .write_corrupt_mark(1, ChallengePurpose::EmailSignIn, mark)
                .await;
            let denied = world.store.deny_email_sign_ins(world.user.id, world.at(1));
            assert_eq!(denied.await, Ok(()));
            assert_eq!(world.mark(1).await, Some(1));
        });
    }
}

#[test]
fn sto_3_ses_11_set_user_email_with_a_corrupt_mark_writes_the_address() {
    for mark in CORRUPT_MARKS {
        given(|world| async move {
            world
                .write_corrupt_mark(1, ChallengePurpose::SignInPending, mark)
                .await;
            let email = Email::new("new@example.com");
            let set = world
                .store
                .set_user_email(world.user.id, &email, world.at(1));
            assert!(set.await.unwrap().is_some());
            assert_eq!(world.address().await, "new@example.com");
            assert_eq!(world.mark(1).await, Some(1));
        });
    }
}

#[test]
fn sto_3_ses_11_delete_user_with_a_corrupt_mark_deletes_the_user() {
    for mark in CORRUPT_MARKS {
        given(|world| async move {
            world
                .write_corrupt_mark(1, ChallengePurpose::SignInPending, mark)
                .await;
            let deleted = world.store.delete_user(world.user.id, world.at(1)).await;
            assert_eq!(deleted, Ok(true));
            assert_eq!(world.store.find_user(world.user.id).await, Ok(None));
            assert_eq!(world.mark(1).await, Some(1));
        });
    }
}

#[test]
fn sto_3_ses_11_a_password_change_with_a_corrupt_mark_writes_the_password() {
    for mark in CORRUPT_MARKS {
        given(|world| async move {
            world.write_password().await;
            world
                .write_corrupt_mark(1, ChallengePurpose::SignInPending, mark)
                .await;
            let old = world.store.find_password(world.user.id).await;
            let old = old.unwrap().unwrap();
            let new = StoredPassword {
                updated_at: world.at(1),
                ..old.clone()
            };
            let changed =
                world
                    .store
                    .complete_password_change(world.user.id, &old.hash, &new, None);
            assert_eq!(changed.await, Ok(Some(vec![world.session_id()])));
            let stored = world.store.find_password(world.user.id).await;
            assert_eq!(stored, Ok(Some(new)));
            assert_eq!(world.mark(1).await, Some(1));
        });
    }
}

#[test]
fn sto_3_ses_11_a_first_password_with_a_corrupt_mark_writes_the_password() {
    for mark in CORRUPT_MARKS {
        given(|world| async move {
            world
                .write_corrupt_mark(1, ChallengePurpose::SignInPending, mark)
                .await;
            let secret = Secret::new(PASSWORD.to_owned());
            let hash = password::hash(&SMALL, &secret, None, &world.ports.entropy()).unwrap();
            let password = StoredPassword {
                hash,
                pepper_version: None,
                reset_required_at: None,
                updated_at: world.at(1),
            };
            let written = world
                .store
                .complete_first_password(world.user.id, &password, None);
            assert_eq!(written.await, Ok(vec![world.session_id()]));
            let stored = world.store.find_password(world.user.id).await;
            assert_eq!(stored, Ok(Some(password)));
            assert_eq!(world.mark(1).await, Some(1));
        });
    }
}

#[test]
fn sto_3_ses_11_a_password_reset_with_a_corrupt_mark_writes_the_password() {
    for mark in CORRUPT_MARKS {
        given(|world| async move {
            world.write_password().await;
            world.write_link(2, ChallengePurpose::PasswordReset).await;
            world
                .write_corrupt_mark(1, ChallengePurpose::SignInPending, mark)
                .await;
            let password = world.store.find_password(world.user.id).await;
            let password = StoredPassword {
                updated_at: world.at(1),
                ..password.unwrap().unwrap()
            };
            let reset = world.store.complete_password_reset(
                world.challenge_id(2),
                world.user.id,
                &password,
                world.at(1),
            );
            assert!(reset.await.unwrap().is_some());
            let stored = world.store.find_password(world.user.id).await;
            assert_eq!(stored, Ok(Some(password)));
            assert_eq!(world.sessions().await, 0);
            assert_eq!(world.mark(1).await, Some(1));
        });
    }
}

#[test]
fn sto_3_ses_11_a_ban_with_a_corrupt_mark_writes_the_ban() {
    for mark in CORRUPT_MARKS {
        given(|world| async move {
            world
                .write_corrupt_mark(1, ChallengePurpose::SignInPending, mark)
                .await;
            let (target, ban) = ban_of(&world, &[]);
            let written = world.store.ban_user(target, &ban).await;
            assert_eq!(written, Ok(Written::Done(vec![world.session_id()])));
            assert_eq!(world.mark(1).await, Some(1));
        });
    }
}

#[test]
fn sto_3_ses_11_tfa_4_a_removal_of_factors_with_a_corrupt_mark_deletes_the_factor() {
    for mark in CORRUPT_MARKS {
        given(|world| async move {
            let totp = StoredTotp {
                user_id: world.user.id,
                enrollment: EnrollmentId::new(world.at(0), [1; 10]).unwrap(),
                secret: Sealed::from_bytes(&[1, 1, 0, 0, 0, 7, 1, 1]),
                algorithm: TotpAlgorithm::Sha256,
                status: TotpStatus::Active,
                last_step: None,
                created_at: world.at(0),
                confirmed_at: Some(world.at(0)),
            };
            assert_eq!(world.store.import_totp(&totp, &[]).await, Ok(true));
            world
                .write_corrupt_mark(1, ChallengePurpose::SignInPending, mark)
                .await;
            let removed = world.store.remove_factors(world.user.id, world.at(1));
            assert_eq!(removed.await, Ok(true));
            world.assert_no_factor().await;
            assert_eq!(world.mark(1).await, Some(1));
        });
    }
}

impl World {
    /// Writes the mark `mark` on the challenge `id` with no CHECK constraint.
    async fn write_mark_of(&self, id: ChallengeId, mark: i64) {
        let mut values = sqlx::sqlite::SqliteArguments::default();
        sqlx::Arguments::add(&mut values, mark).unwrap();
        sqlx::Arguments::add(&mut values, id.to_string()).unwrap();
        assert!(self.write_mark(values).await);
    }
}

/// SES-11: a different program wrote the mark 2 after a completed sign-in. The link "this was not
/// me" does the full deny, as for the mark 1.
#[test]
fn ses_11_sto_3_a_deny_of_a_challenge_with_a_corrupt_mark_does_the_full_deny() {
    given(|world| async move {
        let (id, token) = world.confirmed_sign_in().await;
        let anonymous = Cx::resolve(&world.auth, Caller::default()).await.unwrap();
        let devices = world.store.list_devices(world.user.id, world.at(1)).await;
        assert!(!devices.unwrap().is_empty());
        assert!(world.sessions().await > 0);
        world.write_mark_of(id, 2).await;
        let sent = world.messages().await.len();

        let denied = deny_sign_in(&anonymous, id, &DenySignInInput { token }).await;
        denied.unwrap();
        let messages = world.messages().await;
        let messages = messages[sent..].iter().map(OutboundEmail::type_name);
        assert_eq!(messages.collect::<Vec<_>>(), ["ForcedPasswordReset"]);
        assert!(world.grant_is_revoked().await);
        assert_eq!(world.sessions().await, 0);
        let devices = world.store.list_devices(world.user.id, world.at(1)).await;
        assert!(devices.unwrap().is_empty());
        assert!(world.audit().contains(&EventKind::SignInDenied));
    });
}

/// SES-11: a different program wrote the mark 2 before the confirmation. The claim of the
/// challenge gives no session, because the kernel reads such a mark as a deny.
#[test]
fn ses_11_sto_3_a_claim_of_a_challenge_with_a_corrupt_mark_gives_no_session() {
    given(|world| async move {
        world.write_password().await;
        let anonymous = Cx::resolve(&world.auth, Caller::default()).await.unwrap();
        let features: Vec<_> = world.auth.features().collect();
        let feature = features.iter().find(|f| f.id() == FeatureId::Credentials);
        let body = format!(r#"{{"email":"ada@example.com","password":"{PASSWORD}"}}"#);
        let body = body.as_bytes();
        let reply = feature
            .unwrap()
            .call(&anonymous, SignIn::ID, RawInput { body });
        let state = reply.await.unwrap().effects.client_state;
        let binding = state.iter().find(|state| state.name == CHALLENGE_COOKIE);
        let messages = world.messages().await;
        let [OutboundEmail::DeviceConfirmation(message)] = messages.as_slice() else {
            panic!("the sign-in sends one link");
        };
        let id: ChallengeId = query(&message.link, "challenge").parse().unwrap();
        let token = query(&message.link, "token");
        world.write_mark_of(id, 2).await;
        let sessions = world.session_ids().await;

        let input = VerifyChallengeInput {
            method: FactorKind::DeviceConfirmation,
            token: Some(token.clone()),
            trust_device: false,
        };
        let answer = format!(r#"{{"method":"device_confirmation","token":"{token}"}}"#);
        let body = answer.as_bytes();
        let caller = Caller {
            challenge_binding: binding.unwrap().value.clone().map(Secret::new),
            ..Caller::default()
        };
        let confirming = Cx::resolve(&world.auth, caller).await.unwrap();
        let confirmed = verify_challenge(&confirming, id, &input, RawInput { body }).await;
        let error = confirmed.map(|_| ()).unwrap_err();
        assert_eq!(error.code(), ErrorCode::ChallengeConsumed);
        assert_eq!(world.session_ids().await, sessions);
    });
}

/// Deny marks on a challenge with no `consumed_at`. pqauth never writes such a row, because a
/// deny also consumes the challenge. A different program can write it (SES-11, STO-3).
const MARKS_OF_AN_OPEN_CHALLENGE: [i64; 2] = [2, 0];

impl World {
    /// Writes the challenge `challenge`, then the mark `mark` on it. `consumed_at` stays empty.
    async fn write_marked(&self, challenge: &Challenge, mark: i64) {
        self.store.create_challenge(challenge).await.unwrap();
        self.write_mark_of(challenge.id, mark).await;
    }
}

/// SES-11: a claim of a challenge with a deny mark fails, also with no `consumed_at`. The sign-up
/// verification, the email sign-in, the pending sign-in, the OAuth state, the decision on an
/// OAuth request and the handoff use `claim_challenge`.
#[test]
fn sto_3_ses_11_claim_challenge_with_a_mark_and_no_consumed_at_fails() {
    let purposes = [
        ChallengePurpose::EmailVerification,
        ChallengePurpose::EmailSignIn,
        ChallengePurpose::SignInPending,
        ChallengePurpose::DeviceConfirmation,
        ChallengePurpose::OAuthState,
        ChallengePurpose::OAuthAuthorizationRequest,
        ChallengePurpose::Handoff,
        ChallengePurpose::StepUp,
    ];
    for mark in MARKS_OF_AN_OPEN_CHALLENGE {
        given(|world| async move {
            for (n, purpose) in (1..).zip(purposes) {
                let (challenge, _) = world.link(n, purpose);
                world.write_marked(&challenge, mark).await;
                let claimed = world.store.claim_challenge(challenge.id, world.at(1));
                assert_eq!(claimed.await, Ok(false), "{purpose:?} {mark}");
                assert_eq!(world.mark(n).await, Some(mark));
            }
        });
    }
}

#[test]
fn sto_3_ses_11_a_password_reset_with_a_mark_and_no_consumed_at_writes_nothing() {
    for mark in MARKS_OF_AN_OPEN_CHALLENGE {
        given(|world| async move {
            world.write_password().await;
            let (challenge, _) = world.link(2, ChallengePurpose::PasswordReset);
            world.write_marked(&challenge, mark).await;
            let old = world.store.find_password(world.user.id).await;
            let old = old.unwrap().unwrap();
            let new = StoredPassword {
                updated_at: world.at(1),
                ..old.clone()
            };
            let reset =
                world
                    .store
                    .complete_password_reset(challenge.id, world.user.id, &new, world.at(1));
            assert!(reset.await.unwrap().is_none());
            let stored = world.store.find_password(world.user.id).await;
            assert_eq!(stored.unwrap().unwrap().updated_at, old.updated_at);
            assert_eq!(world.sessions().await, 1);
        });
    }
}

#[test]
fn sto_3_ses_11_an_email_change_with_a_mark_and_no_consumed_at_writes_nothing() {
    for mark in MARKS_OF_AN_OPEN_CHALLENGE {
        given(|world| async move {
            let before = world.address().await;
            world.write_email_change().await;
            world.write_mark_of(world.challenge_id(1), mark).await;
            let answered =
                world
                    .store
                    .answer_email_change(world.user.id, world.challenge_id(1), world.at(1));
            let step = pqauth_credentials::store::EmailChangeStep::NotClaimed;
            assert_eq!(answered.await, Ok(step));
            assert_eq!(world.address().await, before);
        });
    }
}

#[test]
fn sto_3_ses_11_an_exchange_of_an_oauth_code_with_a_mark_and_no_consumed_at_writes_nothing() {
    for mark in MARKS_OF_AN_OPEN_CHALLENGE {
        given(|world| async move {
            let client = OAuthClientId::new(world.at(0), [1; 10]).unwrap();
            let client = world.store.find_client(client).await.unwrap().unwrap();
            let (code, _) = world.link(3, ChallengePurpose::OAuthAuthorizationCode);
            world.write_marked(&code, mark).await;
            let grant = StoredGrant {
                id: OAuthGrantId::new(world.at(0), [3; 10]).unwrap(),
                user_id: world.user.id,
                client_id: client.id,
                resource_id: None,
                session_id: None,
                code_id: code.id,
                scopes: vec!["offline_access".to_owned()],
                authenticated_at: world.at(0),
                created_at: world.at(0),
                revoked_at: None,
            };
            let refresh = NewRefreshToken {
                digest: digest(93),
                created_at: world.at(0),
                expires_at: world.at(86_400),
            };
            let exchange = Exchange {
                parents: Parents {
                    client: &client,
                    resource: None,
                    session: None,
                    consent: false,
                },
                grant: &grant,
                refresh: Some(&refresh),
                access: None,
            };
            assert_eq!(world.store.exchange_code(exchange).await, Ok(false));
            let found = world.store.find_refresh_token(&digest(93)).await;
            assert!(found.unwrap().is_none());
        });
    }
}

#[test]
fn sto_3_ses_11_oap_14_a_logout_confirmation_with_a_mark_and_no_consumed_at_ends_no_session() {
    for mark in MARKS_OF_AN_OPEN_CHALLENGE {
        given(|world| async move {
            let (challenge, _) = world.link(4, ChallengePurpose::OAuthLogoutRequest);
            let challenge = Challenge {
                user_id: None,
                secret_digest: None,
                max_attempts: 1,
                ..challenge
            };
            let request = pqauth_oauth_provider::store::LogoutRequest {
                has_hint: true,
                session_id: Some(world.session_id()),
                client_id: None,
                post_logout_redirect_uri: None,
                state: None,
                binding_digest: digest(94),
            };
            let created = world.store.create_logout_request(&challenge, &request);
            created.await.unwrap();
            world.write_mark_of(challenge.id, mark).await;
            let session = Some((world.user.id, world.session_id()));
            let confirmed = world
                .store
                .confirm_logout_request(challenge.id, session, world.at(1));
            let gone = pqauth_oauth_provider::store::LogoutConfirmed::Gone;
            assert_eq!(confirmed.await, Ok(gone));
            assert_eq!(world.sessions().await, 1);
        });
    }
}
