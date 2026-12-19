//! The steps after a committed list with a row that pqauth cannot read (STO-3, OAP-12).
//!
//! Each test makes one session row of a user corrupt. Then the write of the operation stays, its
//! steps run, and the result is the error of the row.

use core::future::Future;

use pqauth_admin::store::{AdminStore as _, StoredBan, Target, Written};
use pqauth_admin::{AdminConfig, AdminFeature, AuthAdmin as _, Change, UserChanges};
use pqauth_core::challenge::{Challenge, ChallengePurpose, ChallengeStore as _, PendingSignIn};
use pqauth_core::contracts::FactorKind;
use pqauth_core::device::DeviceStore as _;
use pqauth_core::devices::{DenySignInInput, deny_sign_in};
use pqauth_core::events::EventKind;
use pqauth_core::feature::{FeatureId, RawInput};
use pqauth_core::mail::OutboundEmail;
use pqauth_core::operation::{Operation as _, OperationId};
use pqauth_core::ports::Clock as _;
use pqauth_core::session::{
    AuthMethod, MethodRecord, Session, SessionRows, SessionStore as _, Strength,
};
use pqauth_core::sessions::{RevokeSessionsInput, revoke_sessions};
use pqauth_core::sign_in::{CHALLENGE_COOKIE, VerifyChallengeInput, verify_challenge};
use pqauth_core::store::StoreError;
use pqauth_core::user::{User, UserStore as _};
use pqauth_core::{Auth, AuthError, Caller, Cx, ErrorCode};
use pqauth_credentials::change::{ChangePassword, SetPassword};
use pqauth_credentials::email_change::ConfirmEmailChange;
use pqauth_credentials::reset::ResetPassword;
use pqauth_credentials::sign_in::SignIn;
use pqauth_credentials::store::{CredentialStore as _, PendingEmailChange, StoredPassword};
use pqauth_credentials::{Credentials, CredentialsConfig};
use pqauth_crypto::password::{self, Argon2Params};
use pqauth_crypto::token::{self, TokenKind};
use pqauth_oauth_provider::store::{
    ClientAuthMethod, ConsentPolicy, Exchange, Grants, NewRefreshToken, OAuthProviderStore as _,
    Parents, StoredClient, StoredGrant, SubjectType,
};
use pqauth_oauth_provider::{OAuthProviderConfig, OAuthProviderFeature};
use pqauth_store_sqlite::SqliteStore;
use pqauth_testkit::{FakeEntropy, MemoryEventSink, TestPorts, fixtures};
use pqauth_tokens::{TokensConfig, TokensFeature};
use pqauth_two_factor::{TwoFactor, TwoFactorConfig};
use pqauth_types::{ChallengeId, Email, OAuthClientId, OAuthGrantId, Secret, SessionId, Timestamp};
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

/// The name of the event of each session that the operation revoked.
const SESSION_REVOKED: &str = "SessionRevoked";

/// The user 1 with a grant that has `offline_access`, on SQLite with the features that revoke it.
struct World {
    pool: SqlitePool,
    store: SqliteStore,
    ports: TestPorts,
    events: MemoryEventSink,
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
        let mut credentials = CredentialsConfig::default();
        credentials.argon2 = SMALL;
        let auth = Auth::builder()
            .base_url(fixtures::BASE_URL)
            .unwrap()
            .store(store.clone())
            .keyring(fixtures::keyring())
            .runtime(ports.runtime())
            .entropy(FakeEntropy::with_seed(1))
            .mailer(ports.outbox.clone())
            .event_sink(events.clone())
            .no_breach_check()
            .key_value(pqauth_testkit::MemoryKeyValue::new(std::sync::Arc::new(
                ports.clock.clone(),
            )))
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
            binding_digest: self.grant_digest(91),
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
            digest: self.grant_digest(92),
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

    fn grant_digest(&self, n: u8) -> token::TokenDigest {
        token::TokenDigest::from_bytes([n; 32])
    }

    async fn grant_is_revoked(&self) -> bool {
        let found = self.store.find_refresh_token(&self.grant_digest(92)).await;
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
        let caller = Caller {
            credential: Some(Secret::new(self.session.clone())),
            ..Caller::default()
        };
        Cx::resolve(&self.auth, caller).await.unwrap()
    }

    /// Calls the operation `op` of the credentials feature.
    async fn call(&self, op: OperationId, body: &str) -> Result<(), AuthError> {
        let cx = self.cx().await;
        let mut features = self.auth.features();
        let feature = features.find(|feature| feature.id() == FeatureId::Credentials);
        let body = body.as_bytes();
        let reply = feature.unwrap().call(&cx, op, RawInput { body }).await;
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

    /// Gives the names of the events of the operation.
    fn event_names(&self) -> Vec<String> {
        let name = |kind: &EventKind| {
            let text = format!("{kind:?}");
            let end = text.find(['(', ' ']).unwrap_or(text.len());
            text[..end].to_owned()
        };
        let events = self.events.events();
        events.iter().map(|event| name(&event.kind)).collect()
    }

    /// Makes sure that the steps ran one time: the events `events`, the messages `messages`, and
    /// the revocation of the grant. The result is the error of the row.
    async fn assert_steps(
        &self,
        result: Result<(), AuthError>,
        events: &[&str],
        messages: &[(&str, &str)],
    ) {
        assert_invalid_row(result);
        assert_eq!(self.event_names(), events);
        let found = self.messages().await;
        let found = found
            .iter()
            .map(|message| (message.type_name(), recipient(message)));
        assert_eq!(found.collect::<Vec<_>>(), messages);
        assert!(self.grant_is_revoked().await);
    }

    /// Makes sure that no step ran, and that the two sessions stay.
    async fn assert_no_step(&self) {
        assert_eq!(self.event_names(), [""; 0]);
        assert!(self.messages().await.is_empty());
        assert!(!self.grant_is_revoked().await);
        assert_eq!(self.sessions().await, 2);
    }
}

/// Gives the address of a notice of these tests.
fn recipient(message: &OutboundEmail) -> &str {
    match message {
        OutboundEmail::EmailChanged(message) => message.to.as_str(),
        OutboundEmail::PasswordChanged(message) => message.to.as_str(),
        other => panic!("the test does not send {}", other.type_name()),
    }
}

fn assert_invalid_row(result: Result<(), AuthError>) {
    let error = result.unwrap_err();
    assert_eq!(error.code(), ErrorCode::Internal);
    let source = std::error::Error::source(&error).unwrap();
    assert_eq!(source.downcast_ref(), Some(&StoreError::InvalidRow));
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
        let events = ["UserBanned", SESSION_REVOKED];
        world.assert_steps(result, &events, &[]).await;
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
        let events = [SESSION_REVOKED, "EmailChanged"];
        world.assert_steps(result, &events, ADDRESS_NOTICES).await;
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
        let events = [SESSION_REVOKED, "EmailChanged", "UserChanged"];
        world.assert_steps(result, &events, ADDRESS_NOTICES).await;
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
        let events = [SESSION_REVOKED, "EmailChanged"];
        world.assert_steps(result, &events, ADDRESS_NOTICES).await;
        assert_eq!(world.sessions().await, 0);
        assert_eq!(world.address().await, "new@example.com");
    });
}

#[test]
fn sto_3_oap_12_the_end_of_all_sessions_by_an_administrator_with_a_corrupt_row_does_each_step() {
    given(|world| async move {
        world.write_corrupt_sessions(1).await;
        let result = world.auth.admin().revoke_sessions(world.user.id).await;
        let events = [SESSION_REVOKED, "UserSessionsRevoked"];
        world.assert_steps(result, &events, &[]).await;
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
        world.assert_steps(result, &[], &messages).await;
        // The session of the request stays.
        assert_eq!(world.sessions().await, 1);
    });
}

#[test]
fn sto_3_oap_12_a_first_password_with_a_corrupt_session_row_does_each_step() {
    given(|world| async move {
        world.write_corrupt_sessions(1).await;
        let body = format!(r#"{{"password":"{NEW_PASSWORD}"}}"#);
        let result = world.call(SetPassword::ID, &body).await;
        let messages = [("PasswordChanged", "ada@example.com")];
        world.assert_steps(result, &[], &messages).await;
        assert_eq!(world.sessions().await, 1);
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
        world
            .assert_steps(result, &[SESSION_REVOKED], &messages)
            .await;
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
        assert_eq!(world.event_names(), [SESSION_REVOKED]);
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

#[test]
fn sto_3_oap_12_a_deny_after_the_sign_in_with_a_corrupt_session_row_does_each_step() {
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
        confirmed.unwrap();
        world.write_corrupt_sessions(1).await;
        assert_eq!(world.sessions().await, 3);
        let before = world.event_names().len();
        let sent = world.messages().await.len();

        let denied = deny_sign_in(&anonymous, id, &DenySignInInput { token }).await;
        assert_invalid_row(denied.map(|_| ()));
        let events = &world.event_names()[before..];
        assert_eq!(events, [SESSION_REVOKED, SESSION_REVOKED, "SignInDenied"]);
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
        assert_eq!(world.event_names(), ["UserDeleted"]);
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
