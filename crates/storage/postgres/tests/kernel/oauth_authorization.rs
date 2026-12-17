//! The races of the authorization code, the consents, the grants, the refresh tokens and the
//! logout requests on Postgres (OAP-7, OAP-12, OAP-14, ARC-6, STO-3).
//!
//! Each test starts a change in a transaction, and then it starts a decision. The decision waits
//! for the lock of the change. After the commit, the decision must see the change.

use pqauth_core::challenge::{Challenge, ChallengePurpose, ChallengeStore as _};
use pqauth_core::session::{Session, SessionRows, SessionStore as _};
use pqauth_core::store::{StoreError, TokenDigest};
use pqauth_core::user::{User, UserStore as _};
use pqauth_oauth_provider::store::{
    Approval, Approved, AuthorizationCode, AuthorizationRequest, ClientAuthMethod, ConsentPolicy,
    ConsentStep, Exchange, Grants, LogoutConfirmed, LogoutRequest, NewAccessToken, NewRefreshToken,
    OAuthProviderStore as _, Parents, Refresh, RefreshStep, StoredClient, StoredConsent,
    StoredGrant, StoredResource, SubjectType, TokenFormat,
};
use pqauth_store_postgres::PgStore;
use pqauth_types::{
    ChallengeId, OAuthClientId, OAuthConsentId, OAuthGrantId, OAuthResourceId, SessionId,
    Timestamp, UserId,
};
use sqlx::types::Uuid;
use sqlx::types::time::OffsetDateTime;
use sqlx::{PgPool, Postgres, Transaction};
use tokio::task::JoinHandle;

use crate::support::{
    TestDatabase, commit_when_a_connection_waits, commit_when_connections_wait, run,
};

const CLAIM: &str = include_str!("../../sql/kernel/challenge_claim.sql");
const DELETE_USER: &str = include_str!("../../sql/kernel/user_delete.sql");
const DELETE_SESSION: &str = include_str!("../../sql/kernel/session_delete.sql");
const DELETE_CLIENT: &str = include_str!("../../sql/oauth_provider/client_delete.sql");
const ROTATE: &str = include_str!("../../sql/oauth_provider/client_secret_rotate.sql");
const DELETE_RESOURCE: &str = include_str!("../../sql/oauth_provider/resource_delete.sql");
const REVOKE: &str = include_str!("../../sql/oauth_provider/grant_revoke.sql");
const DELETE_ACCESS: &str = include_str!("../../sql/oauth_provider/access_token_delete.sql");
const UPDATE_RESOURCE: &str = include_str!("../../sql/oauth_provider/resource_update.sql");
const LOCK_USER: &str = include_str!("../../sql/oauth_provider/approval_user_lock.sql");
const DELETE_CONSENT: &str = include_str!("../../sql/oauth_provider/consent_delete.sql");

const SECONDS: i64 = 1_796_460_191;

fn at(seconds: i64) -> Timestamp {
    Timestamp::from_unix_micros((SECONDS + seconds) * 1_000_000).unwrap()
}

fn time(seconds: i64) -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(SECONDS + seconds).unwrap()
}

fn uuid(id: impl core::fmt::Display) -> Uuid {
    id.to_string().parse().unwrap()
}

fn digest(n: u8) -> TokenDigest {
    TokenDigest::from_bytes([n; 32])
}

fn scopes() -> Vec<String> {
    vec![String::from("project:read")]
}

fn challenge(n: u8, purpose: ChallengePurpose, user: Option<UserId>) -> Challenge {
    Challenge {
        id: ChallengeId::new(at(0), [n; 10]).unwrap(),
        purpose,
        user_id: user,
        secret_digest: user.map(|_| digest(n)),
        attempts: 0,
        max_attempts: 1,
        created_at: at(60),
        expires_at: at(600),
        consumed_at: None,
        denied_after_sign_in: None,
    }
}

type Decision = JoinHandle<Result<Approved, StoreError>>;

/// A user with a session, a client with a resource, and two open requests.
struct World {
    pool: PgPool,
    store: PgStore,
    user: UserId,
    session: SessionId,
    client: StoredClient,
    resource: StoredResource,
}

impl World {
    async fn new(database: &TestDatabase) -> Self {
        let pool = database.pool().await;
        let store = PgStore::new(pool.clone());
        let user = UserId::new(at(0), [1; 10]).unwrap();
        let row = User {
            id: user,
            email: None,
            email_verified_at: None,
            name: None,
        };
        store.create_user(&row, at(0)).await.unwrap();
        let session = Session {
            id: SessionId::new(at(0), [1; 10]).unwrap(),
            user_id: user,
            created_at: at(0),
            last_seen_at: at(0),
            idle_expires_at: at(600),
            absolute_expires_at: at(3600),
            authenticated_at: at(0),
            assurance: 1,
            fresh_assurance: 1,
            classical: false,
            persistent: true,
            ip: None,
            user_agent: None,
        };
        let rows = SessionRows {
            session: session.clone(),
            token_digest: digest(1),
            methods: Vec::new(),
        };
        store.create_session(&rows).await.unwrap();
        let resource = StoredResource {
            id: OAuthResourceId::new(at(0), [1; 10]).unwrap(),
            identifier: String::from("https://api.example.com"),
            name: String::from("API"),
            token_format: TokenFormat::Jwt,
            token_lifetime: None,
            scopes: scopes(),
            created_at: at(0),
            updated_at: at(0),
        };
        assert_eq!(store.create_resource(&resource).await, Ok(true));
        let client = StoredClient {
            id: OAuthClientId::new(at(0), [1; 10]).unwrap(),
            name: String::from("Web"),
            auth_method: ClientAuthMethod::SecretBasic,
            grants: Grants {
                authorization_code: true,
                ..Grants::default()
            },
            consent_policy: ConsentPolicy::Required,
            subject_type: SubjectType::Public,
            token_format: None,
            token_lifetime: None,
            redirect_uris: vec![String::from("https://app.example.com/cb")],
            post_logout_redirect_uris: Vec::new(),
            scopes: scopes(),
            resources: vec![resource.id],
            created_at: at(0),
            updated_at: at(0),
        };
        let created = store.create_client(&client, Some(&digest(1))).await;
        assert_eq!(created, Ok(true));
        for n in [1, 2] {
            let request = AuthorizationRequest {
                client_id: client.id,
                redirect_uri: String::from("https://app.example.com/cb"),
                resource_id: Some(resource.id),
                scopes: scopes(),
                state: None,
                code_challenge: [7; 32],
                nonce: None,
                prompt: None,
                max_age: None,
                hint_subject: None,
                binding_digest: digest(9),
            };
            let challenge = challenge(n, ChallengePurpose::OAuthAuthorizationRequest, None);
            let written = store.create_authorization_request(&challenge, &request);
            written.await.unwrap();
        }
        Self {
            pool,
            store,
            user,
            session: session.id,
            client,
            resource,
        }
    }

    /// Starts the decision of the request `n` on a different connection, with the code `n`.
    fn approve(&self, n: u8, consent: ConsentStep) -> Decision {
        self.approve_as(n, n, consent)
    }

    /// Starts the decision of the request `request` on a different connection. The code `n` has
    /// the digest `10 + n`.
    fn approve_as(&self, request: u8, n: u8, consent: ConsentStep) -> Decision {
        let store = self.store.clone();
        let (client, resource) = (self.client.clone(), self.resource.clone());
        let purpose = ChallengePurpose::OAuthAuthorizationCode;
        let code_challenge = challenge(10 + n, purpose, Some(self.user));
        let code = AuthorizationCode {
            client_id: client.id,
            session_id: self.session,
            redirect_uri: String::from("https://app.example.com/cb"),
            resource_id: Some(resource.id),
            scopes: scopes(),
            code_challenge: [7; 32],
            nonce: None,
            authenticated_at: at(0),
        };
        tokio::task::spawn(async move {
            let approval = Approval {
                request: ChallengeId::new(at(0), [request; 10]).unwrap(),
                client: &client,
                resource: Some(&resource),
                consent,
                challenge: &code_challenge,
                code: &code,
            };
            store.approve_request(approval).await
        })
    }

    async fn has_code(&self, n: u8) -> bool {
        let found = self.store.find_authorization_code(&digest(10 + n)).await;
        found.unwrap().is_some()
    }

    async fn consent(&self) -> Option<StoredConsent> {
        let (client, resource) = (self.client.id, Some(self.resource.id));
        let found = self.store.find_consent(self.user, client, resource).await;
        found.unwrap()
    }

    /// Commits `change` when the decision of the request 1 waits for it. The decision must give
    /// `expected`, and it must write nothing.
    async fn assert_refused(&self, change: Transaction<'_, Postgres>, expected: Approved) {
        let decision = self.approve(1, write(1));
        commit_when_a_connection_waits(&self.pool, change, &decision).await;
        assert_eq!(decision.await.unwrap(), Ok(expected));
        assert!(!self.has_code(1).await);
        assert_eq!(self.consent().await, None);
    }
}

/// The step that writes a consent, with the identifier `n` for a new row.
fn write(n: u8) -> ConsentStep {
    ConsentStep::Write(OAuthConsentId::new(at(0), [n; 10]).unwrap())
}

#[test]
fn oap_7_a_decision_that_waits_for_a_different_decision_gives_no_second_code() {
    let database = TestDatabase::migrated("oap_7_claim");
    run(async {
        let world = World::new(&database).await;
        let request = ChallengeId::new(at(0), [1; 10]).unwrap();
        let mut first = world.pool.begin().await.unwrap();
        let claim = sqlx::query(CLAIM).bind(uuid(request)).bind(time(60));
        let claimed = claim.execute(&mut *first).await.unwrap();
        assert_eq!(claimed.rows_affected(), 1);
        world.assert_refused(first, Approved::Gone).await;
    });
}

#[test]
fn oap_7_two_decisions_at_the_same_time_give_one_code_and_one_consent() {
    let database = TestDatabase::migrated("oap_7_two");
    run(async {
        let world = World::new(&database).await;
        // The lock of the user stops the two decisions at the same point.
        let mut first = world.pool.begin().await.unwrap();
        let lock = sqlx::query(LOCK_USER).bind(uuid(world.user));
        lock.execute(&mut *first).await.unwrap();
        let decisions = [world.approve(1, write(1)), world.approve_as(1, 2, write(2))];
        commit_when_connections_wait(&world.pool, first, 2, &decisions).await;
        let mut results = Vec::new();
        for decision in decisions {
            results.push(decision.await.unwrap().unwrap());
        }
        let done = Approved::Done {
            consent_changed: true,
        };
        assert!(results.contains(&done), "{results:?}");
        assert!(results.contains(&Approved::Gone), "{results:?}");
        assert_ne!(world.has_code(1).await, world.has_code(2).await);
        assert!(world.consent().await.is_some());
    });
}

#[test]
fn oap_7_decisions_of_two_requests_at_the_same_time_give_one_consent() {
    let database = TestDatabase::migrated("oap_7_consent");
    run(async {
        let world = World::new(&database).await;
        let mut first = world.pool.begin().await.unwrap();
        let lock = sqlx::query(LOCK_USER).bind(uuid(world.user));
        lock.execute(&mut *first).await.unwrap();
        let decisions = [world.approve(1, write(1)), world.approve(2, write(2))];
        commit_when_connections_wait(&world.pool, first, 2, &decisions).await;
        let mut changed = Vec::new();
        for decision in decisions {
            match decision.await.unwrap() {
                Ok(Approved::Done { consent_changed }) => changed.push(consent_changed),
                other => panic!("{other:?}"),
            }
        }
        changed.sort_unstable();
        assert_eq!(changed, [false, true]);
        assert!(world.has_code(1).await && world.has_code(2).await);
    });
}

#[test]
fn oap_7_a_decision_that_waits_for_the_end_of_the_session_gives_no_code() {
    let database = TestDatabase::migrated("oap_7_session");
    run(async {
        let world = World::new(&database).await;
        let mut first = world.pool.begin().await.unwrap();
        let delete = sqlx::query(DELETE_SESSION).bind(uuid(world.user));
        let delete = delete.bind(uuid(world.session));
        delete.execute(&mut *first).await.unwrap();
        world.assert_refused(first, Approved::Gone).await;
    });
}

#[test]
fn sto_19_a_decision_that_waits_for_the_deletion_of_the_user_gives_no_code() {
    let database = TestDatabase::migrated("oap_7_user");
    run(async {
        let world = World::new(&database).await;
        let mut first = world.pool.begin().await.unwrap();
        let delete = sqlx::query(DELETE_USER).bind(uuid(world.user));
        let delete = delete.bind(time(60));
        delete.execute(&mut *first).await.unwrap();
        world.assert_refused(first, Approved::Gone).await;
    });
}

#[test]
fn oap_7_a_decision_that_waits_for_a_change_of_the_client_or_resource_gives_no_code() {
    let database = TestDatabase::migrated("oap_7_parents");
    run(async {
        let world = World::new(&database).await;
        // Each change sets the time of the last change back. Thus the next change finds its row.
        let mut first = world.pool.begin().await.unwrap();
        let rotate = sqlx::query(ROTATE).bind(uuid(world.client.id));
        let rotate = rotate.bind(time(0)).bind([2_u8; 32].as_slice());
        rotate.bind(time(1)).execute(&mut *first).await.unwrap();
        world.assert_refused(first, Approved::Stale).await;
        let back = sqlx::query(ROTATE).bind(uuid(world.client.id));
        let back = back.bind(time(1)).bind([2_u8; 32].as_slice());
        back.bind(time(0)).execute(&world.pool).await.unwrap();

        let mut first = world.pool.begin().await.unwrap();
        let update = sqlx::query(UPDATE_RESOURCE).bind(uuid(world.resource.id));
        let update = update.bind("API").bind("jwt").bind(None::<i64>);
        update.bind(time(1)).execute(&mut *first).await.unwrap();
        world.assert_refused(first, Approved::Stale).await;
    });
}

#[test]
fn sto_14_a_decision_that_waits_for_the_deletion_of_the_client_or_resource_gives_no_code() {
    for (name, statement) in [
        ("oap_7_client_gone", DELETE_CLIENT),
        ("oap_7_resource_gone", DELETE_RESOURCE),
    ] {
        let database = TestDatabase::migrated(name);
        run(async {
            let world = World::new(&database).await;
            let id = match statement {
                DELETE_CLIENT => uuid(world.client.id),
                _ => uuid(world.resource.id),
            };
            let mut first = world.pool.begin().await.unwrap();
            let delete = sqlx::query(statement).bind(id);
            delete.execute(&mut *first).await.unwrap();
            world.assert_refused(first, Approved::Stale).await;
        });
    }
}

#[test]
fn oap_7_a_request_that_waits_for_the_removal_of_the_consent_gives_no_code() {
    let database = TestDatabase::migrated("oap_7_removal");
    run(async {
        let world = World::new(&database).await;
        let done = world.approve(1, write(1)).await.unwrap();
        let expected = Approved::Done {
            consent_changed: true,
        };
        assert_eq!(done, Ok(expected));
        let consent = world.consent().await.unwrap();
        let mut first = world.pool.begin().await.unwrap();
        let lock = sqlx::query(LOCK_USER).bind(uuid(world.user));
        lock.execute(&mut *first).await.unwrap();
        let delete = sqlx::query(DELETE_CONSENT).bind(uuid(consent.id));
        let delete = delete.bind(uuid(world.user));
        delete.execute(&mut *first).await.unwrap();
        // The feature read the consent before the removal.
        let decision = world.approve(2, ConsentStep::Examine);
        commit_when_a_connection_waits(&world.pool, first, &decision).await;
        assert_eq!(decision.await.unwrap(), Ok(Approved::Stale));
        assert!(!world.has_code(2).await);
    });
}

impl World {
    /// The grant of the code `n`. It has the identifier `id`.
    fn grant(&self, n: u8, id: u8) -> StoredGrant {
        StoredGrant {
            id: OAuthGrantId::new(at(0), [id; 10]).unwrap(),
            user_id: self.user,
            client_id: self.client.id,
            resource_id: Some(self.resource.id),
            session_id: Some(self.session),
            code_id: ChallengeId::new(at(0), [10 + n; 10]).unwrap(),
            scopes: scopes(),
            authenticated_at: at(0),
            created_at: at(61),
            revoked_at: None,
        }
    }

    /// Starts the exchange of the code `n` on a different connection, with the grant `id` and the
    /// refresh token `20 + id`.
    fn exchange(&self, n: u8, id: u8) -> JoinHandle<Result<bool, StoreError>> {
        let store = self.store.clone();
        let (client, resource) = (self.client.clone(), self.resource.clone());
        let (grant, session) = (self.grant(n, id), self.session);
        tokio::task::spawn(async move {
            let exchange = Exchange {
                parents: Parents {
                    client: &client,
                    resource: Some(&resource),
                    session: Some(session),
                    consent: true,
                },
                grant: &grant,
                refresh: Some(&NewRefreshToken {
                    digest: digest(20 + id),
                    created_at: at(60),
                    expires_at: at(600),
                }),
                access: None,
            };
            store.exchange_code(exchange).await
        })
    }

    /// Starts a request with the refresh token `21` on a different connection.
    fn refresh(&self, step: RefreshStep) -> JoinHandle<Result<bool, StoreError>> {
        let store = self.store.clone();
        let (client, resource) = (self.client.clone(), self.resource.clone());
        let (grant, session) = (self.grant(1, 1), self.session);
        tokio::task::spawn(async move {
            let refresh = Refresh {
                parents: Parents {
                    client: &client,
                    resource: Some(&resource),
                    session: Some(session),
                    consent: true,
                },
                grant: &grant,
                token: &digest(21),
                step,
                successor: &NewRefreshToken {
                    digest: digest(31),
                    created_at: at(62),
                    expires_at: at(600),
                },
                access: None,
                now: at(62),
            };
            store.refresh_grant(refresh).await
        })
    }

    async fn has_refresh_token(&self, n: u8) -> bool {
        let found = self.store.find_refresh_token(&digest(n)).await;
        found.unwrap().is_some()
    }

    /// Makes the code 1 and its consent.
    async fn given_code(&self) {
        let done = self.approve(1, write(1)).await.unwrap().unwrap();
        assert!(matches!(done, Approved::Done { .. }));
    }
}

#[test]
fn oap_12_two_exchanges_of_one_code_at_the_same_time_give_one_grant() {
    let database = TestDatabase::migrated("oap_12_two_codes");
    run(async {
        let world = World::new(&database).await;
        world.given_code().await;
        let mut first = world.pool.begin().await.unwrap();
        let lock = sqlx::query(LOCK_USER).bind(uuid(world.user));
        lock.execute(&mut *first).await.unwrap();
        let exchanges = [world.exchange(1, 1), world.exchange(1, 2)];
        commit_when_connections_wait(&world.pool, first, 2, &exchanges).await;
        let mut results = Vec::new();
        for exchange in exchanges {
            results.push(exchange.await.unwrap().unwrap());
        }
        results.sort_unstable();
        assert_eq!(results, [false, true]);
        assert_ne!(
            world.has_refresh_token(21).await,
            world.has_refresh_token(22).await
        );
    });
}

#[test]
fn oap_12_an_exchange_that_waits_for_the_end_of_the_session_gives_no_grant() {
    let database = TestDatabase::migrated("oap_12_session");
    run(async {
        let world = World::new(&database).await;
        world.given_code().await;
        let mut first = world.pool.begin().await.unwrap();
        let delete = sqlx::query(DELETE_SESSION).bind(uuid(world.user));
        let delete = delete.bind(uuid(world.session));
        delete.execute(&mut *first).await.unwrap();
        let exchange = world.exchange(1, 1);
        commit_when_a_connection_waits(&world.pool, first, &exchange).await;
        assert_eq!(exchange.await.unwrap(), Ok(false));
        assert!(!world.has_refresh_token(21).await);
    });
}

#[test]
fn oap_12_an_exchange_that_waits_for_the_removal_of_the_consent_gives_no_grant() {
    let database = TestDatabase::migrated("oap_12_removal");
    run(async {
        let world = World::new(&database).await;
        world.given_code().await;
        let consent = world.consent().await.unwrap();
        let mut first = world.pool.begin().await.unwrap();
        let lock = sqlx::query(LOCK_USER).bind(uuid(world.user));
        lock.execute(&mut *first).await.unwrap();
        let delete = sqlx::query(DELETE_CONSENT).bind(uuid(consent.id));
        let delete = delete.bind(uuid(world.user));
        delete.execute(&mut *first).await.unwrap();
        let exchange = world.exchange(1, 1);
        commit_when_a_connection_waits(&world.pool, first, &exchange).await;
        assert_eq!(exchange.await.unwrap(), Ok(false));
        assert!(!world.has_refresh_token(21).await);
    });
}

#[test]
fn oap_12_two_uses_of_one_refresh_token_at_the_same_time_give_one_successor() {
    let database = TestDatabase::migrated("oap_12_two_uses");
    run(async {
        let world = World::new(&database).await;
        world.given_code().await;
        assert_eq!(world.exchange(1, 1).await.unwrap(), Ok(true));
        let repeat = RefreshStep::Repeat { used_after: at(52) };
        // The second round is the repeated request. One of two wins also there.
        for step in [RefreshStep::Use { key_version: 1 }, repeat] {
            let mut first = world.pool.begin().await.unwrap();
            let lock = sqlx::query(LOCK_USER).bind(uuid(world.user));
            lock.execute(&mut *first).await.unwrap();
            let uses = [world.refresh(step), world.refresh(step)];
            commit_when_connections_wait(&world.pool, first, 2, &uses).await;
            let mut results = Vec::new();
            for refresh in uses {
                results.push(refresh.await.unwrap().unwrap());
            }
            results.sort_unstable();
            assert_eq!(results, [false, true], "{step:?}");
        }
        assert!(world.has_refresh_token(31).await);
    });
}

#[test]
fn oap_12_a_refresh_that_waits_for_the_revocation_of_the_grant_gives_no_token() {
    let database = TestDatabase::migrated("oap_12_revocation");
    run(async {
        let world = World::new(&database).await;
        world.given_code().await;
        assert_eq!(world.exchange(1, 1).await.unwrap(), Ok(true));
        let mut first = world.pool.begin().await.unwrap();
        let revoke = sqlx::query(REVOKE).bind(uuid(world.grant(1, 1).id));
        let revoke = revoke.bind(time(62));
        revoke.execute(&mut *first).await.unwrap();
        let refresh = world.refresh(RefreshStep::Use { key_version: 1 });
        commit_when_a_connection_waits(&world.pool, first, &refresh).await;
        assert_eq!(refresh.await.unwrap(), Ok(false));
        assert!(!world.has_refresh_token(31).await);
    });
}

#[test]
fn oap_13_a_revocation_that_waits_for_a_different_revocation_changes_nothing() {
    let database = TestDatabase::migrated("oap_13_revocation");
    run(async {
        let world = World::new(&database).await;
        world.given_code().await;
        assert_eq!(world.exchange(1, 1).await.unwrap(), Ok(true));
        let grant = world.grant(1, 1).id;
        let mut first = world.pool.begin().await.unwrap();
        let revoke = sqlx::query(REVOKE).bind(uuid(grant)).bind(time(62));
        revoke.execute(&mut *first).await.unwrap();
        let store = world.store.clone();
        let second = tokio::task::spawn(async move { store.revoke_grant(grant, at(63)).await });
        commit_when_a_connection_waits(&world.pool, first, &second).await;
        assert_eq!(second.await.unwrap(), Ok(false));
        let found = world.store.find_refresh_token(&digest(21)).await.unwrap();
        assert_eq!(found.unwrap().1.revoked_at, Some(at(62)));
    });
}

#[test]
fn oap_13_the_deletion_of_a_token_that_waits_for_a_different_deletion_changes_nothing() {
    let database = TestDatabase::migrated("oap_13_deletion");
    run(async {
        let world = World::new(&database).await;
        let (client, resource) = (&world.client, &world.resource);
        let token = NewAccessToken {
            digest: digest(41),
            resource_id: Some(resource.id),
            scopes: scopes(),
            created_at: at(60),
            expires_at: at(600),
        };
        let created = world
            .store
            .create_client_token(client, resource, Some(&token));
        assert_eq!(created.await, Ok(true));
        let mut first = world.pool.begin().await.unwrap();
        let delete = sqlx::query(DELETE_ACCESS).bind([41_u8; 32].as_slice());
        let delete = delete.bind(uuid(client.id));
        delete.execute(&mut *first).await.unwrap();
        let (store, id) = (world.store.clone(), client.id);
        let second =
            tokio::task::spawn(async move { store.delete_access_token(&digest(41), id).await });
        commit_when_a_connection_waits(&world.pool, first, &second).await;
        assert_eq!(second.await.unwrap(), Ok(false));
    });
}

type Confirmation = JoinHandle<Result<LogoutConfirmed, StoreError>>;

impl World {
    /// The logout request `n` with a hint for the session, and with the client.
    fn logout(&self, n: u8) -> (Challenge, LogoutRequest) {
        let request = LogoutRequest {
            has_hint: true,
            session_id: Some(self.session),
            client_id: Some(self.client.id),
            post_logout_redirect_uri: None,
            state: None,
            binding_digest: digest(9),
        };
        let challenge = challenge(50 + n, ChallengePurpose::OAuthLogoutRequest, None);
        (challenge, request)
    }

    /// Starts the creation of the logout request `n` on a different connection.
    fn create_logout(&self, n: u8) -> JoinHandle<Result<(), StoreError>> {
        let store = self.store.clone();
        let (challenge, request) = self.logout(n);
        tokio::task::spawn(async move { store.create_logout_request(&challenge, &request).await })
    }

    /// Starts the confirmation of the logout request `n` on a different connection.
    fn confirm_logout(&self, n: u8) -> Confirmation {
        let store = self.store.clone();
        let (id, session) = (self.logout(n).0.id, (self.user, self.session));
        tokio::task::spawn(async move {
            let confirmed = store.confirm_logout_request(id, Some(session), at(60));
            confirmed.await
        })
    }

    /// Deletes the session in a transaction that does not commit.
    async fn delete_session(&self) -> Transaction<'_, Postgres> {
        let mut change = self.pool.begin().await.unwrap();
        let delete = sqlx::query(DELETE_SESSION).bind(uuid(self.user));
        let delete = delete.bind(uuid(self.session));
        let deleted = delete.execute(&mut *change).await.unwrap();
        assert_eq!(deleted.rows_affected(), 1);
        change
    }
}

#[test]
fn oap_14_two_confirmations_at_the_same_time_end_one_session() {
    let database = TestDatabase::migrated("oap_14_confirmations");
    run(async {
        let world = World::new(&database).await;
        assert_eq!(world.create_logout(1).await.unwrap(), Ok(()));
        // The change holds the lock of the user. Thus the two confirmations start together.
        let mut first = world.pool.begin().await.unwrap();
        let lock = sqlx::query(LOCK_USER).bind(uuid(world.user));
        lock.execute(&mut *first).await.unwrap();
        let confirmations = [world.confirm_logout(1), world.confirm_logout(1)];
        commit_when_connections_wait(&world.pool, first, 2, &confirmations).await;
        let mut results = Vec::new();
        for confirmation in confirmations {
            results.push(confirmation.await.unwrap().unwrap());
        }
        let ended = LogoutConfirmed::Done {
            session_ended: true,
        };
        let count = |expected| results.iter().filter(|result| **result == expected).count();
        assert_eq!((count(ended), count(LogoutConfirmed::Gone)), (1, 1));
    });
}

#[test]
fn oap_14_a_confirmation_that_waits_for_the_end_of_the_session_ends_no_session() {
    let database = TestDatabase::migrated("oap_14_session_gone");
    run(async {
        let world = World::new(&database).await;
        assert_eq!(world.create_logout(1).await.unwrap(), Ok(()));
        let first = world.delete_session().await;
        let confirmation = world.confirm_logout(1);
        commit_when_a_connection_waits(&world.pool, first, &confirmation).await;
        let expected = LogoutConfirmed::Done {
            session_ended: false,
        };
        assert_eq!(confirmation.await.unwrap(), Ok(expected));
    });
}

#[test]
fn oap_14_a_request_that_waits_for_the_end_of_the_session_has_no_session() {
    let database = TestDatabase::migrated("oap_14_hint_gone");
    run(async {
        let world = World::new(&database).await;
        let first = world.delete_session().await;
        let created = world.create_logout(1);
        commit_when_a_connection_waits(&world.pool, first, &created).await;
        assert_eq!(created.await.unwrap(), Ok(()));
        let found = world.store.find_logout_request(world.logout(1).0.id).await;
        let (_, request) = found.unwrap().unwrap();
        assert_eq!((request.has_hint, request.session_id), (true, None));
    });
}

#[test]
fn oap_14_a_request_that_waits_for_the_deletion_of_the_client_writes_nothing() {
    let database = TestDatabase::migrated("oap_14_client_gone");
    run(async {
        let world = World::new(&database).await;
        let mut first = world.pool.begin().await.unwrap();
        let delete = sqlx::query(DELETE_CLIENT).bind(uuid(world.client.id));
        delete.execute(&mut *first).await.unwrap();
        let created = world.create_logout(1);
        commit_when_a_connection_waits(&world.pool, first, &created).await;
        assert_eq!(created.await.unwrap(), Err(StoreError::Constraint));
        let id = world.logout(1).0.id;
        assert!(world.store.find_logout_request(id).await.unwrap().is_none());
    });
}

#[test]
fn oap_14_a_confirmation_that_waits_for_the_deletion_of_the_client_ends_no_session() {
    // With the hint, the deletion of the session waits for the row of the request. With no hint,
    // only the lock of the request waits for it.
    for (name, has_hint) in [
        ("oap_14_confirm_gone", true),
        ("oap_14_confirm_gone_bare", false),
    ] {
        let database = TestDatabase::migrated(name);
        run(async {
            let world = World::new(&database).await;
            let (challenge, hinted) = world.logout(1);
            let request = LogoutRequest {
                has_hint,
                session_id: hinted.session_id.filter(|_| has_hint),
                ..hinted
            };
            let created = world.store.create_logout_request(&challenge, &request);
            assert_eq!(created.await, Ok(()));
            let mut first = world.pool.begin().await.unwrap();
            let delete = sqlx::query(DELETE_CLIENT).bind(uuid(world.client.id));
            let deleted = delete.execute(&mut *first).await.unwrap();
            assert_eq!(deleted.rows_affected(), 1);
            let confirmation = world.confirm_logout(1);
            commit_when_a_connection_waits(&world.pool, first, &confirmation).await;
            let confirmed = confirmation.await.unwrap();
            assert_eq!(confirmed, Ok(LogoutConfirmed::Gone), "{name}");
            let left = world.store.list_sessions(world.user, at(60)).await;
            assert_eq!(left.unwrap().len(), 1, "{name}");
            // The confirmation did not consume the challenge.
            let claimed = world.store.claim_challenge(challenge.id, at(60)).await;
            assert_eq!(claimed, Ok(true), "{name}");
        });
    }
}
