//! The races of the authorization code and the consents on Postgres (OAP-7, ARC-6, STO-3).
//!
//! Each test starts a change in a transaction, and then it starts a decision. The decision waits
//! for the lock of the change. After the commit, the decision must see the change.

use pqauth_core::challenge::{Challenge, ChallengePurpose};
use pqauth_core::session::{Session, SessionRows, SessionStore as _};
use pqauth_core::store::{StoreError, TokenDigest};
use pqauth_core::user::{User, UserStore as _};
use pqauth_oauth_provider::store::{
    Approval, Approved, AuthorizationCode, AuthorizationRequest, ClientAuthMethod, ConsentPolicy,
    ConsentStep, Grants, OAuthProviderStore as _, StoredClient, StoredConsent, StoredResource,
    SubjectType, TokenFormat,
};
use pqauth_store_postgres::PgStore;
use pqauth_types::{
    ChallengeId, OAuthClientId, OAuthConsentId, OAuthResourceId, SessionId, Timestamp, UserId,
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
