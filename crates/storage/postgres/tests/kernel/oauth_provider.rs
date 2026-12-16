//! The races of the clients and the resources on Postgres (OAP-11, ARC-6, STO-3).
//!
//! Each call uses a different connection. A test holds the lock of a row, and thus it selects
//! the point at which a batch stops.

use pqauth_core::store::TokenDigest;
use pqauth_oauth_provider::store::{
    ClientAuthMethod, ConsentPolicy, Grants, OAuthProviderStore as _, StoredClient, StoredResource,
    SubjectType, TokenFormat, Written,
};
use pqauth_store_postgres::PgStore;
use pqauth_types::{OAuthClientId, OAuthResourceId, Timestamp};
use sqlx::types::Uuid;
use sqlx::types::time::OffsetDateTime;

use crate::support::{TestDatabase, commit_when_a_connection_waits, run};

const ROTATE: &str = include_str!("../../sql/oauth_provider/client_secret_rotate.sql");
const DELETE_RESOURCE: &str = include_str!("../../sql/oauth_provider/resource_delete.sql");
const SHARE_RESOURCES: &str = include_str!("../../sql/oauth_provider/resources_share.sql");
const CREATE_LINKS: &str = include_str!("../../sql/oauth_provider/client_resources_create.sql");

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

async fn given_resource(store: &PgStore) -> OAuthResourceId {
    let resource = StoredResource {
        id: OAuthResourceId::new(at(0), [1; 10]).unwrap(),
        identifier: String::from("https://api.example.com"),
        name: String::from("API"),
        token_format: TokenFormat::Jwt,
        token_lifetime: None,
        scopes: vec![String::from("project:read")],
        created_at: at(0),
        updated_at: at(0),
    };
    assert_eq!(store.create_resource(&resource).await, Ok(true));
    resource.id
}

fn client(resources: &[OAuthResourceId]) -> StoredClient {
    StoredClient {
        id: OAuthClientId::new(at(0), [1; 10]).unwrap(),
        name: String::from("Web"),
        auth_method: ClientAuthMethod::SecretBasic,
        grants: Grants {
            client_credentials: true,
            ..Grants::default()
        },
        consent_policy: ConsentPolicy::Required,
        subject_type: SubjectType::Public,
        token_format: None,
        token_lifetime: None,
        redirect_uris: Vec::new(),
        post_logout_redirect_uris: Vec::new(),
        scopes: Vec::new(),
        resources: resources.to_vec(),
        created_at: at(0),
        updated_at: at(0),
    }
}

#[test]
fn arc_6_an_update_that_waits_for_a_rotation_of_the_secret_writes_nothing() {
    let database = TestDatabase::migrated("oap_11_rotate");
    run(async {
        let pool = database.pool().await;
        let store = PgStore::new(pool.clone());
        let seen = client(&[]);
        let created = store.create_client(&seen, Some(&digest(1))).await;
        assert_eq!(created, Ok(true));
        // The rotation wrote the new secret, and it did not commit.
        let mut first = pool.begin().await.unwrap();
        let rotated = sqlx::query(ROTATE)
            .bind(uuid(seen.id))
            .bind(time(0))
            .bind([2_u8; 32].as_slice())
            .bind(time(1))
            .execute(&mut *first)
            .await
            .unwrap();
        assert_eq!(rotated.rows_affected(), 1);
        let other = store.clone();
        let before = seen.clone();
        let batch = tokio::task::spawn(async move {
            let new = StoredClient {
                name: String::from("New"),
                updated_at: at(1),
                ..before.clone()
            };
            other.update_client(&before, &new).await
        });
        commit_when_a_connection_waits(&pool, first, &batch).await;
        assert_eq!(batch.await.unwrap(), Ok(Written::Stale));
        let found = store.find_client(seen.id).await.unwrap().unwrap();
        assert_eq!((found.name.as_str(), found.updated_at), ("Web", at(1)));
        assert_eq!(store.has_client_secret(seen.id, &digest(2)).await, Ok(true));
    });
}

#[test]
fn oap_11_a_creation_that_waits_for_the_removal_of_its_resource_writes_nothing() {
    let database = TestDatabase::migrated("oap_11_removal");
    run(async {
        let pool = database.pool().await;
        let store = PgStore::new(pool.clone());
        let resource = given_resource(&store).await;
        let mut first = pool.begin().await.unwrap();
        let delete = sqlx::query(DELETE_RESOURCE).bind(uuid(resource));
        delete.execute(&mut *first).await.unwrap();
        let other = store.clone();
        let batch = tokio::task::spawn(async move {
            let client = client(&[resource]);
            other.create_client(&client, Some(&digest(1))).await
        });
        commit_when_a_connection_waits(&pool, first, &batch).await;
        assert_eq!(batch.await.unwrap(), Ok(false));
        assert_eq!(store.list_clients(None, 9).await, Ok(Vec::new()));
    });
}

#[test]
fn sto_14_a_removal_that_waits_for_a_new_link_to_the_resource_deletes_the_link() {
    let database = TestDatabase::migrated("oap_11_new_link");
    run(async {
        let pool = database.pool().await;
        let store = PgStore::new(pool.clone());
        let resource = given_resource(&store).await;
        let seen = client(&[]);
        let created = store.create_client(&seen, Some(&digest(1))).await;
        assert_eq!(created, Ok(true));
        // The change wrote the link, and it did not commit.
        let mut first = pool.begin().await.unwrap();
        let resources = vec![uuid(resource)];
        let share = sqlx::query(SHARE_RESOURCES).bind(resources.clone());
        share.execute(&mut *first).await.unwrap();
        let link = sqlx::query(CREATE_LINKS).bind(uuid(seen.id));
        link.bind(resources).execute(&mut *first).await.unwrap();
        let other = store.clone();
        let batch = tokio::task::spawn(async move { other.delete_resource(resource).await });
        commit_when_a_connection_waits(&pool, first, &batch).await;
        assert_eq!(batch.await.unwrap(), Ok(true));
        assert_eq!(store.find_client(seen.id).await, Ok(Some(seen)));
    });
}

#[test]
fn oap_11_an_update_that_waits_for_the_removal_of_its_own_resource_gives_stale() {
    let database = TestDatabase::migrated("oap_11_own");
    run(async {
        let pool = database.pool().await;
        let store = PgStore::new(pool.clone());
        let resource = given_resource(&store).await;
        let seen = client(&[resource]);
        let created = store.create_client(&seen, Some(&digest(1))).await;
        assert_eq!(created, Ok(true));
        // The removal deleted the resource and the link, and it did not commit.
        let mut first = pool.begin().await.unwrap();
        let delete = sqlx::query(DELETE_RESOURCE).bind(uuid(resource));
        delete.execute(&mut *first).await.unwrap();
        let other = store.clone();
        let before = seen.clone();
        let batch = tokio::task::spawn(async move {
            let new = StoredClient {
                name: String::from("New"),
                updated_at: at(1),
                ..before.clone()
            };
            other.update_client(&before, &new).await
        });
        commit_when_a_connection_waits(&pool, first, &batch).await;
        assert_eq!(batch.await.unwrap(), Ok(Written::Stale));
        let stored = StoredClient {
            resources: Vec::new(),
            ..seen
        };
        assert_eq!(store.find_client(stored.id).await, Ok(Some(stored)));
    });
}

// `build` refuses the provider without the tokens feature (OAP-11).
#[cfg(feature = "tokens")]
#[test]
fn oap_11_a_change_of_the_name_that_waits_for_the_removal_of_a_resource_changes_the_name() {
    use pqauth_oauth_provider::{
        AuthOAuthProvider as _, ClientChanges, OAuthProviderConfig, OAuthProviderFeature,
    };
    use pqauth_testkit::TestPorts;
    use pqauth_tokens::{TokensConfig, TokensFeature};

    let database = TestDatabase::migrated("oap_11_name");
    run(async {
        let pool = database.pool().await;
        let store = PgStore::new(pool.clone());
        let ports = TestPorts::new();
        let tokens = TokensFeature::new(TokensConfig::new([]), ports.store.clone());
        let provider =
            OAuthProviderFeature::new(OAuthProviderConfig::new("/authorize"), store.clone());
        let auth = pqauth_testkit::builder(&ports)
            .unwrap()
            .feature(tokens)
            .feature(provider)
            .build()
            .unwrap();
        let resource = given_resource(&store).await;
        let seen = client(&[resource]);
        let created = store.create_client(&seen, Some(&digest(1))).await;
        assert_eq!(created, Ok(true));
        let mut first = pool.begin().await.unwrap();
        let delete = sqlx::query(DELETE_RESOURCE).bind(uuid(resource));
        delete.execute(&mut *first).await.unwrap();
        let id = seen.id;
        let change = tokio::task::spawn(async move {
            let changes = ClientChanges {
                name: Some(String::from("New")),
                ..ClientChanges::default()
            };
            auth.oauth_provider().change_client(id, &changes).await
        });
        commit_when_a_connection_waits(&pool, first, &change).await;
        let changed = change.await.unwrap().unwrap();
        assert_eq!((changed.name.as_str(), changed.resources.len()), ("New", 0));
        let found = store.find_client(id).await.unwrap().unwrap();
        let expected = StoredClient {
            name: String::from("New"),
            resources: Vec::new(),
            updated_at: found.updated_at,
            ..seen
        };
        assert_eq!(found, expected);
        assert!(found.updated_at > expected.created_at);
    });
}
