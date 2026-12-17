//! The change of a profile on Postgres: the time of the last change, and the races of two
//! changes (API-9, PLT-2, STO-3).

use pqauth_core::store::StoreError;
use pqauth_core::user::{ProfileChange, ProfileUpdate, User, UserStore as _};
use pqauth_store_postgres::PgStore;
use pqauth_types::{Email, Timestamp, UserId};
use sqlx::PgPool;
use sqlx::types::Uuid;
use tokio::task::JoinHandle;

use crate::support::{TestDatabase, commit_when_connections_wait, run};

type Change = Result<Option<ProfileChange>, StoreError>;

const X: &str = "https://img.example.com/x";
const Y: &str = "https://img.example.com/y";

fn at(seconds: i64) -> Timestamp {
    Timestamp::from_unix_micros(1_796_460_191_000_000 + seconds * 1_000_000).unwrap()
}

/// Writes the user "Ada" with the image `X`, at the time 0.
async fn ada(store: &PgStore) -> UserId {
    let ada = User {
        id: UserId::new(at(0), [1; 10]).unwrap(),
        email: Some(Email::new("ada@example.com")),
        email_verified_at: Some(at(0)),
        name: Some(String::from("Ada")),
    };
    store.create_user(&ada, at(0)).await.unwrap();
    let update = ProfileUpdate {
        name: None,
        image_url: Some(Some(X)),
    };
    let written = store.change_user_profile(ada.id, update, at(0)).await;
    assert!(written.unwrap().is_some());
    ada.id
}

async fn updated_at(pool: &PgPool, user: UserId) -> time::OffsetDateTime {
    sqlx::query_scalar(include_str!("../sql/user_updated_at.sql"))
        .bind(Uuid::parse_str(&user.to_string()).unwrap())
        .fetch_one(pool)
        .await
        .unwrap()
}

#[test]
fn api_9_a_change_with_equal_values_keeps_the_time_of_the_last_change() {
    let database = TestDatabase::migrated("api_9_updated_at");
    run(async {
        let pool = database.pool().await;
        let store = PgStore::new(pool.clone());
        let user = ada(&store).await;
        let before = updated_at(&pool, user).await;
        let update = ProfileUpdate {
            name: Some(Some("Ada")),
            image_url: Some(Some(X)),
        };
        let equal = store.change_user_profile(user, update, at(5)).await;
        assert_eq!(equal.unwrap().unwrap().fields, [""; 0]);
        assert_eq!(updated_at(&pool, user).await, before);
        let update = ProfileUpdate {
            name: Some(Some("Bob")),
            ..update
        };
        let changed = store.change_user_profile(user, update, at(5)).await;
        assert_eq!(changed.unwrap().unwrap().fields, ["name"]);
        let five_seconds = updated_at(&pool, user).await - before;
        assert_eq!(five_seconds.whole_seconds(), 5);
    });
}

/// Holds the user row, and starts the two changes. The first change waits for the row before
/// the second change starts. Then releases the row, and gives the two results.
async fn race(
    pool: &PgPool,
    store: &PgStore,
    user: UserId,
    changes: [ProfileUpdate<'static>; 2],
) -> [Change; 2] {
    let mut held = pool.begin().await.unwrap();
    sqlx::query(include_str!("../sql/user_row_lock.sql"))
        .bind(Uuid::parse_str(&user.to_string()).unwrap())
        .execute(&mut *held)
        .await
        .unwrap();
    let start = |update| -> JoinHandle<Change> {
        let store = store.clone();
        tokio::spawn(async move { store.change_user_profile(user, update, at(5)).await })
    };
    let [first, second] = changes;
    let first = start(first);
    while !first.is_finished() {
        let waits: i64 = sqlx::query_scalar(include_str!("../sql/lock_waits.sql"))
            .fetch_one(pool)
            .await
            .unwrap();
        if waits >= 1 {
            break;
        }
        tokio::task::yield_now().await;
    }
    let tasks = [first, start(second)];
    commit_when_connections_wait(pool, held, 2, &tasks).await;
    let [first, second] = tasks;
    [first.await.unwrap(), second.await.unwrap()]
}

#[test]
fn api_9_a_change_compares_with_the_write_of_a_concurrent_change() {
    let database = TestDatabase::migrated("api_9_profile_race");
    run(async {
        let pool = database.pool().await;
        let store = PgStore::new(pool.clone());
        let user = ada(&store).await;
        let bob = ProfileUpdate {
            name: Some(Some("Bob")),
            image_url: None,
        };
        let ada_and_y = ProfileUpdate {
            name: Some(Some("Ada")),
            image_url: Some(Some(Y)),
        };
        let [first, second] = race(&pool, &store, user, [bob, ada_and_y]).await;
        assert_eq!(first.unwrap().unwrap().fields, ["name"]);
        let second = second.unwrap().unwrap();
        assert_eq!(second.fields, ["name", "image_url"]);
        let stored = store.find_user_profile(user).await.unwrap().unwrap();
        assert_eq!(stored.user.name.as_deref(), Some("Ada"));
        assert_eq!(stored.image_url.as_deref(), Some(Y));
        assert_eq!(second.profile, stored);
    });
}

#[test]
fn plt_2_only_one_of_two_concurrent_equal_changes_tells_the_field() {
    let database = TestDatabase::migrated("plt_2_profile_race");
    run(async {
        let pool = database.pool().await;
        let store = PgStore::new(pool.clone());
        let user = ada(&store).await;
        let bob = ProfileUpdate {
            name: Some(Some("Bob")),
            image_url: None,
        };
        let [first, second] = race(&pool, &store, user, [bob, bob]).await;
        assert_eq!(first.unwrap().unwrap().fields, ["name"]);
        assert_eq!(second.unwrap().unwrap().fields, [""; 0]);
    });
}
