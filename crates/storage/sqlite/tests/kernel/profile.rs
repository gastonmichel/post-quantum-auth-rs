//! The change of a profile on SQLite: the time of the last change (API-9).

use pqauth_core::user::{ProfileUpdate, User, UserStore as _};
use pqauth_store_sqlite::SqliteStore;
use pqauth_types::{Email, Timestamp, UserId};
use sqlx::SqlitePool;

use crate::support::{memory_pool, run};

fn at(seconds: i64) -> Timestamp {
    Timestamp::from_unix_micros(1_796_460_191_000_000 + seconds * 1_000_000).unwrap()
}

async fn updated_at(pool: &SqlitePool, user: UserId) -> i64 {
    sqlx::query_scalar(include_str!("../sql/user_updated_at.sql"))
        .bind(user.to_string())
        .fetch_one(pool)
        .await
        .unwrap()
}

#[test]
fn api_9_a_change_with_equal_values_keeps_the_time_of_the_last_change() {
    run(async {
        let pool = memory_pool().await;
        let store = SqliteStore::new(pool.clone());
        store.migrate(at(0)).await.unwrap();
        let ada = User {
            id: UserId::new(at(0), [1; 10]).unwrap(),
            email: Some(Email::new("ada@example.com")),
            email_verified_at: Some(at(0)),
            name: Some(String::from("Ada")),
        };
        store.create_user(&ada, at(0)).await.unwrap();
        let update = ProfileUpdate {
            name: Some(Some("Ada")),
            image_url: Some(None),
        };
        let equal = store.change_user_profile(ada.id, update, at(5)).await;
        assert_eq!(equal.unwrap().unwrap().fields, [""; 0]);
        assert_eq!(updated_at(&pool, ada.id).await, at(0).unix_micros());
        let update = ProfileUpdate {
            name: Some(Some("Bob")),
            ..update
        };
        let changed = store.change_user_profile(ada.id, update, at(5)).await;
        assert_eq!(changed.unwrap().unwrap().fields, ["name"]);
        assert_eq!(updated_at(&pool, ada.id).await, at(5).unix_micros());
    });
}
