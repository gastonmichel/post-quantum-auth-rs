//! Calls of `TwoFactorStore` at the same time, on a database file with more than one connection
//! (TFA-4, STO-3).

use pqauth_core::user::{User, UserStore as _};
use pqauth_crypto::mac::Tag;
use pqauth_crypto::seal::Sealed;
use pqauth_store_sqlite::SqliteStore;
use pqauth_two_factor::store::{
    NewRecoveryCode, StoredTotp, TotpAlgorithm, TotpStatus, TwoFactorStore as _,
};
use pqauth_types::{EnrollmentId, RecoveryCodeId, Timestamp, UserId};

use crate::support::{TestFile, run};

#[test]
fn tfa_4_one_of_two_uses_of_a_code_at_the_same_time_gets_it() {
    let file = TestFile::new("recovery-code");
    run(async {
        let pool = file.pool().await;
        let store = SqliteStore::new(pool.clone());
        let now = Timestamp::from_unix_micros(1_796_460_191_000_000).unwrap();
        store.migrate(now).await.unwrap();
        let user = UserId::new(now, [1; 10]).unwrap();
        let row = User {
            id: user,
            email: None,
            email_verified_at: None,
            name: None,
        };
        store.create_user(&row, now).await.unwrap();
        let totp = StoredTotp {
            user_id: user,
            enrollment: EnrollmentId::new(now, [2; 10]).unwrap(),
            secret: Sealed::from_bytes(&[1, 1, 0, 0, 0, 7, 9, 9]),
            algorithm: TotpAlgorithm::Sha256,
            status: TotpStatus::Active,
            last_step: None,
            created_at: now,
            confirmed_at: Some(now),
        };
        let codes = [3, 4].map(|n| NewRecoveryCode {
            id: RecoveryCodeId::new(now, [n; 10]).unwrap(),
            mac: Tag::new(1, [n; 32]),
            created_at: now,
        });
        assert_eq!(store.import_totp(&totp, &codes).await, Ok(true));

        // Two tasks, each one with its own connection.
        let calls = [(); 2].map(|()| {
            let store = store.clone();
            tokio::spawn(async move {
                let mac = Tag::new(1, [3; 32]);
                store.use_recovery_code(user, &mac, now).await
            })
        });
        let mut found = Vec::new();
        for using in calls {
            found.push(using.await.unwrap().unwrap());
        }
        found.sort_unstable();
        assert_eq!(found, [None, Some(1)]);
        assert_eq!(store.count_recovery_codes(user).await, Ok(1));
        pool.close().await;
    });
}
