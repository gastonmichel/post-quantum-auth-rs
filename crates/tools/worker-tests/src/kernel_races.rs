//! Calls of the kernel functions at the same time on D1 (STO-3). Each call is a different request
//! to the Worker. The tests of the SQLite store in `crates/storage/sqlite/tests/kernel/races.rs`
//! give the same results. One more test examines a change that no result of a function shows.

use pqauth_core::challenge::{Challenge, ChallengePurpose, ChallengeStore as _};
use pqauth_core::session::{
    AuthMethod, MethodRecord, Rotation, Session, SessionRows, SessionStore as _, Strength,
};
use pqauth_core::store::{StoreError, TokenDigest};
use pqauth_core::user::{ProfileUpdate, User, UserStore as _};
use pqauth_store_d1::D1Store;
use pqauth_types::{ChallengeId, Email, SessionId, Timestamp, UserId};
use worker::D1Database;

use crate::applied::migrate;
use crate::check::{Check, equal};
use crate::database::{count, message, query};
use crate::races::race_of;
use crate::seed::NOW;
use crate::serve::{Context, database};

/// The count of the requests at the same time.
pub(crate) const REQUESTS: u64 = 8;

/// The start of the name of each operation of this module.
pub(crate) const PREFIX: &str = "kernel_";

pub(crate) fn text(error: impl core::fmt::Debug) -> String {
    format!("{error:?}")
}

pub(crate) fn at(micros: i64) -> Check<Timestamp> {
    Timestamp::from_unix_micros(NOW + micros).map_err(text)
}

pub(crate) fn user_id(n: u8) -> Check<UserId> {
    UserId::new(at(0)?, [n; 10]).map_err(text)
}

pub(crate) fn user(n: u8, email: &str) -> Check<User> {
    Ok(User {
        id: user_id(n)?,
        email: Some(Email::new(email)),
        email_verified_at: None,
        name: None,
    })
}

fn challenge_id() -> Check<ChallengeId> {
    ChallengeId::new(at(0)?, [1; 10]).map_err(text)
}

pub(crate) fn session_id(n: u8) -> Check<SessionId> {
    SessionId::new(at(0)?, [n; 10]).map_err(text)
}

pub(crate) fn digest(n: u8) -> TokenDigest {
    TokenDigest::from_bytes([n; 32])
}

/// The session `n` of the user 1. Its digest is also `n`.
pub(crate) fn session(n: u8) -> Check<SessionRows> {
    let now = at(0)?;
    Ok(SessionRows {
        session: Session {
            id: session_id(n)?,
            user_id: user_id(1)?,
            created_at: now,
            last_seen_at: now,
            idle_expires_at: at(1000)?,
            absolute_expires_at: at(1000)?,
            authenticated_at: now,
            assurance: 1,
            fresh_assurance: 1,
            classical: false,
            persistent: false,
            ip: None,
            user_agent: None,
        },
        token_digest: digest(n),
        methods: Vec::new(),
    })
}

/// Runs the operation of the request `number`, and gives its result as text.
pub(crate) async fn call(db: D1Database, operation: &str, number: &str) -> Check<String> {
    let store = D1Store::new(db);
    let number: u8 = number.parse().map_err(text)?;
    let now = at(1)?;
    match operation.trim_start_matches(PREFIX) {
        "claim" => Ok(text(store.claim_challenge(challenge_id()?, now).await)),
        // Each request has its own new digest and its own method time.
        "rotate" => {
            let rotation = Rotation {
                new_digest: digest(100 + number),
                authenticated_at: now,
                assurance: 2,
                fresh_assurance: 2,
                classical: false,
                method: Some(MethodRecord {
                    method: AuthMethod::Totp,
                    strength: Strength::Symmetric,
                    at: at(i64::from(number))?,
                }),
            };
            let old = digest(1);
            let rotated = store.rotate_session(session_id(1)?, &old, &rotation);
            // The winner also gives its number.
            Ok(match rotated.await {
                Ok(true) => format!("Ok({number})"),
                other => text(other),
            })
        }
        // Each request has its own identifier, and all of them have one address.
        "create" => {
            let new = user(10 + number, "Ada@example.com")?;
            Ok(text(store.create_user(&new, now).await))
        }
        "profile" => {
            let update = ProfileUpdate {
                name: Some(Some("Ada")),
                image_url: None,
            };
            let changed = store.change_user_profile(user_id(1)?, update, now).await;
            Ok(text(
                changed.map(|change| change.map(|change| change.fields)),
            ))
        }
        "email" => {
            let email = Email::new(format!("new{number}@example.com"));
            let replaced = store.set_user_email(user_id(1)?, &email, now).await;
            let Ok(Some((Some(old), _))) = replaced else {
                return Err(text(replaced));
            };
            Ok(old.as_str().to_owned())
        }
        "mark" => Ok(text(store.delete_user(user_id(1)?, now).await)),
        // The first request deletes the user. Each other request writes a session.
        "delete" if number == 0 => {
            equal(&store.delete_user(user_id(1)?, now).await, &Ok(true))?;
            Ok("deleted".to_owned())
        }
        "delete" => match store.create_session(&session(number)?).await {
            Ok(()) | Err(StoreError::Deleted) => Ok("session".to_owned()),
            Err(error) => Err(text(error)),
        },
        _ => Err(format!("no operation {operation}")),
    }
}

/// Makes the tables and the user 1 with the address `user@example.com`.
pub(crate) async fn given(context: &Context) -> Check<D1Store> {
    migrate(&context.db).await?;
    let store = D1Store::new(database(&context.env, context.index).map_err(message)?);
    let first = user(1, "user@example.com")?;
    equal(&store.create_user(&first, at(0)?).await, &Ok(()))?;
    Ok(store)
}

/// Gives a sorted list with one time `one`, and `other` for each other request.
pub(crate) fn one_of(one: &str, other: &str) -> Vec<String> {
    let mut expected = vec![one.to_owned()];
    expected.extend((1..REQUESTS).map(|_| other.to_owned()));
    expected.sort();
    expected
}

pub(crate) async fn arc_6_one_of_the_claims_at_the_same_time_wins(context: Context) -> Check {
    let store = given(&context).await?;
    let challenge = Challenge {
        id: challenge_id()?,
        purpose: ChallengePurpose::PasswordReset,
        user_id: Some(user_id(1)?),
        secret_digest: None,
        attempts: 0,
        max_attempts: 1,
        created_at: at(0)?,
        expires_at: at(1000)?,
        consumed_at: None,
        denied_after_sign_in: None,
    };
    equal(&store.create_challenge(&challenge).await, &Ok(()))?;
    let found = race_of(&context, "kernel_claim", REQUESTS).await?;
    equal(&found, &one_of("Ok(true)", "Ok(false)"))
}

pub(crate) async fn ses_3_one_of_the_rotations_at_the_same_time_writes_its_digest_and_its_method(
    context: Context,
) -> Check {
    let store = given(&context).await?;
    equal(&store.create_session(&session(1)?).await, &Ok(()))?;
    let found = race_of(&context, "kernel_rotate", REQUESTS).await?;
    let (won, lost): (Vec<_>, Vec<_>) = found.into_iter().partition(|text| text != "Ok(false)");
    equal(&(won.len(), lost.len()), &(1, 7))?;
    let winner = won.concat();
    let winner = winner.trim_start_matches("Ok(").trim_end_matches(')');
    let winner: u8 = winner.parse().map_err(text)?;
    let rotated = store.find_session(&digest(100 + winner), at(2)?).await;
    equal(&rotated.map(|found| found.is_some()), &Ok(true))?;
    let listed = store.list_sessions(user_id(1)?, at(2)?).await;
    let methods = listed.map_err(text)?.into_iter().flat_map(|row| row.1);
    let times: Vec<_> = methods.map(|method| method.at).collect();
    equal(&times, &vec![at(i64::from(winner))?])
}

pub(crate) async fn sto_3_one_of_the_users_with_one_address_at_the_same_time_is_written(
    context: Context,
) -> Check {
    given(&context).await?;
    let found = race_of(&context, "kernel_create", REQUESTS).await?;
    equal(&found, &one_of("Ok(())", "Err(Constraint)"))?;
    // The user of `given` and one new user. No principal is there without its user.
    equal(&count(&context.db, "pqauth_users").await?, &2)?;
    equal(&count(&context.db, "pqauth_principals").await?, &2)
}

pub(crate) async fn plt_2_one_of_the_equal_changes_at_the_same_time_tells_the_field(
    context: Context,
) -> Check {
    given(&context).await?;
    let found = race_of(&context, "kernel_profile", REQUESTS).await?;
    equal(&found, &one_of("Ok(Some([\"name\"]))", "Ok(Some([]))"))
}

pub(crate) async fn crd_6_each_change_of_the_address_at_the_same_time_gives_a_different_old_address(
    context: Context,
) -> Check {
    let store = given(&context).await?;
    let mut found = race_of(&context, "kernel_email", REQUESTS).await?;
    let last = store.find_user(user_id(1)?).await.map_err(text)?;
    let last = last.and_then(|user| user.email).ok_or("no address")?;
    // Each new address is there one time: a later change replaced it, or it is the last one.
    found.push(last.as_str().to_owned());
    found.sort();
    let mut expected: Vec<_> = (0..REQUESTS)
        .map(|n| format!("new{n}@example.com"))
        .collect();
    expected.push("user@example.com".to_owned());
    equal(&found, &expected)
}

pub(crate) async fn sto_19_no_session_stays_when_a_delete_and_sign_ins_occur_at_the_same_time(
    context: Context,
) -> Check {
    given(&context).await?;
    race_of(&context, "kernel_delete", REQUESTS).await?;
    equal(&count(&context.db, "pqauth_sessions").await?, &0)
}

pub(crate) async fn sto_19_one_of_the_deletes_at_the_same_time_marks_the_user(
    context: Context,
) -> Check {
    given(&context).await?;
    let found = race_of(&context, "kernel_mark", REQUESTS).await?;
    equal(&found, &one_of("Ok(true)", "Ok(false)"))
}

/// The test of the SQLite store is in `crates/storage/sqlite/tests/kernel/profile.rs`.
pub(crate) async fn api_9_a_change_with_equal_values_keeps_the_time_of_the_last_change(
    context: Context,
) -> Check {
    let store = given(&context).await?;
    let ada = ProfileUpdate {
        name: Some(Some("Ada")),
        image_url: Some(None),
    };
    // The second change has equal values.
    for (time, fields) in [(5, vec!["name"]), (6, vec![])] {
        let changed = store
            .change_user_profile(user_id(1)?, ada, at(time)?)
            .await
            .map_err(text)?;
        equal(&changed.map(|change| change.fields), &Some(fields))?;
        let sql = include_str!("../../../storage/sqlite/tests/sql/user_updated_at.sql");
        let rows = query(&context.db, sql, [user_id(1)?.to_string().as_str().into()]).await?;
        let found = rows.first().and_then(|row| row.get("updated_at")?.as_i64());
        equal(&found, &Some(at(5)?.unix_micros()))?;
    }
    Ok(())
}
