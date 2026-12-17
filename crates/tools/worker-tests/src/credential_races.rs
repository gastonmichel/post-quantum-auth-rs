//! Calls of the credential functions at the same time on D1 (STO-3). Each call is a different
//! request to the Worker. The tests of the SQLite store in
//! `crates/storage/sqlite/tests/kernel/credential_races.rs` give the same results.

use std::cell::RefCell;

use pqauth_core::challenge::{Challenge, ChallengePurpose, ChallengeStore as _};
use pqauth_core::ports::BoxFuture;
use pqauth_core::session::SessionStore as _;
use pqauth_core::store::StoreError;
use pqauth_core::user::{User, UserStore as _};
use pqauth_credentials::store::{
    CompletedReset, CredentialStore as _, EmailChangeStep, PendingEmailChange, PendingSignUp,
    StoredPassword,
};
use pqauth_crypto::password::PasswordHash;
use pqauth_store_d1::D1Store;
use pqauth_store_sqlite::credentials::answer_email_change;
use pqauth_store_sqlite::list::{List, ListStore, Results};
use pqauth_types::{ChallengeId, Email};
use worker::D1Database;

use crate::check::{Check, equal};
use crate::database::count;
use crate::kernel_races::{
    REQUESTS, at, digest, given, one_of, session, session_id, text, user_id,
};
use crate::races::race_of;
use crate::serve::Context;

/// The start of the name of each operation of this module.
pub(crate) const PREFIX: &str = "credential_";

/// The rounds of the test with two links.
const ROUNDS: u8 = 3;

fn challenge_id(n: u8) -> Check<ChallengeId> {
    ChallengeId::new(at(0)?, [n; 10]).map_err(text)
}

/// The open challenge `n` of the user 1. Its secret digest is also `n`.
fn link(n: u8, purpose: ChallengePurpose) -> Check<Challenge> {
    Ok(Challenge {
        id: challenge_id(n)?,
        purpose,
        user_id: Some(user_id(1)?),
        secret_digest: Some(digest(n)),
        attempts: 0,
        max_attempts: 1,
        created_at: at(0)?,
        expires_at: at(1000)?,
        consumed_at: None,
        denied_after_sign_in: None,
    })
}

fn password(n: u8) -> Check<StoredPassword> {
    Ok(StoredPassword {
        hash: PasswordHash::from_phc(&format!("password-{n}")),
        pepper_version: None,
        reset_required_at: None,
        updated_at: at(1)?,
    })
}

/// The pending sign-up `n` and its challenge.
fn sign_up(n: u8) -> Check<(Challenge, PendingSignUp)> {
    let challenge = Challenge {
        user_id: None,
        ..link(n, ChallengePurpose::EmailVerification)?
    };
    let pending = PendingSignUp {
        email: Email::new("Ada@example.com"),
        name: None,
        invitation_digest: None,
        binding_digest: digest(n),
    };
    Ok((challenge, pending))
}

/// Writes a change of the address of the user 1 to `email`. The link to the new address is the
/// challenge `n`, and the link to the old address is the challenge `n + 1`, if `approve` is true.
/// The session 1 asked for the change.
async fn given_email_change(store: &D1Store, n: u8, email: &str, approve: bool) -> Check {
    let verify = link(n, ChallengePurpose::EmailChangeVerify)?;
    let approve = if approve {
        Some(link(n + 1, ChallengePurpose::EmailChangeApprove)?)
    } else {
        None
    };
    let pending = PendingEmailChange {
        user_id: user_id(1)?,
        email: Email::new(email),
        verify: verify.id,
        approve: approve.as_ref().map(|link| link.id),
        session: Some(session_id(1)?),
    };
    let written = store.create_email_change(&pending, &verify, approve.as_ref());
    equal(&written.await, &Ok(()))
}

fn applied(old: &str, new: &str, revoked: &[u8]) -> Check<EmailChangeStep> {
    Ok(EmailChangeStep::Applied {
        old: Some(Email::new(old)),
        new: Email::new(new),
        revoked: revoked
            .iter()
            .map(|n| session_id(*n))
            .collect::<Check<_>>()?,
    })
}

/// Runs the operation of the request `number`, and gives its result as text. A result that only
/// one request can have comes after the number of the request.
pub(crate) async fn call(db: D1Database, operation: &str, number: &str) -> Check<String> {
    let store = D1Store::new(db);
    let number: u8 = number.parse().map_err(text)?;
    let (user, now) = (user_id(1)?, at(1)?);
    let (old, new) = (password(100)?.hash, password(number)?);
    Ok(match operation.trim_start_matches(PREFIX) {
        "reset" => {
            let reset = store.complete_password_reset(challenge_id(1)?, user, &new, now);
            outcome(number, &reset.await, &Ok(None))
        }
        "change" => {
            let change = store.complete_password_change(user, &old, &new, None);
            outcome(number, &change.await, &Ok(None))
        }
        "first" => {
            let first = store.complete_first_password(user, &new, None);
            outcome(number, &first.await, &Err(StoreError::Constraint))
        }
        "rehash" => {
            let rehash = store.rehash_password(user, &old, &new);
            outcome(number, &rehash.await, &Ok(false))
        }
        "renew" => {
            let (challenge, pending) = sign_up(10 + number)?;
            let renew = store.renew_pending_sign_up(challenge_id(1)?, &challenge, &pending);
            outcome(number, &renew.await, &Ok(false))
        }
        // Each request verifies the address, and then it asks for a new link.
        "verify" => {
            let verified = store.mark_email_verified(user, now).await;
            let new = link(10 + number, ChallengePurpose::EmailVerification)?;
            let email = Email::new("user@example.com");
            let renewed = store.renew_verification_link(&new, &email).await;
            text((verified, renewed))
        }
        "answer" => text(store.answer_email_change(user, challenge_id(1)?, now).await),
        // The number after the name is the first link of the round.
        other => {
            let first = other.trim_start_matches("links_").parse::<u8>();
            let link = challenge_id(first.map_err(text)? + number)?;
            text(store.answer_email_change(user, link, now).await)
        }
    })
}

/// Gives the text of `result`. If it is not `lost`, the number of the request comes first.
fn outcome<T: PartialEq + core::fmt::Debug>(number: u8, result: &T, lost: &T) -> String {
    if result == lost {
        text(result)
    } else {
        format!("{number} {result:?}")
    }
}

/// Gives the number of the one request that has the result `won`. Each other request must have
/// the result `lost`.
async fn one_winner<T: core::fmt::Debug>(
    context: &Context,
    operation: &str,
    won: &Result<T, StoreError>,
    lost: &Result<T, StoreError>,
) -> Check<u8> {
    let found = race_of(context, operation, REQUESTS).await?;
    let winner = found.iter().find_map(|result| result.split_once(' '));
    let number = winner.and_then(|(number, _)| number.parse::<u8>().ok());
    let number = number.ok_or_else(|| format!("no winner in {found:?}"))?;
    let won = format!("{number} {won:?}");
    equal(&found, &one_of(&won, &text(lost)))?;
    Ok(number)
}

async fn has_password(store: &D1Store, n: u8) -> Check {
    let stored = store.find_password(user_id(1)?).await.map_err(text)?;
    equal(&stored.map(|stored| stored.hash), &Some(password(n)?.hash))
}

pub(crate) async fn crd_5_one_of_the_resets_with_one_link_at_the_same_time_writes_its_password(
    context: Context,
) -> Check {
    let store = given(&context).await?;
    equal(&store.create_session(&session(1)?).await, &Ok(()))?;
    let reset = link(1, ChallengePurpose::PasswordReset)?;
    equal(&store.create_challenge(&reset).await, &Ok(()))?;
    let done = CompletedReset {
        revoked: vec![session_id(1)?],
        email_verified: true,
    };
    let winner = one_winner(&context, "credential_reset", &Ok(Some(done)), &Ok(None)).await?;
    has_password(&store, winner).await
}

pub(crate) async fn crd_6_one_of_the_password_changes_at_the_same_time_writes_its_password(
    context: Context,
) -> Check {
    let store = given(&context).await?;
    equal(&store.create_session(&session(1)?).await, &Ok(()))?;
    let old = password(100)?;
    equal(&store.create_password(user_id(1)?, &old).await, &Ok(()))?;
    let done = Ok(Some(vec![session_id(1)?]));
    let winner = one_winner(&context, "credential_change", &done, &Ok(None)).await?;
    has_password(&store, winner).await
}

pub(crate) async fn crd_6_one_of_the_first_passwords_at_the_same_time_is_written(
    context: Context,
) -> Check {
    let store = given(&context).await?;
    equal(&store.create_session(&session(1)?).await, &Ok(()))?;
    let done = Ok(vec![session_id(1)?]);
    let refused = Err(StoreError::Constraint);
    let winner = one_winner(&context, "credential_first", &done, &refused).await?;
    has_password(&store, winner).await
}

pub(crate) async fn cry_9_one_of_the_rehashes_at_the_same_time_writes_its_hash(
    context: Context,
) -> Check {
    let store = given(&context).await?;
    let old = password(100)?;
    equal(&store.create_password(user_id(1)?, &old).await, &Ok(()))?;
    let winner = one_winner(&context, "credential_rehash", &Ok(true), &Ok(false)).await?;
    has_password(&store, winner).await
}

pub(crate) async fn crd_4_one_of_the_renewals_of_a_sign_up_at_the_same_time_replaces_it(
    context: Context,
) -> Check {
    let store = given(&context).await?;
    let (challenge, pending) = sign_up(1)?;
    let written = store.replace_pending_sign_up(&challenge, &pending);
    equal(&written.await, &Ok(()))?;
    let winner = one_winner(&context, "credential_renew", &Ok(true), &Ok(false)).await?;
    // The first sign-up and the sign-up of the winner.
    equal(&count(&context.db, "pqauth_pending_sign_ups").await?, &2)?;
    equal(&count(&context.db, "pqauth_challenges").await?, &2)?;
    let newest = store.find_newest_pending_sign_up(&pending.email).await;
    let newest = newest.map_err(text)?.map(|(challenge, _)| challenge.id);
    equal(&newest, &Some(challenge_id(10 + winner)?))
}

pub(crate) async fn crd_4_no_verification_link_is_written_after_a_verification_at_the_same_time(
    context: Context,
) -> Check {
    given(&context).await?;
    let found = race_of(&context, "credential_verify", REQUESTS).await?;
    let expected = one_of("(Ok(true), Ok(false))", "(Ok(false), Ok(false))");
    equal(&found, &expected)?;
    equal(&count(&context.db, "pqauth_challenges").await?, &0)
}

pub(crate) async fn crd_6_one_of_the_answers_with_one_link_of_two_at_the_same_time_claims_it(
    context: Context,
) -> Check {
    let store = given(&context).await?;
    equal(&store.create_session(&session(1)?).await, &Ok(()))?;
    given_email_change(&store, 1, "new@example.com", true).await?;
    let found = race_of(&context, "credential_answer", REQUESTS).await?;
    equal(&found, &one_of("Ok(Waiting)", "Ok(NotClaimed)"))
}

pub(crate) async fn crd_6_one_of_the_answers_with_the_only_link_at_the_same_time_applies_the_change(
    context: Context,
) -> Check {
    let store = given(&context).await?;
    equal(&store.create_session(&session(1)?).await, &Ok(()))?;
    equal(&store.create_session(&session(2)?).await, &Ok(()))?;
    given_email_change(&store, 1, "new@example.com", false).await?;
    let found = race_of(&context, "credential_answer", REQUESTS).await?;
    let done = applied("user@example.com", "new@example.com", &[2])?;
    equal(&found, &one_of(&format!("Ok({done:?})"), "Ok(Replaced)"))
}

/// Each round has a new change. The two requests of a round use the two links at the same time,
/// thus the second one must apply the change.
pub(crate) async fn crd_6_one_of_the_two_links_at_the_same_time_waits_and_the_other_applies_the_change(
    context: Context,
) -> Check {
    let store = given(&context).await?;
    equal(&store.create_session(&session(1)?).await, &Ok(()))?;
    let mut old = "user@example.com".to_owned();
    for round in 1..=ROUNDS {
        let new = format!("new{round}@example.com");
        given_email_change(&store, 10 * round, &new, true).await?;
        let operation = format!("credential_links_{}", 10 * round);
        let found = race_of(&context, &operation, 2).await?;
        let done = applied(&old, &new, &[])?;
        let expected = vec![format!("Ok({done:?})"), "Ok(Waiting)".to_owned()];
        equal(&found, &expected)?;
        old = new;
    }
    Ok(())
}

/// A store that answers the link 2 after its first list. Thus the answer is always between the
/// read of the function and its second list.
struct AnswerAfterRead {
    store: D1Store,
    answer: RefCell<Option<ChallengeId>>,
}

impl ListStore for AnswerAfterRead {
    fn run_list<'a, T: 'a>(
        &'a self,
        list: List<T>,
    ) -> BoxFuture<'a, Result<Results, Result<T, StoreError>>> {
        Box::pin(async move {
            let found = self.store.run_list(list).await;
            let answer = self.answer.take();
            if let (Some(link), Ok(user), Ok(now)) = (answer, user_id(1), at(1)) {
                let step = self.store.answer_email_change(user, link, now).await;
                assert_eq!(step, Ok(EmailChangeStep::Waiting));
            }
            found
        })
    }
}

pub(crate) async fn sto_3_an_answer_reads_again_after_an_answer_with_the_other_link(
    context: Context,
) -> Check {
    let store = given(&context).await?;
    equal(&store.create_session(&session(1)?).await, &Ok(()))?;
    equal(&store.create_session(&session(2)?).await, &Ok(()))?;
    given_email_change(&store, 1, "new@example.com", true).await?;
    let store = AnswerAfterRead {
        store,
        answer: RefCell::new(Some(challenge_id(2)?)),
    };
    let found = answer_email_change(&store, user_id(1)?, challenge_id(1)?, at(1)?).await;
    let expected = applied("user@example.com", "new@example.com", &[2])?;
    equal(&found, &Ok(expected))
}

/// The session and the current address of the change are NULL.
pub(crate) async fn crd_6_an_answer_applies_a_change_with_no_session_and_no_current_address(
    context: Context,
) -> Check {
    let store = given(&context).await?;
    let owner = User {
        id: user_id(2)?,
        email: None,
        email_verified_at: None,
        name: None,
    };
    equal(&store.create_user(&owner, at(0)?).await, &Ok(()))?;
    let verify = Challenge {
        user_id: Some(owner.id),
        ..link(1, ChallengePurpose::EmailChangeVerify)?
    };
    let pending = PendingEmailChange {
        user_id: owner.id,
        email: Email::new("new@example.com"),
        verify: verify.id,
        approve: None,
        session: None,
    };
    let written = store.create_email_change(&pending, &verify, None).await;
    equal(&written, &Ok(()))?;
    let found = store.answer_email_change(owner.id, verify.id, at(1)?).await;
    let expected = EmailChangeStep::Applied {
        old: None,
        new: pending.email,
        revoked: vec![],
    };
    equal(&found, &Ok(expected))
}
