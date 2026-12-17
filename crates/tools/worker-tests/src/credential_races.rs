//! Calls of the credential functions at the same time on D1 (STO-3). Each call is a different
//! request to the Worker. The tests of the SQLite store in
//! `crates/storage/sqlite/tests/kernel/credential_races.rs` give the same results.

use std::cell::{Cell, RefCell};
use std::future::Future;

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
use pqauth_store_sqlite::credentials::{answer_email_change, renew_verification_link};
use pqauth_store_sqlite::list::{List, ListStore, Results};
use pqauth_types::{ChallengeId, Email, Timestamp};
use worker::D1Database;

use crate::check::{Check, equal};
use crate::database::{Batch, Value, clean, count, message, query};
use crate::kernel_races::{
    REQUESTS, at, digest, given, one_of, session, session_id, text, user_id,
};
use crate::races::race_of;
use crate::serve::{Context, database};

/// The start of the name of each operation of this module.
pub(crate) const PREFIX: &str = "credential_";

/// The rounds of a test with more than one race.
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
    given_email_change_of(store, Some(1), n, email, approve).await
}

/// As [`given_email_change`], but the session `session` asked for the change.
async fn given_email_change_of(
    store: &D1Store,
    session: Option<u8>,
    n: u8,
    email: &str,
    approve: bool,
) -> Check {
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
        session: session.map(session_id).transpose()?,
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
        // The requests 3 and 7 only verify the address. Each other request only asks for a link.
        "apart" if number % 4 == 3 => {
            let verified = store.mark_email_verified(user, now).await;
            format!("verify {verified:?}")
        }
        "apart" => {
            let new = link(10 + number, ChallengePurpose::EmailVerification)?;
            let email = Email::new("user@example.com");
            let renewed = store.renew_verification_link(&new, &email).await;
            format!("renew {number} {renewed:?}")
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

/// The end of a verification link, and the time of its claim.
type LinkState = (Timestamp, Option<Timestamp>);

async fn link_state(store: &D1Store, n: u8) -> Check<Option<LinkState>> {
    let purpose = ChallengePurpose::EmailVerification;
    let found = store.find_user_challenge(&digest(n), purpose).await;
    let found = found.map_err(text)?;
    Ok(found.map(|link| (link.expires_at, link.consumed_at)))
}

/// The trigger writes the count of the links at the time of the verification. Thus the test knows
/// that each written link came before the verification.
pub(crate) async fn crd_4_each_verification_link_is_written_before_a_verification_at_the_same_time(
    context: Context,
) -> Check {
    for _ in 0..ROUNDS {
        clean(&context.db).await?;
        let store = given(&context).await?;
        let trigger =
            include_str!("../../../storage/sqlite/tests/sql/verification_count_trigger.sql");
        query(&context.db, trigger, []).await?;
        let found = race_of(&context, "credential_apart", REQUESTS).await?;

        let mut expected = vec!["verify Ok(false)".to_owned(), "verify Ok(true)".to_owned()];
        let (mut written, mut open) = (0, 0);
        for number in [0, 1, 2, 4, 5, 6] {
            let state = link_state(&store, 10 + number).await?;
            if let Some((end, claim)) = state {
                equal(&claim, &None)?;
                written += 1;
                // A later link ends an earlier one at its own time of creation.
                if end == at(1000)? {
                    open += 1;
                } else {
                    equal(&end, &at(0)?)?;
                }
            }
            expected.push(format!("renew {number} Ok({})", state.is_some()));
        }
        expected.sort();
        equal(&found, &expected)?;
        equal(&open, &written.min(1))?;
        let user = store.find_user(user_id(1)?).await.map_err(text)?;
        let user = user.map(|user| (user.email_verified_at, user.name));
        equal(&user, &Some((Some(at(1)?), Some(written.to_string()))))?;
    }
    Ok(())
}

pub(crate) async fn crd_4_a_renewal_after_the_verification_of_the_address_changes_no_row(
    context: Context,
) -> Check {
    let store = given(&context).await?;
    let earlier = link(1, ChallengePurpose::EmailVerification)?;
    equal(&store.create_challenge(&earlier).await, &Ok(()))?;
    let store = ChangeAtFirstList::new(&context, When::Before, |store, _| async move {
        let verified = store.mark_email_verified(user_id(1)?, at(1)?).await;
        equal(&verified, &Ok(true))
    })?;
    let new = link(2, ChallengePurpose::EmailVerification)?;
    let email = Email::new("user@example.com");
    let found = renew_verification_link(&store, &new, &email).await;
    store.changed()?;
    equal(&found, &Ok(false))?;
    let store = store.store;
    equal(&link_state(&store, 1).await?, &Some((at(1000)?, None)))?;
    equal(&link_state(&store, 2).await?, &None)?;
    let user = store.find_user(user_id(1)?).await.map_err(text)?;
    let verified = user.and_then(|user| user.email_verified_at);
    equal(&verified, &Some(at(1)?))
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

/// The place of the change of a [`ChangeAtFirstList`].
#[derive(PartialEq)]
enum When {
    Before,
    After,
}

/// A store that makes one change before or after its first list. The first list of
/// `answer_email_change` is its read. Thus a change after it is always between the read and the
/// second list.
struct ChangeAtFirstList {
    store: D1Store,
    when: When,
    change: RefCell<Option<BoxFuture<'static, Check>>>,
    /// The result of the change. It is an error until the change ran.
    changed: Cell<Check>,
    lists: Cell<u32>,
}

impl ChangeAtFirstList {
    fn new<F: Future<Output = Check> + 'static>(
        context: &Context,
        when: When,
        change: impl FnOnce(D1Store, D1Database) -> F,
    ) -> Check<Self> {
        let open = || database(&context.env, context.index).map_err(message);
        let change = change(D1Store::new(open()?), open()?);
        Ok(Self {
            store: D1Store::new(open()?),
            when,
            change: RefCell::new(Some(Box::pin(change))),
            changed: Cell::new(Err("the change did not run".to_owned())),
            lists: Cell::new(0),
        })
    }

    /// Gives the result of the change.
    fn changed(&self) -> Check {
        self.changed.replace(Ok(()))
    }

    async fn run_change(&self, now: When) {
        if self.when == now {
            let change = self.change.take();
            if let Some(change) = change {
                self.changed.set(change.await);
            }
        }
    }
}

impl ListStore for ChangeAtFirstList {
    fn run_list<'a, T: 'a>(
        &'a self,
        list: List<T>,
    ) -> BoxFuture<'a, Result<Results, Result<T, StoreError>>> {
        Box::pin(async move {
            self.lists.set(self.lists.get() + 1);
            self.run_change(When::Before).await;
            let found = self.store.run_list(list).await;
            self.run_change(When::After).await;
            found
        })
    }
}

/// The change of the address before an answer. Its new address is `new@example.com`.
struct Given {
    /// If the change also has the link 2 to the old address.
    approve: bool,
    /// The session that asked for the change.
    session: Option<u8>,
    /// If the user has the current address `user@example.com`. If not, the address is NULL.
    address: bool,
}

/// The change that most of the tests use.
const ONE_LINK: Given = Given {
    approve: false,
    session: Some(1),
    address: true,
};

/// Makes a new database with the sessions 1 and 2. Answers the link 1 of the change `given_change`,
/// and runs `change` after the read. The result must be `step` after `lists` lists. An attempt has
/// two lists, but the last attempt has only one list if its read finds no change.
async fn answer_with_change<F: Future<Output = Check> + 'static>(
    context: &Context,
    given_change: Given,
    (step, lists): (EmailChangeStep, u32),
    change: impl FnOnce(D1Store, D1Database) -> F,
) -> Check {
    clean(&context.db).await?;
    let store = given(context).await?;
    equal(&store.create_session(&session(1)?).await, &Ok(()))?;
    equal(&store.create_session(&session(2)?).await, &Ok(()))?;
    if !given_change.address {
        remove_address(&context.db).await?;
    }
    let (session, approve) = (given_change.session, given_change.approve);
    given_email_change_of(&store, session, 1, "new@example.com", approve).await?;
    let store = ChangeAtFirstList::new(context, When::After, change)?;
    let found = answer_email_change(&store, user_id(1)?, challenge_id(1)?, at(1)?).await;
    store.changed()?;
    equal(&(found, store.lists.get()), &(Ok(step), lists))
}

/// Runs a write that must change one row.
async fn write_one<const N: usize>(db: &D1Database, sql: &str, values: [Value; N]) -> Check {
    let mut batch = Batch::default();
    let index = batch.add(sql, values);
    equal(&batch.run(db).await?.changes(index)?, &1)
}

/// Removes the current address of the user 1. No function of the store does this.
async fn remove_address(db: &D1Database) -> Check {
    let sql = "UPDATE pqauth_users SET email = NULL, email_normalized = NULL WHERE id = ?";
    write_one(db, sql, [(&user_id(1)?.to_string()).into()]).await
}

/// Writes the session `n` into the change of the user 1. No function of the store does this.
async fn set_session(db: &D1Database, n: u8) -> Check {
    let sql = "UPDATE pqauth_pending_email_changes SET session_id = ? WHERE user_id = ?";
    let (session, user) = (session_id(n)?.to_string(), user_id(1)?.to_string());
    write_one(db, sql, [(&session).into(), (&user).into()]).await
}

pub(crate) async fn sto_3_an_answer_reads_again_after_an_answer_with_the_other_link(
    context: Context,
) -> Check {
    let store = given(&context).await?;
    equal(&store.create_session(&session(1)?).await, &Ok(()))?;
    equal(&store.create_session(&session(2)?).await, &Ok(()))?;
    given_email_change(&store, 1, "new@example.com", true).await?;
    let store = ChangeAtFirstList::new(&context, When::After, |store, _| async move {
        let other = store.answer_email_change(user_id(1)?, challenge_id(2)?, at(1)?);
        equal(&other.await, &Ok(EmailChangeStep::Waiting))
    })?;
    let found = answer_email_change(&store, user_id(1)?, challenge_id(1)?, at(1)?).await;
    store.changed()?;
    let expected = applied("user@example.com", "new@example.com", &[2])?;
    equal(&found, &Ok(expected))?;
    equal(&store.lists.get(), &4)
}

/// The session becomes NULL, a different session, and a session after NULL.
pub(crate) async fn sto_3_an_answer_reads_again_after_a_change_of_the_session_of_the_change(
    context: Context,
) -> Check {
    let keeps = |other: u8| applied("user@example.com", "new@example.com", &[other]);
    answer_with_change(&context, ONE_LINK, (keeps(2)?, 4), |store, _| async move {
        let deleted = store.delete_session(user_id(1)?, session_id(1)?).await;
        equal(&deleted, &Ok(true))
    })
    .await?;
    answer_with_change(&context, ONE_LINK, (keeps(1)?, 4), |_, db| async move {
        set_session(&db, 2).await
    })
    .await?;
    let no_session = Given {
        session: None,
        ..ONE_LINK
    };
    answer_with_change(&context, no_session, (keeps(2)?, 4), |_, db| async move {
        set_session(&db, 1).await
    })
    .await
}

/// The address becomes a different address, NULL, and an address after NULL. The other change of
/// the address has a later time. Thus the link is still open for the answer. It also ends the
/// sessions, thus no session asked for the change.
pub(crate) async fn sto_3_an_answer_reads_again_after_a_change_of_the_current_address(
    context: Context,
) -> Check {
    for address in [true, false] {
        let before = Given {
            address,
            session: None,
            ..ONE_LINK
        };
        let step = applied("other@example.com", "new@example.com", &[])?;
        answer_with_change(&context, before, (step, 4), |store, _| async move {
            let other = Email::new("other@example.com");
            let written = store.set_user_email(user_id(1)?, &other, at(2)?).await;
            equal(&written.map_err(text)?.is_some(), &true)
        })
        .await?;
    }
    let step = EmailChangeStep::Applied {
        old: None,
        new: Email::new("new@example.com"),
        revoked: vec![session_id(2)?],
    };
    answer_with_change(&context, ONE_LINK, (step, 4), |_, db| async move {
        remove_address(&db).await
    })
    .await
}

pub(crate) async fn sto_3_an_answer_reads_again_after_a_change_of_the_new_address(
    context: Context,
) -> Check {
    let step = applied("user@example.com", "other@example.com", &[2])?;
    answer_with_change(&context, ONE_LINK, (step, 4), |_, db| async move {
        let sql = include_str!("../../../storage/sqlite/tests/sql/email_change_set_email.sql");
        let user = user_id(1)?.to_string();
        write_one(&db, sql, ["other@example.com".into(), (&user).into()]).await
    })
    .await
}

/// The deletion also ends the sessions, thus no session asked for the change.
pub(crate) async fn sto_19_an_answer_gives_replaced_after_the_deletion_of_the_user(
    context: Context,
) -> Check {
    let no_session = Given {
        session: None,
        ..ONE_LINK
    };
    let expected = (EmailChangeStep::Replaced, 3);
    answer_with_change(&context, no_session, expected, |store, _| async move {
        equal(&store.delete_user(user_id(1)?, at(1)?).await, &Ok(true))
    })
    .await
}

pub(crate) async fn crd_6_an_answer_gives_replaced_after_a_cancellation_or_a_new_change(
    context: Context,
) -> Check {
    let expected = (EmailChangeStep::Replaced, 3);
    answer_with_change(&context, ONE_LINK, expected, |store, _| async move {
        let canceled = store.cancel_email_change(user_id(1)?, at(1)?).await;
        equal(&canceled, &Ok(()))
    })
    .await?;
    // The new change has one open link, as the earlier change after a claim of its link 1.
    for approve in [false, true] {
        let before = Given {
            approve,
            ..ONE_LINK
        };
        let expected = (EmailChangeStep::Replaced, 3);
        answer_with_change(&context, before, expected, |store, _| async move {
            given_email_change(&store, 3, "new@example.com", false).await
        })
        .await?;
    }
    Ok(())
}

/// No function of the store moves a change to a different user. The two users have no address, thus
/// only the user of the change is different.
pub(crate) async fn crd_6_an_answer_gives_replaced_when_the_change_belongs_to_a_different_user(
    context: Context,
) -> Check {
    let before = Given {
        session: None,
        address: false,
        ..ONE_LINK
    };
    let expected = (EmailChangeStep::Replaced, 3);
    answer_with_change(&context, before, expected, |store, db| async move {
        let other = User {
            id: user_id(2)?,
            email: None,
            email_verified_at: None,
            name: None,
        };
        equal(&store.create_user(&other, at(0)?).await, &Ok(()))?;
        let sql = "UPDATE pqauth_pending_email_changes SET user_id = ?";
        write_one(&db, sql, [(&user_id(2)?.to_string()).into()]).await
    })
    .await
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
