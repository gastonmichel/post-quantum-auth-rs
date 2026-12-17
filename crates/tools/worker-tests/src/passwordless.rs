//! The passwordless cases of the conformance suite on D1 (QA-3), with no change of a case.
//!
//! The module also has the calls of the passwordless functions at the same time (STO-3). The tests
//! of the SQLite store in `crates/storage/sqlite/tests/kernel/passwordless.rs` give the same
//! results.

use pqauth_core::challenge::{Challenge, ChallengePurpose, ChallengeStore as _};
use pqauth_core::session::{AuthMethod, MethodRecord, Rotation, SessionStore as _, Strength};
use pqauth_core::store::StoreError;
use pqauth_core::user::UserStore as _;
use pqauth_crypto::mac::Tag;
use pqauth_passwordless::store::{Handoff, PasswordlessStore as _, PendingEmailSignIn, StoredCode};
use pqauth_store_d1::D1Store;
use pqauth_types::{ChallengeId, Email};
use worker::D1Database;

use crate::check::{Check, equal};
use crate::kernel::cases;
use crate::kernel_races::{
    REQUESTS, at, digest, given, one_of, session, session_id, text, user_id,
};
use crate::races::race_of;
use crate::serve::Context;

/// The start of the name of each operation of this module.
pub(crate) const PREFIX: &str = "passwordless_";

/// The address of the user of the tests.
const ADDRESS: &str = "user@example.com";

/// The number of the request that does a different operation. It is in the middle. Thus other
/// requests can occur before it and after it.
const MIDDLE: u8 = 4;

cases! { qa_3_d1_runs_each_case_of_the_passwordless_suite, PASSWORDLESS_CASES;
    pwl_1_replace_email_sign_in_then_find_gives_both_rows,
    sto_18_an_email_sign_in_with_null_columns_reads_back_with_none,
    pwl_1_find_email_sign_in_gives_none_for_a_challenge_with_no_flow_row,
    sto_3_an_email_sign_in_with_a_duplicate_secret_digest_writes_nothing,
    pwl_1_replace_email_sign_in_leaves_only_the_newest_challenge_of_the_address_active,
    pwl_1_concurrent_replacements_of_one_address_leave_one_active_challenge,
    pwl_1_a_replaced_challenge_cannot_be_claimed_at_an_earlier_time,
    ses_11_deny_sign_ins_marks_each_email_sign_in_of_the_user,
    pwl_1_deny_email_sign_ins_marks_only_the_email_sign_ins_of_the_user,
    pwl_1_ses_11_deny_email_sign_ins_marks_a_claimed_challenge_after_its_expiry,
    ses_11_delete_user_ends_the_email_sign_ins_of_the_user,
    sto_19_find_email_sign_in_gives_none_for_a_deleted_user,
    sto_14_deleting_the_challenge_deletes_the_email_sign_in,
    cry_7_the_kernel_claims_and_counts_an_email_sign_in_challenge,
    pwl_1_find_user_by_email_compares_the_lowercase_form,
    pwl_3_mark_email_verified_keeps_an_earlier_time,
    pwl_1_mark_email_verified_needs_the_address_of_the_challenge,
    pwl_3_find_deleted_user_by_email_gives_only_a_deleted_user,
    sto_19_count_purge_counts_the_email_sign_ins_of_a_deleted_user,
    pwl_7_replace_handoff_then_find_gives_the_source_session,
    pwl_7_a_new_code_replaces_the_earlier_code_of_the_session,
    pwl_7_concurrent_requests_of_one_session_leave_one_open_code,
    pwl_7_a_code_needs_a_valid_source_session,
    pwl_7_find_handoff_gives_only_an_open_code,
    pwl_7_find_handoff_gives_none_without_a_valid_source_session,
    pwl_7_an_exchange_writes_the_session_one_time,
    pwl_7_concurrent_exchanges_give_one_session,
    pwl_7_an_exchange_without_a_valid_source_session_writes_nothing,
    pwl_7_an_exchange_after_the_expiry_of_the_code_writes_nothing,
    sto_3_an_exchange_with_a_duplicate_token_digest_keeps_the_code,
    pwl_7_ses_11_a_deny_closes_the_code_and_keeps_the_session,
    sto_19_count_purge_counts_the_handoffs_of_a_deleted_user,
    ses_5_replace_step_up_then_find_gives_the_challenge_and_the_session,
    ses_5_a_sign_in_link_and_a_handoff_code_are_not_step_up_links,
    ses_5_a_new_step_up_link_ends_the_earlier_link_of_the_session,
    ses_5_concurrent_step_up_requests_of_one_session_leave_one_link,
    ses_5_a_step_up_link_needs_a_valid_session_and_the_verified_address,
    ses_5_a_step_up_completion_rotates_the_token_one_time,
    ses_5_concurrent_step_up_completions_rotate_one_time,
    ses_5_a_step_up_completion_that_does_not_apply_writes_nothing,
    ses_5_a_step_up_completion_after_the_end_of_the_session_writes_nothing,
    ses_5_ses_11_a_deny_ends_the_step_up_link_and_keeps_the_session,
    ses_5_a_change_of_the_address_and_a_deletion_end_the_step_up_link,
    sto_19_count_purge_counts_the_step_up_links_of_a_deleted_user,
    tfa_6_a_new_sign_in_code_replaces_the_earlier_code_of_the_challenge,
    tfa_6_a_sign_in_code_needs_an_open_challenge_and_the_verified_address,
    tfa_6_concurrent_codes_of_one_sign_in_leave_one_code,
    tfa_6_the_cleanup_of_a_challenge_deletes_its_code,
    tfa_6_a_new_step_up_code_ends_the_earlier_code_of_the_session,
    tfa_6_a_step_up_code_and_a_step_up_link_stay_separate,
    tfa_6_concurrent_step_up_codes_of_one_session_leave_one_code,
    tfa_6_a_step_up_code_needs_a_valid_session_and_the_verified_address,
    tfa_6_a_deny_a_new_address_and_a_deletion_end_the_step_up_code,
    sto_19_count_purge_counts_the_second_factor_codes_of_a_deleted_user,
}

fn challenge_id(n: u8) -> Check<ChallengeId> {
    ChallengeId::new(at(0)?, [n; 10]).map_err(text)
}

/// The challenge `n` of the user 1. Its secret digest is also `n`. One wrong answer ends it.
fn challenge(n: u8, purpose: ChallengePurpose) -> Check<Challenge> {
    Ok(Challenge {
        id: challenge_id(n)?,
        purpose,
        user_id: Some(user_id(1)?),
        secret_digest: Some(digest(n)),
        attempts: 0,
        max_attempts: 1,
        created_at: at(0)?,
        expires_at: at(900)?,
        consumed_at: None,
        denied_after_sign_in: None,
    })
}

/// The code of the request `n` for [`ADDRESS`]. The version of its key is also `n`.
fn code(n: u8) -> Check<StoredCode> {
    Ok(StoredCode {
        email: Email::new(ADDRESS),
        code: Tag::new(u32::from(n), [n; 32]),
        expires_at: at(900)?,
    })
}

/// The rotation of the request `n`. Its new token digest is `100 + n`.
fn rotation(n: u8) -> Check<Rotation> {
    Ok(Rotation {
        new_digest: digest(100 + n),
        authenticated_at: at(1)?,
        assurance: 1,
        fresh_assurance: 1,
        classical: false,
        method: Some(MethodRecord {
            method: AuthMethod::EmailLink,
            strength: Strength::Symmetric,
            at: at(i64::from(n))?,
        }),
    })
}

/// Completes the step-up link 50 of the session 1, whose token digest is `old`.
async fn complete(store: &D1Store, old: u8, new: u8) -> Result<Result<bool, StoreError>, String> {
    let (source, rotation) = (session(1)?.session, rotation(new)?);
    let old = digest(old);
    let completed = store.complete_step_up(challenge_id(50)?, &source, &old, &rotation, at(1)?);
    Ok(completed.await)
}

/// Runs the operation of the request `n`. A call that wins gives the text `Ok(Some(<n>))`, and a
/// call that loses gives the text `Ok(None)`.
pub(crate) async fn call(db: D1Database, operation: &str, number: &str) -> Check<String> {
    let store = D1Store::new(db);
    let n: u8 = number.parse().map_err(text)?;
    let (user, source, now) = (user_id(1)?, session_id(1)?, at(1)?);
    let operation = operation.trim_start_matches(PREFIX);
    // Only one exchange can win. Thus the revocation must be able to occur before all of them.
    let revocation = if operation == "exchange_revoke" {
        0
    } else {
        MIDDLE
    };
    let done = match operation {
        "email" => {
            let pending = PendingEmailSignIn {
                email: Email::new(ADDRESS),
                name: None,
                persistent: false,
                binding_digest: digest(n),
                code: None,
            };
            let row = challenge(n, ChallengePurpose::EmailSignIn)?;
            return Ok(text(store.replace_email_sign_in(&row, &pending).await));
        }
        // The request `MIDDLE` does a different operation.
        "verify" if n == MIDDLE => {
            let new = Email::new("new@example.com");
            let replaced = store.set_user_email(user, &new, at(7)?).await;
            return Ok(text(replaced.map(|old| old.is_some())));
        }
        "verify" => {
            let email = Email::new(ADDRESS);
            store.mark_email_verified(user, &email, now).await
        }
        "handoff" | "step_up" | "step_up_code" | "exchange_revoke" if n == revocation => {
            let deleted = store.delete_sessions(user, None).await;
            return Ok(format!("{} sessions", deleted.map_err(text)?.len()));
        }
        "exchange" | "exchange_revoke" => {
            let new = session(100 + n)?;
            store
                .exchange_handoff(challenge_id(50)?, source, &new, now)
                .await
        }
        "handoff" => {
            let row = challenge(n, ChallengePurpose::Handoff)?;
            let handoff = Handoff {
                session_id: source,
                code_challenge: [n; 32],
            };
            store.replace_handoff(&row, &handoff).await
        }
        "step_up" => {
            let row = challenge(n, ChallengePurpose::StepUp)?;
            let email = Email::new(ADDRESS);
            store.replace_step_up(&row, source, &email).await
        }
        "step_up_code" => {
            let row = challenge(n, ChallengePurpose::StepUp)?;
            store.replace_step_up_code(&row, source, &code(n)?).await
        }
        "rotate" if n.is_multiple_of(2) => {
            store
                .rotate_session(source, &digest(1), &rotation(n)?)
                .await
        }
        "complete" | "rotate" => complete(&store, 1, n).await?,
        "code" if n == MIDDLE => {
            return Ok(text(store.count_failure(challenge_id(50)?, now).await));
        }
        "code" => {
            let code = code(n)?;
            store
                .replace_sign_in_code(challenge_id(50)?, user, &code, now)
                .await
        }
        _ => return Err(format!("no operation {operation}")),
    };
    Ok(text(done.map(|won| won.then_some(n))))
}

/// Makes the user 1 with a verified address, and the session 1.
async fn given_session(context: &Context) -> Check<D1Store> {
    let store = given(context).await?;
    let email = Email::new(ADDRESS);
    let verified = store.mark_email_verified(user_id(1)?, &email, at(0)?).await;
    equal(&verified, &Ok(true))?;
    equal(&store.create_session(&session(1)?).await, &Ok(()))?;
    Ok(store)
}

/// Writes the handoff code 50 of the session 1.
async fn given_handoff(store: &D1Store) -> Check {
    let handoff = Handoff {
        session_id: session_id(1)?,
        code_challenge: [5; 32],
    };
    let row = challenge(50, ChallengePurpose::Handoff)?;
    equal(&store.replace_handoff(&row, &handoff).await, &Ok(true))
}

/// Writes the step-up link 50 of the session 1.
async fn given_step_up(store: &D1Store) -> Check {
    let row = challenge(50, ChallengePurpose::StepUp)?;
    let email = Email::new(ADDRESS);
    let written = store.replace_step_up(&row, session_id(1)?, &email).await;
    equal(&written, &Ok(true))
}

/// Gives the numbers of the calls that won. Each other text must be `Ok(None)`.
fn winners(found: &[String]) -> Check<Vec<u8>> {
    let mut winners = Vec::new();
    for text in found.iter().filter(|text| *text != "Ok(None)") {
        let number = text.strip_prefix("Ok(Some(");
        let number = number.and_then(|text| text.strip_suffix("))"));
        winners.push(number.and_then(|n| n.parse().ok()).ok_or(text.clone())?);
    }
    Ok(winners)
}

/// Runs an operation whose request [`MIDDLE`] is different, and has one of the results `middle`.
/// Gives the result of that request and the winners of the other requests.
async fn race_with_middle(
    context: &Context,
    operation: &str,
    middle: &[&str],
) -> Check<(String, Vec<u8>)> {
    let mut found = race_of(context, operation, REQUESTS).await?;
    let at = found
        .iter()
        .position(|text| middle.contains(&text.as_str()));
    let middle = found.remove(at.ok_or_else(|| text(&found))?);
    equal(&found.len(), &7)?;
    Ok((middle, winners(&found)?))
}

pub(crate) async fn pwl_1_each_email_sign_in_at_the_same_time_is_written_and_one_stays_open(
    context: Context,
) -> Check {
    let store = given(&context).await?;
    let found = race_of(&context, "passwordless_email", REQUESTS).await?;
    equal(&found, &vec!["Ok(())".to_owned(); 8])?;
    let mut claims = Vec::new();
    for n in 0..8 {
        claims.push(text(store.claim_challenge(challenge_id(n)?, at(1)?).await));
    }
    claims.sort();
    equal(&claims, &one_of("Ok(true)", "Ok(false)"))
}

pub(crate) async fn pwl_1_a_new_address_ends_the_verification_of_the_old_address_at_the_same_time(
    context: Context,
) -> Check {
    let store = given(&context).await?;
    race_with_middle(&context, "passwordless_verify", &["Ok(true)"]).await?;
    let user = store.find_user(user_id(1)?).await.map_err(text)?;
    let user = user.ok_or("no user")?;
    equal(&user.email, &Some(Email::new("new@example.com")))?;
    equal(&user.email_verified_at, &Some(at(7)?))?;
    // The old address is not the address of the user.
    let old = Email::new(ADDRESS);
    let verified = store.mark_email_verified(user.id, &old, at(8)?).await;
    equal(&verified, &Ok(false))
}

pub(crate) async fn pwl_7_one_of_the_handoff_exchanges_at_the_same_time_writes_its_session(
    context: Context,
) -> Check {
    let store = given_session(&context).await?;
    given_handoff(&store).await?;
    let found = race_of(&context, "passwordless_exchange", REQUESTS).await?;
    let won = winners(&found)?;
    equal(&(found.len(), won.len()), &(8, 1))?;
    let mut expected = vec![session_id(1)?];
    for n in won {
        expected.push(session_id(100 + n)?);
    }
    let listed = store.list_sessions(user_id(1)?, at(2)?).await;
    let mut listed: Vec<_> = listed.map_err(text)?.iter().map(|row| row.0.id).collect();
    listed.sort_unstable();
    equal(&listed, &expected)
}

pub(crate) async fn pwl_7_no_session_stays_when_a_revocation_and_exchanges_occur_at_the_same_time(
    context: Context,
) -> Check {
    let store = given_session(&context).await?;
    given_handoff(&store).await?;
    let operation = "passwordless_exchange_revoke";
    let revoked = ["1 sessions", "2 sessions"];
    let (revoked, won) = race_with_middle(&context, operation, &revoked).await?;
    // The revocation deletes the source session, and the new session if an exchange was first.
    equal(&revoked, &format!("{} sessions", 1 + won.len()))?;
    equal(
        &store.list_sessions(user_id(1)?, at(2)?).await,
        &Ok(Vec::new()),
    )
}

/// Examines requests for a code or a link of the session 1, while the request [`MIDDLE`] revokes the
/// session. A request before the revocation wins, and each other request loses. The last winner
/// replaced the challenge of each other winner.
async fn revocation(context: &Context, operation: &str) -> Check<D1Store> {
    let store = given_session(context).await?;
    let (_, won) = race_with_middle(context, operation, &["1 sessions"]).await?;
    let mut open = Vec::new();
    for n in 0..8 {
        let claimed = store.claim_challenge(challenge_id(n)?, at(1)?).await;
        if claimed.map_err(text)? {
            open.push(n);
        }
    }
    equal(&open.len(), &won.len().min(1))?;
    equal(&open.iter().all(|n| won.contains(n)), &true)?;
    Ok(store)
}

pub(crate) async fn pwl_7_no_handoff_code_stays_when_a_revocation_and_requests_occur_at_the_same_time(
    context: Context,
) -> Check {
    let store = revocation(&context, "passwordless_handoff").await?;
    for n in 0..8 {
        let found = store.find_handoff(&digest(n), at(0)?).await.map_err(text)?;
        equal(&found.is_none(), &true)?;
    }
    Ok(())
}

pub(crate) async fn ses_5_no_step_up_link_stays_when_a_revocation_and_requests_occur_at_the_same_time(
    context: Context,
) -> Check {
    let store = revocation(&context, "passwordless_step_up").await?;
    for n in 0..8 {
        let found = store.find_step_up(&digest(n)).await.map_err(text)?;
        equal(&found.is_none(), &true)?;
    }
    Ok(())
}

pub(crate) async fn tfa_6_no_step_up_code_stays_when_a_revocation_and_requests_occur_at_the_same_time(
    context: Context,
) -> Check {
    let store = revocation(&context, "passwordless_step_up_code").await?;
    let found = store.find_step_up_code(session_id(1)?).await;
    equal(&found.map_err(text)?.is_none(), &true)
}

pub(crate) async fn ses_5_one_of_the_step_up_completions_at_the_same_time_writes_its_digest(
    context: Context,
) -> Check {
    let store = given_session(&context).await?;
    given_step_up(&store).await?;
    let found = race_of(&context, "passwordless_complete", REQUESTS).await?;
    let won = winners(&found)?;
    equal(&(found.len(), won.len()), &(8, 1))?;
    for n in won {
        let rotated = store.find_session(&digest(100 + n), at(2)?).await;
        equal(&rotated.map(|found| found.is_some()), &Ok(true))?;
        let listed = store.list_sessions(user_id(1)?, at(2)?).await;
        let methods = listed.map_err(text)?.into_iter().flat_map(|row| row.1);
        let times: Vec<_> = methods.map(|method| method.at).collect();
        equal(&times, &vec![at(i64::from(n))?])?;
    }
    Ok(())
}

/// The requests with an even number rotate the token with no link. The other requests complete
/// the link. All of them have the same earlier token.
pub(crate) async fn ses_5_a_completion_that_loses_to_a_rotation_at_the_same_time_keeps_the_link(
    context: Context,
) -> Check {
    let store = given_session(&context).await?;
    given_step_up(&store).await?;
    let found = race_of(&context, "passwordless_rotate", REQUESTS).await?;
    let won = winners(&found)?;
    equal(&(found.len(), won.len()), &(8, 1))?;
    for n in won {
        // The link is open only if a rotation with no link won.
        let again = complete(&store, 100 + n, 99).await?;
        equal(&again, &Ok(n.is_multiple_of(2)))?;
    }
    Ok(())
}

pub(crate) async fn tfa_6_the_last_wrong_answer_ends_the_sign_in_codes_at_the_same_time(
    context: Context,
) -> Check {
    let store = given_session(&context).await?;
    let row = challenge(50, ChallengePurpose::SignInPending)?;
    equal(&store.create_challenge(&row).await, &Ok(()))?;
    let (_, won) = race_with_middle(&context, "passwordless_code", &["Ok(true)"]).await?;
    let found = store.find_sign_in_code(row.id).await.map_err(text)?;
    let version = found.map(|code| code.code.version());
    // The code of one winner stays. With no winner, there is no code.
    equal(&version.is_some(), &!won.is_empty())?;
    equal(
        &version.is_none_or(|version| won.iter().any(|n| u32::from(*n) == version)),
        &true,
    )?;
    let code = code(9)?;
    let late = store.replace_sign_in_code(row.id, user_id(1)?, &code, at(1)?);
    equal(&late.await, &Ok(false))
}
