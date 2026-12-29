//! The cases of the sign-in with a provider on D1 (QA-3), with no change of a case. Then the
//! calls of `OAuthClientStore` at the same time (OAC-5, OAC-6, STO-3). Each call is a different
//! request to the Worker. The tests of the SQLite store in
//! `crates/storage/sqlite/tests/kernel/oauth_client.rs` give the same results.

use pqauth_core::session::SessionStore as _;
use pqauth_core::store::StoreError;
use pqauth_core::user::UserStore as _;
use pqauth_crypto::seal::Sealed;
use pqauth_oauth_client::store::{
    Identity, IdentityWithScopes, LinkGuard, OAuthClientStore as _, SealedTokens,
};
use pqauth_store_d1::D1Store;
use pqauth_types::{Email, IdentityId, UserId};
use worker::D1Database;

use crate::check::{Check, equal};
use crate::kernel::cases;
use crate::kernel_races::{REQUESTS, at, given, one_of, session, session_id, text, user, user_id};
use crate::races::race_of;
use crate::serve::Context;

cases! { qa_3_d1_runs_each_case_of_the_oauth_client_suite, OAUTH_CLIENT_CASES;
    oac_1_create_flow_then_find_flow_gives_both_rows,
    sto_3_a_flow_that_breaks_a_constraint_writes_nothing,
    oac_5_a_link_flow_goes_away_with_its_session,
    ses_5_a_step_up_flow_has_its_session_and_goes_away_with_it,
    oac_1_exactly_one_of_n_concurrent_callbacks_claims_a_flow,
    oac_5_create_user_with_identity_then_find_gives_the_same_rows,
    oac_5_an_identity_is_unique_on_provider_and_subject,
    oac_5_concurrent_sign_ups_of_one_subject_write_one_identity,
    oac_5_link_identity_needs_the_session_of_the_user,
    oac_5_link_identity_needs_the_verified_address_of_the_user,
    oac_5_link_identity_refuses_the_verified_address_of_a_different_user,
    oac_5_a_link_of_an_identity_that_exists_is_a_constraint_error,
    oac_6_update_identity_replaces_the_address_the_tokens_and_the_scopes,
    oac_5_list_identities_gives_the_first_linked_identity_first,
    oac_5_delete_identity_deletes_one_identity_of_the_user,
    oac_5_delete_identity_needs_the_other_identity,
    oac_5_two_concurrent_deletes_leave_one_identity,
    oac_6_claim_refresh_gives_one_claim_until_its_end,
    oac_6_release_refresh_ends_only_the_claim_of_its_caller,
    oac_6_finish_refresh_never_replaces_newer_tokens,
    oac_6_a_sign_in_during_a_refresh_keeps_its_tokens,
    cry_3_count_sealed_with_key_version_counts_the_identities_and_the_flows,
    oac_6_delete_user_erases_the_tokens_and_hides_the_identities,
    oac_5_the_finds_by_address_tell_a_live_user_from_a_deleted_user,
    sto_14_deleting_the_principal_deletes_the_identities,
    sto_19_count_purge_counts_the_rows_of_the_provider_sign_in,
    sto_9_the_cleanup_deletes_the_flow_of_an_expired_challenge,
    oac_14_find_id_token_challenge_gives_the_challenge_of_its_digest,
}

/// The start of the name of each operation of this module.
pub(crate) const PREFIX: &str = "oauth_client_";

const ADDRESS: &str = "user@example.com";
const SECOND: &str = "second@example.com";

fn sealed(n: u8) -> Sealed {
    Sealed::from_bytes(&[1, 1, 0, 0, 0, 7, n, n])
}

/// Sealed tokens. The refresh token has the byte `100 + n`.
fn tokens(n: u8) -> Check<SealedTokens> {
    Ok(SealedTokens {
        access: sealed(n),
        refresh: Some(sealed(100 + n)),
        access_expires_at: Some(at(900)?),
    })
}

fn identity_id(n: u8) -> Check<IdentityId> {
    IdentityId::new(at(0)?, [n; 10]).map_err(text)
}

/// The identity `n` of `user`, with the subject `n`.
fn identity(n: u8, user: UserId) -> Check<Identity> {
    let time = at(i64::from(n))?;
    Ok(Identity {
        id: identity_id(n)?,
        user_id: user,
        provider: "github".to_owned(),
        subject: n.to_string(),
        email: None,
        email_verified: false,
        tokens: Some(tokens(n)?),
        created_at: time,
        updated_at: time,
    })
}

/// The identity 1 after the write `n`, which has its own tokens, time and scope.
fn written(n: u8) -> Check<IdentityWithScopes> {
    let row = Identity {
        tokens: Some(tokens(n)?),
        updated_at: at(i64::from(n))?,
        ..identity(1, user_id(1)?)?
    };
    Ok((row, scope(n)))
}

/// One scope that only the call `n` writes.
fn scope(n: u8) -> Vec<String> {
    vec![format!("scope{n}")]
}

/// The identity of the call `number` with the subject of each call. The calls have two users.
fn shared(number: u8) -> Check<Identity> {
    Ok(Identity {
        subject: "shared".to_owned(),
        ..identity(10 + number, user_id(1 + number % 2)?)?
    })
}

/// Links `row` to its user, which has the verified address `address`.
async fn link(store: &D1Store, row: &Identity, n: u8, address: &str) -> Result<bool, StoreError> {
    let email = Email::new(address);
    let guard = LinkGuard::VerifiedEmail(&email);
    store.link_identity(row, &scope(n), guard).await
}

/// Links the identity `n` of the user 1, if the session 1 exists.
async fn link_session(store: &D1Store, n: u8) -> Check<String> {
    let row = identity(n, user_id(1)?)?;
    let guard = LinkGuard::Session(session_id(1)?);
    Ok(text(store.link_identity(&row, &scope(n), guard).await))
}

/// Writes the new user `number` with an identity that has the subject `subject`.
async fn sign_up(store: &D1Store, number: u8, subject: String) -> Check<String> {
    let new = user(10 + number, &format!("new{number}@example.com"))?;
    let row = Identity {
        subject,
        ..identity(10 + number, new.id)?
    };
    let scopes = scope(number);
    let created = store.create_user_with_identity(&new, &row, &scopes, at(1)?);
    Ok(text(created.await))
}

/// Runs the operation of the request `number`. Gives the number, then the result of each call.
pub(crate) async fn call(db: D1Database, operation: &str, number: &str) -> Check<String> {
    let store = D1Store::new(db);
    let number: u8 = number.parse().map_err(text)?;
    let (ada, now, n) = (user_id(1)?, at(1)?, 10 + number);
    let found = match operation.trim_start_matches(PREFIX) {
        "claim" => {
            let refresh = sealed(101);
            let claim = store.claim_refresh(identity_id(1)?, &refresh, now, at(31)?);
            text(claim.await)
        }
        // The first request is a sign-in. Each other request refreshes the tokens.
        "sign_in" if number == 0 => {
            let (row, scopes) = written(n)?;
            text(store.update_identity(&row, &scopes).await)
        }
        "sign_in" | "finish" => {
            let (old, new, scopes) = (sealed(101), tokens(n)?, scope(n));
            let time = at(i64::from(n))?;
            let finish = store.finish_refresh(identity_id(1)?, &old, &new, Some(&scopes), time);
            text(finish.await)
        }
        "delete_user" => {
            let (row, scopes) = written(n)?;
            let before = store.update_identity(&row, &scopes).await;
            let deleted = store.delete_user(ada, now).await;
            let (row, scopes) = written(20 + number)?;
            let after = store.update_identity(&row, &scopes).await;
            [text(before), text(deleted), text(after)].join(" ")
        }
        "unlink" => {
            let (this, other) = if number.is_multiple_of(2) {
                (1, 2)
            } else {
                (2, 1)
            };
            let other = Some(identity_id(other)?);
            text(store.delete_identity(ada, identity_id(this)?, other).await)
        }
        "link_session" => {
            let first = link_session(&store, n).await?;
            let deleted = store.delete_session(ada, session_id(1)?).await;
            let second = link_session(&store, 20 + number).await?;
            [first, text(deleted), second].join(" ")
        }
        "link_address" => {
            let first = link(&store, &identity(n, ada)?, n, ADDRESS).await;
            let email = Email::new(format!("new{number}@example.com"));
            let replaced = store.set_user_email(ada, &email, now).await;
            let old = replaced.as_ref().ok().and_then(Option::as_ref);
            let old = old.and_then(|(old, _)| old.as_ref()).map(Email::as_str);
            let removed = text(old == Some(ADDRESS));
            let replaced = replaced.map(|replaced| replaced.is_some());
            let second = 20 + number;
            let second = link(&store, &identity(second, ada)?, second, ADDRESS).await;
            [text(first), text(replaced), text(second), removed].join(" ")
        }
        "link_subject" => {
            let address = if number.is_multiple_of(2) {
                ADDRESS
            } else {
                SECOND
            };
            text(link(&store, &shared(number)?, n, address).await)
        }
        "sign_up" => sign_up(&store, number, "shared".to_owned()).await?,
        _ => return Err(format!("no operation {operation}")),
    };
    Ok(format!("{number} {found}"))
}

/// Verifies the address of the user 1, and links the identities `numbers`.
async fn linked(context: &Context, numbers: &[u8]) -> Check<D1Store> {
    let store = given(context).await?;
    let email = Email::new(ADDRESS);
    let verified = store.set_user_email(user_id(1)?, &email, at(0)?).await;
    equal(&verified.map(|found| found.is_some()), &Ok(true))?;
    for n in numbers {
        let row = identity(*n, user_id(1)?)?;
        equal(&link(&store, &row, *n, ADDRESS).await, &Ok(true))?;
    }
    Ok(store)
}

/// Runs the requests at the same time. Gives the results of each call of the request `n` in the
/// row `n`.
async fn race(context: &Context, operation: &str) -> Check<Vec<Vec<String>>> {
    let found = race_of(context, &format!("{PREFIX}{operation}"), REQUESTS).await?;
    // The sequence of the rows is the sequence of the numbers, because each number is one digit.
    let rows = found.iter().map(|row| row.split(' ').skip(1));
    Ok(rows.map(|row| row.map(str::to_owned).collect()).collect())
}

/// Gives the result of the call `index` of each request.
fn column(found: &[Vec<String>], index: usize) -> Vec<String> {
    let column = found.iter().map(|row| row.get(index).cloned());
    column.map(Option::unwrap_or_default).collect()
}

/// Gives the numbers of the requests with the result `expected`.
fn numbers(found: &[String], expected: &str) -> Vec<u8> {
    let numbers = (0..).zip(found).filter(|(_, result)| *result == expected);
    numbers.map(|(number, _)| number).collect()
}

/// Gives the number of the one request with the result `won`. Each other request must have the
/// result `lost`.
fn winner(found: &[String], won: &str, lost: &str) -> Check<u8> {
    let mut sorted = found.to_vec();
    sorted.sort();
    equal(&sorted, &one_of(won, lost))?;
    numbers(found, won).pop().ok_or_else(|| text(found))
}

/// Examines that each result is `Ok(true)` or `Ok(false)`. Gives the numbers with `Ok(true)`.
fn won(found: &[String]) -> Check<Vec<u8>> {
    let won = numbers(found, "Ok(true)");
    equal(&(won.len() + numbers(found, "Ok(false)").len()), &8)?;
    Ok(won)
}

pub(crate) async fn oac_6_one_of_the_claims_of_a_refresh_at_the_same_time_wins(
    context: Context,
) -> Check {
    linked(&context, &[1]).await?;
    let found = race(&context, "claim").await?;
    winner(&column(&found, 0), "Ok(true)", "Ok(false)").map(drop)
}

pub(crate) async fn oac_6_one_of_the_refreshes_at_the_same_time_writes_its_tokens_and_its_scopes(
    context: Context,
) -> Check {
    let store = linked(&context, &[1]).await?;
    let found = race(&context, "finish").await?;
    let winner = winner(&column(&found, 0), "Ok(true)", "Ok(false)")?;
    let listed = store.list_identities(user_id(1)?).await;
    equal(&listed, &Ok(vec![written(10 + winner)?]))
}

pub(crate) async fn oac_6_a_sign_in_keeps_its_tokens_when_refreshes_occur_at_the_same_time(
    context: Context,
) -> Check {
    let store = linked(&context, &[1]).await?;
    let found = race(&context, "sign_in").await?;
    // The sign-in always writes. Before it, at most one refresh can write.
    let won = won(&column(&found, 0))?;
    equal(&(won.first(), won.len() <= 2), &(Some(&0), true))?;
    let listed = store.list_identities(user_id(1)?).await;
    equal(&listed, &Ok(vec![written(10)?]))
}

pub(crate) async fn sto_19_no_sign_in_writes_the_identity_of_a_user_that_a_call_deleted_at_the_same_time(
    context: Context,
) -> Check {
    let store = linked(&context, &[1]).await?;
    let found = race(&context, "delete_user").await?;
    let winner = winner(&column(&found, 1), "Ok(true)", "Ok(false)")?;
    equal(&column(&found, 2), &vec!["Ok(false)".to_owned(); 8])?;
    // The request that deleted the user made its first update before the deletion.
    let updates = won(&column(&found, 0))?;
    equal(&(updates.contains(&winner), winner), &(true, winner))?;
    // The identity has the time and the scope of one update that won, and no tokens (OAC-6).
    let mut expected = Vec::new();
    for number in updates {
        let (row, scopes) = written(10 + number)?;
        expected.push((
            Identity {
                tokens: None,
                ..row
            },
            scopes,
        ));
    }
    equal(&store.restore_user(user_id(1)?).await, &Ok(true))?;
    let listed = store.list_identities(user_id(1)?).await.map_err(text)?;
    expected.retain(|row| listed.contains(row));
    equal(&(listed.len(), expected), &(1, listed))
}

pub(crate) async fn oac_5_one_of_the_unlinks_of_the_two_last_identities_at_the_same_time_wins(
    context: Context,
) -> Check {
    let store = linked(&context, &[1, 2]).await?;
    let found = race(&context, "unlink").await?;
    let winner = winner(&column(&found, 0), "Ok(true)", "Ok(false)")?;
    let stays = if winner.is_multiple_of(2) { 2 } else { 1 };
    let expected = (identity(stays, user_id(1)?)?, scope(stays));
    let listed = store.list_identities(user_id(1)?).await;
    equal(&listed, &Ok(vec![expected]))
}

/// Examines that no second link won, and that the rows are the rows of the first links that won.
/// The request `winner` removed the condition of the links. It made its first link before that,
/// thus this link must win.
async fn only_the_first_links(store: &D1Store, found: &[Vec<String>], winner: u8) -> Check {
    equal(&column(found, 2), &vec!["Ok(false)".to_owned(); 8])?;
    let links = won(&column(found, 0))?;
    equal(&(links.contains(&winner), winner), &(true, winner))?;
    let mut expected = Vec::new();
    for number in links {
        expected.push((identity(10 + number, user_id(1)?)?, scope(10 + number)));
    }
    equal(&expected.is_empty(), &false)?;
    equal(&store.list_identities(user_id(1)?).await, &Ok(expected))
}

pub(crate) async fn oac_5_no_link_is_written_after_a_call_deleted_its_session_at_the_same_time(
    context: Context,
) -> Check {
    let store = given(&context).await?;
    equal(&store.create_session(&session(1)?).await, &Ok(()))?;
    let found = race(&context, "link_session").await?;
    let winner = winner(&column(&found, 1), "Ok(true)", "Ok(false)")?;
    only_the_first_links(&store, &found, winner).await
}

pub(crate) async fn oac_5_no_link_is_written_after_a_call_changed_the_address_at_the_same_time(
    context: Context,
) -> Check {
    let store = linked(&context, &[]).await?;
    let found = race(&context, "link_address").await?;
    equal(&column(&found, 1), &vec!["Ok(true)".to_owned(); 8])?;
    // One request replaced the address of the links. Each other one replaced a later address.
    let winner = winner(&column(&found, 3), "true", "false")?;
    only_the_first_links(&store, &found, winner).await
}

pub(crate) async fn oac_5_one_of_the_links_of_one_subject_to_two_users_at_the_same_time_is_written(
    context: Context,
) -> Check {
    let store = linked(&context, &[]).await?;
    let mut second = user(2, SECOND)?;
    second.email_verified_at = Some(at(0)?);
    equal(&store.create_user(&second, at(0)?).await, &Ok(()))?;
    let found = race(&context, "link_subject").await?;
    let winner = winner(&column(&found, 0), "Ok(true)", "Err(Constraint)")?;
    let (owner, other) = (1 + winner % 2, 2 - winner % 2);
    let expected = (shared(winner)?, scope(10 + winner));
    let listed = store.list_identities(user_id(owner)?).await;
    equal(&listed, &Ok(vec![expected]))?;
    equal(&store.list_identities(user_id(other)?).await, &Ok(vec![]))
}

pub(crate) async fn oac_5_one_of_the_sign_ups_of_one_subject_at_the_same_time_is_written(
    context: Context,
) -> Check {
    let store = given(&context).await?;
    let found = race(&context, "sign_up").await?;
    let winner = winner(&column(&found, 0), "Ok(())", "Err(Constraint)")?;
    let written = store.find_identity("github", "shared").await;
    let owner = written.map(|row| row.map(|row| row.user_id));
    equal(&owner, &Ok(Some(user_id(10 + winner)?)))?;
    // No row of a refused sign-up stays. Thus the same identifiers and addresses are free.
    for number in (0..8).filter(|number| *number != winner) {
        let again = sign_up(&store, number, number.to_string()).await?;
        equal(&again, &"Ok(())".to_owned())?;
    }
    Ok(())
}
