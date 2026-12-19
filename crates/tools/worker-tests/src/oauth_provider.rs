//! The cases of the OAuth provider on D1 (QA-3), with no change of a case. Then the calls of
//! `OAuthProviderStore` at the same time (OAP-2, OAP-7, OAP-11, OAP-12, OAP-14, STO-3). Each call
//! is a different request to the Worker. The tests of the SQLite store in
//! `crates/storage/sqlite/tests/kernel/oauth_provider.rs` give the same results.

use pqauth_core::challenge::{Challenge, ChallengePurpose, ChallengeStore as _};
use pqauth_core::session::SessionStore as _;
use pqauth_core::store::StoreError;
use pqauth_core::user::UserStore as _;
use pqauth_oauth_provider::store::{
    Approval, Approved, AuthorizationCode, AuthorizationRequest, ClientAuthMethod, ConsentPolicy,
    ConsentStep, Exchange, Grants, LogoutConfirmed, LogoutRequest, NewAccessToken, NewRefreshToken,
    OAuthProviderStore as _, Parents, Refresh, RefreshStep, StoredClient, StoredConsent,
    StoredGrant, StoredResource, SubjectType, TokenFormat, Written,
};
use pqauth_store_d1::D1Store;
use pqauth_types::{
    ChallengeId, OAuthClientId, OAuthConsentId, OAuthGrantId, OAuthResourceId, SessionId,
};
use worker::D1Database;

use crate::check::{Check, equal};
use crate::kernel::cases;
use crate::kernel_races::{
    REQUESTS, at, digest, given, one_of, session, session_id, text, user_id,
};
use crate::races::race_of;
use crate::serve::Context;

cases! { qa_3_d1_runs_each_case_of_the_oauth_provider_suite, OAUTH_PROVIDER_CASES;
    oap_11_create_client_then_find_client_gives_the_same_client,
    sto_18_a_client_and_a_resource_with_null_columns_read_back_with_none,
    oap_11_create_client_refuses_a_duplicate_and_writes_nothing,
    oap_11_create_client_with_an_unknown_resource_writes_nothing,
    oap_11_a_client_and_a_resource_with_the_longest_values_read_back_the_same,
    api_8_list_clients_gives_each_client_one_time_across_pages,
    oap_11_update_client_replaces_each_value_and_each_list,
    oap_11_update_client_with_a_stale_read_writes_nothing,
    oap_11_update_client_compares_each_column_and_each_entry,
    oap_11_update_client_with_an_unknown_resource_writes_nothing,
    oap_11_update_client_after_the_removal_of_its_resource_gives_stale,
    oap_11_update_client_with_a_different_identifier_changes_only_the_seen_client,
    arc_6_exactly_one_of_n_concurrent_updates_of_a_client_wins,
    oap_11_rotate_client_secret_replaces_the_secret,
    oap_11_rotate_client_secret_refuses_a_stale_read_and_a_public_client,
    oap_11_rotate_client_secret_refuses_the_digest_of_a_different_client,
    arc_6_exactly_one_of_n_concurrent_rotations_wins,
    oap_11_an_update_of_a_client_keeps_its_secret,
    sto_14_delete_client_deletes_each_child_row_and_keeps_the_other_clients,
    oap_11_create_resource_then_find_resource_gives_the_same_resource,
    oap_11_two_resources_cannot_have_the_same_identifier,
    api_8_list_resources_gives_each_resource_one_time_across_pages,
    oap_11_update_resource_replaces_each_value_and_the_scopes,
    oap_11_update_resource_with_a_stale_read_writes_nothing,
    oap_11_update_resource_compares_each_column_and_each_scope,
    oap_11_update_resource_with_a_different_identifier_changes_only_the_seen_resource,
    arc_6_exactly_one_of_n_concurrent_updates_of_a_resource_wins,
    sto_14_delete_resource_deletes_its_scopes_and_its_link_to_each_client,
    oap_11_a_concurrent_removal_of_a_resource_leaves_no_link_to_it,
    oap_7_create_authorization_request_then_find_gives_the_same_request,
    oap_7_a_request_with_an_unknown_client_or_resource_writes_nothing,
    oap_7_a_consumed_request_reads_back_until_the_cleanup,
    oap_7_the_cleanup_deletes_the_request_and_the_code_of_a_challenge,
    oap_7_the_purge_of_a_user_deletes_the_codes_of_its_challenges,
    oap_11_find_resource_by_identifier_compares_the_exact_text,
    oap_7_approve_request_consumes_the_request_and_writes_the_code,
    oap_7_approve_request_writes_one_consent_and_adds_scopes_to_it,
    oap_7_approve_request_examines_the_consent_again,
    oap_7_approve_request_examines_the_consent_of_a_code_with_no_scope,
    oap_7_approve_request_uses_only_the_consent_of_its_user_client_and_resource,
    oap_7_approve_request_gives_no_code_at_the_absolute_limit_of_the_session,
    oap_7_approve_request_gives_no_code_if_the_request_or_the_session_is_gone,
    oap_7_approve_request_with_a_stale_client_or_resource_writes_nothing,
    arc_6_exactly_one_of_n_concurrent_approvals_of_a_request_wins,
    oap_7_concurrent_decisions_give_one_consent_with_all_the_scopes,
    oap_7_a_code_is_gone_with_its_session_and_the_consent_stays,
    api_8_list_consents_gives_each_consent_of_the_user_one_time_across_pages,
    oap_7_delete_consent_deletes_the_open_codes_of_the_same_resource,
    sto_14_delete_consent_keeps_the_challenge_of_a_code_whose_session_ended,
    sto_19_delete_consent_finds_no_consent_of_a_deleted_user,
    sto_14_delete_client_and_delete_resource_delete_the_authorizations,
    sto_19_count_purge_counts_the_codes_and_the_consents_of_the_user,
    oap_12_exchange_code_writes_the_grant_and_its_tokens,
    oap_12_exchange_code_with_a_changed_row_writes_nothing,
    oap_12_exchange_code_needs_a_live_session_and_user,
    sto_19_an_exchange_needs_the_live_user_of_the_grant,
    oap_12_a_duplicate_token_digest_writes_nothing,
    arc_6_exactly_one_of_n_concurrent_exchanges_of_a_code_wins,
    oap_2_refresh_grant_rotates_the_token,
    oap_12_refresh_grant_refuses_an_expired_token,
    oap_2_refresh_grant_accepts_one_repeated_request,
    oap_2_refresh_grant_refuses_a_repeated_request_with_an_expired_successor,
    arc_6_exactly_one_of_n_concurrent_uses_of_a_refresh_token_wins,
    oap_12_refresh_grant_with_a_changed_row_writes_nothing,
    oap_7_delete_consent_deletes_the_grants_of_the_same_resource,
    oap_7_a_grant_with_no_scope_needs_its_consent,
    oap_7_refresh_grant_needs_each_scope_of_the_grant_in_the_consent,
    oap_2_refresh_grant_refuses_a_repeated_request_with_a_token_of_a_different_grant,
    oap_7_delete_consent_keeps_the_grants_of_a_different_client,
    oap_12_create_client_token_writes_a_token_with_no_grant,
    oap_12_create_client_token_without_a_row_examines_the_parents,
    oap_13_each_token_keeps_the_time_of_its_creation,
    oap_13_delete_access_token_deletes_one_token_of_the_client,
    oap_13_find_user_profile_gives_the_columns_of_a_live_user,
    oap_13_a_change_of_the_profile_gives_the_time_of_the_change,
    oap_12_find_access_token_gives_only_a_token_that_operates,
    oap_12_a_grant_stops_with_its_session_and_with_its_user,
    oap_12_a_revocation_changes_only_its_grants,
    sto_14_delete_client_and_delete_resource_delete_the_grants,
    sto_9_the_cleanup_deletes_expired_tokens_and_ended_grants,
    cry_3_count_successor_key_version_counts_the_recent_uses,
    sto_19_count_purge_counts_the_grants_and_the_tokens_of_the_user,
    sto_14_a_revocation_finds_no_grant_of_an_ended_session,
    sto_14_count_successor_key_version_omits_an_ended_session,
    sto_14_the_cleanup_finds_no_row_of_an_ended_session,
    sto_14_count_purge_omits_the_grants_of_an_ended_session,
    sto_14_each_end_of_a_session_deletes_its_grants,
    sto_14_each_cascade_of_a_grant_leaves_no_token,
    sto_9_the_cleanup_deletes_the_tokens_that_expired_first,
    sto_9_the_cleanup_keeps_a_grant_that_is_newer_than_the_limit,
    oap_12_two_grants_cannot_have_the_same_code,
    oap_14_create_logout_request_then_find_gives_the_same_request,
    oap_14_a_logout_request_keeps_a_hint_of_an_ended_session,
    oap_14_confirm_logout_request_consumes_the_request_and_ends_the_session,
    oap_14_confirm_logout_request_of_a_closed_request_ends_no_session,
    oap_14_confirm_logout_request_of_a_deleted_client_ends_no_session,
    arc_6_exactly_one_of_n_concurrent_confirmations_of_a_logout_wins,
    sto_14_a_logout_request_is_gone_with_its_challenge_and_its_client,
    sto_19_a_purge_keeps_a_logout_request_with_no_session,
    oap_14_an_authorization_request_keeps_the_subject_of_its_hint,
}

/// The start of the name of each operation of this module.
pub(crate) const PREFIX: &str = "oauth_provider_";

const NEW_CONSENT: Approved = Approved::Done {
    consent_changed: true,
};
const SAME_CONSENT: Approved = Approved::Done {
    consent_changed: false,
};

fn client_id(n: u8) -> Check<OAuthClientId> {
    OAuthClientId::new(at(0)?, [n; 10]).map_err(text)
}

fn resource_id(n: u8) -> Check<OAuthResourceId> {
    OAuthResourceId::new(at(0)?, [n; 10]).map_err(text)
}

fn consent_id(n: u8) -> Check<OAuthConsentId> {
    OAuthConsentId::new(at(0)?, [n; 10]).map_err(text)
}

fn grant_id(n: u8) -> Check<OAuthGrantId> {
    OAuthGrantId::new(at(0)?, [n; 10]).map_err(text)
}

fn challenge_id(n: u8) -> Check<ChallengeId> {
    ChallengeId::new(at(0)?, [n; 10]).map_err(text)
}

/// One scope that only the request `n` writes.
fn scope(n: u8) -> String {
    format!("scope{n}")
}

fn shared() -> String {
    String::from("shared")
}

/// The confidential client `n` with no list. Its secret digest is also `n`.
fn client(n: u8) -> Check<StoredClient> {
    Ok(StoredClient {
        id: client_id(n)?,
        name: format!("client{n}"),
        auth_method: ClientAuthMethod::SecretBasic,
        grants: Grants {
            authorization_code: true,
            refresh_token: true,
            client_credentials: true,
        },
        consent_policy: ConsentPolicy::Required,
        subject_type: SubjectType::Public,
        token_format: None,
        token_lifetime: None,
        redirect_uris: Vec::new(),
        post_logout_redirect_uris: Vec::new(),
        scopes: Vec::new(),
        resources: Vec::new(),
        created_at: at(0)?,
        updated_at: at(0)?,
    })
}

/// The client `n` with a link to the resource 1.
fn linked(n: u8) -> Check<StoredClient> {
    Ok(StoredClient {
        resources: vec![resource_id(1)?],
        updated_at: at(1)?,
        ..client(n)?
    })
}

/// The client `n` after the deletion of the resource 1, which removed the link.
fn unlinked(n: u8) -> Check<StoredClient> {
    Ok(StoredClient {
        resources: Vec::new(),
        ..linked(n)?
    })
}

/// The client 1 after the update `number`.
fn updated_client(number: u8) -> Check<StoredClient> {
    Ok(StoredClient {
        scopes: vec![scope(number)],
        updated_at: at(i64::from(number))?,
        ..client(1)?
    })
}

fn resource(n: u8) -> Check<StoredResource> {
    Ok(StoredResource {
        id: resource_id(n)?,
        identifier: format!("https://api{n}.example.com"),
        name: format!("resource{n}"),
        token_format: TokenFormat::Opaque,
        token_lifetime: None,
        scopes: Vec::new(),
        created_at: at(0)?,
        updated_at: at(0)?,
    })
}

/// The resource 1 after the update `number`.
fn updated_resource(number: u8) -> Check<StoredResource> {
    Ok(StoredResource {
        scopes: vec![scope(number)],
        updated_at: at(i64::from(number))?,
        ..resource(1)?
    })
}

/// The resource of the request `number` with the identifier of each request.
fn shared_resource(number: u8) -> Check<StoredResource> {
    Ok(StoredResource {
        identifier: String::from("https://shared.example.com"),
        scopes: vec![scope(number)],
        ..resource(10 + number)?
    })
}

async fn write_client(store: &D1Store, client: &StoredClient, n: u8) -> Check {
    let written = store.create_client(client, Some(&digest(n))).await;
    equal(&written, &Ok(true))
}

async fn write_resource(store: &D1Store) -> Check {
    equal(&store.create_resource(&resource(1)?).await, &Ok(true))
}

/// Gives the store with the client 1 and the session 1 of the user 1.
async fn parents(context: &Context) -> Check<D1Store> {
    let store = given(context).await?;
    write_client(&store, &client(1)?, 1).await?;
    equal(&store.create_session(&session(1)?).await, &Ok(()))?;
    Ok(store)
}

/// An open challenge. Only the challenge of a code has a user and a digest, which is also `n`.
fn challenge(n: u8, purpose: ChallengePurpose) -> Check<Challenge> {
    let is_code = purpose == ChallengePurpose::OAuthAuthorizationCode;
    Ok(Challenge {
        id: challenge_id(n)?,
        purpose,
        user_id: is_code.then(|| user_id(1)).transpose()?,
        secret_digest: is_code.then(|| digest(n)),
        attempts: 0,
        max_attempts: 1,
        created_at: at(1)?,
        expires_at: at(1000)?,
        consumed_at: None,
        denied_after_sign_in: None,
    })
}

/// Writes the open authorization requests `numbers` of the client 1.
async fn requests(store: &D1Store, numbers: impl IntoIterator<Item = u8>) -> Check {
    for n in numbers {
        let challenge = challenge(n, ChallengePurpose::OAuthAuthorizationRequest)?;
        let request = AuthorizationRequest {
            client_id: client_id(1)?,
            redirect_uri: String::from("https://app.example.com"),
            resource_id: None,
            scopes: Vec::new(),
            state: None,
            code_challenge: [7; 32],
            nonce: None,
            prompt: None,
            max_age: None,
            hint_subject: None,
            binding_digest: digest(200),
        };
        let written = store.create_authorization_request(&challenge, &request);
        equal(&written.await, &Ok(()))?;
    }
    Ok(())
}

/// Approves the request `request` with the code `100 + n` and `scopes`.
async fn approve(
    store: &D1Store,
    request: u8,
    n: u8,
    consent: ConsentStep,
    scopes: &[String],
) -> Check<String> {
    let code = AuthorizationCode {
        client_id: client_id(1)?,
        session_id: session_id(1)?,
        redirect_uri: String::from("https://app.example.com"),
        resource_id: None,
        scopes: scopes.to_vec(),
        code_challenge: [7; 32],
        nonce: None,
        authenticated_at: at(0)?,
    };
    let approval = Approval {
        request: challenge_id(request)?,
        client: &client(1)?,
        resource: None,
        consent,
        challenge: &challenge(100 + n, ChallengePurpose::OAuthAuthorizationCode)?,
        code: &code,
    };
    Ok(text(store.approve_request(approval).await))
}

/// Writes the consent 1 of the user 1 with the scope `shared`, and the requests 10 to 27.
async fn consented(context: &Context) -> Check<D1Store> {
    let store = parents(context).await?;
    requests(&store, 9..28).await?;
    let step = ConsentStep::Write(consent_id(1)?);
    let written = approve(&store, 9, 9, step, &[shared()]).await?;
    equal(&written, &ok(NEW_CONSENT))?;
    Ok(store)
}

/// Gives the numbers of the codes that exist.
async fn codes(store: &D1Store) -> Check<Vec<u8>> {
    let mut found = Vec::new();
    for n in 0..28 {
        let code = store.find_authorization_code(&digest(100 + n)).await;
        if code.map_err(text)?.is_some() {
            found.push(n);
        }
    }
    Ok(found)
}

async fn consent(store: &D1Store) -> Check<Option<StoredConsent>> {
    let found = store.find_consent(user_id(1)?, client_id(1)?, None).await;
    found.map_err(text)
}

/// Examines the identifier and the scopes of the consent.
async fn equal_consent(store: &D1Store, id: u8, scopes: Vec<String>) -> Check {
    let found = consent(store).await?;
    let found = found.map(|consent| (consent.id, consent.scopes));
    equal(&found, &Some((consent_id(id)?, scopes)))
}

/// Writes the open challenges of the codes `numbers`, with no flow row. Thus the deletion of a
/// session does not delete them.
async fn code_challenges(store: &D1Store, numbers: impl IntoIterator<Item = u8>) -> Check {
    for n in numbers {
        let challenge = challenge(n, ChallengePurpose::OAuthAuthorizationCode)?;
        equal(&store.create_challenge(&challenge).await, &Ok(()))?;
    }
    Ok(())
}

fn refresh_token(n: u8) -> Check<NewRefreshToken> {
    Ok(NewRefreshToken {
        digest: digest(n),
        created_at: at(1)?,
        expires_at: at(1000)?,
    })
}

/// The grant `n` of the code `code` with the scope `shared`.
fn grant(n: u8, code: u8, session_id: Option<SessionId>) -> Check<StoredGrant> {
    Ok(StoredGrant {
        id: grant_id(n)?,
        user_id: user_id(1)?,
        client_id: client_id(1)?,
        resource_id: None,
        session_id,
        code_id: challenge_id(code)?,
        scopes: vec![shared()],
        authenticated_at: at(0)?,
        created_at: at(1)?,
        revoked_at: None,
    })
}

/// Exchanges the code of `grant` for the refresh token `n`.
async fn exchange(store: &D1Store, grant: &StoredGrant, n: u8, consent: bool) -> Check<String> {
    let exchange = Exchange {
        parents: Parents {
            client: &client(1)?,
            resource: None,
            session: grant.session_id,
            consent,
        },
        grant,
        refresh: Some(&refresh_token(n)?),
        access: None,
    };
    Ok(text(store.exchange_code(exchange).await))
}

/// Writes the grants `numbers` with no session. The refresh token of a grant has its number.
async fn grants(store: &D1Store, numbers: impl IntoIterator<Item = u8>) -> Check {
    for n in numbers {
        code_challenges(store, [n]).await?;
        let written = exchange(store, &grant(n, n, None)?, n, false).await?;
        equal(&written, &ok(true))?;
    }
    Ok(())
}

/// Sends the refresh token `token` of the grant `n`.
async fn refresh(
    store: &D1Store,
    n: u8,
    (token, successor): (u8, u8),
    step: RefreshStep,
) -> Check<String> {
    let refresh = Refresh {
        parents: Parents {
            client: &client(1)?,
            resource: None,
            session: None,
            consent: false,
        },
        grant: &grant(n, n, None)?,
        token: &digest(token),
        step,
        successor: &refresh_token(successor)?,
        access: None,
        now: at(2)?,
    };
    Ok(text(store.refresh_grant(refresh).await))
}

const USE: RefreshStep = RefreshStep::Use { key_version: 7 };

/// Gives the numbers of the refresh tokens that exist.
async fn refresh_tokens(store: &D1Store) -> Check<Vec<u8>> {
    let mut found = Vec::new();
    for n in 0..60 {
        let token = store.find_refresh_token(&digest(n)).await;
        if token.map_err(text)?.is_some() {
            found.push(n);
        }
    }
    Ok(found)
}

async fn client_token(store: &D1Store, n: u8) -> Check<String> {
    let token = NewAccessToken {
        digest: digest(n),
        resource_id: Some(resource_id(1)?),
        scopes: Vec::new(),
        created_at: at(1)?,
        expires_at: at(1000)?,
    };
    let (client, resource) = (linked(1)?, resource(1)?);
    let created = store.create_client_token(&client, &resource, Some(&token));
    Ok(text(created.await))
}

/// Writes the open logout requests `numbers` of the client 1.
async fn logouts(store: &D1Store, numbers: impl IntoIterator<Item = u8>) -> Check {
    for n in numbers {
        let request = LogoutRequest {
            has_hint: true,
            session_id: Some(session_id(1)?),
            client_id: Some(client_id(1)?),
            post_logout_redirect_uri: None,
            state: None,
            binding_digest: digest(200),
        };
        let challenge = challenge(n, ChallengePurpose::OAuthLogoutRequest)?;
        let written = store.create_logout_request(&challenge, &request).await;
        equal(&written, &Ok(()))?;
    }
    Ok(())
}

/// Confirms the logout request `n`. If `ends` is true, it also ends the session 1.
async fn confirm(store: &D1Store, n: u8, ends: bool) -> Check<String> {
    let session = (user_id(1)?, session_id(1)?);
    let session = ends.then_some(session);
    let confirmed = store.confirm_logout_request(challenge_id(n)?, session, at(1)?);
    Ok(text(confirmed.await))
}

/// The row that a call removes.
async fn remove(store: &D1Store, row: &str) -> Check<String> {
    let ada = user_id(1)?;
    Ok(match row {
        "session" => text(store.delete_session(ada, session_id(1)?).await),
        "user" => text(store.delete_user(ada, at(1)?).await),
        "client" => text(store.delete_client(client_id(1)?).await),
        "consent" => {
            let deleted = store.delete_consent(ada, consent_id(1)?).await;
            text(deleted.map(|consent| consent.is_some()))
        }
        "resource" => text(store.delete_resource(resource_id(1)?).await),
        "grants" => text(store.revoke_user_grants(ada, at(2)?).await),
        _ => return Err(format!("no row {row}")),
    })
}

/// Runs the operation of the request `number`. Gives the number, then the result of each call.
#[allow(clippy::too_many_lines)] // It is a table of operations.
pub(crate) async fn call(db: D1Database, operation: &str, number: &str) -> Check<String> {
    let store = D1Store::new(db);
    let number: u8 = number.parse().map_err(text)?;
    let (n, second, time) = (10 + number, 20 + number, at(i64::from(number))?);
    let write = ConsentStep::Write(consent_id(n)?);
    let operation = operation.trim_start_matches(PREFIX);
    let found = match operation.split_once('-').unwrap_or((operation, "")) {
        ("update_client", _) => {
            let new = updated_client(number)?;
            vec![text(store.update_client(&client(1)?, &new).await)]
        }
        ("rotate", _) => {
            let (seen, secret) = (client(1)?, digest(n));
            let rotated = store.rotate_client_secret(&seen, &secret, at(1)?);
            vec![text(rotated.await)]
        }
        ("create_client", _) => {
            let create = async |n| {
                let client = linked(n)?;
                let created = store.create_client(&client, Some(&digest(n))).await;
                Check::Ok(text(created))
            };
            let first = create(n).await?;
            let removed = remove(&store, "resource").await?;
            vec![first, removed, create(second).await?]
        }
        ("link", _) => {
            let first = store.update_client(&client(n)?, &linked(n)?).await;
            let removed = remove(&store, "resource").await?;
            let seen = if first == Ok(Written::Done) {
                unlinked(n)?
            } else {
                client(n)?
            };
            let again = store.update_client(&seen, &linked(n)?).await;
            vec![text(first), removed, text(again)]
        }
        ("create_resource", _) => {
            let new = shared_resource(number)?;
            vec![text(store.create_resource(&new).await)]
        }
        ("update_resource", _) => {
            let new = updated_resource(number)?;
            vec![text(store.update_resource(&resource(1)?, &new).await)]
        }
        ("approve_one", _) => vec![approve(&store, 1, n, write, &[scope(number)]).await?],
        ("approve_each", _) => {
            vec![approve(&store, n, n, write, &[scope(number), shared()]).await?]
        }
        ("approve_equal", _) => vec![approve(&store, n, n, write, &[scope(1), scope(2)]).await?],
        ("approve_again", _) => {
            if number.is_multiple_of(2) {
                vec![approve(&store, n, n, write, &[scope(number)]).await?]
            } else {
                let deleted = store.delete_consent(user_id(1)?, consent_id(1)?).await;
                let deleted = deleted.map_err(text)?;
                let deleted = deleted.map(|consent| (consent.id, consent.scopes));
                vec![deleted.map_or_else(String::new, text)]
            }
        }
        // With the deletion of the consent, the approval examines the consent.
        ("approve", row) => {
            let approve = async |n| {
                let step = if row == "consent" {
                    ConsentStep::Examine
                } else {
                    ConsentStep::Write(consent_id(n)?)
                };
                approve(&store, n, n, step, &[shared()]).await
            };
            let first = approve(n).await?;
            let removed = remove(&store, row).await?;
            vec![first, removed, approve(second).await?]
        }
        ("exchange_one", _) => {
            let grant = grant(n, 1, Some(session_id(1)?))?;
            vec![exchange(&store, &grant, n, false).await?]
        }
        // Only with the deletion of the session, the grant has the session.
        ("exchange", row) => {
            let session = (row == "session").then(|| session_id(1)).transpose()?;
            let exchange =
                async |n| exchange(&store, &grant(n, n, session)?, n, row == "consent").await;
            let first = exchange(30 + number).await?;
            let removed = remove(&store, row).await?;
            vec![first, removed, exchange(40 + number).await?]
        }
        ("use", _) => vec![refresh(&store, 1, (1, n), USE).await?],
        ("repeat", _) => {
            let repeat = RefreshStep::Repeat { used_after: at(1)? };
            vec![refresh(&store, 1, (1, 2), repeat).await?]
        }
        // The second call sends the token that operates after the first call.
        ("refresh", row) => {
            let first = refresh(&store, n, (n, 30 + number), USE).await?;
            let removed = remove(&store, row).await?;
            let token = if first == ok(true) { 30 + number } else { n };
            let again = refresh(&store, n, (token, 50 + number), USE).await?;
            vec![first, removed, again]
        }
        ("revoke", _) if number.is_multiple_of(2) => {
            vec![text(store.revoke_grant(grant_id(1)?, time).await)]
        }
        ("revoke", _) => vec![text(store.revoke_code_grant(challenge_id(1)?, time).await)],
        ("client_token", _) => {
            let first = client_token(&store, n).await?;
            let (seen, secret) = (linked(1)?, digest(100 + number));
            let rotated = store.rotate_client_secret(&seen, &secret, at(2)?);
            let rotated = text(rotated.await);
            vec![first, rotated, client_token(&store, second).await?]
        }
        ("delete_token", token) => {
            let token = digest(token.parse().map_err(text)?);
            let deleted = store.delete_access_token(&token, client_id(1)?).await;
            vec![text(deleted)]
        }
        ("confirm_one", _) => vec![confirm(&store, 1, true).await?],
        ("confirm_each", _) => vec![confirm(&store, n, true).await?],
        ("confirm", _) => {
            let first = confirm(&store, n, false).await?;
            let removed = remove(&store, "client").await?;
            vec![first, removed, confirm(&store, second, false).await?]
        }
        _ => return Err(format!("no operation {operation}")),
    };
    Ok(format!("{number}|{}", found.join("|")))
}

/// The text of the result of a call with no error.
fn ok(value: impl core::fmt::Debug) -> String {
    text(Ok::<_, StoreError>(value))
}

/// Runs the requests at the same time. Gives the results of each call of the request `n` in the
/// row `n`.
async fn race(context: &Context, operation: &str) -> Check<Vec<Vec<String>>> {
    let found = race_of(context, &format!("{PREFIX}{operation}"), REQUESTS).await?;
    // The sequence of the rows is the sequence of the numbers, because each number is one digit.
    let rows = found.iter().map(|row| row.split('|').skip(1));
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

/// Runs the requests. Gives the number of the one request with the result `won`.
async fn one_wins(context: &Context, operation: &str, won: &str, lost: &str) -> Check<u8> {
    winner(&column(&race(context, operation).await?, 0), won, lost)
}

/// Runs the requests. Each one does an operation, removes a row that the operation uses, and then
/// does the operation again. Examines that one request removed the row, and that no operation
/// after it has the result `done`. Gives the numbers of the first operations with the result
/// `done`. The operation before the removal must be one of them.
async fn only_the_first(
    context: &Context,
    operation: &str,
    (removed, gone): (&str, &str),
    (done, refused): (&str, &str),
) -> Check<Vec<u8>> {
    let found = race(context, operation).await?;
    equal(&column(&found, 2), &vec![refused.to_owned(); 8])?;
    let winner = winner(&column(&found, 1), removed, gone)?;
    let before = column(&found, 0);
    let won = numbers(&before, done);
    equal(&(won.len() + numbers(&before, refused).len()), &8)?;
    equal(&(won.contains(&winner), winner), &(true, winner))?;
    Ok(won)
}

const REMOVED: (&str, &str) = ("Ok(true)", "Ok(false)");

pub(crate) async fn oap_11_one_of_the_updates_of_a_client_at_the_same_time_is_written(
    context: Context,
) -> Check {
    let store = parents(&context).await?;
    let winner = one_wins(&context, "update_client", "Ok(Done)", "Ok(Stale)").await?;
    let written = store.find_client(client_id(1)?).await;
    equal(&written, &Ok(Some(updated_client(winner)?)))
}

pub(crate) async fn oap_11_one_of_the_rotations_of_a_secret_at_the_same_time_wins(
    context: Context,
) -> Check {
    let store = parents(&context).await?;
    let winner = one_wins(&context, "rotate", "Ok(true)", "Ok(false)").await?;
    for n in 0..20 {
        let operates = store.has_client_secret(client_id(1)?, &digest(n)).await;
        equal(&(n, operates), &(n, Ok(n == 10 + winner)))?;
    }
    Ok(())
}

pub(crate) async fn oap_11_no_new_client_has_a_resource_that_a_call_deleted_at_the_same_time(
    context: Context,
) -> Check {
    let store = given(&context).await?;
    write_resource(&store).await?;
    let results = ("Ok(true)", "Ok(false)");
    let won = only_the_first(&context, "create_client", REMOVED, results).await?;
    let expected = won.iter().map(|number| unlinked(10 + number));
    let mut expected = expected.collect::<Check<Vec<_>>>()?;
    expected.sort_by_key(|client| client.id);
    equal(&store.list_clients(None, 99).await, &Ok(expected))
}

pub(crate) async fn oap_11_no_update_links_a_resource_that_a_call_deleted_at_the_same_time(
    context: Context,
) -> Check {
    let store = given(&context).await?;
    write_resource(&store).await?;
    for n in 10..18 {
        write_client(&store, &client(n)?, n).await?;
    }
    let results = ("Ok(Done)", "Ok(UnknownResource)");
    let won = only_the_first(&context, "link", REMOVED, results).await?;
    for number in 0..8 {
        let n = 10 + number;
        let expected = if won.contains(&number) {
            unlinked(n)?
        } else {
            client(n)?
        };
        let written = store.find_client(client_id(n)?).await;
        equal(&written, &Ok(Some(expected)))?;
    }
    Ok(())
}

pub(crate) async fn oap_11_one_of_the_resources_with_one_identifier_at_the_same_time_is_written(
    context: Context,
) -> Check {
    let store = given(&context).await?;
    let winner = one_wins(&context, "create_resource", "Ok(true)", "Ok(false)").await?;
    let listed = store.list_resources(None, 99).await;
    equal(&listed, &Ok(vec![shared_resource(winner)?]))
}

pub(crate) async fn oap_11_one_of_the_updates_of_a_resource_at_the_same_time_is_written(
    context: Context,
) -> Check {
    let store = given(&context).await?;
    write_resource(&store).await?;
    let winner = one_wins(&context, "update_resource", "Ok(Done)", "Ok(Stale)").await?;
    let written = store.find_resource(resource_id(1)?).await;
    equal(&written, &Ok(Some(updated_resource(winner)?)))
}

pub(crate) async fn oap_7_one_of_the_approvals_of_one_request_at_the_same_time_writes_its_code(
    context: Context,
) -> Check {
    let store = parents(&context).await?;
    requests(&store, [1]).await?;
    let winner = one_wins(&context, "approve_one", &ok(NEW_CONSENT), "Ok(Gone)").await?;
    equal(&codes(&store).await?, &vec![10 + winner])?;
    equal_consent(&store, 10 + winner, vec![scope(winner)]).await
}

pub(crate) async fn oap_7_approvals_of_different_requests_at_the_same_time_write_the_union_of_the_scopes(
    context: Context,
) -> Check {
    let store = parents(&context).await?;
    requests(&store, 10..18).await?;
    let found = race(&context, "approve_each").await?;
    equal(&column(&found, 0), &vec![ok(NEW_CONSENT); 8])?;
    equal(&codes(&store).await?, &(10..18).collect())?;
    let mut expected: Vec<_> = (0..8).map(scope).collect();
    expected.push(shared());
    let listed = store.list_consents(user_id(1)?, None, 99).await;
    let listed = listed.map_err(text)?.into_iter();
    let listed: Vec<_> = listed.map(|listed| listed.consent.scopes).collect();
    equal(&listed, &vec![expected])
}

pub(crate) async fn oap_7_one_of_the_approvals_with_equal_scopes_at_the_same_time_changes_the_consent(
    context: Context,
) -> Check {
    let store = parents(&context).await?;
    requests(&store, 10..18).await?;
    let (new, same) = (ok(NEW_CONSENT), ok(SAME_CONSENT));
    let winner = one_wins(&context, "approve_equal", &new, &same).await?;
    equal(&codes(&store).await?, &(10..18).collect())?;
    equal_consent(&store, 10 + winner, vec![scope(1), scope(2)]).await
}

pub(crate) async fn oap_7_each_scope_is_in_the_deleted_consent_or_in_the_new_consent(
    context: Context,
) -> Check {
    let store = consented(&context).await?;
    let found = column(&race(&context, "approve_again").await?, 0);
    equal(&numbers(&found, &ok(NEW_CONSENT)), &vec![0, 2, 4, 6])?;
    equal(&numbers(&found, "").len(), &3)?;
    // The codes that stay are the codes of the approvals after the deletion.
    let after = codes(&store).await?;
    let new = consent(&store).await?;
    let is_old = new.as_ref().map(|new| new.id) == Some(consent_id(1)?);
    equal(&is_old, &false)?;
    let expected: Vec<_> = after.iter().map(|n| scope(n - 10)).collect();
    equal(&new.map_or_else(Vec::new, |new| new.scopes), &expected)?;
    let old = [0, 2, 4, 6].into_iter();
    let old = old.filter(|number| !after.contains(&(10 + number)));
    let mut expected: Vec<_> = old.map(scope).collect();
    expected.push(shared());
    let deleted = text((consent_id(1)?, expected));
    equal(&numbers(&found, &deleted).len(), &1)
}

/// Each request approves, removes the row, and approves again. No code stays.
async fn approvals_and(context: &Context, operation: &str, refused: Approved) -> Check {
    let store = consented(context).await?;
    let results = (&*ok(SAME_CONSENT), &*ok(refused));
    only_the_first(context, operation, REMOVED, results).await?;
    equal(&codes(&store).await?, &Vec::new())
}

pub(crate) async fn oap_7_no_code_stays_after_a_call_deleted_its_consent_at_the_same_time(
    context: Context,
) -> Check {
    approvals_and(&context, "approve-consent", Approved::Stale).await
}

pub(crate) async fn oap_7_no_code_is_written_after_a_call_deleted_its_session_at_the_same_time(
    context: Context,
) -> Check {
    approvals_and(&context, "approve-session", Approved::Gone).await
}

pub(crate) async fn sto_19_no_code_is_written_after_a_call_deleted_its_user_at_the_same_time(
    context: Context,
) -> Check {
    approvals_and(&context, "approve-user", Approved::Gone).await
}

pub(crate) async fn oap_7_no_code_is_written_after_a_call_deleted_its_client_at_the_same_time(
    context: Context,
) -> Check {
    approvals_and(&context, "approve-client", Approved::Stale).await
}

pub(crate) async fn oap_12_one_of_the_exchanges_of_one_code_at_the_same_time_writes_its_grant(
    context: Context,
) -> Check {
    let store = parents(&context).await?;
    code_challenges(&store, [1]).await?;
    let n = 10 + one_wins(&context, "exchange_one", "Ok(true)", "Ok(false)").await?;
    equal(&refresh_tokens(&store).await?, &vec![n])?;
    let found = store.find_refresh_token(&digest(n)).await;
    let found = found.map(|found| found.map(|(_, grant)| grant));
    equal(&found, &Ok(Some(grant(n, 1, Some(session_id(1)?))?)))
}

/// Each request exchanges a code, removes the row, and exchanges a different code. Gives the
/// refresh tokens of the first exchanges that won.
async fn exchanges_and(context: &Context, store: &D1Store, operation: &str) -> Check<Vec<u8>> {
    code_challenges(store, 30..48).await?;
    let results = ("Ok(true)", "Ok(false)");
    let won = only_the_first(context, operation, REMOVED, results).await?;
    Ok(won.iter().map(|number| 30 + number).collect())
}

pub(crate) async fn oap_12_no_grant_stays_after_a_call_deleted_its_session_at_the_same_time(
    context: Context,
) -> Check {
    let store = consented(&context).await?;
    exchanges_and(&context, &store, "exchange-session").await?;
    equal(&refresh_tokens(&store).await?, &Vec::new())
}

pub(crate) async fn oap_7_no_grant_stays_after_a_call_deleted_its_consent_at_the_same_time(
    context: Context,
) -> Check {
    let store = consented(&context).await?;
    exchanges_and(&context, &store, "exchange-consent").await?;
    equal(&refresh_tokens(&store).await?, &Vec::new())
}

pub(crate) async fn oap_12_no_grant_stays_after_a_call_deleted_its_client_at_the_same_time(
    context: Context,
) -> Check {
    let store = consented(&context).await?;
    exchanges_and(&context, &store, "exchange-client").await?;
    equal(&refresh_tokens(&store).await?, &Vec::new())
}

pub(crate) async fn sto_19_no_grant_is_written_after_a_call_deleted_its_user_at_the_same_time(
    context: Context,
) -> Check {
    let store = consented(&context).await?;
    let won = exchanges_and(&context, &store, "exchange-user").await?;
    // The grants of a deleted user stay until the purge.
    equal(&store.restore_user(user_id(1)?).await, &Ok(true))?;
    equal(&refresh_tokens(&store).await?, &won)
}

pub(crate) async fn oap_2_one_of_the_uses_of_a_refresh_token_at_the_same_time_writes_its_successor(
    context: Context,
) -> Check {
    let store = parents(&context).await?;
    grants(&store, [1]).await?;
    let winner = one_wins(&context, "use", "Ok(true)", "Ok(false)").await?;
    equal(&refresh_tokens(&store).await?, &vec![1, 10 + winner])
}

pub(crate) async fn oap_2_one_of_the_repeated_requests_at_the_same_time_wins(
    context: Context,
) -> Check {
    let store = parents(&context).await?;
    grants(&store, [1]).await?;
    equal(&refresh(&store, 1, (1, 2), USE).await?, &ok(true))?;
    one_wins(&context, "repeat", "Ok(true)", "Ok(false)").await?;
    equal(&refresh_tokens(&store).await?, &vec![1, 2])
}

/// Each request sends the refresh token of its grant, removes the row, and sends the token that
/// operates. Gives the store and the tokens that must exist.
async fn refreshes_and(
    context: &Context,
    operation: &str,
    removed: (&str, &str),
) -> Check<(D1Store, Vec<u8>)> {
    let store = parents(context).await?;
    grants(&store, 10..18).await?;
    let results = ("Ok(true)", "Ok(false)");
    let won = only_the_first(context, operation, removed, results).await?;
    let mut expected: Vec<_> = (10..18).collect();
    expected.extend(won.iter().map(|number| 30 + number));
    Ok((store, expected))
}

pub(crate) async fn oap_12_no_refresh_wins_after_a_call_revoked_the_grants_at_the_same_time(
    context: Context,
) -> Check {
    let (store, tokens) = refreshes_and(&context, "refresh-grants", ("Ok(8)", "Ok(0)")).await?;
    equal(&refresh_tokens(&store).await?, &tokens)?;
    for n in tokens {
        let found = store.find_refresh_token(&digest(n)).await;
        let revoked = found.map(|found| found.and_then(|(_, grant)| grant.revoked_at));
        equal(&revoked, &Ok(Some(at(2)?)))?;
    }
    Ok(())
}

pub(crate) async fn sto_19_no_refresh_wins_after_a_call_deleted_the_user_at_the_same_time(
    context: Context,
) -> Check {
    let (store, tokens) = refreshes_and(&context, "refresh-user", REMOVED).await?;
    equal(&store.restore_user(user_id(1)?).await, &Ok(true))?;
    equal(&refresh_tokens(&store).await?, &tokens)
}

pub(crate) async fn oap_12_one_of_the_revocations_of_one_grant_at_the_same_time_wins(
    context: Context,
) -> Check {
    let store = parents(&context).await?;
    grants(&store, [1]).await?;
    let winner = one_wins(&context, "revoke", "Ok(true)", "Ok(false)").await?;
    let found = store.find_refresh_token(&digest(1)).await;
    let revoked = found.map(|found| found.and_then(|(_, grant)| grant.revoked_at));
    equal(&revoked, &Ok(Some(at(i64::from(winner))?)))
}

pub(crate) async fn oap_12_no_client_token_is_written_after_a_call_rotated_the_secret_at_the_same_time(
    context: Context,
) -> Check {
    let store = given(&context).await?;
    write_resource(&store).await?;
    write_client(&store, &linked(1)?, 1).await?;
    let results = ("Ok(true)", "Ok(false)");
    let won = only_the_first(&context, "client_token", REMOVED, results).await?;
    for number in 0..8 {
        for (n, exists) in [(10 + number, won.contains(&number)), (20 + number, false)] {
            let found = store.find_access_token(&digest(n), at(2)?).await;
            equal(&(n, found.map(|found| found.is_some())), &(n, Ok(exists)))?;
        }
    }
    // One deletion of one token at the same time wins.
    let token = 10 + won.first().ok_or("no token")?;
    let delete = format!("delete_token-{token}");
    one_wins(&context, &delete, "Ok(true)", "Ok(false)").await?;
    Ok(())
}

pub(crate) async fn oap_14_one_of_the_confirmations_of_one_logout_at_the_same_time_wins(
    context: Context,
) -> Check {
    let store = parents(&context).await?;
    logouts(&store, [1]).await?;
    let ended = ok(LogoutConfirmed::Done {
        session_ended: true,
    });
    one_wins(&context, "confirm_one", &ended, "Ok(Gone)").await?;
    let listed = store.list_sessions(user_id(1)?, at(1)?).await;
    equal(&listed.map(|listed| listed.len()), &Ok(0))
}

pub(crate) async fn oap_14_one_of_the_logouts_of_one_session_at_the_same_time_ends_it(
    context: Context,
) -> Check {
    let store = parents(&context).await?;
    logouts(&store, 10..18).await?;
    let [ended, not_ended] =
        [true, false].map(|session_ended| ok(LogoutConfirmed::Done { session_ended }));
    one_wins(&context, "confirm_each", &ended, &not_ended).await?;
    Ok(())
}

pub(crate) async fn oap_14_no_logout_is_confirmed_after_a_call_deleted_its_client_at_the_same_time(
    context: Context,
) -> Check {
    let store = parents(&context).await?;
    logouts(&store, 10..28).await?;
    let done = ok(LogoutConfirmed::Done {
        session_ended: false,
    });
    only_the_first(&context, "confirm", REMOVED, (&done, "Ok(Gone)")).await?;
    Ok(())
}
