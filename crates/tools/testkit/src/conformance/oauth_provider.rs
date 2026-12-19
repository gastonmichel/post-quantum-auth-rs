//! The cases of `OAuthProviderStore` (OAP-11).

use pqauth_core::store::StoreError;
use pqauth_oauth_provider::store::{
    ClientAuthMethod, ConsentPolicy, Grants, OAuthProviderStore, StoredClient, StoredResource,
    SubjectType, TokenFormat, Written,
};
use pqauth_types::{OAuthClientId, OAuthResourceId};

use super::ConformanceStore;
use super::fixtures::{at, digest};
use super::join::join_all;

/// The name of each case that uses the feature of the OAuth provider (OAP-7, OAP-11, OAP-12,
/// STO-2).
pub const OAUTH_PROVIDER_CASES: &[&str] = &[
    "oap_11_create_client_then_find_client_gives_the_same_client",
    "sto_18_a_client_and_a_resource_with_null_columns_read_back_with_none",
    "oap_11_create_client_refuses_a_duplicate_and_writes_nothing",
    "oap_11_create_client_with_an_unknown_resource_writes_nothing",
    "oap_11_a_client_and_a_resource_with_the_longest_values_read_back_the_same",
    "api_8_list_clients_gives_each_client_one_time_across_pages",
    "oap_11_update_client_replaces_each_value_and_each_list",
    "oap_11_update_client_with_a_stale_read_writes_nothing",
    "oap_11_update_client_compares_each_column_and_each_entry",
    "oap_11_update_client_with_an_unknown_resource_writes_nothing",
    "oap_11_update_client_after_the_removal_of_its_resource_gives_stale",
    "oap_11_update_client_with_a_different_identifier_changes_only_the_seen_client",
    "arc_6_exactly_one_of_n_concurrent_updates_of_a_client_wins",
    "oap_11_rotate_client_secret_replaces_the_secret",
    "oap_11_rotate_client_secret_refuses_a_stale_read_and_a_public_client",
    "oap_11_rotate_client_secret_refuses_the_digest_of_a_different_client",
    "arc_6_exactly_one_of_n_concurrent_rotations_wins",
    "oap_11_an_update_of_a_client_keeps_its_secret",
    "sto_14_delete_client_deletes_each_child_row_and_keeps_the_other_clients",
    "oap_11_create_resource_then_find_resource_gives_the_same_resource",
    "oap_11_two_resources_cannot_have_the_same_identifier",
    "api_8_list_resources_gives_each_resource_one_time_across_pages",
    "oap_11_update_resource_replaces_each_value_and_the_scopes",
    "oap_11_update_resource_with_a_stale_read_writes_nothing",
    "oap_11_update_resource_compares_each_column_and_each_scope",
    "oap_11_update_resource_with_a_different_identifier_changes_only_the_seen_resource",
    "arc_6_exactly_one_of_n_concurrent_updates_of_a_resource_wins",
    "sto_14_delete_resource_deletes_its_scopes_and_its_link_to_each_client",
    "oap_11_a_concurrent_removal_of_a_resource_leaves_no_link_to_it",
    "oap_7_create_authorization_request_then_find_gives_the_same_request",
    "oap_7_a_request_with_an_unknown_client_or_resource_writes_nothing",
    "oap_7_a_consumed_request_reads_back_until_the_cleanup",
    "oap_7_the_cleanup_deletes_the_request_and_the_code_of_a_challenge",
    "oap_7_the_purge_of_a_user_deletes_the_codes_of_its_challenges",
    "oap_11_find_resource_by_identifier_compares_the_exact_text",
    "oap_7_approve_request_consumes_the_request_and_writes_the_code",
    "oap_7_approve_request_writes_one_consent_and_adds_scopes_to_it",
    "oap_7_approve_request_examines_the_consent_again",
    "oap_7_approve_request_examines_the_consent_of_a_code_with_no_scope",
    "oap_7_approve_request_uses_only_the_consent_of_its_user_client_and_resource",
    "oap_7_approve_request_gives_no_code_at_the_absolute_limit_of_the_session",
    "oap_7_approve_request_gives_no_code_if_the_request_or_the_session_is_gone",
    "oap_7_approve_request_with_a_stale_client_or_resource_writes_nothing",
    "arc_6_exactly_one_of_n_concurrent_approvals_of_a_request_wins",
    "oap_7_concurrent_decisions_give_one_consent_with_all_the_scopes",
    "oap_7_a_code_is_gone_with_its_session_and_the_consent_stays",
    "api_8_list_consents_gives_each_consent_of_the_user_one_time_across_pages",
    "oap_7_delete_consent_deletes_the_open_codes_of_the_same_resource",
    "sto_14_delete_consent_keeps_the_challenge_of_a_code_whose_session_ended",
    "sto_19_delete_consent_finds_no_consent_of_a_deleted_user",
    "sto_14_delete_client_and_delete_resource_delete_the_authorizations",
    "sto_19_count_purge_counts_the_codes_and_the_consents_of_the_user",
    "oap_12_exchange_code_writes_the_grant_and_its_tokens",
    "oap_12_exchange_code_with_a_changed_row_writes_nothing",
    "oap_12_exchange_code_needs_a_live_session_and_user",
    "sto_19_an_exchange_needs_the_live_user_of_the_grant",
    "oap_12_a_duplicate_token_digest_writes_nothing",
    "arc_6_exactly_one_of_n_concurrent_exchanges_of_a_code_wins",
    "oap_2_refresh_grant_rotates_the_token",
    "oap_12_refresh_grant_refuses_an_expired_token",
    "oap_2_refresh_grant_accepts_one_repeated_request",
    "oap_2_refresh_grant_refuses_a_repeated_request_with_an_expired_successor",
    "arc_6_exactly_one_of_n_concurrent_uses_of_a_refresh_token_wins",
    "oap_12_refresh_grant_with_a_changed_row_writes_nothing",
    "oap_7_delete_consent_deletes_the_grants_of_the_same_resource",
    "oap_7_a_grant_with_no_scope_needs_its_consent",
    "oap_7_refresh_grant_needs_each_scope_of_the_grant_in_the_consent",
    "oap_2_refresh_grant_refuses_a_repeated_request_with_a_token_of_a_different_grant",
    "oap_7_delete_consent_keeps_the_grants_of_a_different_client",
    "oap_12_create_client_token_writes_a_token_with_no_grant",
    "oap_12_create_client_token_without_a_row_examines_the_parents",
    "oap_13_each_token_keeps_the_time_of_its_creation",
    "oap_13_delete_access_token_deletes_one_token_of_the_client",
    "oap_13_find_user_profile_gives_the_columns_of_a_live_user",
    "oap_13_a_change_of_the_profile_gives_the_time_of_the_change",
    "oap_12_find_access_token_gives_only_a_token_that_operates",
    "oap_12_a_grant_stops_with_its_session_and_with_its_user",
    "oap_12_a_revocation_changes_only_its_grants",
    "sto_14_delete_client_and_delete_resource_delete_the_grants",
    "sto_9_the_cleanup_deletes_expired_tokens_and_ended_grants",
    "cry_3_count_successor_key_version_counts_the_recent_uses",
    "sto_19_count_purge_counts_the_grants_and_the_tokens_of_the_user",
    "sto_14_a_revocation_finds_no_grant_of_an_ended_session",
    "sto_14_count_successor_key_version_omits_an_ended_session",
    "sto_14_the_cleanup_finds_no_row_of_an_ended_session",
    "sto_14_count_purge_omits_the_grants_of_an_ended_session",
    "sto_14_each_end_of_a_session_deletes_its_grants",
    "sto_14_each_cascade_of_a_grant_leaves_no_token",
    "sto_9_the_cleanup_deletes_the_tokens_that_expired_first",
    "sto_9_the_cleanup_keeps_a_grant_that_is_newer_than_the_limit",
    "oap_12_two_grants_cannot_have_the_same_code",
    "oap_14_create_logout_request_then_find_gives_the_same_request",
    "oap_14_a_logout_request_keeps_a_hint_of_an_ended_session",
    "oap_14_confirm_logout_request_consumes_the_request_and_ends_the_session",
    "oap_14_confirm_logout_request_of_a_closed_request_ends_no_session",
    "oap_14_confirm_logout_request_of_a_deleted_client_ends_no_session",
    "arc_6_exactly_one_of_n_concurrent_confirmations_of_a_logout_wins",
    "sto_14_a_logout_request_is_gone_with_its_challenge_and_its_client",
    "sto_19_a_purge_keeps_a_logout_request_with_no_session",
    "oap_14_an_authorization_request_keeps_the_subject_of_its_hint",
];

pub(super) fn client_id(n: u8) -> OAuthClientId {
    OAuthClientId::new(at(0), [n; 10]).unwrap()
}

pub(super) fn resource_id(n: u8) -> OAuthResourceId {
    OAuthResourceId::new(at(0), [n; 10]).unwrap()
}

pub(super) fn texts(values: &[&str]) -> Vec<String> {
    values.iter().map(|value| (*value).to_owned()).collect()
}

/// The resource `n` with each column.
fn resource(n: u8) -> StoredResource {
    StoredResource {
        id: resource_id(n),
        identifier: format!("https://api{n}.example.com/v1"),
        name: format!("Resource {n} é"),
        token_format: TokenFormat::Opaque,
        token_lifetime: Some(86_400),
        scopes: texts(&["Project", "project:read", "project:update"]),
        created_at: at(i64::from(n)),
        updated_at: at(i64::from(n)),
    }
}

/// The confidential client `n` with each column, and with `resources`.
pub(super) fn client(n: u8, resources: &[u8]) -> StoredClient {
    StoredClient {
        id: client_id(n),
        name: format!("Client {n} é"),
        auth_method: ClientAuthMethod::SecretBasic,
        grants: Grants {
            authorization_code: true,
            refresh_token: true,
            client_credentials: true,
        },
        consent_policy: ConsentPolicy::FirstParty,
        subject_type: SubjectType::Pairwise,
        token_format: Some(TokenFormat::Jwt),
        token_lifetime: Some(300),
        redirect_uris: texts(&["https://app.example.com/A", "https://app.example.com/a"]),
        // The same URI can be in the two lists.
        post_logout_redirect_uris: texts(&["https://app.example.com/a"]),
        scopes: texts(&["email", "openid", "project:read"]),
        resources: resources.iter().copied().map(resource_id).collect(),
        created_at: at(i64::from(n)),
        updated_at: at(i64::from(n)),
    }
}

/// The public client `n` with no list and with no optional column.
fn bare(n: u8) -> StoredClient {
    StoredClient {
        auth_method: ClientAuthMethod::None,
        grants: Grants::default(),
        consent_policy: ConsentPolicy::Required,
        subject_type: SubjectType::Public,
        token_format: None,
        token_lifetime: None,
        redirect_uris: Vec::new(),
        post_logout_redirect_uris: Vec::new(),
        scopes: Vec::new(),
        ..client(n, &[])
    }
}

/// Writes the resource `n`.
pub(super) async fn given_resource<S: OAuthProviderStore>(store: &S, n: u8) -> StoredResource {
    let resource = resource(n);
    assert_eq!(store.create_resource(&resource).await, Ok(true));
    resource
}

/// Writes the client `n` with `resources` and with the secret digest `n`.
pub(super) async fn given_client<S: OAuthProviderStore>(
    store: &S,
    n: u8,
    resources: &[u8],
) -> StoredClient {
    let client = client(n, resources);
    let written = store.create_client(&client, Some(&digest(n))).await;
    assert_eq!(written, Ok(true));
    client
}

/// OAP-11, STO-11: each column and each list of a client reads back.
pub async fn oap_11_create_client_then_find_client_gives_the_same_client<S: ConformanceStore>(
    case: S,
) where
    S::Store: OAuthProviderStore,
{
    let store = case.store();
    given_resource(store, 1).await;
    given_resource(store, 2).await;
    let written = given_client(store, 1, &[1, 2]).await;
    assert_eq!(store.find_client(written.id).await, Ok(Some(written)));
    assert_eq!(store.find_client(client_id(2)).await, Ok(None));
    let post = StoredClient {
        auth_method: ClientAuthMethod::SecretPost,
        ..client(3, &[2])
    };
    assert_eq!(store.create_client(&post, Some(&digest(3))).await, Ok(true));
    assert_eq!(store.find_client(post.id).await, Ok(Some(post)));
}

/// STO-18: each column that can be null reads back as `None`, and each empty list as a list.
pub async fn sto_18_a_client_and_a_resource_with_null_columns_read_back_with_none<
    S: ConformanceStore,
>(
    case: S,
) where
    S::Store: OAuthProviderStore,
{
    let store = case.store();
    let client = bare(1);
    assert_eq!(store.create_client(&client, None).await, Ok(true));
    assert_eq!(store.find_client(client.id).await, Ok(Some(client)));
    let resource = StoredResource {
        token_format: TokenFormat::Jwt,
        token_lifetime: None,
        scopes: Vec::new(),
        ..resource(1)
    };
    assert_eq!(store.create_resource(&resource).await, Ok(true));
    assert_eq!(store.find_resource(resource.id).await, Ok(Some(resource)));
}

/// STO-3, CRY-5: a client with an identifier or a digest that exists writes nothing. A client
/// has a secret only if it is confidential.
pub async fn oap_11_create_client_refuses_a_duplicate_and_writes_nothing<S: ConformanceStore>(
    case: S,
) where
    S::Store: OAuthProviderStore,
{
    let store = case.store();
    let written = given_client(store, 1, &[]).await;
    let constraint = Err(StoreError::Constraint);
    let same_id = store.create_client(&client(1, &[]), Some(&digest(2))).await;
    assert_eq!(same_id, constraint);
    let same_digest = store.create_client(&client(2, &[]), Some(&digest(1))).await;
    assert_eq!(same_digest, constraint);
    let public_with_secret = store.create_client(&bare(3), Some(&digest(3))).await;
    assert_eq!(public_with_secret, constraint);
    let confidential = store.create_client(&client(4, &[]), None).await;
    assert_eq!(confidential, constraint);
    assert_eq!(store.list_clients(None, 9).await, Ok(vec![written]));
}

/// OAP-11: each resource of a client must exist.
pub async fn oap_11_create_client_with_an_unknown_resource_writes_nothing<S: ConformanceStore>(
    case: S,
) where
    S::Store: OAuthProviderStore,
{
    let store = case.store();
    given_resource(store, 1).await;
    let unknown = client(1, &[1, 2]);
    let refused = store.create_client(&unknown, Some(&digest(1))).await;
    assert_eq!(refused, Ok(false));
    assert_eq!(store.list_clients(None, 9).await, Ok(Vec::new()));
    // The digest is free too.
    given_client(store, 1, &[1]).await;
}

/// OAP-11, STO-14: the maximum of each list, and URIs of 2,048 bytes that no database can
/// compress. An index of a database has a maximum length of a row.
pub async fn oap_11_a_client_and_a_resource_with_the_longest_values_read_back_the_same<
    S: ConformanceStore,
>(
    case: S,
) where
    S::Store: OAuthProviderStore,
{
    let store = case.store();
    let uri = |seed: u32| {
        let mut text = format!("https://app.example.com/{seed:02}/");
        let mut state = seed + 1;
        while text.len() < 2_048 {
            state = state.wrapping_mul(1_103_515_245).wrapping_add(12_345);
            let letter = u8::try_from((state >> 16) % 26).unwrap();
            text.push(char::from(b'a' + letter));
        }
        text
    };
    let numbered = |count: u32, start: &str| -> Vec<String> {
        let names = (0..count).map(|n| format!("{start}{n:03}{}", "x".repeat(125)));
        names.collect()
    };
    let mut resources = Vec::new();
    for n in 0..100 {
        given_resource(store, n).await;
        resources.push(n);
    }
    let long = StoredResource {
        identifier: uri(99),
        name: "é".repeat(100),
        scopes: numbered(100, ""),
        ..resource(200)
    };
    assert_eq!(store.create_resource(&long).await, Ok(true));
    assert_eq!(store.find_resource(long.id).await, Ok(Some(long)));
    let mut client = StoredClient {
        name: "é".repeat(100),
        redirect_uris: (0..20).map(uri).collect(),
        post_logout_redirect_uris: (0..20).map(uri).collect(),
        scopes: numbered(100, ""),
        ..client(1, &resources)
    };
    // The caller gives the list in the sequence of the identifiers.
    client.resources.sort_unstable();
    let written = store.create_client(&client, Some(&digest(1))).await;
    assert_eq!(written, Ok(true));
    assert_eq!(store.find_client(client.id).await, Ok(Some(client)));
}

/// API-8: the limit counts clients, not the rows of the lists.
pub async fn api_8_list_clients_gives_each_client_one_time_across_pages<S: ConformanceStore>(
    case: S,
) where
    S::Store: OAuthProviderStore,
{
    let store = case.store();
    assert_eq!(store.list_clients(None, 2).await, Ok(Vec::new()));
    given_resource(store, 1).await;
    given_resource(store, 2).await;
    let mut all = Vec::new();
    for n in [4, 2, 5, 1] {
        all.push(given_client(store, n, &[1, 2]).await);
    }
    assert_eq!(store.create_client(&bare(3), None).await, Ok(true));
    all.push(bare(3));
    all.sort_by_key(|client| client.id);
    let mut found = Vec::new();
    for size in [2, 2, 1, 0] {
        let after = found.last().map(|client: &StoredClient| client.id);
        let page = store.list_clients(after, 2).await.unwrap();
        assert_eq!(page.len(), size);
        found.extend(page);
    }
    assert_eq!(found, all);
}

/// OAP-11: a change replaces each value that can change, and each list.
pub async fn oap_11_update_client_replaces_each_value_and_each_list<S: ConformanceStore>(case: S)
where
    S::Store: OAuthProviderStore,
{
    let store = case.store();
    for n in 1..=3 {
        given_resource(store, n).await;
    }
    let seen = given_client(store, 1, &[1, 2]).await;
    let other = given_client(store, 2, &[1, 2]).await;
    let new = StoredClient {
        name: String::from("New"),
        auth_method: ClientAuthMethod::SecretPost,
        grants: Grants {
            client_credentials: true,
            ..Grants::default()
        },
        consent_policy: ConsentPolicy::Required,
        token_format: None,
        token_lifetime: None,
        redirect_uris: texts(&["https://app.example.com/a", "https://app.example.com/b"]),
        post_logout_redirect_uris: Vec::new(),
        scopes: texts(&["openid", "profile"]),
        resources: vec![resource_id(2), resource_id(3)],
        updated_at: at(50),
        ..seen.clone()
    };
    assert_eq!(store.update_client(&seen, &new).await, Ok(Written::Done));
    assert_eq!(store.find_client(seen.id).await, Ok(Some(new.clone())));
    // One more change, from no list to a list, and with equal lists.
    let last = StoredClient {
        grants: seen.grants,
        token_format: Some(TokenFormat::Opaque),
        token_lifetime: Some(60),
        post_logout_redirect_uris: texts(&["https://app.example.com/c"]),
        updated_at: at(51),
        ..new.clone()
    };
    assert_eq!(store.update_client(&new, &last).await, Ok(Written::Done));
    assert_eq!(store.find_client(seen.id).await, Ok(Some(last)));
    assert_eq!(store.find_client(other.id).await, Ok(Some(other)));
}

/// OAP-11: the batch compares each value and each list with the values that the feature read.
pub async fn oap_11_update_client_with_a_stale_read_writes_nothing<S: ConformanceStore>(case: S)
where
    S::Store: OAuthProviderStore,
{
    let store = case.store();
    given_resource(store, 1).await;
    let stored = given_client(store, 1, &[1]).await;
    let new = StoredClient {
        name: String::from("New"),
        scopes: Vec::new(),
        updated_at: at(50),
        ..stored.clone()
    };
    let edits: [fn(&mut StoredClient); 12] = [
        |seen| seen.name.push('x'),
        |seen| seen.auth_method = ClientAuthMethod::SecretPost,
        |seen| seen.grants.refresh_token = false,
        |seen| seen.consent_policy = ConsentPolicy::Required,
        |seen| seen.token_format = None,
        |seen| seen.token_lifetime = Some(301),
        |seen| seen.updated_at = at(40),
        |seen| drop(seen.redirect_uris.pop()),
        |seen| seen.post_logout_redirect_uris.clear(),
        |seen| seen.scopes.push(String::from("z")),
        |seen| seen.resources.clear(),
        // A client that is gone.
        |seen| seen.id = client_id(9),
    ];
    for edit in edits {
        let mut seen = stored.clone();
        edit(&mut seen);
        let written = store.update_client(&seen, &new).await;
        assert_eq!(written, Ok(Written::Stale), "{seen:?}");
    }
    assert_eq!(store.list_clients(None, 9).await, Ok(vec![stored]));
}

/// The name of a change of a read value, and the change.
type Edit<'a, T> = (&'a str, &'a dyn Fn(&mut T));

/// OAP-11: the batch compares each column and each entry of each list. It also compares the
/// sequence of the entries, because a store gives each list in its sequence.
pub async fn oap_11_update_client_compares_each_column_and_each_entry<S: ConformanceStore>(case: S)
where
    S::Store: OAuthProviderStore,
{
    let store = case.store();
    given_resource(store, 1).await;
    given_resource(store, 2).await;
    given_resource(store, 3).await;
    let stored = StoredClient {
        post_logout_redirect_uris: texts(&["https://app.example.com/a", "https://b.example.com"]),
        ..client(1, &[1, 2])
    };
    let written = store.create_client(&stored, Some(&digest(1))).await;
    assert_eq!(written, Ok(true));
    let new = StoredClient {
        name: String::from("New"),
        updated_at: at(50),
        ..stored.clone()
    };
    let added = || String::from("https://z.example.com");
    let edits: [Edit<'_, StoredClient>; 17] = [
        ("code", &|seen| seen.grants.authorization_code = false),
        ("credentials", &|seen| {
            seen.grants.client_credentials = false;
        }),
        ("subject type", &|seen| {
            seen.subject_type = SubjectType::Public;
        }),
        ("no lifetime", &|seen| seen.token_lifetime = None),
        ("creation", &|seen| seen.created_at = at(40)),
        ("more URIs", &|seen| seen.redirect_uris.push(added())),
        ("a different URI", &|seen| seen.redirect_uris[1] = added()),
        ("reverse URIs", &|seen| seen.redirect_uris.reverse()),
        ("more logout URIs", &|seen| {
            seen.post_logout_redirect_uris.push(added());
        }),
        ("fewer logout URIs", &|seen| {
            seen.post_logout_redirect_uris.truncate(1);
        }),
        ("reverse logout URIs", &|seen| {
            seen.post_logout_redirect_uris.reverse();
        }),
        ("a URI in the other list", &|seen| {
            let uri = seen.redirect_uris.remove(0);
            seen.post_logout_redirect_uris.insert(0, uri);
        }),
        ("fewer scopes", &|seen| seen.scopes.truncate(2)),
        ("reverse scopes", &|seen| seen.scopes.reverse()),
        ("more resources", &|seen| {
            seen.resources.push(resource_id(3));
        }),
        ("fewer resources", &|seen| seen.resources.truncate(1)),
        ("reverse resources", &|seen| seen.resources.reverse()),
    ];
    for (name, edit) in edits {
        let mut seen = stored.clone();
        edit(&mut seen);
        let written = store.update_client(&seen, &new).await;
        assert_eq!(written, Ok(Written::Stale), "{name}");
    }
    let found = store.find_client(stored.id).await;
    assert_eq!(found, Ok(Some(stored.clone())));
    assert_eq!(store.update_client(&stored, &new).await, Ok(Written::Done));
}

/// OAP-11: a change to a resource that does not exist keeps the old lists.
pub async fn oap_11_update_client_with_an_unknown_resource_writes_nothing<S: ConformanceStore>(
    case: S,
) where
    S::Store: OAuthProviderStore,
{
    let store = case.store();
    given_resource(store, 1).await;
    let stored = given_client(store, 1, &[1]).await;
    let new = StoredClient {
        name: String::from("New"),
        resources: vec![resource_id(1), resource_id(2)],
        scopes: Vec::new(),
        ..stored.clone()
    };
    let written = store.update_client(&stored, &new).await;
    assert_eq!(written, Ok(Written::UnknownResource));
    assert_eq!(store.find_client(stored.id).await, Ok(Some(stored)));
}

/// OAP-11: the removal of a resource that the feature read in the client is a change of the
/// client. Thus the result is not `UnknownResource`, also when the new list has a resource that
/// never existed.
pub async fn oap_11_update_client_after_the_removal_of_its_resource_gives_stale<
    S: ConformanceStore,
>(
    case: S,
) where
    S::Store: OAuthProviderStore,
{
    let store = case.store();
    given_resource(store, 1).await;
    let seen = given_client(store, 1, &[1]).await;
    assert_eq!(store.delete_resource(resource_id(1)).await, Ok(true));
    for resources in [vec![resource_id(1)], vec![resource_id(1), resource_id(2)]] {
        let new = StoredClient {
            name: String::from("New"),
            resources,
            updated_at: at(50),
            ..seen.clone()
        };
        let written = store.update_client(&seen, &new).await;
        assert_eq!(written, Ok(Written::Stale));
    }
    let found = store.find_client(seen.id).await;
    assert_eq!(found, Ok(Some(client(1, &[]))));
}

/// OAP-11, STO-3: a change writes only the client that the feature read, also when the new value
/// has the identifier of a different client.
pub async fn oap_11_update_client_with_a_different_identifier_changes_only_the_seen_client<
    S: ConformanceStore,
>(
    case: S,
) where
    S::Store: OAuthProviderStore,
{
    let store = case.store();
    given_resource(store, 1).await;
    given_resource(store, 2).await;
    let seen = given_client(store, 1, &[1]).await;
    let other = given_client(store, 2, &[1]).await;
    let new = StoredClient {
        name: String::from("New"),
        // The different client has none of these entries. Thus no constraint can stop the batch.
        redirect_uris: texts(&["https://app.example.com/new"]),
        post_logout_redirect_uris: texts(&["https://app.example.com/out"]),
        scopes: texts(&["profile"]),
        resources: vec![resource_id(2)],
        updated_at: at(50),
        ..other.clone()
    };
    assert_eq!(store.update_client(&seen, &new).await, Ok(Written::Done));
    let changed = StoredClient {
        id: seen.id,
        created_at: seen.created_at,
        ..new
    };
    let list = store.list_clients(None, 9).await;
    assert_eq!(list, Ok(vec![changed, other]));
}

/// ARC-6: no change overwrites a different change at the same time.
pub async fn arc_6_exactly_one_of_n_concurrent_updates_of_a_client_wins<S: ConformanceStore>(
    case: S,
) where
    S::Store: OAuthProviderStore,
{
    let store = case.store();
    let seen = given_client(store, 1, &[]).await;
    let changes: Vec<_> = (0..8)
        .map(|n| StoredClient {
            scopes: vec![format!("scope{n}")],
            updated_at: at(50 + n),
            ..seen.clone()
        })
        .collect();
    let updates = changes.iter().map(|new| store.update_client(&seen, new));
    let results = join_all(updates.collect()).await;
    let won: Vec<_> = results
        .iter()
        .zip(&changes)
        .filter(|(result, _)| **result == Ok(Written::Done))
        .collect();
    assert_eq!(won.len(), 1, "{results:?}");
    let lost = results.iter().filter(|r| **r == Ok(Written::Stale));
    assert_eq!(lost.count(), 7, "{results:?}");
    let found = store.find_client(seen.id).await.unwrap();
    assert_eq!(found.as_ref(), Some(won[0].1));
}

/// OAP-11, CRY-5: after a rotation, only the new secret operates.
pub async fn oap_11_rotate_client_secret_replaces_the_secret<S: ConformanceStore>(case: S)
where
    S::Store: OAuthProviderStore,
{
    let store = case.store();
    let seen = given_client(store, 1, &[]).await;
    let other = given_client(store, 2, &[]).await;
    let operates = async |id, n| store.has_client_secret(id, &digest(n)).await.unwrap();
    assert!(operates(seen.id, 1).await && !operates(seen.id, 3).await);
    let rotated = store.rotate_client_secret(&seen, &digest(3), at(50)).await;
    assert_eq!(rotated, Ok(true));
    assert!(operates(seen.id, 3).await && !operates(seen.id, 1).await);
    // The secret of one client is not the secret of a different client.
    assert!(operates(other.id, 2).await);
    assert!(!operates(other.id, 3).await && !operates(seen.id, 2).await);
    assert!(!operates(client_id(9), 3).await);
    let expected = StoredClient {
        updated_at: at(50),
        ..seen
    };
    let found = store.find_client(expected.id).await;
    assert_eq!(found, Ok(Some(expected)));
}

/// OAP-11: a public client gets no secret, and a rotation after a different change writes
/// nothing.
pub async fn oap_11_rotate_client_secret_refuses_a_stale_read_and_a_public_client<
    S: ConformanceStore,
>(
    case: S,
) where
    S::Store: OAuthProviderStore,
{
    let store = case.store();
    let seen = given_client(store, 1, &[]).await;
    let public = bare(2);
    assert_eq!(store.create_client(&public, None).await, Ok(true));
    let stale = StoredClient {
        updated_at: at(40),
        ..seen.clone()
    };
    let gone = client(9, &[]);
    for client in [&stale, &public, &gone] {
        let rotated = store.rotate_client_secret(client, &digest(3), at(50)).await;
        assert_eq!(rotated, Ok(false), "{client:?}");
        let operates = store.has_client_secret(client.id, &digest(3)).await;
        assert_eq!(operates, Ok(false), "{client:?}");
    }
    let operates = store.has_client_secret(seen.id, &digest(1)).await;
    assert_eq!(operates, Ok(true));
    assert_eq!(store.list_clients(None, 9).await, Ok(vec![seen, public]));
}

/// STO-3, CRY-5: the digest of a secret is unique. A rotation to the digest of a different
/// client writes nothing.
pub async fn oap_11_rotate_client_secret_refuses_the_digest_of_a_different_client<
    S: ConformanceStore,
>(
    case: S,
) where
    S::Store: OAuthProviderStore,
{
    let store = case.store();
    let seen = given_client(store, 1, &[]).await;
    let other = given_client(store, 2, &[]).await;
    let rotated = store.rotate_client_secret(&seen, &digest(2), at(50)).await;
    assert_eq!(rotated, Err(StoreError::Constraint));
    // A stale read writes nothing. Thus the digest causes no error.
    let stale = StoredClient {
        updated_at: at(40),
        ..seen.clone()
    };
    let rotated = store.rotate_client_secret(&stale, &digest(2), at(50)).await;
    assert_eq!(rotated, Ok(false));
    for (id, n, expected) in [(seen.id, 1, true), (seen.id, 2, false), (other.id, 2, true)] {
        let operates = store.has_client_secret(id, &digest(n)).await;
        assert_eq!(operates, Ok(expected));
    }
    assert_eq!(store.list_clients(None, 9).await, Ok(vec![seen, other]));
}

/// ARC-6: each rotation that succeeds gives a secret that operates.
pub async fn arc_6_exactly_one_of_n_concurrent_rotations_wins<S: ConformanceStore>(case: S)
where
    S::Store: OAuthProviderStore,
{
    let store = case.store();
    let seen = given_client(store, 1, &[]).await;
    let digests: Vec<_> = (10..18).map(digest).collect();
    let rotations = digests
        .iter()
        .map(|digest| store.rotate_client_secret(&seen, digest, at(50)));
    let results = join_all(rotations.collect()).await;
    let won = results.iter().filter(|result| **result == Ok(true));
    assert_eq!(won.count(), 1, "{results:?}");
    for (result, digest) in results.iter().zip(&digests) {
        assert_eq!(store.has_client_secret(seen.id, digest).await, *result);
    }
}

/// OAP-11: a change of one secret method to the other keeps the secret.
pub async fn oap_11_an_update_of_a_client_keeps_its_secret<S: ConformanceStore>(case: S)
where
    S::Store: OAuthProviderStore,
{
    let store = case.store();
    let seen = given_client(store, 1, &[]).await;
    let new = StoredClient {
        auth_method: ClientAuthMethod::SecretPost,
        updated_at: at(50),
        ..seen.clone()
    };
    assert_eq!(store.update_client(&seen, &new).await, Ok(Written::Done));
    let operates = store.has_client_secret(seen.id, &digest(1)).await;
    assert_eq!(operates, Ok(true));
}

/// STO-14: a new client with the same identifier has no row of the deleted client.
pub async fn sto_14_delete_client_deletes_each_child_row_and_keeps_the_other_clients<
    S: ConformanceStore,
>(
    case: S,
) where
    S::Store: OAuthProviderStore,
{
    let store = case.store();
    let resource = given_resource(store, 1).await;
    let deleted = given_client(store, 1, &[1]).await;
    let other = given_client(store, 2, &[1]).await;
    assert_eq!(store.delete_client(deleted.id).await, Ok(true));
    assert_eq!(store.delete_client(deleted.id).await, Ok(false));
    assert_eq!(store.find_client(deleted.id).await, Ok(None));
    let operates = store.has_client_secret(deleted.id, &digest(1)).await;
    assert_eq!(operates, Ok(false));
    assert_eq!(store.create_client(&bare(1), None).await, Ok(true));
    let list = store.list_clients(None, 9).await;
    assert_eq!(list, Ok(vec![bare(1), other]));
    let found = store.find_resource(resource.id).await;
    assert_eq!(found, Ok(Some(resource)));
}

/// OAP-11: each column and each scope of a resource reads back.
pub async fn oap_11_create_resource_then_find_resource_gives_the_same_resource<
    S: ConformanceStore,
>(
    case: S,
) where
    S::Store: OAuthProviderStore,
{
    let store = case.store();
    let written = given_resource(store, 1).await;
    assert_eq!(store.find_resource(written.id).await, Ok(Some(written)));
    assert_eq!(store.find_resource(resource_id(2)).await, Ok(None));
}

/// OAP-11: the identifier of a resource is unique, and the comparison is exact.
pub async fn oap_11_two_resources_cannot_have_the_same_identifier<S: ConformanceStore>(case: S)
where
    S::Store: OAuthProviderStore,
{
    let store = case.store();
    let first = given_resource(store, 1).await;
    let same = StoredResource {
        identifier: first.identifier.clone(),
        ..resource(2)
    };
    assert_eq!(store.create_resource(&same).await, Ok(false));
    assert_eq!(store.list_resources(None, 9).await, Ok(vec![first.clone()]));
    let other = StoredResource {
        identifier: first.identifier.replace("v1", "V1"),
        ..resource(2)
    };
    assert_eq!(store.create_resource(&other).await, Ok(true));
    // A second row with the same identifier of the row is a defect of the caller.
    let same_id = store.create_resource(&resource(1)).await;
    assert!(same_id != Ok(true), "{same_id:?}");
    assert_eq!(store.list_resources(None, 9).await, Ok(vec![first, other]));
}

/// API-8: the limit counts resources, not the rows of the scopes.
pub async fn api_8_list_resources_gives_each_resource_one_time_across_pages<S: ConformanceStore>(
    case: S,
) where
    S::Store: OAuthProviderStore,
{
    let store = case.store();
    assert_eq!(store.list_resources(None, 2).await, Ok(Vec::new()));
    let mut all = Vec::new();
    for n in [4, 2, 5, 1] {
        all.push(given_resource(store, n).await);
    }
    let none = StoredResource {
        scopes: Vec::new(),
        ..resource(3)
    };
    assert_eq!(store.create_resource(&none).await, Ok(true));
    all.push(none);
    all.sort_by_key(|resource| resource.id);
    let mut found = Vec::new();
    for size in [2, 2, 1, 0] {
        let after = found.last().map(|resource: &StoredResource| resource.id);
        let page = store.list_resources(after, 2).await.unwrap();
        assert_eq!(page.len(), size);
        found.extend(page);
    }
    assert_eq!(found, all);
}

/// OAP-11: a change replaces each value that can change, and the scopes.
pub async fn oap_11_update_resource_replaces_each_value_and_the_scopes<S: ConformanceStore>(case: S)
where
    S::Store: OAuthProviderStore,
{
    let store = case.store();
    let seen = given_resource(store, 1).await;
    let other = given_resource(store, 2).await;
    let new = StoredResource {
        name: String::from("New"),
        token_format: TokenFormat::Jwt,
        token_lifetime: None,
        scopes: texts(&["project:delete", "project:read"]),
        updated_at: at(50),
        ..seen.clone()
    };
    assert_eq!(store.update_resource(&seen, &new).await, Ok(Written::Done));
    let list = store.list_resources(None, 9).await;
    assert_eq!(list, Ok(vec![new.clone(), other.clone()]));
    let newest = StoredResource {
        token_lifetime: Some(60),
        scopes: Vec::new(),
        updated_at: at(51),
        ..new.clone()
    };
    assert_eq!(
        store.update_resource(&new, &newest).await,
        Ok(Written::Done)
    );
    let list = store.list_resources(None, 9).await;
    assert_eq!(list, Ok(vec![newest, other]));
}

/// OAP-11: the batch compares each value and the scopes with the values that the feature read.
pub async fn oap_11_update_resource_with_a_stale_read_writes_nothing<S: ConformanceStore>(case: S)
where
    S::Store: OAuthProviderStore,
{
    let store = case.store();
    let stored = given_resource(store, 1).await;
    let new = StoredResource {
        name: String::from("New"),
        scopes: Vec::new(),
        ..stored.clone()
    };
    let edits: [fn(&mut StoredResource); 6] = [
        |seen| seen.name.push('x'),
        |seen| seen.token_format = TokenFormat::Jwt,
        |seen| seen.token_lifetime = None,
        |seen| seen.updated_at = at(40),
        |seen| drop(seen.scopes.pop()),
        // A resource that is gone.
        |seen| seen.id = resource_id(9),
    ];
    for edit in edits {
        let mut seen = stored.clone();
        edit(&mut seen);
        let written = store.update_resource(&seen, &new).await;
        assert_eq!(written, Ok(Written::Stale), "{seen:?}");
    }
    assert_eq!(store.list_resources(None, 9).await, Ok(vec![stored]));
}

/// OAP-11: the batch compares each column and each scope, and the sequence of the scopes.
pub async fn oap_11_update_resource_compares_each_column_and_each_scope<S: ConformanceStore>(
    case: S,
) where
    S::Store: OAuthProviderStore,
{
    let store = case.store();
    let stored = given_resource(store, 1).await;
    let new = StoredResource {
        name: String::from("New"),
        updated_at: at(50),
        ..stored.clone()
    };
    let edits: [Edit<'_, StoredResource>; 6] = [
        ("identifier", &|seen| seen.identifier.push('x')),
        ("no lifetime", &|seen| seen.token_lifetime = None),
        ("creation", &|seen| seen.created_at = at(40)),
        ("more scopes", &|seen| seen.scopes.push(String::from("z"))),
        ("fewer scopes", &|seen| seen.scopes.truncate(2)),
        ("reverse scopes", &|seen| seen.scopes.reverse()),
    ];
    for (name, edit) in edits {
        let mut seen = stored.clone();
        edit(&mut seen);
        let written = store.update_resource(&seen, &new).await;
        assert_eq!(written, Ok(Written::Stale), "{name}");
    }
    let found = store.find_resource(stored.id).await;
    assert_eq!(found, Ok(Some(stored.clone())));
    let written = store.update_resource(&stored, &new).await;
    assert_eq!(written, Ok(Written::Done));
}

/// OAP-11, STO-3: a change writes only the resource that the feature read, also when the new
/// value has the identifier of a different resource.
pub async fn oap_11_update_resource_with_a_different_identifier_changes_only_the_seen_resource<
    S: ConformanceStore,
>(
    case: S,
) where
    S::Store: OAuthProviderStore,
{
    let store = case.store();
    let seen = given_resource(store, 1).await;
    let other = given_resource(store, 2).await;
    let new = StoredResource {
        name: String::from("New"),
        token_format: TokenFormat::Jwt,
        token_lifetime: None,
        // The different resource has none of these scopes. Thus no constraint can stop the batch.
        scopes: texts(&["project:delete", "project:list"]),
        updated_at: at(50),
        ..other.clone()
    };
    assert_eq!(store.update_resource(&seen, &new).await, Ok(Written::Done));
    let changed = StoredResource {
        id: seen.id,
        identifier: seen.identifier,
        created_at: seen.created_at,
        ..new
    };
    let list = store.list_resources(None, 9).await;
    assert_eq!(list, Ok(vec![changed, other]));
}

/// ARC-6: no change overwrites a different change at the same time.
pub async fn arc_6_exactly_one_of_n_concurrent_updates_of_a_resource_wins<S: ConformanceStore>(
    case: S,
) where
    S::Store: OAuthProviderStore,
{
    let store = case.store();
    let seen = given_resource(store, 1).await;
    let changes: Vec<_> = (0..8)
        .map(|n| StoredResource {
            scopes: vec![format!("scope{n}")],
            updated_at: at(50 + n),
            ..seen.clone()
        })
        .collect();
    let updates = changes.iter().map(|new| store.update_resource(&seen, new));
    let results = join_all(updates.collect()).await;
    let won: Vec<_> = results
        .iter()
        .zip(&changes)
        .filter(|(result, _)| **result == Ok(Written::Done))
        .collect();
    assert_eq!(won.len(), 1, "{results:?}");
    let lost = results.iter().filter(|r| **r == Ok(Written::Stale));
    assert_eq!(lost.count(), 7, "{results:?}");
    let found = store.find_resource(seen.id).await.unwrap();
    assert_eq!(found.as_ref(), Some(won[0].1));
}

/// STO-14, OAP-11: the clients stay, but they do not have the resource. A new resource with the
/// same identifiers has no row of the deleted resource.
pub async fn sto_14_delete_resource_deletes_its_scopes_and_its_link_to_each_client<
    S: ConformanceStore,
>(
    case: S,
) where
    S::Store: OAuthProviderStore,
{
    let store = case.store();
    let deleted = given_resource(store, 1).await;
    let other = given_resource(store, 2).await;
    given_client(store, 1, &[1, 2]).await;
    given_client(store, 2, &[1]).await;
    assert_eq!(store.delete_resource(deleted.id).await, Ok(true));
    assert_eq!(store.delete_resource(deleted.id).await, Ok(false));
    assert_eq!(store.find_resource(deleted.id).await, Ok(None));
    let again = StoredResource {
        scopes: Vec::new(),
        ..deleted
    };
    assert_eq!(store.create_resource(&again).await, Ok(true));
    let list = store.list_resources(None, 9).await;
    assert_eq!(list, Ok(vec![again, other]));
    let list = store.list_clients(None, 9).await;
    assert_eq!(list, Ok(vec![client(1, &[2]), client(2, &[])]));
}

/// OAP-11, ARC-6: the removal of a resource and a change that links it, at the same time. The
/// two complete, and no client has a link to a resource that does not exist. The stored client
/// agrees with the result of the change.
pub async fn oap_11_a_concurrent_removal_of_a_resource_leaves_no_link_to_it<S: ConformanceStore>(
    case: S,
) where
    S::Store: OAuthProviderStore,
{
    let store = case.store();
    for n in 1..=4 {
        given_resource(store, n).await;
        let (old, new) = (n, 10 + n);
        given_resource(store, new).await;
        let seen = given_client(store, n, &[old]).await;
        let changed = StoredClient {
            name: String::from("New"),
            resources: vec![resource_id(new)],
            updated_at: at(50),
            ..seen.clone()
        };
        // One removal is of the old resource, and one is of the new resource.
        let update = async { Some(store.update_client(&seen, &changed).await) };
        let remove = async |n| {
            assert_eq!(store.delete_resource(resource_id(n)).await, Ok(true));
            None
        };
        let calls: Vec<core::pin::Pin<Box<dyn Future<Output = Option<_>>>>> = vec![
            Box::pin(update),
            Box::pin(remove(old)),
            Box::pin(remove(new)),
        ];
        let results = join_all(calls).await;
        let expected = match results[0] {
            Some(Ok(Written::Done)) => changed,
            // The removal of the old resource, or of the new resource, came first.
            Some(Ok(Written::Stale | Written::UnknownResource)) => seen,
            ref other => panic!("the change gave {other:?}"),
        };
        let expected = StoredClient {
            resources: Vec::new(),
            ..expected
        };
        let found = store.find_client(expected.id).await;
        assert_eq!(found, Ok(Some(expected)), "{results:?}");
    }
}
