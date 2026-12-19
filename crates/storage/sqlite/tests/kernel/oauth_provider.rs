//! Calls of `OAuthProviderStore` at the same time, on a database file with more than one
//! connection (OAP-2, OAP-7, OAP-11, OAP-12, OAP-14, STO-3). The tests on D1 in
//! `crates/tools/worker-tests/src/oauth_provider.rs` give the same results.

use core::fmt::Debug;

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
use pqauth_store_sqlite::SqliteStore;
use pqauth_types::{
    ChallengeId, OAuthClientId, OAuthConsentId, OAuthGrantId, OAuthResourceId, SessionId,
};

use crate::races::{CALLS, at, digest, given, race, session, user_id};

const NEW_CONSENT: Result<Approved, StoreError> = Ok(Approved::Done {
    consent_changed: true,
});
const SAME_CONSENT: Result<Approved, StoreError> = Ok(Approved::Done {
    consent_changed: false,
});

fn client_id(n: u8) -> OAuthClientId {
    OAuthClientId::new(at(0), [n; 10]).unwrap()
}

fn resource_id(n: u8) -> OAuthResourceId {
    OAuthResourceId::new(at(0), [n; 10]).unwrap()
}

fn consent_id(n: u8) -> OAuthConsentId {
    OAuthConsentId::new(at(0), [n; 10]).unwrap()
}

fn grant_id(n: u8) -> OAuthGrantId {
    OAuthGrantId::new(at(0), [n; 10]).unwrap()
}

fn challenge_id(n: u8) -> ChallengeId {
    ChallengeId::new(at(0), [n; 10]).unwrap()
}

fn session_id() -> SessionId {
    session(1).session.id
}

/// One scope that only the call `n` writes.
fn scope(n: u8) -> String {
    format!("scope{n}")
}

/// The confidential client `n` with no list. Its secret digest is also `n`.
fn client(n: u8) -> StoredClient {
    StoredClient {
        id: client_id(n),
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
        created_at: at(0),
        updated_at: at(0),
    }
}

/// The client `n` with a link to the resource 1.
fn linked(n: u8) -> StoredClient {
    StoredClient {
        resources: vec![resource_id(1)],
        updated_at: at(1),
        ..client(n)
    }
}

fn resource(n: u8) -> StoredResource {
    StoredResource {
        id: resource_id(n),
        identifier: format!("https://api{n}.example.com"),
        name: format!("resource{n}"),
        token_format: TokenFormat::Opaque,
        token_lifetime: None,
        scopes: Vec::new(),
        created_at: at(0),
        updated_at: at(0),
    }
}

async fn write_client(store: &SqliteStore, n: u8) {
    let written = store.create_client(&client(n), Some(&digest(n))).await;
    assert_eq!(written, Ok(true));
}

/// Writes the client 1 and the session 1 of the user 1.
async fn parents(store: &SqliteStore) {
    write_client(store, 1).await;
    store.create_session(&session(1)).await.unwrap();
}

/// An open challenge. Only the challenge of a code has a user and a digest, which is also `n`.
fn challenge(n: u8, purpose: ChallengePurpose) -> Challenge {
    let is_code = purpose == ChallengePurpose::OAuthAuthorizationCode;
    Challenge {
        id: challenge_id(n),
        purpose,
        user_id: is_code.then(|| user_id(1)),
        secret_digest: is_code.then(|| digest(n)),
        attempts: 0,
        max_attempts: 1,
        created_at: at(1),
        expires_at: at(1000),
        consumed_at: None,
        denied_after_sign_in: None,
    }
}

/// Writes the open authorization requests `numbers` of the client 1.
async fn requests(store: &SqliteStore, numbers: impl IntoIterator<Item = u8>) {
    for n in numbers {
        let challenge = challenge(n, ChallengePurpose::OAuthAuthorizationRequest);
        let request = AuthorizationRequest {
            client_id: client_id(1),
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
        assert_eq!(written.await, Ok(()));
    }
}

/// Approves the request `request` with the code `100 + n` and `scopes`.
async fn approve(
    store: &SqliteStore,
    request: u8,
    n: u8,
    consent: ConsentStep,
    scopes: &[String],
) -> Result<Approved, StoreError> {
    let code = AuthorizationCode {
        client_id: client_id(1),
        session_id: session_id(),
        redirect_uri: String::from("https://app.example.com"),
        resource_id: None,
        scopes: scopes.to_vec(),
        code_challenge: [7; 32],
        nonce: None,
        authenticated_at: at(0),
    };
    let approval = Approval {
        request: challenge_id(request),
        client: &client(1),
        resource: None,
        consent,
        challenge: &challenge(100 + n, ChallengePurpose::OAuthAuthorizationCode),
        code: &code,
    };
    store.approve_request(approval).await
}

/// Writes the consent 1 of the user 1 with the scope `shared`, and the requests 10 to 27.
async fn consented(store: &SqliteStore) {
    parents(store).await;
    requests(store, 9..28).await;
    let shared = [String::from("shared")];
    let written = approve(store, 9, 9, ConsentStep::Write(consent_id(1)), &shared).await;
    assert_eq!(written, NEW_CONSENT);
}

/// Gives the numbers below 100 of the codes that exist.
async fn codes(store: &SqliteStore) -> Vec<u8> {
    let mut found = Vec::new();
    for n in 0..100 {
        let code = store.find_authorization_code(&digest(100 + n)).await;
        if code.unwrap().is_some() {
            found.push(n);
        }
    }
    found
}

async fn consent(store: &SqliteStore) -> Option<StoredConsent> {
    let found = store.find_consent(user_id(1), client_id(1), None).await;
    found.unwrap()
}

/// Writes the open challenges of the codes `numbers`, with no flow row. Thus the deletion of a
/// session does not delete them.
async fn code_challenges(store: &SqliteStore, numbers: impl IntoIterator<Item = u8>) {
    for n in numbers {
        let challenge = challenge(n, ChallengePurpose::OAuthAuthorizationCode);
        assert_eq!(store.create_challenge(&challenge).await, Ok(()));
    }
}

fn refresh_token(n: u8) -> NewRefreshToken {
    NewRefreshToken {
        digest: digest(n),
        created_at: at(1),
        expires_at: at(1000),
    }
}

/// The grant `n` of the code `code` with the scope `shared`.
fn grant(n: u8, code: u8, session_id: Option<SessionId>) -> StoredGrant {
    StoredGrant {
        id: grant_id(n),
        user_id: user_id(1),
        client_id: client_id(1),
        resource_id: None,
        session_id,
        code_id: challenge_id(code),
        scopes: vec![String::from("shared")],
        authenticated_at: at(0),
        created_at: at(1),
        revoked_at: None,
    }
}

/// Exchanges the code of `grant` for the refresh token `n`.
async fn exchange(
    store: &SqliteStore,
    grant: &StoredGrant,
    n: u8,
    consent: bool,
) -> Result<bool, StoreError> {
    let exchange = Exchange {
        parents: Parents {
            client: &client(1),
            resource: None,
            session: grant.session_id,
            consent,
        },
        grant,
        refresh: Some(&refresh_token(n)),
        access: None,
    };
    store.exchange_code(exchange).await
}

/// Writes the grants `numbers` with no session. The refresh token of a grant has its number.
async fn grants(store: &SqliteStore, numbers: impl IntoIterator<Item = u8>) {
    for n in numbers {
        code_challenges(store, [n]).await;
        let written = exchange(store, &grant(n, n, None), n, false).await;
        assert_eq!(written, Ok(true));
    }
}

/// Sends the refresh token `token` of the grant `n`.
async fn refresh(
    store: &SqliteStore,
    n: u8,
    (token, successor): (u8, u8),
    step: RefreshStep,
) -> Result<bool, StoreError> {
    let refresh = Refresh {
        parents: Parents {
            client: &client(1),
            resource: None,
            session: None,
            consent: false,
        },
        grant: &grant(n, n, None),
        token: &digest(token),
        step,
        successor: &refresh_token(successor),
        access: None,
        now: at(2),
    };
    store.refresh_grant(refresh).await
}

const USE: RefreshStep = RefreshStep::Use { key_version: 7 };

/// Gives the numbers of the refresh tokens that exist.
async fn refresh_tokens(store: &SqliteStore) -> Vec<u8> {
    let mut found = Vec::new();
    for n in 0..=u8::MAX {
        let token = store.find_refresh_token(&digest(n)).await;
        if token.unwrap().is_some() {
            found.push(n);
        }
    }
    found
}

/// Gives the numbers of the calls with the result `expected`.
fn numbers<T: PartialEq>(found: &[T], expected: &T) -> Vec<u8> {
    (0..CALLS)
        .filter(|number| found[usize::from(*number)] == *expected)
        .collect()
}

/// Gives the number of the one call with the result `won`. Each other call must have the result
/// `lost`.
fn winner<T: PartialEq + Debug>(found: &[T], won: &T, lost: &T) -> u8 {
    assert_eq!(numbers(found, lost).len(), 7, "{found:?}");
    let [winner] = numbers(found, won)[..] else {
        panic!("{found:?}");
    };
    winner
}

/// The results of a call that does an operation, removes a row that the operation uses, and then
/// does the operation again.
type Calls<T, D> = (Result<T, StoreError>, D, Result<T, StoreError>);

/// Examines that one call removed the row, and that no operation after it has the result `done`.
/// Gives the numbers of the first operations with the result `done`. The operation before the
/// removal must be one of them.
fn only_the_first<T: PartialEq + Debug, D: PartialEq + Debug>(
    found: Vec<Calls<T, D>>,
    (removed, gone): (&D, &D),
    (done, refused): (T, T),
) -> Vec<u8> {
    let text = format!("{found:?}");
    let (done, refused) = (Ok(done), Ok(refused));
    let mut before = Vec::new();
    let mut removals = Vec::new();
    for (first, removal, second) in found {
        assert_eq!(second, refused, "{text}");
        before.push(first);
        removals.push(removal);
    }
    let winner = winner(&removals, removed, gone);
    let won = numbers(&before, &done);
    assert_eq!(won.len() + numbers(&before, &refused).len(), 8, "{text}");
    assert!(won.contains(&winner), "{text}");
    won
}

const REMOVED: (&Result<bool, StoreError>, &Result<bool, StoreError>) = (&Ok(true), &Ok(false));

#[test]
fn oap_11_one_of_the_updates_of_a_client_at_the_same_time_is_written() {
    given("client-updates", |store| async move {
        write_client(&store, 1).await;
        let new = |number: u8| StoredClient {
            scopes: vec![scope(number)],
            updated_at: at(i64::from(number)),
            ..client(1)
        };
        let found = race(&store, move |store, number| async move {
            store.update_client(&client(1), &new(number)).await
        })
        .await;
        let winner = winner(&found, &Ok(Written::Done), &Ok(Written::Stale));
        let written = store.find_client(client_id(1)).await;
        assert_eq!(written, Ok(Some(new(winner))));
    });
}

#[test]
fn oap_11_one_of_the_rotations_of_a_secret_at_the_same_time_wins() {
    given("secret-rotations", |store| async move {
        write_client(&store, 1).await;
        let found = race(&store, |store, number| async move {
            let secret = digest(10 + number);
            store.rotate_client_secret(&client(1), &secret, at(1)).await
        })
        .await;
        let winner = winner(&found, &Ok(true), &Ok(false));
        for n in 0..20 {
            let operates = store.has_client_secret(client_id(1), &digest(n)).await;
            assert_eq!(operates, Ok(n == 10 + winner), "{n}");
        }
    });
}

#[test]
fn oap_11_no_new_client_has_a_resource_that_a_call_deleted_at_the_same_time() {
    given("client-creates", |store| async move {
        assert_eq!(store.create_resource(&resource(1)).await, Ok(true));
        let found = race(&store, |store, number| async move {
            let create = async |n| store.create_client(&linked(n), Some(&digest(n))).await;
            let first = create(10 + number).await;
            let deleted = store.delete_resource(resource_id(1)).await;
            (first, deleted, create(20 + number).await)
        })
        .await;
        let won = only_the_first(found, REMOVED, (true, false));
        let expected = won.iter().map(|number| StoredClient {
            resources: Vec::new(),
            ..linked(10 + number)
        });
        let mut expected: Vec<_> = expected.collect();
        expected.sort_by_key(|client| client.id);
        assert_eq!(store.list_clients(None, 99).await, Ok(expected));
    });
}

#[test]
fn oap_11_no_update_links_a_resource_that_a_call_deleted_at_the_same_time() {
    given("client-links", |store| async move {
        assert_eq!(store.create_resource(&resource(1)).await, Ok(true));
        for number in 0..CALLS {
            write_client(&store, 10 + number).await;
        }
        let found = race(&store, |store, number| async move {
            let n = 10 + number;
            let first = store.update_client(&client(n), &linked(n)).await;
            let deleted = store.delete_resource(resource_id(1)).await;
            // The deletion removed the link, but it did not change the other values.
            let seen = StoredClient {
                resources: Vec::new(),
                ..linked(n)
            };
            let seen = if first == Ok(Written::Done) {
                seen
            } else {
                client(n)
            };
            (first, deleted, store.update_client(&seen, &linked(n)).await)
        })
        .await;
        let won = only_the_first(found, REMOVED, (Written::Done, Written::UnknownResource));
        for number in 0..CALLS {
            let written = store.find_client(client_id(10 + number)).await;
            let written = written.unwrap().unwrap();
            let updated = at(i64::from(won.contains(&number)));
            assert_eq!((written.updated_at, written.resources), (updated, vec![]));
        }
    });
}

#[test]
fn oap_11_one_of_the_resources_with_one_identifier_at_the_same_time_is_written() {
    given("resource-creates", |store| async move {
        let new = |number: u8| StoredResource {
            identifier: String::from("https://shared.example.com"),
            scopes: vec![scope(number)],
            ..resource(10 + number)
        };
        let found = race(&store, move |store, number| async move {
            store.create_resource(&new(number)).await
        })
        .await;
        let winner = winner(&found, &Ok(true), &Ok(false));
        let listed = store.list_resources(None, 99).await;
        assert_eq!(listed, Ok(vec![new(winner)]));
    });
}

#[test]
fn oap_11_one_of_the_updates_of_a_resource_at_the_same_time_is_written() {
    given("resource-updates", |store| async move {
        assert_eq!(store.create_resource(&resource(1)).await, Ok(true));
        let new = |number: u8| StoredResource {
            scopes: vec![scope(number)],
            updated_at: at(i64::from(number)),
            ..resource(1)
        };
        let found = race(&store, move |store, number| async move {
            store.update_resource(&resource(1), &new(number)).await
        })
        .await;
        let winner = winner(&found, &Ok(Written::Done), &Ok(Written::Stale));
        let written = store.find_resource(resource_id(1)).await;
        assert_eq!(written, Ok(Some(new(winner))));
    });
}

#[test]
fn oap_7_one_of_the_approvals_of_one_request_at_the_same_time_writes_its_code() {
    given("one-request", |store| async move {
        parents(&store).await;
        requests(&store, [1]).await;
        let found = race(&store, |store, number| async move {
            let step = ConsentStep::Write(consent_id(number));
            approve(&store, 1, number, step, &[scope(number)]).await
        })
        .await;
        let winner = winner(&found, &NEW_CONSENT, &Ok(Approved::Gone));
        assert_eq!(codes(&store).await, [winner]);
        let consent = consent(&store).await.unwrap();
        assert_eq!(consent.id, consent_id(winner));
        assert_eq!(consent.scopes, [scope(winner)]);
    });
}

#[test]
fn oap_7_approvals_of_different_requests_at_the_same_time_write_the_union_of_the_scopes() {
    given("scope-union", |store| async move {
        parents(&store).await;
        requests(&store, 0..CALLS).await;
        let shared = || String::from("shared");
        let found = race(&store, move |store, number| async move {
            let step = ConsentStep::Write(consent_id(number));
            approve(&store, number, number, step, &[scope(number), shared()]).await
        })
        .await;
        assert_eq!(found, [NEW_CONSENT; 8]);
        assert_eq!(codes(&store).await, Vec::from_iter(0..CALLS));
        let mut expected: Vec<_> = (0..CALLS).map(scope).collect();
        expected.push(shared());
        assert_eq!(consent(&store).await.unwrap().scopes, expected);
        let listed = store.list_consents(user_id(1), None, 99).await;
        assert_eq!(listed.unwrap().len(), 1);
    });
}

#[test]
fn oap_7_one_of_the_approvals_with_equal_scopes_at_the_same_time_changes_the_consent() {
    given("equal-scopes", |store| async move {
        parents(&store).await;
        requests(&store, 0..CALLS).await;
        let found = race(&store, |store, number| async move {
            let step = ConsentStep::Write(consent_id(number));
            approve(&store, number, number, step, &[scope(1), scope(2)]).await
        })
        .await;
        let winner = winner(&found, &NEW_CONSENT, &SAME_CONSENT);
        assert_eq!(codes(&store).await, Vec::from_iter(0..CALLS));
        let consent = consent(&store).await.unwrap();
        assert_eq!(consent.id, consent_id(winner));
        assert_eq!(consent.scopes, [scope(1), scope(2)]);
    });
}

#[test]
fn oap_7_no_code_stays_after_a_call_deleted_its_consent_at_the_same_time() {
    given("consent-delete", |store| async move {
        consented(&store).await;
        let seen = consent(&store).await;
        let found = race(&store, |store, number| async move {
            let shared = [String::from("shared")];
            let approve =
                async |n| approve(&store, 10 + n, 10 + n, ConsentStep::Examine, &shared).await;
            let first = approve(number).await;
            let deleted = store.delete_consent(user_id(1), consent_id(1)).await;
            (first, deleted, approve(10 + number).await)
        })
        .await;
        let done = Approved::Done {
            consent_changed: false,
        };
        only_the_first(found, (&Ok(seen), &Ok(None)), (done, Approved::Stale));
        assert_eq!(codes(&store).await, Vec::<u8>::new());
        assert_eq!(consent(&store).await, None);
    });
}

#[test]
fn oap_7_each_scope_is_in_the_deleted_consent_or_in_the_new_consent() {
    given("consent-again", |store| async move {
        consented(&store).await;
        let (approvals, deletions): (Vec<_>, Vec<_>) = race(&store, |store, number| async move {
            if number.is_multiple_of(2) {
                let step = ConsentStep::Write(consent_id(10 + number));
                let n = 10 + number;
                let approved = approve(&store, n, n, step, &[scope(number)]).await;
                return (Some(approved), None);
            }
            let deleted = store.delete_consent(user_id(1), consent_id(1)).await;
            (None, Some(deleted.unwrap()))
        })
        .await
        .into_iter()
        .unzip();
        let approvals: Vec<_> = approvals.into_iter().flatten().collect();
        assert_eq!(approvals, [NEW_CONSENT; 4]);
        let deletions: Vec<_> = deletions.into_iter().flatten().collect();
        assert_eq!(deletions.len(), 4);
        let [deleted] = &deletions.into_iter().flatten().collect::<Vec<_>>()[..] else {
            panic!("the count of the deleted consents is not one");
        };
        assert_eq!(deleted.id, consent_id(1));
        // The codes that stay are the codes of the approvals after the deletion.
        let after = codes(&store).await;
        let new = consent(&store).await;
        let scopes = new.as_ref().map(|new| new.scopes.clone());
        let expected: Vec<_> = after.iter().map(|n| scope(n - 10)).collect();
        assert_eq!(scopes.unwrap_or_default(), expected);
        let old = [0, 2, 4, 6].map(|n| 10 + n);
        let old = old.into_iter().filter(|n| !after.contains(n));
        let mut expected: Vec<_> = old.map(|n| scope(n - 10)).collect();
        expected.push(String::from("shared"));
        assert_eq!(deleted.scopes, expected);
        assert!(new.is_none_or(|new| new.id != consent_id(1)));
    });
}

/// A row that a call removes.
#[derive(Clone, Copy)]
enum Removal {
    Session,
    User,
    Client,
    Consent,
}

impl Removal {
    /// Gives `true` for the one call that removed the row.
    async fn remove(self, store: &SqliteStore) -> Result<bool, StoreError> {
        match self {
            Self::Session => store.delete_session(user_id(1), session_id()).await,
            Self::User => store.delete_user(user_id(1), at(1)).await,
            Self::Client => store.delete_client(client_id(1)).await,
            Self::Consent => {
                let deleted = store.delete_consent(user_id(1), consent_id(1)).await;
                deleted.map(|consent| consent.is_some())
            }
        }
    }
}

/// Each call approves a request, removes the row, and approves a different request. The second
/// approval gives `refused`, and no code stays.
fn approvals_and(name: &str, removal: Removal, refused: Approved) {
    given(name, |store| async move {
        consented(&store).await;
        let found = race(&store, move |store, number| async move {
            let approve = async |n| {
                let step = ConsentStep::Write(consent_id(n));
                approve(&store, n, n, step, &[String::from("shared")]).await
            };
            let first = approve(10 + number).await;
            let removed = removal.remove(&store).await;
            (first, removed, approve(20 + number).await)
        })
        .await;
        let done = Approved::Done {
            consent_changed: false,
        };
        only_the_first(found, REMOVED, (done, refused));
        assert_eq!(codes(&store).await, Vec::<u8>::new());
    });
}

#[test]
fn oap_7_no_code_is_written_after_a_call_deleted_its_session_at_the_same_time() {
    approvals_and("approve-session", Removal::Session, Approved::Gone);
}

#[test]
fn sto_19_no_code_is_written_after_a_call_deleted_its_user_at_the_same_time() {
    approvals_and("approve-user", Removal::User, Approved::Gone);
}

#[test]
fn oap_7_no_code_is_written_after_a_call_deleted_its_client_at_the_same_time() {
    approvals_and("approve-client", Removal::Client, Approved::Stale);
}

#[test]
fn oap_12_one_of_the_exchanges_of_one_code_at_the_same_time_writes_its_grant() {
    given("exchanges", |store| async move {
        parents(&store).await;
        code_challenges(&store, [1]).await;
        let found = race(&store, |store, number| async move {
            let n = 10 + number;
            exchange(&store, &grant(n, 1, Some(session_id())), n, false).await
        })
        .await;
        let winner = winner(&found, &Ok(true), &Ok(false));
        assert_eq!(refresh_tokens(&store).await, [10 + winner]);
        let digest = digest(10 + winner);
        let (_, written) = store.find_refresh_token(&digest).await.unwrap().unwrap();
        assert_eq!(written, grant(10 + winner, 1, Some(session_id())));
    });
}

/// Each call exchanges a code, removes the row, and exchanges a different code. Gives the refresh
/// tokens of the first exchanges that won, and the refresh tokens that exist.
async fn exchanges_and(
    store: &SqliteStore,
    removal: Removal,
    session: Option<SessionId>,
) -> (Vec<u8>, Vec<u8>) {
    consented(store).await;
    code_challenges(store, 30..48).await;
    let found = race(store, move |store, number| async move {
        let consent = matches!(removal, Removal::Consent);
        let exchange = async |n| exchange(&store, &grant(n, n, session), n, consent).await;
        let first = exchange(30 + number).await;
        let removed = removal.remove(&store).await;
        (first, removed, exchange(40 + number).await)
    })
    .await;
    let won = only_the_first(found, REMOVED, (true, false));
    let won = won.iter().map(|number| 30 + number).collect();
    (won, refresh_tokens(store).await)
}

#[test]
fn oap_12_no_grant_stays_after_a_call_deleted_its_session_at_the_same_time() {
    given("exchange-session", |store| async move {
        let (_, stay) = exchanges_and(&store, Removal::Session, Some(session_id())).await;
        assert_eq!(stay, Vec::<u8>::new());
    });
}

#[test]
fn oap_7_no_grant_stays_after_a_call_deleted_its_consent_at_the_same_time() {
    given("exchange-consent", |store| async move {
        let (_, stay) = exchanges_and(&store, Removal::Consent, None).await;
        assert_eq!(stay, Vec::<u8>::new());
    });
}

#[test]
fn oap_12_no_grant_stays_after_a_call_deleted_its_client_at_the_same_time() {
    given("exchange-client", |store| async move {
        let (_, stay) = exchanges_and(&store, Removal::Client, None).await;
        assert_eq!(stay, Vec::<u8>::new());
    });
}

#[test]
fn sto_19_no_grant_is_written_after_a_call_deleted_its_user_at_the_same_time() {
    given("exchange-user", |store| async move {
        let (won, _) = exchanges_and(&store, Removal::User, None).await;
        // The grants of a deleted user stay until the purge.
        assert_eq!(store.restore_user(user_id(1)).await, Ok(true));
        assert_eq!(refresh_tokens(&store).await, won);
    });
}

#[test]
fn oap_2_one_of_the_uses_of_a_refresh_token_at_the_same_time_writes_its_successor() {
    given("refresh-uses", |store| async move {
        parents(&store).await;
        grants(&store, [1]).await;
        let found = race(&store, |store, number| async move {
            refresh(&store, 1, (1, 10 + number), USE).await
        })
        .await;
        let winner = winner(&found, &Ok(true), &Ok(false));
        assert_eq!(refresh_tokens(&store).await, [1, 10 + winner]);
    });
}

#[test]
fn oap_2_one_of_the_repeated_requests_at_the_same_time_wins() {
    given("refresh-repeats", |store| async move {
        parents(&store).await;
        grants(&store, [1]).await;
        assert_eq!(refresh(&store, 1, (1, 2), USE).await, Ok(true));
        let found = race(&store, |store, _| async move {
            let repeat = RefreshStep::Repeat { used_after: at(1) };
            refresh(&store, 1, (1, 2), repeat).await
        })
        .await;
        winner(&found, &Ok(true), &Ok(false));
        assert_eq!(refresh_tokens(&store).await, [1, 2]);
    });
}

/// Each call sends the refresh token of its grant, revokes or deletes, and sends the token that
/// operates. Examines that no second request wins, and that the tokens are the tokens of the
/// first requests that won.
async fn refreshes_and<D: PartialEq + Debug + Send + 'static, F>(
    store: &SqliteStore,
    (removed, gone): (D, D),
    remove: impl Fn(SqliteStore) -> F + Copy + Send + Sync + 'static,
) -> Vec<u8>
where
    F: Future<Output = D> + Send + 'static,
{
    parents(store).await;
    grants(store, 10..10 + CALLS).await;
    let found = race(store, move |store, number| async move {
        let n = 10 + number;
        let first = refresh(&store, n, (n, 30 + number), USE).await;
        let removed = remove(store.clone()).await;
        let token = if first == Ok(true) { 30 + number } else { n };
        let second = refresh(&store, n, (token, 50 + number), USE).await;
        (first, removed, second)
    })
    .await;
    let won = only_the_first(found, (&removed, &gone), (true, false));
    let mut expected: Vec<_> = (10..10 + CALLS).collect();
    expected.extend(won.iter().map(|number| 30 + number));
    expected
}

#[test]
fn oap_12_no_refresh_wins_after_a_call_revoked_the_grants_at_the_same_time() {
    given("refresh-revoke", |store| async move {
        let expected = refreshes_and(&store, (Ok(8), Ok(0)), |store| async move {
            store.revoke_user_grants(user_id(1), at(2)).await
        })
        .await;
        assert_eq!(refresh_tokens(&store).await, expected);
        for n in expected {
            let (_, grant) = store.find_refresh_token(&digest(n)).await.unwrap().unwrap();
            assert_eq!(grant.revoked_at, Some(at(2)));
        }
    });
}

#[test]
fn sto_19_no_refresh_wins_after_a_call_deleted_the_user_at_the_same_time() {
    given("refresh-user", |store| async move {
        let expected = refreshes_and(&store, (Ok(true), Ok(false)), |store| async move {
            store.delete_user(user_id(1), at(2)).await
        })
        .await;
        assert_eq!(store.restore_user(user_id(1)).await, Ok(true));
        assert_eq!(refresh_tokens(&store).await, expected);
    });
}

#[test]
fn oap_12_one_of_the_revocations_of_one_grant_at_the_same_time_wins() {
    given("revocations", |store| async move {
        parents(&store).await;
        grants(&store, [1]).await;
        let found = race(&store, |store, number| async move {
            let time = at(i64::from(number));
            if number.is_multiple_of(2) {
                return store.revoke_grant(grant_id(1), time).await;
            }
            store.revoke_code_grant(challenge_id(1), time).await
        })
        .await;
        let winner = winner(&found, &Ok(true), &Ok(false));
        let found = store.find_refresh_token(&digest(1)).await;
        let (_, grant) = found.unwrap().unwrap();
        assert_eq!(grant.revoked_at, Some(at(i64::from(winner))));
    });
}

#[test]
fn oap_12_no_client_token_is_written_after_a_call_rotated_the_secret_at_the_same_time() {
    given("client-tokens", |store| async move {
        assert_eq!(store.create_resource(&resource(1)).await, Ok(true));
        assert_eq!(
            store.create_client(&linked(1), Some(&digest(1))).await,
            Ok(true)
        );
        let found = race(&store, |store, number| async move {
            let create = async |n| {
                let token = NewAccessToken {
                    digest: digest(n),
                    resource_id: Some(resource_id(1)),
                    scopes: Vec::new(),
                    created_at: at(1),
                    expires_at: at(1000),
                };
                let (client, resource) = (linked(1), resource(1));
                store
                    .create_client_token(&client, &resource, Some(&token))
                    .await
            };
            let first = create(10 + number).await;
            let secret = digest(100 + number);
            let rotated = store.rotate_client_secret(&linked(1), &secret, at(2)).await;
            (first, rotated, create(20 + number).await)
        })
        .await;
        let won = only_the_first(found, REMOVED, (true, false));
        for number in 0..CALLS {
            for (n, exists) in [(10 + number, won.contains(&number)), (20 + number, false)] {
                let found = store.find_access_token(&digest(n), at(2)).await;
                assert_eq!(found.unwrap().is_some(), exists, "{n}");
            }
        }
        // One deletion of one token at the same time wins.
        let token = digest(10 + won[0]);
        let found = race(&store, move |store, _| async move {
            store.delete_access_token(&token, client_id(1)).await
        })
        .await;
        winner(&found, &Ok(true), &Ok(false));
    });
}

/// Writes the open logout requests `numbers` of the client 1.
async fn logouts(store: &SqliteStore, numbers: impl IntoIterator<Item = u8>) {
    for n in numbers {
        let request = LogoutRequest {
            has_hint: true,
            session_id: Some(session_id()),
            client_id: Some(client_id(1)),
            post_logout_redirect_uri: None,
            state: None,
            binding_digest: digest(200),
        };
        let challenge = challenge(n, ChallengePurpose::OAuthLogoutRequest);
        let written = store.create_logout_request(&challenge, &request).await;
        assert_eq!(written, Ok(()));
    }
}

/// Confirms the logout request `n`, and ends the session 1.
async fn confirm(store: &SqliteStore, n: u8) -> Result<LogoutConfirmed, StoreError> {
    let session = Some((user_id(1), session_id()));
    store
        .confirm_logout_request(challenge_id(n), session, at(1))
        .await
}

const ENDED: Result<LogoutConfirmed, StoreError> = Ok(LogoutConfirmed::Done {
    session_ended: true,
});
const NOT_ENDED: Result<LogoutConfirmed, StoreError> = Ok(LogoutConfirmed::Done {
    session_ended: false,
});

#[test]
fn oap_14_one_of_the_confirmations_of_one_logout_at_the_same_time_wins() {
    given("one-logout", |store| async move {
        parents(&store).await;
        logouts(&store, [1]).await;
        let found = race(&store, |store, _| async move { confirm(&store, 1).await }).await;
        winner(&found, &ENDED, &Ok(LogoutConfirmed::Gone));
        let listed = store.list_sessions(user_id(1), at(1)).await;
        assert_eq!(listed.unwrap().len(), 0);
    });
}

#[test]
fn oap_14_one_of_the_logouts_of_one_session_at_the_same_time_ends_it() {
    given("logouts", |store| async move {
        parents(&store).await;
        logouts(&store, 0..CALLS).await;
        let found = race(&store, |store, number| async move {
            confirm(&store, number).await
        })
        .await;
        winner(&found, &ENDED, &NOT_ENDED);
    });
}

#[test]
fn oap_14_no_logout_is_confirmed_after_a_call_deleted_its_client_at_the_same_time() {
    given("logout-client", |store| async move {
        parents(&store).await;
        logouts(&store, 10..28).await;
        let found = race(&store, |store, number| async move {
            let confirm = async |n| {
                store
                    .confirm_logout_request(challenge_id(n), None, at(1))
                    .await
            };
            let first = confirm(10 + number).await;
            let deleted = Removal::Client.remove(&store).await;
            (first, deleted, confirm(20 + number).await)
        })
        .await;
        let done = LogoutConfirmed::Done {
            session_ended: false,
        };
        only_the_first(found, REMOVED, (done, LogoutConfirmed::Gone));
    });
}
