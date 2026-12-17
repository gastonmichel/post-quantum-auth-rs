//! The cases of the logout requests of `OAuthProviderStore` (OAP-14), and of the hint of an
//! authorization request.

use pqauth_core::challenge::{Challenge, ChallengePurpose, ChallengeStore as _};
use pqauth_core::maintenance::MaintenanceStore as _;
use pqauth_core::session::SessionStore as _;
use pqauth_core::store::StoreError;
use pqauth_core::user::{TableRows, UserStore as _};
use pqauth_oauth_provider::store::{LogoutConfirmed, LogoutRequest, OAuthProviderStore};
use pqauth_types::{PrincipalId, SessionId, UserId};

use super::ConformanceStore;
use super::fixtures::{
    assert_same_challenge, at, challenge, challenge_id, digest, given_session, given_user,
    session_id, user_id,
};
use super::join::join_all;
use super::oauth_provider::{client_id, given_client};

const GONE: Result<LogoutConfirmed, StoreError> = Ok(LogoutConfirmed::Gone);
const ENDED: Result<LogoutConfirmed, StoreError> = Ok(LogoutConfirmed::Done {
    session_ended: true,
});
const NOT_ENDED: Result<LogoutConfirmed, StoreError> = Ok(LogoutConfirmed::Done {
    session_ended: false,
});

/// The challenge of the logout request `n`. It is open from `at(0)` to `at(600)`.
fn logout_challenge(n: u8) -> Challenge {
    Challenge {
        purpose: ChallengePurpose::OAuthLogoutRequest,
        secret_digest: None,
        max_attempts: 1,
        ..challenge(n, None)
    }
}

/// A logout request with no value but the digest of the cookie.
fn bare() -> LogoutRequest {
    LogoutRequest {
        has_hint: false,
        session_id: None,
        client_id: None,
        post_logout_redirect_uri: None,
        state: None,
        binding_digest: digest(200),
    }
}

/// A logout request whose hint names `session`.
fn hint(session: Option<SessionId>) -> LogoutRequest {
    LogoutRequest {
        has_hint: true,
        session_id: session,
        ..bare()
    }
}

/// Writes `request` as the logout request `n`.
async fn write<S: OAuthProviderStore>(
    store: &S,
    n: u8,
    request: &LogoutRequest,
) -> Result<(), StoreError> {
    let challenge = logout_challenge(n);
    store.create_logout_request(&challenge, request).await
}

async fn find<S: OAuthProviderStore>(store: &S, n: u8) -> Option<(Challenge, LogoutRequest)> {
    let found = store.find_logout_request(challenge_id(n)).await;
    found.unwrap()
}

async fn assert_stored<S: OAuthProviderStore>(store: &S, n: u8, expected: &LogoutRequest) {
    let parts = |request: &LogoutRequest| {
        (
            request.has_hint,
            request.session_id,
            request.client_id,
            request.post_logout_redirect_uri.clone(),
            request.state.clone(),
            *request.binding_digest.as_bytes(),
        )
    };
    let (_, found) = find(store, n).await.unwrap();
    assert_eq!(parts(&found), parts(expected), "{n}");
}

/// Confirms the logout request `n` at `at(60)`.
async fn confirm<S: OAuthProviderStore>(
    store: &S,
    n: u8,
    session: Option<(UserId, SessionId)>,
) -> Result<LogoutConfirmed, StoreError> {
    let confirmed = store.confirm_logout_request(challenge_id(n), session, at(60));
    confirmed.await
}

/// OAP-14, STO-18: each column of a logout request reads back, also the columns with no value.
pub async fn oap_14_create_logout_request_then_find_gives_the_same_request<S: ConformanceStore>(
    case: S,
) where
    S::Store: OAuthProviderStore,
{
    let store = case.store();
    let client = given_client(store, 1, &[]).await;
    let user = given_user(store, 1).await;
    let session = given_session(store, 1, user.id).await.id;
    let full = LogoutRequest {
        client_id: Some(client.id),
        post_logout_redirect_uri: Some(String::from("https://app.example.com/bye?x=%2F")),
        state: Some(String::from(" a&b=%20~")),
        ..hint(Some(session))
    };
    let of_client = LogoutRequest {
        client_id: Some(client.id),
        ..bare()
    };
    for (n, request) in [(1, full), (2, bare()), (3, hint(None)), (4, of_client)] {
        assert_eq!(write(store, n, &request).await, Ok(()));
        let (challenge, _) = find(store, n).await.unwrap();
        assert_same_challenge(&challenge, &logout_challenge(n));
        assert_stored(store, n, &request).await;
    }
    assert!(find(store, 9).await.is_none());
}

/// OAP-14, STO-14: a hint can name a session that ended. The request keeps the hint, with no
/// session. A client must exist.
pub async fn oap_14_a_logout_request_keeps_a_hint_of_an_ended_session<S: ConformanceStore>(case: S)
where
    S::Store: OAuthProviderStore,
{
    let store = case.store();
    let user = given_user(store, 1).await;
    let session = given_session(store, 1, user.id).await.id;
    assert_eq!(write(store, 1, &hint(Some(session_id(9)))).await, Ok(()));
    assert_stored(store, 1, &hint(None)).await;
    // The session ends between the two steps.
    assert_eq!(write(store, 2, &hint(Some(session))).await, Ok(()));
    assert_stored(store, 2, &hint(Some(session))).await;
    store.delete_session(user.id, session).await.unwrap();
    assert_stored(store, 2, &hint(None)).await;

    let unknown = LogoutRequest {
        client_id: Some(client_id(9)),
        ..bare()
    };
    assert_eq!(write(store, 3, &unknown).await, Err(StoreError::Constraint));
    assert!(find(store, 3).await.is_none());
    // The challenge is free too.
    assert_eq!(write(store, 3, &bare()).await, Ok(()));
}

/// OAP-14, ARC-6: the confirmation consumes the request and deletes only the session that the
/// caller names. No session is necessary.
pub async fn oap_14_confirm_logout_request_consumes_the_request_and_ends_the_session<
    S: ConformanceStore,
>(
    case: S,
) where
    S::Store: OAuthProviderStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    let bob = given_user(store, 2).await;
    let ended = given_session(store, 1, ada.id).await.id;
    let other = given_session(store, 2, ada.id).await.id;
    let of_bob = given_session(store, 3, bob.id).await.id;
    for n in 1..=5 {
        assert_eq!(write(store, n, &hint(Some(ended))).await, Ok(()));
    }
    assert_eq!(confirm(store, 1, None).await, NOT_ENDED);
    // The session must be of the user.
    assert_eq!(confirm(store, 2, Some((ada.id, of_bob))).await, NOT_ENDED);
    assert_eq!(confirm(store, 3, Some((ada.id, ended))).await, ENDED);
    // The session ended before this confirmation.
    assert_eq!(confirm(store, 4, Some((ada.id, ended))).await, NOT_ENDED);
    for n in 1..=4 {
        let (challenge, _) = find(store, n).await.unwrap();
        assert_eq!(challenge.consumed_at, Some(at(60)), "{n}");
    }
    for (user, session) in [(ada.id, other), (bob.id, of_bob)] {
        let left = store.list_sessions(user, at(60)).await.unwrap();
        let left: Vec<_> = left.iter().map(|(session, _)| session.id).collect();
        assert_eq!(left, [session]);
    }
    // A session of a user that does not exist changes nothing more.
    let unknown = Some((user_id(9), session_id(9)));
    assert_eq!(confirm(store, 5, unknown).await, NOT_ENDED);
}

/// OAP-14: a request that a caller consumed, that expired or that does not exist ends no
/// session.
pub async fn oap_14_confirm_logout_request_of_a_closed_request_ends_no_session<
    S: ConformanceStore,
>(
    case: S,
) where
    S::Store: OAuthProviderStore,
{
    let store = case.store();
    let user = given_user(store, 1).await;
    let session = given_session(store, 1, user.id).await.id;
    let own = Some((user.id, session));
    assert_eq!(write(store, 1, &bare()).await, Ok(()));
    assert_eq!(write(store, 2, &bare()).await, Ok(()));
    assert_eq!(confirm(store, 1, None).await, NOT_ENDED);
    assert_eq!(confirm(store, 1, own).await, GONE);
    assert_eq!(confirm(store, 3, own).await, GONE);
    let late = store.confirm_logout_request(challenge_id(2), own, at(600));
    assert_eq!(late.await, GONE);
    let (challenge, _) = find(store, 2).await.unwrap();
    assert_eq!(challenge.consumed_at, None);
    assert_eq!(store.list_sessions(user.id, at(60)).await.unwrap().len(), 1);
}

/// OAP-14, STO-14: the deletion of the client deletes the request, but not its challenge. The
/// confirmation ends no session, and it does not consume the challenge.
pub async fn oap_14_confirm_logout_request_of_a_deleted_client_ends_no_session<
    S: ConformanceStore,
>(
    case: S,
) where
    S::Store: OAuthProviderStore,
{
    let store = case.store();
    let client = given_client(store, 1, &[]).await;
    let user = given_user(store, 1).await;
    let session = given_session(store, 1, user.id).await.id;
    let request = LogoutRequest {
        client_id: Some(client.id),
        ..hint(Some(session))
    };
    assert_eq!(write(store, 1, &request).await, Ok(()));
    assert_eq!(store.delete_client(client.id).await, Ok(true));
    assert_eq!(confirm(store, 1, Some((user.id, session))).await, GONE);
    let left = store.list_sessions(user.id, at(60)).await.unwrap();
    let left: Vec<_> = left.iter().map(|(session, _)| session.id).collect();
    assert_eq!(left, [session]);
    // The challenge is still open. Thus this claim is the first one.
    let claimed = store.claim_challenge(challenge_id(1), at(60)).await;
    assert_eq!(claimed, Ok(true));
}

/// ARC-6, OAP-14: N confirmations of one request give one answer, and one ends the session.
pub async fn arc_6_exactly_one_of_n_concurrent_confirmations_of_a_logout_wins<S: ConformanceStore>(
    case: S,
) where
    S::Store: OAuthProviderStore,
{
    let store = case.store();
    let user = given_user(store, 1).await;
    let session = given_session(store, 1, user.id).await.id;
    assert_eq!(write(store, 1, &bare()).await, Ok(()));
    let confirmations = (0..8).map(|_| confirm(store, 1, Some((user.id, session))));
    let results = join_all(confirmations.collect()).await;
    let won = results.iter().filter(|result| **result == ENDED).count();
    let lost = results.iter().filter(|result| **result == GONE).count();
    assert_eq!((won, lost), (1, 7), "{results:?}");
}

/// OAP-14, STO-9, STO-14: the cleanup of the challenges and the deletion of the client delete the
/// request. A new challenge with the same identifier has none.
pub async fn sto_14_a_logout_request_is_gone_with_its_challenge_and_its_client<
    S: ConformanceStore,
>(
    case: S,
) where
    S::Store: OAuthProviderStore,
{
    let store = case.store();
    let first = given_client(store, 1, &[]).await;
    let second = given_client(store, 2, &[]).await;
    let of = |client| LogoutRequest {
        client_id: Some(client),
        ..bare()
    };
    for (n, request) in [(1, of(first.id)), (2, of(second.id)), (3, bare())] {
        assert_eq!(write(store, n, &request).await, Ok(()));
    }
    store.delete_client(first.id).await.unwrap();
    given_client(store, 1, &[]).await;
    assert!(find(store, 1).await.is_none());
    assert!(find(store, 2).await.is_some() && find(store, 3).await.is_some());

    let deleted = store.delete_expired_challenges(at(600), 10).await;
    assert_eq!(deleted, Ok(3));
    let written = store.create_challenge(&logout_challenge(2)).await;
    assert_eq!(written, Ok(()));
    assert!(find(store, 2).await.is_none() && find(store, 3).await.is_none());
}

/// OAP-14, STO-14, STO-19: no logout request belongs to a user. Thus the plan of a purge counts
/// none, and the request stays with no session.
pub async fn sto_19_a_purge_keeps_a_logout_request_with_no_session<S: ConformanceStore>(case: S)
where
    S::Store: OAuthProviderStore,
{
    let store = case.store();
    let user = given_user(store, 1).await;
    let session = given_session(store, 1, user.id).await.id;
    assert_eq!(write(store, 1, &hint(Some(session))).await, Ok(()));
    case.mark_user_deleted(user.id, at(61)).await;
    let plan = store.count_purge(user.id).await.unwrap().unwrap();
    let expected = TableRows {
        table: "pqauth_oauth_logout_requests",
        rows: 0,
    };
    assert!(plan.contains(&expected), "{plan:?}");
    case.delete_principal(PrincipalId::from(user.id)).await;
    assert_stored(store, 1, &hint(None)).await;
}
