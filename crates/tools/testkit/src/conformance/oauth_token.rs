//! The cases of the grants and the tokens of `OAuthProviderStore` (OAP-2, OAP-12).

use pqauth_core::Store;
use pqauth_core::challenge::{Challenge, ChallengePurpose, ChallengeStore as _};
use pqauth_core::maintenance::MaintenanceStore as _;
use pqauth_core::session::SessionStore as _;
use pqauth_core::store::StoreError;
use pqauth_core::user::{ProfileUpdate, TableRows, User, UserStore as _};
use pqauth_oauth_provider::store::{
    ConsentPolicy, Exchange, LiveAccessToken, NewAccessToken, NewRefreshToken, OAuthProviderStore,
    Parents, Refresh, RefreshStep, StoredClient, StoredGrant, StoredRefreshToken, StoredResource,
    TokenGrant, UserProfile,
};
use pqauth_types::{
    ChallengeId, Email, OAuthGrantId, OAuthResourceId, PrincipalId, SessionId, UserId,
};

use super::ConformanceStore;
use super::fixtures::{
    at, challenge, challenge_id, digest, given_session, given_user, pending, read_challenge,
    session_id, user_id,
};
use super::join::join_all;
use super::oauth_authorization::{Approving, DONE, given_request};
use super::oauth_provider::{client_id, given_client, given_resource, resource_id, texts};

/// The first use of a refresh token, with the root key version 7.
const USE: RefreshStep = RefreshStep::Use { key_version: 7 };

/// The repeated request at `at(now)`, in the 10 seconds after the first use.
fn repeat(now: i64) -> RefreshStep {
    RefreshStep::Repeat {
        used_after: at(now - 10),
    }
}

fn grant_id(n: u8) -> OAuthGrantId {
    OAuthGrantId::new(at(0), [n; 10]).unwrap()
}

/// The challenge of the code of the grant `n`.
fn code_id(n: u8) -> ChallengeId {
    challenge_id(100 + n)
}

fn refresh_token(n: u8, expires_at: i64) -> NewRefreshToken {
    NewRefreshToken {
        digest: digest(n),
        created_at: at(60),
        expires_at: at(expires_at),
    }
}

fn access_token(n: u8, resource_id: Option<OAuthResourceId>) -> NewAccessToken {
    NewAccessToken {
        digest: digest(n),
        resource_id,
        scopes: texts(&["Project", "email"]),
        created_at: at(60),
        expires_at: at(400),
    }
}

/// The rows that the batches examine.
struct Rows {
    client: StoredClient,
    resource: StoredResource,
    user: UserId,
    session: SessionId,
}

impl Rows {
    /// The client 1, the resource 1, the user 1 and the session 1.
    async fn given<S: OAuthProviderStore + Store>(store: &S) -> Self {
        let resource = given_resource(store, 1).await;
        let client = given_client(store, 1, &[1]).await;
        let user = given_user(store, 1).await.id;
        let session = given_session(store, 1, user).await.id;
        Self {
            client,
            resource,
            user,
            session,
        }
    }

    /// The grant `n` of the resource 1, with the session.
    fn grant(&self, n: u8) -> StoredGrant {
        StoredGrant {
            id: grant_id(n),
            user_id: self.user,
            client_id: self.client.id,
            resource_id: Some(self.resource.id),
            session_id: Some(self.session),
            code_id: code_id(n),
            scopes: texts(&["Project", "email", "openid"]),
            authenticated_at: at(-30),
            created_at: at(60),
            revoked_at: None,
        }
    }

    fn parents(&self) -> Parents<'_> {
        Parents {
            client: &self.client,
            resource: Some(&self.resource),
            session: Some(self.session),
            consent: false,
        }
    }

    /// Writes an open challenge for the code of the grant `n`. The row of the pending sign-in lets
    /// the case read the challenge.
    async fn given_code<S: Store>(&self, store: &S, n: u8) {
        let challenge = Challenge {
            purpose: ChallengePurpose::OAuthAuthorizationCode,
            max_attempts: 1,
            expires_at: at(120),
            ..challenge(100 + n, Some(self.user))
        };
        store
            .create_pending_sign_in(&challenge, &pending(None, 200))
            .await
            .unwrap();
    }

    /// Writes `grant` with the refresh token `refresh` and the access token `access`.
    async fn given_grant<S: OAuthProviderStore + Store>(
        &self,
        store: &S,
        n: u8,
        refresh: u8,
        access: u8,
    ) -> StoredGrant {
        self.given_code(store, n).await;
        let grant = self.grant(n);
        let exchange = Exchange {
            parents: self.parents(),
            grant: &grant,
            refresh: Some(&refresh_token(refresh, 500)),
            access: Some(&access_token(access, grant.resource_id)),
        };
        assert_eq!(store.exchange_code(exchange).await, Ok(true));
        grant
    }

    /// Sends the refresh token `token` at `at(now)`. The successor is the token `successor`.
    async fn refresh<S: OAuthProviderStore>(
        &self,
        store: &S,
        grant: &StoredGrant,
        token: u8,
        successor: u8,
        step: RefreshStep,
        now: i64,
    ) -> Result<bool, StoreError> {
        self.refresh_with(store, self.parents(), grant, (token, successor), step, now)
            .await
    }

    async fn refresh_with<S: OAuthProviderStore>(
        &self,
        store: &S,
        parents: Parents<'_>,
        grant: &StoredGrant,
        (token, successor): (u8, u8),
        step: RefreshStep,
        now: i64,
    ) -> Result<bool, StoreError> {
        let refresh = Refresh {
            parents,
            grant,
            token: &digest(token),
            step,
            successor: &refresh_token(successor, 550),
            access: None,
            now: at(now),
        };
        store.refresh_grant(refresh).await
    }
}

async fn state_of<S: OAuthProviderStore>(store: &S, n: u8) -> Option<StoredRefreshToken> {
    let found = store.find_refresh_token(&digest(n)).await.unwrap();
    found.map(|(token, _)| token)
}

async fn grant_of<S: OAuthProviderStore>(store: &S, n: u8) -> Option<StoredGrant> {
    let found = store.find_refresh_token(&digest(n)).await.unwrap();
    found.map(|(_, grant)| grant)
}

async fn access_of<S: OAuthProviderStore>(store: &S, n: u8, now: i64) -> Option<LiveAccessToken> {
    let found = store.find_access_token(&digest(n), at(now)).await;
    found.unwrap()
}

/// A refresh token that no client used.
fn unused(expires_at: i64) -> StoredRefreshToken {
    StoredRefreshToken {
        created_at: at(60),
        expires_at: at(expires_at),
        used_at: None,
        repeated_at: None,
        successor_key_version: None,
    }
}

/// OAP-12, STO-3, STO-18: the batch consumes the code, and each column of the grant and of the
/// tokens reads back, also the columns with no value.
pub async fn oap_12_exchange_code_writes_the_grant_and_its_tokens<S: ConformanceStore>(case: S)
where
    S::Store: OAuthProviderStore,
{
    let store = case.store();
    let rows = Rows::given(store).await;
    let full = rows.given_grant(store, 1, 11, 12).await;
    let code = read_challenge(store, code_id(1)).await;
    assert_eq!(code.consumed_at, Some(at(60)));
    let token = unused(500);
    let found = store.find_refresh_token(&digest(11)).await;
    assert_eq!(found, Ok(Some((token, full.clone()))));
    let live = LiveAccessToken {
        client_id: full.client_id,
        resource_id: full.resource_id,
        scopes: texts(&["Project", "email"]),
        created_at: at(60),
        expires_at: at(400),
        grant: Some(TokenGrant {
            id: full.id,
            user_id: rows.user,
            session_id: Some(rows.session),
            authenticated_at: at(-30),
        }),
    };
    assert_eq!(access_of(store, 12, 61).await, Some(live));
    assert_eq!(store.find_refresh_token(&digest(99)).await, Ok(None));
    assert_eq!(store.find_access_token(&digest(99), at(61)).await, Ok(None));

    // A grant of the issuer with the scope offline_access: no resource and no session.
    rows.given_code(store, 2).await;
    let bare = StoredGrant {
        resource_id: None,
        session_id: None,
        scopes: texts(&["offline_access"]),
        ..rows.grant(2)
    };
    let exchange = Exchange {
        parents: Parents {
            resource: None,
            ..rows.parents()
        },
        grant: &bare,
        refresh: Some(&refresh_token(21, 900)),
        access: Some(&NewAccessToken {
            scopes: Vec::new(),
            ..access_token(22, None)
        }),
    };
    assert_eq!(store.exchange_code(exchange).await, Ok(true));
    assert_eq!(grant_of(store, 21).await, Some(bare));
    let live = access_of(store, 22, 61).await.unwrap();
    assert_eq!((live.resource_id, live.scopes), (None, Vec::new()));
    assert_eq!(live.grant.unwrap().session_id, None);
}

/// OAP-12, ARC-6: the batch examines each row again, and it writes nothing if one changed. The
/// code stays open.
pub async fn oap_12_exchange_code_with_a_changed_row_writes_nothing<S: ConformanceStore>(case: S)
where
    S::Store: OAuthProviderStore,
{
    let store = case.store();
    let rows = Rows::given(store).await;
    let bob = given_user(store, 2).await.id;
    let session_of_bob = given_session(store, 2, bob).await.id;
    rows.given_code(store, 1).await;
    let grant = rows.grant(1);
    let stale_client = StoredClient {
        updated_at: at(0),
        ..rows.client.clone()
    };
    let stale_resource = StoredResource {
        updated_at: at(0),
        ..rows.resource.clone()
    };
    let expired = StoredGrant {
        created_at: at(120),
        ..grant.clone()
    };
    let parents = rows.parents();
    for (name, parents, grant) in [
        (
            "client",
            Parents {
                client: &stale_client,
                ..parents
            },
            &grant,
        ),
        (
            "resource",
            Parents {
                resource: Some(&stale_resource),
                ..parents
            },
            &grant,
        ),
        (
            "session that does not exist",
            Parents {
                session: Some(session_id(9)),
                ..parents
            },
            &grant,
        ),
        (
            "session of a different user",
            Parents {
                session: Some(session_of_bob),
                ..parents
            },
            &grant,
        ),
        (
            "consent",
            Parents {
                consent: true,
                ..parents
            },
            &grant,
        ),
        ("expired code", parents, &expired),
    ] {
        let exchange = Exchange {
            parents,
            grant,
            refresh: Some(&refresh_token(11, 500)),
            access: None,
        };
        assert_eq!(store.exchange_code(exchange).await, Ok(false), "{name}");
        assert_eq!(state_of(store, 11).await, None, "{name}");
        let code = read_challenge(store, code_id(1)).await;
        assert_eq!(code.consumed_at, None, "{name}");
    }
    // The same code still operates, one time only.
    rows.given_grant_of_open_code(store, &grant).await;
    let again = Exchange {
        parents,
        grant: &StoredGrant {
            id: grant_id(5),
            ..grant.clone()
        },
        refresh: Some(&refresh_token(15, 500)),
        access: None,
    };
    assert_eq!(store.exchange_code(again).await, Ok(false));
    assert_eq!(state_of(store, 15).await, None);
}

impl Rows {
    async fn given_grant_of_open_code<S: OAuthProviderStore>(
        &self,
        store: &S,
        grant: &StoredGrant,
    ) {
        let exchange = Exchange {
            parents: self.parents(),
            grant,
            refresh: Some(&refresh_token(11, 500)),
            access: None,
        };
        assert_eq!(store.exchange_code(exchange).await, Ok(true));
    }
}

/// OAP-12, STO-3: an expired session and a deleted user stop the exchange.
pub async fn oap_12_exchange_code_needs_a_live_session_and_user<S: ConformanceStore>(case: S)
where
    S::Store: OAuthProviderStore,
{
    let store = case.store();
    let rows = Rows::given(store).await;
    let challenge = Challenge {
        purpose: ChallengePurpose::OAuthAuthorizationCode,
        max_attempts: 1,
        expires_at: at(900),
        ..challenge(101, Some(rows.user))
    };
    store
        .create_pending_sign_in(&challenge, &pending(None, 200))
        .await
        .unwrap();
    let send = async |now: i64| {
        let grant = StoredGrant {
            created_at: at(now),
            ..rows.grant(1)
        };
        let exchange = Exchange {
            parents: rows.parents(),
            grant: &grant,
            refresh: None,
            access: None,
        };
        store.exchange_code(exchange).await
    };
    // The idle time of the session ends at at(600).
    assert_eq!(send(600).await, Ok(false));
    case.mark_user_deleted(rows.user, at(61)).await;
    assert_eq!(send(62).await, Ok(false));
}

/// CRY-5, STO-3: the digest of a token is unique. The second batch writes nothing.
pub async fn oap_12_a_duplicate_token_digest_writes_nothing<S: ConformanceStore>(case: S)
where
    S::Store: OAuthProviderStore,
{
    let store = case.store();
    let rows = Rows::given(store).await;
    let first = rows.given_grant(store, 1, 11, 12).await;
    rows.given_code(store, 2).await;
    let grant = rows.grant(2);
    for (refresh, access) in [(11, 22), (21, 12)] {
        let exchange = Exchange {
            parents: rows.parents(),
            grant: &grant,
            refresh: Some(&refresh_token(refresh, 500)),
            access: Some(&access_token(access, None)),
        };
        let written = store.exchange_code(exchange).await;
        assert_eq!(written, Err(StoreError::Constraint));
    }
    let code = read_challenge(store, code_id(2)).await;
    assert_eq!(code.consumed_at, None);
    assert_eq!(state_of(store, 21).await, None);
    assert_eq!(access_of(store, 22, 61).await, None);
    let refreshed = Refresh {
        parents: rows.parents(),
        grant: &first,
        token: &digest(11),
        step: USE,
        successor: &refresh_token(13, 500),
        access: Some(&access_token(12, None)),
        now: at(70),
    };
    let written = store.refresh_grant(refreshed).await;
    assert_eq!(written, Err(StoreError::Constraint));
    assert_eq!(state_of(store, 11).await.unwrap().used_at, None);
    assert_eq!(state_of(store, 13).await, None);
}

/// ARC-6, OAP-12: N exchanges of one code give one grant.
pub async fn arc_6_exactly_one_of_n_concurrent_exchanges_of_a_code_wins<S: ConformanceStore>(
    case: S,
) where
    S::Store: OAuthProviderStore,
{
    let store = case.store();
    let rows = Rows::given(store).await;
    rows.given_code(store, 1).await;
    let grants: Vec<_> = (1..=8)
        .map(|n| {
            let grant = StoredGrant {
                id: grant_id(n),
                ..rows.grant(1)
            };
            (grant, refresh_token(10 + n, 500))
        })
        .collect();
    let sends = grants.iter().map(|(grant, token)| {
        store.exchange_code(Exchange {
            parents: rows.parents(),
            grant,
            refresh: Some(token),
            access: None,
        })
    });
    let results = join_all(sends.collect()).await;
    let won = results.iter().filter(|result| **result == Ok(true)).count();
    let lost = results.iter().filter(|result| **result == Ok(false));
    assert_eq!((won, lost.count()), (1, 7), "{results:?}");
    let mut tokens = 0;
    for n in 11..=18 {
        tokens += u8::from(state_of(store, n).await.is_some());
    }
    assert_eq!(tokens, 1);
}

/// OAP-2, OAP-12: the first use marks the token with the root key version, and writes the
/// successor and the access token. A second first use changes nothing.
pub async fn oap_2_refresh_grant_rotates_the_token<S: ConformanceStore>(case: S)
where
    S::Store: OAuthProviderStore,
{
    let store = case.store();
    let rows = Rows::given(store).await;
    let grant = rows.given_grant(store, 1, 11, 12).await;
    let refresh = Refresh {
        parents: rows.parents(),
        grant: &grant,
        token: &digest(11),
        step: USE,
        successor: &refresh_token(13, 550),
        access: Some(&access_token(14, None)),
        now: at(70),
    };
    assert_eq!(store.refresh_grant(refresh).await, Ok(true));
    let used = StoredRefreshToken {
        created_at: at(60),
        expires_at: at(500),
        used_at: Some(at(70)),
        repeated_at: None,
        successor_key_version: Some(7),
    };
    assert_eq!(state_of(store, 11).await, Some(used.clone()));
    let successor = unused(550);
    let found = store.find_refresh_token(&digest(13)).await;
    assert_eq!(found, Ok(Some((successor, grant.clone()))));
    let access = access_of(store, 14, 71).await.unwrap();
    assert_eq!(access.grant.unwrap().id, grant.id);
    assert_eq!(access.resource_id, None);
    assert_eq!(
        rows.refresh(store, &grant, 11, 15, USE, 71).await,
        Ok(false)
    );
    assert_eq!(state_of(store, 11).await, Some(used));
    assert_eq!(state_of(store, 15).await, None);
}

/// OAP-12: the expiry of a token is exact, and an unknown token changes nothing.
pub async fn oap_12_refresh_grant_refuses_an_expired_token<S: ConformanceStore>(case: S)
where
    S::Store: OAuthProviderStore,
{
    let store = case.store();
    let rows = Rows::given(store).await;
    let grant = rows.given_grant(store, 1, 11, 12).await;
    let other = rows.given_grant(store, 2, 21, 22).await;
    for (grant, token, now) in [(&grant, 11, 500), (&grant, 99, 70), (&other, 11, 70)] {
        let done = rows.refresh(store, grant, token, 13, USE, now).await;
        assert_eq!(done, Ok(false), "{token} at {now}");
        assert_eq!(state_of(store, 13).await, None);
    }
    let last = at(500).unix_micros() - 1;
    let last = pqauth_types::Timestamp::from_unix_micros(last).unwrap();
    let refresh = Refresh {
        parents: rows.parents(),
        grant: &grant,
        token: &digest(11),
        step: USE,
        successor: &refresh_token(13, 550),
        access: None,
        now: last,
    };
    assert_eq!(store.refresh_grant(refresh).await, Ok(true));
}

/// OAP-2, OAP-12: one repeated request in the grace window, only if no client used the
/// successor. It writes no second successor.
pub async fn oap_2_refresh_grant_accepts_one_repeated_request<S: ConformanceStore>(case: S)
where
    S::Store: OAuthProviderStore,
{
    let store = case.store();
    let rows = Rows::given(store).await;
    let grant = rows.given_grant(store, 1, 11, 12).await;
    // A token that no client used has no repeated request.
    let early = rows.refresh(store, &grant, 11, 13, repeat(70), 70).await;
    assert_eq!(early, Ok(false));
    assert_eq!(rows.refresh(store, &grant, 11, 13, USE, 70).await, Ok(true));
    // The window ends at 10 seconds exactly.
    let late = rows.refresh(store, &grant, 11, 13, repeat(80), 80).await;
    assert_eq!(late, Ok(false));
    // A successor that does not exist.
    let unknown = rows.refresh(store, &grant, 11, 14, repeat(79), 79).await;
    assert_eq!(unknown, Ok(false));
    assert_eq!(state_of(store, 11).await.unwrap().repeated_at, None);
    let first = rows.refresh(store, &grant, 11, 13, repeat(79), 79).await;
    assert_eq!(first, Ok(true));
    let state = state_of(store, 11).await.unwrap();
    assert_eq!(
        (state.used_at, state.repeated_at),
        (Some(at(70)), Some(at(79)))
    );
    let second = rows.refresh(store, &grant, 11, 13, repeat(79), 79).await;
    assert_eq!(second, Ok(false));
    // A client used the successor.
    assert_eq!(rows.refresh(store, &grant, 13, 15, USE, 79).await, Ok(true));
    assert_eq!(rows.refresh(store, &grant, 15, 16, USE, 79).await, Ok(true));
    let after = rows.refresh(store, &grant, 13, 15, repeat(79), 79).await;
    assert_eq!(after, Ok(false));
    assert_eq!(state_of(store, 13).await.unwrap().repeated_at, None);
}

/// OAP-2, OAP-12: the successor of a repeated request must not be expired. The expiry is exact.
/// The expiry of the old token has no effect.
pub async fn oap_2_refresh_grant_refuses_a_repeated_request_with_an_expired_successor<
    S: ConformanceStore,
>(
    case: S,
) where
    S::Store: OAuthProviderStore,
{
    let store = case.store();
    let rows = Rows::given(store).await;
    let grant = rows.given_grant(store, 1, 11, 12).await;
    let send = async |step: RefreshStep, expires_at: i64, now: i64| {
        let refresh = Refresh {
            parents: rows.parents(),
            grant: &grant,
            token: &digest(11),
            step,
            successor: &refresh_token(13, expires_at),
            access: Some(&access_token(14, None)),
            now: at(now),
        };
        store.refresh_grant(refresh).await
    };
    let first = Refresh {
        parents: rows.parents(),
        grant: &grant,
        token: &digest(11),
        step: USE,
        successor: &refresh_token(13, 503),
        access: None,
        now: at(499),
    };
    assert_eq!(store.refresh_grant(first).await, Ok(true));
    // The expiry of the row applies, and not the expiry of the request.
    assert_eq!(send(repeat(503), 900, 503).await, Ok(false));
    assert_eq!(state_of(store, 11).await.unwrap().repeated_at, None);
    assert_eq!(access_of(store, 14, 70).await, None);
    // The old token expired at at(500).
    assert_eq!(send(repeat(502), 900, 502).await, Ok(true));
    let state = state_of(store, 11).await.unwrap();
    assert_eq!(state.repeated_at, Some(at(502)));
}

/// ARC-6, OAP-12: N requests with one refresh token give one first use and one repeated
/// request.
pub async fn arc_6_exactly_one_of_n_concurrent_uses_of_a_refresh_token_wins<S: ConformanceStore>(
    case: S,
) where
    S::Store: OAuthProviderStore,
{
    let store = case.store();
    let rows = Rows::given(store).await;
    let grant = rows.given_grant(store, 1, 11, 12).await;
    for step in [USE, repeat(70)] {
        let sends = (0..8).map(|_| rows.refresh(store, &grant, 11, 13, step, 70));
        let results = join_all(sends.collect()).await;
        let won = results.iter().filter(|result| **result == Ok(true)).count();
        let lost = results.iter().filter(|result| **result == Ok(false));
        assert_eq!((won, lost.count()), (1, 7), "{results:?}");
    }
    assert!(state_of(store, 13).await.is_some());
}

/// OAP-12, ARC-6: the batch of a refresh examines each row again, and it writes nothing if one
/// changed.
pub async fn oap_12_refresh_grant_with_a_changed_row_writes_nothing<S: ConformanceStore>(case: S)
where
    S::Store: OAuthProviderStore,
{
    let store = case.store();
    let rows = Rows::given(store).await;
    let grant = rows.given_grant(store, 1, 11, 12).await;
    let stale_client = StoredClient {
        updated_at: at(0),
        ..rows.client.clone()
    };
    let stale_resource = StoredResource {
        updated_at: at(0),
        ..rows.resource.clone()
    };
    let parents = rows.parents();
    for (name, parents) in [
        (
            "client",
            Parents {
                client: &stale_client,
                ..parents
            },
        ),
        (
            "resource",
            Parents {
                resource: Some(&stale_resource),
                ..parents
            },
        ),
        (
            "session",
            Parents {
                session: Some(session_id(9)),
                ..parents
            },
        ),
        (
            "consent",
            Parents {
                consent: true,
                ..parents
            },
        ),
    ] {
        let done = rows.refresh_with(store, parents, &grant, (11, 13), USE, 70);
        assert_eq!(done.await, Ok(false), "{name}");
        assert_eq!(state_of(store, 11).await.unwrap().used_at, None, "{name}");
    }
    assert_eq!(store.revoke_grant(grant.id, at(65)).await, Ok(true));
    let revoked = rows.refresh(store, &grant, 11, 13, USE, 70).await;
    assert_eq!(revoked, Ok(false));
    assert_eq!(state_of(store, 13).await, None);
}

/// OAP-7, OAP-12: the consent of a third-party client must have each scope of the grant. The
/// removal of the consent deletes the grants of the user and the client for the same resource.
pub async fn oap_7_delete_consent_deletes_the_grants_of_the_same_resource<S: ConformanceStore>(
    case: S,
) where
    S::Store: OAuthProviderStore,
{
    let store = case.store();
    let mut rows = Rows::given(store).await;
    let third_party = StoredClient {
        consent_policy: ConsentPolicy::Required,
        ..rows.client.clone()
    };
    store
        .update_client(&rows.client, &third_party)
        .await
        .unwrap();
    rows.client = third_party;
    for n in [1, 2] {
        given_request(store, n, &rows.client, None).await;
    }
    let of_resource = Approving::new(1, &rows.client, rows.user, rows.session)
        .resource(&rows.resource)
        .scopes(&["Project", "email", "openid"]);
    let of_issuer = Approving::new(2, &rows.client, rows.user, rows.session).scopes(&["openid"]);
    assert_eq!(of_resource.send(store).await, DONE);
    assert_eq!(of_issuer.send(store).await, DONE);
    let parents = Parents {
        consent: true,
        ..rows.parents()
    };
    let send = async |n: u8, resource: bool, scopes: &[&str]| {
        let grant = StoredGrant {
            resource_id: resource.then_some(rows.resource.id),
            scopes: texts(scopes),
            ..rows.grant(n)
        };
        let exchange = Exchange {
            parents: Parents {
                resource: resource.then_some(&rows.resource),
                ..parents
            },
            grant: &grant,
            refresh: Some(&refresh_token(10 + n, 500)),
            access: Some(&access_token(20 + n, None)),
        };
        store.exchange_code(exchange).await
    };
    assert_eq!(send(1, true, &["email", "phone"]).await, Ok(false));
    assert_eq!(send(1, true, &["email", "openid"]).await, Ok(true));
    assert_eq!(send(2, false, &["openid"]).await, Ok(true));
    let (user, client) = (rows.user, rows.client.id);
    let consent = store
        .find_consent(user, client, Some(rows.resource.id))
        .await;
    let consent = consent.unwrap().unwrap().id;
    let bob = given_user(store, 2).await.id;
    rows.user = bob;
    rows.session = given_session(store, 2, bob).await.id;
    rows.given_grant(store, 3, 13, 23).await;
    assert_eq!(store.delete_consent(bob, consent).await, Ok(None));
    assert!(grant_of(store, 11).await.is_some());
    assert!(store.delete_consent(user, consent).await.unwrap().is_some());
    assert!(grant_of(store, 13).await.is_some());
    assert_eq!(grant_of(store, 11).await, None);
    assert_eq!(access_of(store, 21, 61).await, None);
    assert!(grant_of(store, 12).await.is_some());
    assert!(access_of(store, 22, 61).await.is_some());
}

/// OAP-7, OAP-12: a grant with no scope also needs its consent, for the exchange and for the
/// refresh.
pub async fn oap_7_a_grant_with_no_scope_needs_its_consent<S: ConformanceStore>(case: S)
where
    S::Store: OAuthProviderStore,
{
    let store = case.store();
    let rows = Rows::given(store).await;
    rows.given_code(store, 1).await;
    let grant = StoredGrant {
        scopes: Vec::new(),
        ..rows.grant(1)
    };
    let send = async |consent| {
        let parents = Parents {
            consent,
            ..rows.parents()
        };
        let exchange = Exchange {
            parents,
            grant: &grant,
            refresh: Some(&refresh_token(11, 500)),
            access: None,
        };
        store.exchange_code(exchange).await
    };
    assert_eq!(send(true).await, Ok(false));
    assert_eq!(grant_of(store, 11).await, None);
    assert_eq!(send(false).await, Ok(true));
    let parents = Parents {
        consent: true,
        ..rows.parents()
    };
    let refreshed = rows.refresh_with(store, parents, &grant, (11, 12), USE, 70);
    assert_eq!(refreshed.await, Ok(false));
    assert_eq!(state_of(store, 11).await, Some(unused(500)));
}

/// OAP-2, ARC-6: the repeated request examines the grant of the old token and the grant of the
/// successor.
pub async fn oap_2_refresh_grant_refuses_a_repeated_request_with_a_token_of_a_different_grant<
    S: ConformanceStore,
>(
    case: S,
) where
    S::Store: OAuthProviderStore,
{
    let store = case.store();
    let rows = Rows::given(store).await;
    let first = rows.given_grant(store, 1, 11, 12).await;
    let second = rows.given_grant(store, 2, 21, 22).await;
    let used = rows.refresh(store, &first, 11, 13, USE, 70).await;
    assert_eq!(used, Ok(true));
    // The old token is of the first grant. The token 21 is an open token of the second grant.
    for grant in [&second, &first] {
        let repeated = rows.refresh(store, grant, 11, 21, repeat(71), 71).await;
        assert_eq!(repeated, Ok(false));
    }
    let repeated = rows.refresh(store, &first, 11, 13, repeat(71), 71).await;
    assert_eq!(repeated, Ok(true));
}

/// OAP-7: the deletion of a consent keeps the grants of the user for a different client.
pub async fn oap_7_delete_consent_keeps_the_grants_of_a_different_client<S: ConformanceStore>(
    case: S,
) where
    S::Store: OAuthProviderStore,
{
    let store = case.store();
    let mut rows = Rows::given(store).await;
    given_request(store, 3, &rows.client, None).await;
    let consent = Approving::new(3, &rows.client, rows.user, rows.session);
    let consent = consent.resource(&rows.resource);
    assert_eq!(consent.send(store).await, DONE);
    rows.given_grant(store, 1, 11, 12).await;
    rows.client = given_client(store, 2, &[1]).await;
    let other = rows.given_grant(store, 2, 21, 22).await;
    let listed = store.list_consents(rows.user, None, 9).await.unwrap();
    let deleted = store.delete_consent(rows.user, listed[0].consent.id).await;
    assert!(matches!(deleted, Ok(Some(_))));
    assert_eq!(grant_of(store, 11).await, None);
    assert_eq!(grant_of(store, 21).await, Some(other));
}

/// OAP-7, OAP-12: the refresh examines each scope of the grant in the consent again.
pub async fn oap_7_refresh_grant_needs_each_scope_of_the_grant_in_the_consent<S: ConformanceStore>(
    case: S,
) where
    S::Store: OAuthProviderStore,
{
    let store = case.store();
    let rows = Rows::given(store).await;
    let grant = rows.given_grant(store, 1, 11, 12).await;
    let parents = Parents {
        consent: true,
        ..rows.parents()
    };
    let refresh = async || {
        let sent = rows.refresh_with(store, parents, &grant, (11, 13), USE, 70);
        sent.await
    };
    for (n, scopes, result) in [
        (3, &["Project", "email"][..], false),
        (4, &["openid"][..], true),
    ] {
        given_request(store, n, &rows.client, None).await;
        let consent = Approving::new(n, &rows.client, rows.user, rows.session);
        let consent = consent.resource(&rows.resource).scopes(scopes);
        assert_eq!(consent.send(store).await, DONE);
        assert_eq!(refresh().await, Ok(result), "{scopes:?}");
    }
}

/// STO-19: the batch examines the user of the grant, and not only the user of the code.
pub async fn sto_19_an_exchange_needs_the_live_user_of_the_grant<S: ConformanceStore>(case: S)
where
    S::Store: OAuthProviderStore,
{
    let store = case.store();
    let rows = Rows::given(store).await;
    let bob = given_user(store, 2).await.id;
    rows.given_code(store, 1).await;
    case.mark_user_deleted(bob, at(61)).await;
    let grant = StoredGrant {
        user_id: bob,
        session_id: None,
        ..rows.grant(1)
    };
    let exchange = Exchange {
        parents: Parents {
            session: None,
            ..rows.parents()
        },
        grant: &grant,
        refresh: None,
        access: None,
    };
    assert_eq!(store.exchange_code(exchange).await, Ok(false));
    let code = read_challenge(store, code_id(1)).await;
    assert_eq!(code.consumed_at, None);
}

/// OAP-12: a token of the client credentials grant has no grant and no user. The batch examines
/// the client and the resource again.
pub async fn oap_12_create_client_token_writes_a_token_with_no_grant<S: ConformanceStore>(case: S)
where
    S::Store: OAuthProviderStore,
{
    let store = case.store();
    let rows = Rows::given(store).await;
    let (client, resource) = (&rows.client, &rows.resource);
    let token = access_token(12, Some(resource.id));
    let stale = StoredClient {
        updated_at: at(0),
        ..client.clone()
    };
    let refused = store
        .create_client_token(&stale, resource, Some(&token))
        .await;
    assert_eq!(refused, Ok(false));
    assert_eq!(access_of(store, 12, 61).await, None);
    let written = store
        .create_client_token(client, resource, Some(&token))
        .await;
    assert_eq!(written, Ok(true));
    let live = LiveAccessToken {
        client_id: client.id,
        resource_id: Some(resource.id),
        scopes: token.scopes.clone(),
        created_at: at(60),
        expires_at: at(400),
        grant: None,
    };
    assert_eq!(access_of(store, 12, 399).await, Some(live));
    assert_eq!(access_of(store, 12, 400).await, None);
    let again = store
        .create_client_token(client, resource, Some(&token))
        .await;
    assert_eq!(again, Err(StoreError::Constraint));
}

/// OAP-12: a JWT of the client credentials grant has no row. The batch examines the client and the
/// resource, and it gives `false` if one changed or is gone.
pub async fn oap_12_create_client_token_without_a_row_examines_the_parents<S: ConformanceStore>(
    case: S,
) where
    S::Store: OAuthProviderStore,
{
    let store = case.store();
    let rows = Rows::given(store).await;
    let (client, resource) = (&rows.client, &rows.resource);
    let send = async |client, resource| store.create_client_token(client, resource, None).await;
    assert_eq!(send(client, resource).await, Ok(true));
    assert_eq!(send(client, resource).await, Ok(true));
    let stale = StoredResource {
        updated_at: at(0),
        ..resource.clone()
    };
    assert_eq!(send(client, &stale).await, Ok(false));
    // The rotation of the secret changes the time of the last change.
    let secret = digest(90);
    let rotated = store.rotate_client_secret(client, &secret, at(50));
    assert_eq!(rotated.await, Ok(true));
    assert_eq!(send(client, resource).await, Ok(false));
    let client = store.find_client(client.id).await.unwrap().unwrap();
    assert_eq!(send(&client, resource).await, Ok(true));
    assert_eq!(store.delete_resource(resource.id).await, Ok(true));
    assert_eq!(send(&client, resource).await, Ok(false));
}

/// OAP-13: introspection gives the time at which the server made each token.
pub async fn oap_13_each_token_keeps_the_time_of_its_creation<S: ConformanceStore>(case: S)
where
    S::Store: OAuthProviderStore,
{
    let store = case.store();
    let rows = Rows::given(store).await;
    let grant = rows.given_grant(store, 1, 11, 12).await;
    let refresh = Refresh {
        parents: rows.parents(),
        grant: &grant,
        token: &digest(11),
        step: USE,
        successor: &NewRefreshToken {
            created_at: at(70),
            ..refresh_token(13, 550)
        },
        access: Some(&NewAccessToken {
            created_at: at(71),
            ..access_token(14, None)
        }),
        now: at(70),
    };
    assert_eq!(store.refresh_grant(refresh).await, Ok(true));
    assert_eq!(state_of(store, 11).await.unwrap().created_at, at(60));
    assert_eq!(state_of(store, 13).await.unwrap().created_at, at(70));
    assert_eq!(access_of(store, 12, 72).await.unwrap().created_at, at(60));
    assert_eq!(access_of(store, 14, 72).await.unwrap().created_at, at(71));
}

/// OAP-13, ARC-6: one statement deletes a token of the client, and it gives `true` one time. The
/// grant and its other tokens stay.
pub async fn oap_13_delete_access_token_deletes_one_token_of_the_client<S: ConformanceStore>(
    case: S,
) where
    S::Store: OAuthProviderStore,
{
    let store = case.store();
    let rows = Rows::given(store).await;
    rows.given_grant(store, 1, 11, 12).await;
    rows.given_grant(store, 2, 21, 22).await;
    let other = given_client(store, 2, &[]).await.id;
    let client = rows.client.id;
    assert_eq!(
        store.delete_access_token(&digest(12), other).await,
        Ok(false)
    );
    assert!(access_of(store, 12, 61).await.is_some());
    assert_eq!(
        store.delete_access_token(&digest(99), client).await,
        Ok(false)
    );
    let token = digest(12);
    let sends = (0..4).map(|_| store.delete_access_token(&token, client));
    let results = join_all(sends.collect()).await;
    let won = results.iter().filter(|done| **done == Ok(true)).count();
    assert_eq!(won, 1, "{results:?}");
    assert_eq!(access_of(store, 12, 61).await, None);
    assert_eq!(grant_of(store, 11).await.unwrap().revoked_at, None);
    assert_eq!(state_of(store, 11).await, Some(unused(500)));
    assert!(access_of(store, 22, 61).await.is_some());
}

/// OAP-13, STO-19: the profile has the columns of a user that is not deleted, also a column with
/// no value.
pub async fn oap_13_find_user_profile_gives_the_columns_of_a_live_user<S: ConformanceStore>(case: S)
where
    S::Store: OAuthProviderStore,
{
    let store = case.store();
    let bare = User {
        id: user_id(1),
        email: None,
        email_verified_at: None,
        name: None,
    };
    let full = User {
        id: user_id(2),
        email: Some(Email::new("Ada@example.com")),
        email_verified_at: Some(at(1)),
        name: Some(String::from("Ada")),
    };
    store.create_user(&bare, at(3)).await.unwrap();
    store.create_user(&full, at(4)).await.unwrap();
    let image = "https://example.com/ada.png";
    case.set_user_image(full.id, image).await;
    let found = OAuthProviderStore::find_user_profile(store, bare.id).await;
    let expected = UserProfile {
        email: None,
        email_verified: false,
        name: None,
        image_url: None,
        updated_at: at(3),
    };
    assert_eq!(found, Ok(Some(expected)));
    let found = OAuthProviderStore::find_user_profile(store, full.id).await;
    let expected = UserProfile {
        email: full.email.clone(),
        email_verified: true,
        name: full.name.clone(),
        image_url: Some(image.to_owned()),
        updated_at: at(4),
    };
    assert_eq!(found, Ok(Some(expected)));
    case.mark_user_deleted(full.id, at(5)).await;
    assert_eq!(
        OAuthProviderStore::find_user_profile(store, full.id).await,
        Ok(None)
    );
    assert_eq!(
        OAuthProviderStore::find_user_profile(store, user_id(9)).await,
        Ok(None)
    );
}

/// OAP-13, API-9: a change of the profile by the user also gives the new `updated_at`.
pub async fn oap_13_a_change_of_the_profile_gives_the_time_of_the_change<S: ConformanceStore>(
    case: S,
) where
    S::Store: OAuthProviderStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await.id;
    let profile = async || {
        let found = OAuthProviderStore::find_user_profile(store, ada).await;
        found.unwrap().unwrap()
    };
    let before = profile().await;
    let image = "https://example.com/ada.png";
    let update = ProfileUpdate {
        name: Some(Some("Ada")),
        image_url: Some(Some(image)),
    };
    store.change_user_profile(ada, update, at(7)).await.unwrap();
    let expected = UserProfile {
        name: Some(String::from("Ada")),
        image_url: Some(image.to_owned()),
        updated_at: at(7),
        ..before
    };
    assert_eq!(profile().await, expected);
    // The same values change no field. Thus the time stays.
    store.change_user_profile(ada, update, at(8)).await.unwrap();
    assert_eq!(profile().await, expected);
}

/// OAP-12: an access token stops at its expiry, at the end of its session, and with its grant.
pub async fn oap_12_find_access_token_gives_only_a_token_that_operates<S: ConformanceStore>(case: S)
where
    S::Store: OAuthProviderStore,
{
    let store = case.store();
    let rows = Rows::given(store).await;
    let first = rows.given_grant(store, 1, 11, 12).await;
    assert!(access_of(store, 12, 399).await.is_some());
    assert_eq!(access_of(store, 12, 400).await, None);
    assert_eq!(store.revoke_grant(first.id, at(70)).await, Ok(true));
    assert_eq!(access_of(store, 12, 71).await, None);

    // A token with a longer life than its session.
    rows.given_code(store, 2).await;
    let long = NewAccessToken {
        expires_at: at(9000),
        ..access_token(22, None)
    };
    let exchange = Exchange {
        parents: rows.parents(),
        grant: &rows.grant(2),
        refresh: None,
        access: Some(&long),
    };
    assert_eq!(store.exchange_code(exchange).await, Ok(true));
    assert!(access_of(store, 22, 599).await.is_some());
    assert_eq!(access_of(store, 22, 600).await, None);
}

/// OAP-12, STO-19: a soft delete of the user stops the tokens. STO-14: a grant with a session is
/// gone with it, and a grant with no session stays.
pub async fn oap_12_a_grant_stops_with_its_session_and_with_its_user<S: ConformanceStore>(case: S)
where
    S::Store: OAuthProviderStore,
{
    let store = case.store();
    let rows = Rows::given(store).await;
    rows.given_grant(store, 1, 11, 12).await;
    rows.given_code(store, 2).await;
    let offline = StoredGrant {
        session_id: None,
        ..rows.grant(2)
    };
    let exchange = Exchange {
        parents: rows.parents(),
        grant: &offline,
        refresh: Some(&refresh_token(21, 500)),
        access: Some(&access_token(22, None)),
    };
    assert_eq!(store.exchange_code(exchange).await, Ok(true));
    store.delete_session(rows.user, rows.session).await.unwrap();
    assert_eq!(grant_of(store, 11).await, None);
    assert_eq!(access_of(store, 12, 61).await, None);
    assert_eq!(grant_of(store, 21).await, Some(offline.clone()));
    assert!(access_of(store, 22, 61).await.is_some());
    let parents = Parents {
        session: None,
        ..rows.parents()
    };
    let refresh = rows.refresh_with(store, parents, &offline, (21, 23), USE, 70);
    assert_eq!(refresh.await, Ok(true));
    case.mark_user_deleted(rows.user, at(71)).await;
    assert_eq!(grant_of(store, 23).await, None);
    assert_eq!(access_of(store, 22, 72).await, None);
    let refresh = rows.refresh_with(store, parents, &offline, (23, 24), USE, 72);
    assert_eq!(refresh.await, Ok(false));
}

/// OAP-12: each revocation changes a grant one time, and it keeps the other grants.
pub async fn oap_12_a_revocation_changes_only_its_grants<S: ConformanceStore>(case: S)
where
    S::Store: OAuthProviderStore,
{
    let store = case.store();
    let mut rows = Rows::given(store).await;
    for n in 1..=4 {
        rows.given_grant(store, n, 10 + n, 20 + n).await;
    }
    let ada = rows.user;
    rows.user = given_user(store, 2).await.id;
    rows.session = given_session(store, 2, rows.user).await.id;
    rows.given_grant(store, 5, 15, 25).await;

    assert_eq!(store.revoke_grant(grant_id(1), at(70)).await, Ok(true));
    assert_eq!(store.revoke_grant(grant_id(1), at(71)).await, Ok(false));
    assert_eq!(store.revoke_grant(grant_id(9), at(71)).await, Ok(false));
    assert_eq!(store.revoke_code_grant(code_id(2), at(72)).await, Ok(true));
    assert_eq!(store.revoke_code_grant(code_id(2), at(73)).await, Ok(false));
    assert_eq!(store.revoke_code_grant(code_id(9), at(73)).await, Ok(false));
    assert_eq!(store.revoke_user_grants(ada, at(74)).await, Ok(2));
    assert_eq!(store.revoke_user_grants(ada, at(75)).await, Ok(0));
    for (n, revoked_at) in [
        (11, Some(at(70))),
        (12, Some(at(72))),
        (13, Some(at(74))),
        (14, Some(at(74))),
        (15, None),
    ] {
        let grant = grant_of(store, n).await.unwrap();
        assert_eq!(grant.revoked_at, revoked_at, "{n}");
    }
}

/// STO-14: the cascade of a deleted client and of a deleted resource.
pub async fn sto_14_delete_client_and_delete_resource_delete_the_grants<S: ConformanceStore>(
    case: S,
) where
    S::Store: OAuthProviderStore,
{
    let store = case.store();
    let mut rows = Rows::given(store).await;
    rows.given_grant(store, 1, 11, 12).await;
    let of_issuer = StoredGrant {
        resource_id: None,
        ..rows.grant(2)
    };
    rows.given_code(store, 2).await;
    let exchange = Exchange {
        parents: Parents {
            resource: None,
            ..rows.parents()
        },
        grant: &of_issuer,
        refresh: Some(&refresh_token(21, 500)),
        access: Some(&access_token(22, None)),
    };
    assert_eq!(store.exchange_code(exchange).await, Ok(true));
    let token = access_token(32, Some(resource_id(1)));
    let written = store.create_client_token(&rows.client, &rows.resource, Some(&token));
    assert_eq!(written.await, Ok(true));

    assert_eq!(store.delete_resource(resource_id(1)).await, Ok(true));
    assert_eq!(grant_of(store, 11).await, None);
    assert_eq!(access_of(store, 12, 61).await, None);
    assert_eq!(access_of(store, 32, 61).await, None);
    assert!(grant_of(store, 21).await.is_some());
    assert!(access_of(store, 22, 61).await.is_some());

    rows.resource = given_resource(store, 2).await;
    assert_eq!(store.delete_client(client_id(1)).await, Ok(true));
    assert_eq!(grant_of(store, 21).await, None);
    assert_eq!(access_of(store, 22, 61).await, None);
}

/// STO-9: the cleanup deletes expired tokens and ended grants, at most `limit` rows.
pub async fn sto_9_the_cleanup_deletes_expired_tokens_and_ended_grants<S: ConformanceStore>(case: S)
where
    S::Store: OAuthProviderStore,
{
    let store = case.store();
    let rows = Rows::given(store).await;
    for n in 1..=4 {
        rows.given_grant(store, n, 10 + n, 20 + n).await;
    }
    // The access tokens expire at at(400), and the refresh tokens at at(500).
    assert_eq!(store.delete_expired_access_tokens(at(399), 9).await, Ok(0));
    assert_eq!(store.delete_expired_refresh_tokens(at(499), 9).await, Ok(0));
    assert_eq!(store.delete_ended_grants(at(499), 9).await, Ok(0));
    assert_eq!(store.revoke_grant(grant_id(1), at(70)).await, Ok(true));
    assert_eq!(store.delete_ended_grants(at(69), 9).await, Ok(0));
    assert_eq!(store.delete_ended_grants(at(70), 9).await, Ok(1));
    assert_eq!(grant_of(store, 11).await, None);
    assert_eq!(store.delete_expired_access_tokens(at(400), 2).await, Ok(2));
    assert_eq!(store.delete_expired_access_tokens(at(400), 2).await, Ok(1));
    // A grant with a refresh token stays.
    assert_eq!(store.delete_ended_grants(at(499), 9).await, Ok(0));
    assert_eq!(store.delete_expired_refresh_tokens(at(500), 2).await, Ok(2));
    assert_eq!(store.delete_expired_refresh_tokens(at(500), 2).await, Ok(1));
    // A grant that is not older than the limit stays.
    assert_eq!(store.delete_ended_grants(at(59), 9).await, Ok(0));
    assert_eq!(store.delete_ended_grants(at(60), 2).await, Ok(2));
    assert_eq!(store.delete_ended_grants(at(60), 2).await, Ok(1));
    assert_eq!(store.delete_ended_grants(at(60), 2).await, Ok(0));
}

/// CRY-3, OAP-12: the count has only the tokens whose successor the server can derive again.
pub async fn cry_3_count_successor_key_version_counts_the_recent_uses<S: ConformanceStore>(case: S)
where
    S::Store: OAuthProviderStore,
{
    let store = case.store();
    let rows = Rows::given(store).await;
    let grant = rows.given_grant(store, 1, 11, 12).await;
    assert_eq!(store.count_successor_key_version(7, at(0)).await, Ok(0));
    assert_eq!(rows.refresh(store, &grant, 11, 13, USE, 70).await, Ok(true));
    let other = RefreshStep::Use { key_version: 8 };
    assert_eq!(
        rows.refresh(store, &grant, 13, 14, other, 72).await,
        Ok(true)
    );
    assert_eq!(store.count_successor_key_version(7, at(69)).await, Ok(1));
    assert_eq!(store.count_successor_key_version(7, at(70)).await, Ok(0));
    assert_eq!(store.count_successor_key_version(8, at(70)).await, Ok(1));
    assert_eq!(store.count_successor_key_version(9, at(0)).await, Ok(0));
}

/// STO-19: the plan of a purge counts the rows of the user, and the purge deletes them.
pub async fn sto_19_count_purge_counts_the_grants_and_the_tokens_of_the_user<S: ConformanceStore>(
    case: S,
) where
    S::Store: OAuthProviderStore,
{
    let store = case.store();
    let mut rows = Rows::given(store).await;
    let grant = rows.given_grant(store, 1, 11, 12).await;
    rows.given_grant(store, 2, 21, 22).await;
    assert_eq!(rows.refresh(store, &grant, 11, 13, USE, 70).await, Ok(true));
    let ada = rows.user;
    rows.user = given_user(store, 2).await.id;
    rows.session = given_session(store, 2, rows.user).await.id;
    rows.given_grant(store, 3, 31, 32).await;
    case.mark_user_deleted(ada, at(71)).await;
    let plan = store.count_purge(ada).await.unwrap().unwrap();
    for (table, rows) in [
        ("pqauth_oauth_grants", 2),
        ("pqauth_oauth_grant_scopes", 6),
        ("pqauth_oauth_refresh_tokens", 3),
        ("pqauth_oauth_access_tokens", 2),
        ("pqauth_oauth_access_token_scopes", 4),
    ] {
        assert!(plan.contains(&TableRows { table, rows }), "{plan:?}");
    }
    case.delete_principal(PrincipalId::from(ada)).await;
    // The digests are free again. Thus the rows are gone.
    let token = access_token(12, Some(rows.resource.id));
    let written = store.create_client_token(&rows.client, &rows.resource, Some(&token));
    assert_eq!(written.await, Ok(true));
    assert!(grant_of(store, 31).await.is_some());
    assert!(access_of(store, 32, 61).await.is_some());
}

// The cascade of each parent (STO-14). A case counts the rows with the functions that do not read
// the parents.

impl Rows {
    /// Writes the grant `n` with no session, with the refresh token `refresh` and the access token
    /// `access`.
    async fn given_offline_grant<S: OAuthProviderStore + Store>(
        &self,
        store: &S,
        n: u8,
        refresh: u8,
        access: u8,
    ) -> StoredGrant {
        self.given_code(store, n).await;
        let grant = StoredGrant {
            session_id: None,
            ..self.grant(n)
        };
        let exchange = Exchange {
            parents: self.parents(),
            grant: &grant,
            refresh: Some(&refresh_token(refresh, 500)),
            access: Some(&access_token(access, None)),
        };
        assert_eq!(store.exchange_code(exchange).await, Ok(true));
        grant
    }

    /// Writes the grant 1 with the session and the grant 2 with no session. Uses the refresh token
    /// of each one. Then deletes the session.
    async fn given_ended_session<S: OAuthProviderStore + Store>(&self, store: &S) {
        let grant = self.given_grant(store, 1, 11, 12).await;
        let offline = self.given_offline_grant(store, 2, 21, 22).await;
        let used = self.refresh(store, &grant, 11, 13, USE, 70).await;
        assert_eq!(used, Ok(true));
        let used = self.refresh(store, &offline, 21, 23, USE, 70).await;
        assert_eq!(used, Ok(true));
        let deleted = store.delete_session(self.user, self.session).await;
        assert_eq!(deleted, Ok(true));
    }
}

/// STO-14, OAP-12: a revocation does not find the grant of a session that ended.
pub async fn sto_14_a_revocation_finds_no_grant_of_an_ended_session<S: ConformanceStore>(case: S)
where
    S::Store: OAuthProviderStore,
{
    let store = case.store();
    let rows = Rows::given(store).await;
    rows.given_ended_session(store).await;
    assert_eq!(store.revoke_grant(grant_id(1), at(80)).await, Ok(false));
    assert_eq!(store.revoke_code_grant(code_id(1), at(80)).await, Ok(false));
    assert_eq!(store.revoke_user_grants(rows.user, at(80)).await, Ok(1));
}

/// STO-14, CRY-3: the count of the successors has no token of a session that ended.
pub async fn sto_14_count_successor_key_version_omits_an_ended_session<S: ConformanceStore>(case: S)
where
    S::Store: OAuthProviderStore,
{
    let store = case.store();
    let rows = Rows::given(store).await;
    rows.given_ended_session(store).await;
    assert_eq!(store.count_successor_key_version(7, at(69)).await, Ok(1));
}

/// STO-14, STO-9: the cleanup finds no row of a session that ended.
pub async fn sto_14_the_cleanup_finds_no_row_of_an_ended_session<S: ConformanceStore>(case: S)
where
    S::Store: OAuthProviderStore,
{
    let store = case.store();
    let rows = Rows::given(store).await;
    rows.given_ended_session(store).await;
    let (end, limit) = (at(9000), 9);
    let deleted = store.delete_expired_access_tokens(end, limit).await;
    assert_eq!(deleted, Ok(1));
    let deleted = store.delete_expired_refresh_tokens(end, limit).await;
    assert_eq!(deleted, Ok(2));
    assert_eq!(store.delete_ended_grants(end, limit).await, Ok(1));
}

/// STO-14, STO-19: the plan of a purge has no row of a session that ended.
pub async fn sto_14_count_purge_omits_the_grants_of_an_ended_session<S: ConformanceStore>(case: S)
where
    S::Store: OAuthProviderStore,
{
    let store = case.store();
    let rows = Rows::given(store).await;
    rows.given_ended_session(store).await;
    case.mark_user_deleted(rows.user, at(80)).await;
    let plan = store.count_purge(rows.user).await.unwrap().unwrap();
    for (table, rows) in [
        ("pqauth_oauth_grants", 1),
        ("pqauth_oauth_grant_scopes", 3),
        ("pqauth_oauth_refresh_tokens", 2),
        ("pqauth_oauth_access_tokens", 1),
        ("pqauth_oauth_access_token_scopes", 2),
    ] {
        assert!(plan.contains(&TableRows { table, rows }), "{plan:?}");
    }
}

/// STO-14: each function that deletes a session deletes its grants. A new session with the same
/// identifier does not bring them back, and the digests of the tokens are free.
pub async fn sto_14_each_end_of_a_session_deletes_its_grants<S: ConformanceStore>(case: S)
where
    S::Store: OAuthProviderStore,
{
    let store = case.store();
    let mut rows = Rows::given(store).await;
    for n in 2..=5 {
        rows.user = given_user(store, n).await.id;
        rows.session = given_session(store, n, rows.user).await.id;
        let (refresh, access) = (10 * n, 10 * n + 1);
        rows.given_grant(store, n, refresh, access).await;
        match n {
            2 => {
                let deleted = store.delete_session(rows.user, rows.session).await;
                assert_eq!(deleted, Ok(true));
            }
            3 => {
                let deleted = store.delete_sessions(rows.user, None).await;
                assert_eq!(deleted, Ok(vec![rows.session]));
            }
            4 => {
                let deleted = store.delete_expired_sessions(at(9000), 9).await;
                assert!(deleted.unwrap() >= 1);
            }
            _ => assert_eq!(store.delete_user(rows.user, at(80)).await, Ok(true)),
        }
        if n < 5 {
            given_session(store, n, rows.user).await;
        }
        assert_eq!(grant_of(store, refresh).await, None, "{n}");
        assert_eq!(access_of(store, access, 61).await, None, "{n}");
        let revoked = store.revoke_user_grants(rows.user, at(81)).await;
        assert_eq!(revoked, Ok(0), "{n}");
        let token = access_token(access, None);
        let written = store.create_client_token(&rows.client, &rows.resource, Some(&token));
        assert_eq!(written.await, Ok(true), "{n}");
    }
}

/// STO-14, OAP-7: the cascade of a client, of a resource and of a user, and the removal of a
/// consent, leave no token.
pub async fn sto_14_each_cascade_of_a_grant_leaves_no_token<S: ConformanceStore>(case: S)
where
    S::Store: OAuthProviderStore,
{
    let store = case.store();
    let mut rows = Rows::given(store).await;
    for n in 2..=5 {
        rows.user = given_user(store, n).await.id;
        rows.session = given_session(store, n, rows.user).await.id;
        rows.resource = given_resource(store, n).await;
        rows.client = given_client(store, n, &[n]).await;
        if n == 5 {
            given_request(store, n, &rows.client, None).await;
            let approving = Approving::new(n, &rows.client, rows.user, rows.session);
            let approving = approving.resource(&rows.resource);
            assert_eq!(approving.send(store).await, DONE);
        }
        let grant = rows.given_offline_grant(store, 10 + n, 11, 12).await;
        let refreshed = rows.refresh(store, &grant, 11, 13, USE, 70).await;
        assert_eq!(refreshed, Ok(true));
        assert_eq!(store.count_successor_key_version(7, at(0)).await, Ok(1));
        let resource = Some(rows.resource.id);
        match n {
            2 => assert_eq!(store.delete_client(rows.client.id).await, Ok(true)),
            3 => assert_eq!(store.delete_resource(rows.resource.id).await, Ok(true)),
            4 => {
                case.mark_user_deleted(rows.user, at(80)).await;
                case.delete_principal(PrincipalId::from(rows.user)).await;
            }
            _ => {
                let consent = store
                    .find_consent(rows.user, rows.client.id, resource)
                    .await;
                let consent = consent.unwrap().unwrap().id;
                let deleted = store.delete_consent(rows.user, consent).await;
                assert!(deleted.unwrap().is_some());
            }
        }
        let keys = store.count_successor_key_version(7, at(0)).await;
        assert_eq!(keys, Ok(0), "{n}");
        let revoked = store.revoke_user_grants(rows.user, at(81)).await;
        assert_eq!(revoked, Ok(0), "{n}");
        let (end, limit) = (at(9000), 9);
        let access = store.delete_expired_access_tokens(end, limit).await;
        assert_eq!(access, Ok(0), "{n}");
        let refresh = store.delete_expired_refresh_tokens(end, limit).await;
        assert_eq!(refresh, Ok(0), "{n}");
        assert_eq!(store.delete_ended_grants(end, limit).await, Ok(0), "{n}");
    }
}

/// STO-9: a batch that is not full deletes the tokens that expired first.
pub async fn sto_9_the_cleanup_deletes_the_tokens_that_expired_first<S: ConformanceStore>(case: S)
where
    S::Store: OAuthProviderStore,
{
    let store = case.store();
    let rows = Rows::given(store).await;
    for (n, refresh, expires_at) in [(1, 11, 300), (2, 10, 400)] {
        rows.given_code(store, n).await;
        let access = NewAccessToken {
            expires_at: at(expires_at),
            ..access_token(refresh, None)
        };
        let grant = rows.grant(n);
        let exchange = Exchange {
            parents: rows.parents(),
            grant: &grant,
            refresh: Some(&refresh_token(refresh, expires_at)),
            access: Some(&access),
        };
        assert_eq!(store.exchange_code(exchange).await, Ok(true));
    }
    assert_eq!(store.delete_expired_refresh_tokens(at(500), 1).await, Ok(1));
    assert_eq!(state_of(store, 11).await, None);
    assert!(state_of(store, 10).await.is_some());
    assert_eq!(store.delete_expired_access_tokens(at(500), 1).await, Ok(1));
    assert_eq!(access_of(store, 11, 61).await, None);
    assert!(access_of(store, 10, 61).await.is_some());
}

/// STO-9: the clock can go back. A grant that is newer than the limit stays, also if its
/// revocation is older.
pub async fn sto_9_the_cleanup_keeps_a_grant_that_is_newer_than_the_limit<S: ConformanceStore>(
    case: S,
) where
    S::Store: OAuthProviderStore,
{
    let store = case.store();
    let rows = Rows::given(store).await;
    rows.given_grant(store, 1, 11, 12).await;
    assert_eq!(store.revoke_grant(grant_id(1), at(50)).await, Ok(true));
    assert_eq!(store.delete_ended_grants(at(59), 9).await, Ok(0));
    assert!(grant_of(store, 11).await.is_some());
    assert_eq!(store.delete_ended_grants(at(60), 9).await, Ok(1));
}

/// OAP-12, STO-3: the identifier of the code is unique in the grants, also after the cleanup of
/// the challenge.
pub async fn oap_12_two_grants_cannot_have_the_same_code<S: ConformanceStore>(case: S)
where
    S::Store: OAuthProviderStore,
{
    let store = case.store();
    let rows = Rows::given(store).await;
    rows.given_grant(store, 1, 11, 12).await;
    let deleted = store.delete_expired_challenges(at(9000), 9).await;
    assert_eq!(deleted, Ok(1));
    rows.given_code(store, 1).await;
    let second = StoredGrant {
        id: grant_id(2),
        ..rows.grant(1)
    };
    let exchange = Exchange {
        parents: rows.parents(),
        grant: &second,
        refresh: Some(&refresh_token(21, 500)),
        access: None,
    };
    let written = store.exchange_code(exchange).await;
    assert_eq!(written, Err(StoreError::Constraint));
    assert_eq!(state_of(store, 21).await, None);
}
