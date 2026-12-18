//! The cases of the requests, the codes and the consents of `OAuthProviderStore` (OAP-7).

use pqauth_core::challenge::{Challenge, ChallengePurpose, ChallengeStore};
use pqauth_core::maintenance::MaintenanceStore as _;
use pqauth_core::session::{Session, SessionStore as _};
use pqauth_core::store::StoreError;
use pqauth_core::user::{TableRows, UserStore as _};
use pqauth_oauth_provider::store::{
    Approval, Approved, AuthorizationCode, AuthorizationRequest, ConsentStep, ListedConsent,
    OAuthProviderStore, RequestPrompt, StoredClient, StoredConsent, StoredResource,
};
use pqauth_types::{OAuthConsentId, OAuthResourceId, PrincipalId, SessionId, UserId};

use super::ConformanceStore;
use super::fixtures::{
    assert_same_challenge, at, challenge, challenge_id, digest, given_session, given_user, rows,
    session, session_id, user_id,
};
use super::join::join_all;
use super::oauth_provider::{client, given_client, given_resource, resource_id, texts};

pub(super) const DONE: Result<Approved, StoreError> = Ok(Approved::Done {
    consent_changed: true,
});
const SAME_CONSENT: Result<Approved, StoreError> = Ok(Approved::Done {
    consent_changed: false,
});
const GONE: Result<Approved, StoreError> = Ok(Approved::Gone);
const STALE: Result<Approved, StoreError> = Ok(Approved::Stale);

fn consent_id(n: u8) -> OAuthConsentId {
    OAuthConsentId::new(at(0), [n; 10]).unwrap()
}

/// The challenge of the request `n`. It is open from `at(0)` to `at(600)`.
fn request_challenge(n: u8) -> Challenge {
    Challenge {
        purpose: ChallengePurpose::OAuthAuthorizationRequest,
        secret_digest: None,
        max_attempts: 1,
        ..challenge(n, None)
    }
}

/// A request of `client` with each column.
fn request(client: &StoredClient, resource: Option<u8>) -> AuthorizationRequest {
    AuthorizationRequest {
        client_id: client.id,
        redirect_uri: String::from("https://app.example.com/a?x=%2F"),
        resource_id: resource.map(resource_id),
        scopes: texts(&["Project", "email", "offline_access"]),
        state: Some(String::from(" a&b=%20~")),
        code_challenge: [7; 32],
        nonce: Some(String::from("n-1")),
        prompt: Some(RequestPrompt::LoginConsent),
        max_age: Some(u32::MAX),
        hint_subject: None,
        binding_digest: digest(200),
    }
}

/// Writes `request` as the request `n`.
async fn write_request<S: OAuthProviderStore>(
    store: &S,
    n: u8,
    request: &AuthorizationRequest,
) -> Result<(), StoreError> {
    let challenge = request_challenge(n);
    store
        .create_authorization_request(&challenge, request)
        .await
}

pub(super) async fn given_request<S: OAuthProviderStore>(
    store: &S,
    n: u8,
    client: &StoredClient,
    resource: Option<u8>,
) -> AuthorizationRequest {
    let request = request(client, resource);
    let written = write_request(store, n, &request);
    assert_eq!(written.await, Ok(()));
    request
}

fn assert_same_request(found: &AuthorizationRequest, expected: &AuthorizationRequest) {
    let parts = |request: &AuthorizationRequest| {
        (
            (
                request.client_id,
                request.redirect_uri.clone(),
                request.resource_id,
                request.scopes.clone(),
                request.state.clone(),
            ),
            (
                request.code_challenge,
                request.nonce.clone(),
                request.prompt,
                request.max_age,
                *request.binding_digest.as_bytes(),
            ),
        )
    };
    assert_eq!(parts(found), parts(expected));
}

/// The parts of one approval: the request `n` and the code `100 + n`.
pub(super) struct Approving {
    request: u8,
    client: StoredClient,
    resource: Option<StoredResource>,
    consent: ConsentStep,
    challenge: Challenge,
    code: AuthorizationCode,
}

impl Approving {
    /// The approval of the request `n` of `client` by `user` with `session`, at `at(60)`.
    pub(super) fn new(n: u8, client: &StoredClient, user: UserId, session: SessionId) -> Self {
        Self {
            request: n,
            client: client.clone(),
            resource: None,
            consent: ConsentStep::Write(consent_id(n)),
            challenge: Challenge {
                purpose: ChallengePurpose::OAuthAuthorizationCode,
                max_attempts: 1,
                created_at: at(60),
                expires_at: at(120),
                ..challenge(100 + n, Some(user))
            },
            code: AuthorizationCode {
                client_id: client.id,
                session_id: session,
                redirect_uri: String::from("https://app.example.com/a?x=%2F"),
                resource_id: None,
                scopes: texts(&["Project", "email"]),
                code_challenge: [7; 32],
                nonce: Some(String::from("n-1")),
                authenticated_at: at(-30),
            },
        }
    }

    pub(super) fn resource(mut self, resource: &StoredResource) -> Self {
        self.code.resource_id = Some(resource.id);
        self.resource = Some(resource.clone());
        self
    }

    pub(super) fn scopes(mut self, scopes: &[&str]) -> Self {
        self.code.scopes = texts(scopes);
        self
    }

    fn consent(mut self, consent: ConsentStep) -> Self {
        self.consent = consent;
        self
    }

    fn at(mut self, seconds: i64) -> Self {
        self.challenge.created_at = at(seconds);
        self
    }

    pub(super) async fn send<S: OAuthProviderStore>(
        &self,
        store: &S,
    ) -> Result<Approved, StoreError> {
        let approval = Approval {
            request: challenge_id(self.request),
            client: &self.client,
            resource: self.resource.as_ref(),
            consent: self.consent,
            challenge: &self.challenge,
            code: &self.code,
        };
        store.approve_request(approval).await
    }

    /// Makes sure that the store has exactly this code.
    async fn assert_written<S: OAuthProviderStore>(&self, store: &S) {
        let digest = self.challenge.secret_digest.unwrap();
        let found = store.find_authorization_code(&digest).await.unwrap();
        let (challenge, code) = found.unwrap();
        assert_same_challenge(&challenge, &self.challenge);
        assert_eq!(code, self.code);
    }

    async fn has_code<S: OAuthProviderStore>(&self, store: &S) -> bool {
        let digest = self.challenge.secret_digest.unwrap();
        let found = store.find_authorization_code(&digest).await.unwrap();
        found.is_some()
    }
}

/// Gives `true` if no caller consumed the request `n`.
async fn is_open<S: OAuthProviderStore>(store: &S, n: u8) -> bool {
    let found = store.find_authorization_request(challenge_id(n)).await;
    found
        .unwrap()
        .is_some_and(|(challenge, _)| challenge.consumed_at.is_none())
}

async fn consent_of<S: OAuthProviderStore>(
    store: &S,
    user: UserId,
    client: &StoredClient,
    resource: Option<OAuthResourceId>,
) -> Option<StoredConsent> {
    let found = store.find_consent(user, client.id, resource).await;
    found.unwrap()
}

/// OAP-7, STO-11, STO-18: each column and each scope of a request reads back, also the columns
/// with no value.
pub async fn oap_7_create_authorization_request_then_find_gives_the_same_request<
    S: ConformanceStore,
>(
    case: S,
) where
    S::Store: OAuthProviderStore,
{
    let store = case.store();
    given_resource(store, 1).await;
    let client = given_client(store, 1, &[1]).await;
    let full = given_request(store, 1, &client, Some(1)).await;
    let bare = AuthorizationRequest {
        scopes: texts(&["openid"]),
        state: None,
        nonce: None,
        prompt: None,
        max_age: None,
        ..request(&client, None)
    };
    let written = write_request(store, 2, &bare);
    assert_eq!(written.await, Ok(()));
    for (n, expected) in [(1, full), (2, bare.clone())] {
        let found = store.find_authorization_request(challenge_id(n)).await;
        let (challenge, found) = found.unwrap().unwrap();
        assert_same_challenge(&challenge, &request_challenge(n));
        assert_same_request(&found, &expected);
    }
    for (n, prompt) in [
        (3, RequestPrompt::None),
        (4, RequestPrompt::Login),
        (5, RequestPrompt::Consent),
    ] {
        let expected = AuthorizationRequest {
            prompt: Some(prompt),
            state: Some(String::new()),
            max_age: Some(0),
            ..bare.clone()
        };
        let written = write_request(store, n, &expected);
        assert_eq!(written.await, Ok(()));
        let found = store.find_authorization_request(challenge_id(n)).await;
        assert_same_request(&found.unwrap().unwrap().1, &expected);
    }
    let unknown = store.find_authorization_request(challenge_id(9)).await;
    assert!(unknown.unwrap().is_none());
}

/// OAP-14, STO-12: a request keeps the `sub` of its hint.
pub async fn oap_14_an_authorization_request_keeps_the_subject_of_its_hint<S: ConformanceStore>(
    case: S,
) where
    S::Store: OAuthProviderStore,
{
    let store = case.store();
    let client = given_client(store, 1, &[]).await;
    for (n, subject) in [(1, Some("a-B_1")), (2, None)] {
        let request = AuthorizationRequest {
            hint_subject: subject.map(str::to_owned),
            ..request(&client, None)
        };
        assert_eq!(write_request(store, n, &request).await, Ok(()));
        let found = store.find_authorization_request(challenge_id(n)).await;
        let (_, found) = found.unwrap().unwrap();
        assert_eq!(found.hint_subject.as_deref(), subject);
    }
}

/// STO-14, STO-3: a request has a client and a resource that exist.
pub async fn oap_7_a_request_with_an_unknown_client_or_resource_writes_nothing<
    S: ConformanceStore,
>(
    case: S,
) where
    S::Store: OAuthProviderStore,
{
    let store = case.store();
    let known = given_client(store, 1, &[]).await;
    for request in [request(&client(2, &[]), None), request(&known, Some(9))] {
        let written = write_request(store, 1, &request);
        assert_eq!(written.await, Err(StoreError::Constraint));
        let found = store.find_authorization_request(challenge_id(1)).await;
        assert!(found.unwrap().is_none());
    }
    // The challenge is free too.
    given_request(store, 1, &known, None).await;
}

/// OAP-7: the feature examines the expiry and the consumed marker. STO-9: the cleanup of the
/// challenges deletes the request.
pub async fn oap_7_a_consumed_request_reads_back_until_the_cleanup<S: ConformanceStore>(case: S)
where
    S::Store: OAuthProviderStore,
{
    let store = case.store();
    let client = given_client(store, 1, &[]).await;
    given_request(store, 1, &client, None).await;
    let id = challenge_id(1);
    assert_eq!(store.claim_challenge(id, at(5)).await, Ok(true));
    let (challenge, _) = store.find_authorization_request(id).await.unwrap().unwrap();
    assert_eq!(challenge.consumed_at, Some(at(5)));
    store.delete_expired_challenges(at(601), 10).await.unwrap();
    let found = store.find_authorization_request(id).await.unwrap();
    assert!(found.is_none());
}

/// Writes the challenge of the code again, with no row of the provider. Makes sure that the
/// store does not connect it to the earlier code.
async fn assert_no_earlier_code<S>(store: &S, approving: &Approving)
where
    S: OAuthProviderStore + ChallengeStore,
{
    let written = store.create_challenge(&approving.challenge).await;
    assert_eq!(written, Ok(()));
    assert!(!approving.has_code(store).await);
}

/// OAP-7, STO-9, STO-14: the cleanup of a challenge deletes its request and its code. A new
/// challenge with the same identifier has none of them.
pub async fn oap_7_the_cleanup_deletes_the_request_and_the_code_of_a_challenge<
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
    given_request(store, 1, &client, None).await;
    let approving = Approving::new(1, &client, user.id, session);
    assert_eq!(approving.send(store).await, DONE);
    let deleted = store.delete_expired_challenges(at(601), 10).await;
    assert_eq!(deleted, Ok(2));
    let written = store.create_challenge(&request_challenge(1)).await;
    assert_eq!(written, Ok(()));
    let found = store.find_authorization_request(challenge_id(1)).await;
    assert!(found.unwrap().is_none());
    assert_no_earlier_code(store, &approving).await;
}

/// OAP-7, STO-14, STO-19: the purge of a user deletes its codes. A new challenge with the same
/// identifier has no code.
pub async fn oap_7_the_purge_of_a_user_deletes_the_codes_of_its_challenges<S: ConformanceStore>(
    case: S,
) where
    S::Store: OAuthProviderStore,
{
    let store = case.store();
    let client = given_client(store, 1, &[]).await;
    let user = given_user(store, 1).await;
    let session = given_session(store, 1, user.id).await.id;
    given_request(store, 1, &client, None).await;
    let approving = Approving::new(1, &client, user.id, session);
    assert_eq!(approving.send(store).await, DONE);
    case.mark_user_deleted(user.id, at(61)).await;
    case.delete_principal(PrincipalId::from(user.id)).await;
    given_user(store, 1).await;
    given_session(store, 1, user.id).await;
    assert_no_earlier_code(store, &approving).await;
}

/// RFC 8707, OAP-11: the comparison of the identifier is exact.
pub async fn oap_11_find_resource_by_identifier_compares_the_exact_text<S: ConformanceStore>(
    case: S,
) where
    S::Store: OAuthProviderStore,
{
    let store = case.store();
    given_resource(store, 1).await;
    let wanted = given_resource(store, 2).await;
    let found = store.find_resource_by_identifier(&wanted.identifier).await;
    assert_eq!(found, Ok(Some(wanted)));
    for other in [
        "",
        "https://api2.example.com/v1/",
        "https://api2.example.com/V1",
        "https://api3.example.com/v1",
        "https://api%.example.com/v1",
    ] {
        let found = store.find_resource_by_identifier(other).await;
        assert_eq!(found, Ok(None), "{other}");
    }
}

/// OAP-7, STO-18: the batch consumes the request and writes each column of the code. A
/// first-party client gets no consent.
pub async fn oap_7_approve_request_consumes_the_request_and_writes_the_code<S: ConformanceStore>(
    case: S,
) where
    S::Store: OAuthProviderStore,
{
    let store = case.store();
    let resource = given_resource(store, 1).await;
    let client = given_client(store, 1, &[1]).await;
    let user = given_user(store, 1).await;
    let session = given_session(store, 1, user.id).await;
    given_request(store, 1, &client, Some(1)).await;
    given_request(store, 2, &client, None).await;

    let full = Approving::new(1, &client, user.id, session.id)
        .resource(&resource)
        .consent(ConsentStep::Ignore);
    assert_eq!(full.send(store).await, SAME_CONSENT);
    let found = store.find_authorization_request(challenge_id(1)).await;
    let (challenge, _) = found.unwrap().unwrap();
    assert_eq!(challenge.consumed_at, Some(at(60)));

    let mut bare = Approving::new(2, &client, user.id, session.id).consent(ConsentStep::Ignore);
    bare.code.nonce = None;
    assert_eq!(bare.send(store).await, SAME_CONSENT);
    for approving in [&full, &bare] {
        approving.assert_written(store).await;
    }
    let consents = store.list_consents(user.id, None, 9).await;
    assert_eq!(consents, Ok(Vec::new()));
    let unknown = store.find_authorization_code(&digest(9)).await.unwrap();
    assert!(unknown.is_none());
}

/// The number of the request, its scopes, the result, then the scopes and the time of the last
/// change of the consent.
type Decision<'a> = (
    u8,
    &'a [&'a str],
    Result<Approved, StoreError>,
    &'a [&'a str],
    i64,
);

/// OAP-7: a decision adds its scopes to the one consent of the user, the client and the
/// resource. A decision that adds no scope does not change the consent.
pub async fn oap_7_approve_request_writes_one_consent_and_adds_scopes_to_it<S: ConformanceStore>(
    case: S,
) where
    S::Store: OAuthProviderStore,
{
    let store = case.store();
    let resource = given_resource(store, 1).await;
    let client = given_client(store, 1, &[1]).await;
    let user = given_user(store, 1).await;
    let session = given_session(store, 1, user.id).await;
    // The first three decisions are for the issuer, then three are for the resource.
    for (first, resource) in [(1, None), (4, Some(&resource))] {
        let decisions: [Decision<'_>; 3] = [
            (first, &["email", "openid"], DONE, &["email", "openid"], 60),
            (
                first + 1,
                &["Project", "openid"],
                DONE,
                &["Project", "email", "openid"],
                61,
            ),
            (
                first + 2,
                &["email"],
                SAME_CONSENT,
                &["Project", "email", "openid"],
                61,
            ),
        ];
        for (n, scopes, result, all, updated) in decisions {
            given_request(store, n, &client, None).await;
            let mut approving = Approving::new(n, &client, user.id, session.id)
                .scopes(scopes)
                .at(59 + i64::from(n - first) + 1);
            if let Some(resource) = resource {
                approving = approving.resource(resource);
            }
            assert_eq!(approving.send(store).await, result, "{n}");
            let resource_id = resource.map(|resource| resource.id);
            let expected = StoredConsent {
                id: consent_id(first),
                user_id: user.id,
                client_id: client.id,
                resource_id,
                scopes: texts(all),
                created_at: at(60),
                updated_at: at(updated),
            };
            let found = consent_of(store, user.id, &client, resource_id).await;
            assert_eq!(found, Some(expected), "{n}");
        }
    }
    assert_eq!(
        store.list_consents(user.id, None, 9).await.unwrap().len(),
        2
    );
}

/// OAP-7: with the step `Examine`, the batch writes a code only if the consent of the same user,
/// client and resource has each scope.
pub async fn oap_7_approve_request_examines_the_consent_again<S: ConformanceStore>(case: S)
where
    S::Store: OAuthProviderStore,
{
    let store = case.store();
    let resource = given_resource(store, 1).await;
    let first = given_client(store, 1, &[1]).await;
    let second = given_client(store, 2, &[1]).await;
    let ada = given_user(store, 1).await;
    let bob = given_user(store, 2).await;
    let session_a = given_session(store, 1, ada.id).await.id;
    let session_b = given_session(store, 2, bob.id).await.id;
    for n in 1..=6 {
        given_request(store, n, &first, None).await;
    }
    let consent = Approving::new(1, &first, ada.id, session_a).scopes(&["email", "openid"]);
    assert_eq!(consent.send(store).await, DONE);

    let examine = |n, client, user, session| {
        Approving::new(n, client, user, session)
            .scopes(&["email"])
            .consent(ConsentStep::Examine)
    };
    let refused = [
        examine(2, &first, ada.id, session_a).scopes(&["email", "profile"]),
        examine(3, &first, ada.id, session_a).resource(&resource),
        examine(4, &first, bob.id, session_b),
        examine(5, &second, ada.id, session_a),
    ];
    for approving in refused {
        assert_eq!(approving.send(store).await, STALE, "{}", approving.request);
        assert!(is_open(store, approving.request).await);
        assert!(!approving.has_code(store).await);
    }
    let accepted = examine(6, &first, ada.id, session_a);
    assert_eq!(accepted.send(store).await, SAME_CONSENT);
    accepted.assert_written(store).await;
}

/// OAP-7, ARC-6: no code for a request that a caller consumed or that expired, and no code for a
/// session that ended or that belongs to a different user. The store then writes nothing.
pub async fn oap_7_approve_request_gives_no_code_if_the_request_or_the_session_is_gone<
    S: ConformanceStore,
>(
    case: S,
) where
    S::Store: OAuthProviderStore,
{
    let store = case.store();
    let client = given_client(store, 1, &[]).await;
    let ada = given_user(store, 1).await;
    let bob = given_user(store, 2).await;
    let session_a = given_session(store, 1, ada.id).await.id;
    let session_b = given_session(store, 2, bob.id).await.id;
    given_request(store, 1, &client, None).await;
    given_request(store, 2, &client, None).await;
    assert_eq!(
        store.claim_challenge(challenge_id(2), at(5)).await,
        Ok(true)
    );

    let consumed = Approving::new(2, &client, ada.id, session_a);
    let unknown = Approving::new(3, &client, ada.id, session_a);
    let of_bob = Approving::new(1, &client, ada.id, session_b);
    let no_session = Approving::new(1, &client, ada.id, session_id(9));
    // The session is idle at 600. The request is also open until 600.
    let expired = Approving::new(1, &client, ada.id, session_a).at(600);
    let no_user = Approving::new(1, &client, user_id(9), session_a);
    for approving in [consumed, unknown, of_bob, no_session, expired, no_user] {
        assert_eq!(approving.send(store).await, GONE, "{}", approving.request);
        assert!(!approving.has_code(store).await);
    }
    assert!(is_open(store, 1).await);
    for user in [ada.id, bob.id] {
        assert_eq!(consent_of(store, user, &client, None).await, None);
    }

    // A session that is idle, with a request that is open for a longer time.
    let long = Challenge {
        expires_at: at(6_000),
        ..request_challenge(4)
    };
    let row = request(&client, None);
    let written = store.create_authorization_request(&long, &row).await;
    assert_eq!(written, Ok(()));
    let idle = Approving::new(4, &client, ada.id, session_a).at(600);
    assert_eq!(idle.send(store).await, GONE);
    assert!(is_open(store, 4).await);

    case.mark_user_deleted(ada.id, at(61)).await;
    let deleted = Approving::new(1, &client, ada.id, session_a);
    assert_eq!(deleted.send(store).await, GONE);
}

/// OAP-7: the feature examined the client and the resource that it read. If one of them changed,
/// the store writes nothing, and the feature starts again.
pub async fn oap_7_approve_request_with_a_stale_client_or_resource_writes_nothing<
    S: ConformanceStore,
>(
    case: S,
) where
    S::Store: OAuthProviderStore,
{
    let store = case.store();
    let resource = given_resource(store, 1).await;
    let client = given_client(store, 1, &[1]).await;
    let user = given_user(store, 1).await;
    let session = given_session(store, 1, user.id).await.id;
    given_request(store, 1, &client, None).await;
    let old_client = Approving::new(1, &client, user.id, session).resource(&resource);

    let changed = StoredClient {
        redirect_uris: texts(&["https://app.example.com/b"]),
        updated_at: at(50),
        ..client.clone()
    };
    store.update_client(&client, &changed).await.unwrap();
    let old_resource = Approving::new(1, &changed, user.id, session).resource(&resource);
    assert_eq!(old_client.send(store).await, STALE);

    let smaller = StoredResource {
        scopes: Vec::new(),
        updated_at: at(51),
        ..resource.clone()
    };
    store.update_resource(&resource, &smaller).await.unwrap();
    assert_eq!(old_resource.send(store).await, STALE);

    let current = Approving::new(1, &changed, user.id, session).resource(&smaller);
    store.delete_resource(resource.id).await.unwrap();
    assert_eq!(current.send(store).await, STALE);
    store.delete_client(client.id).await.unwrap();
    let deleted = Approving::new(1, &changed, user.id, session);
    // The request is gone with its client.
    assert!(matches!(
        deleted.send(store).await,
        Ok(Approved::Stale | Approved::Gone)
    ));
    for approving in [old_client, old_resource, current, deleted] {
        assert!(!approving.has_code(store).await);
    }
    let consents = store.list_consents(user.id, None, 9).await;
    assert_eq!(consents, Ok(Vec::new()));
}

/// ARC-6, OAP-7: N decisions of one request give one code and one consent.
pub async fn arc_6_exactly_one_of_n_concurrent_approvals_of_a_request_wins<S: ConformanceStore>(
    case: S,
) where
    S::Store: OAuthProviderStore,
{
    let store = case.store();
    let client = given_client(store, 1, &[]).await;
    let user = given_user(store, 1).await;
    let session = given_session(store, 1, user.id).await.id;
    given_request(store, 1, &client, None).await;
    let approvals: Vec<_> = (1..=8)
        .map(|n| Approving {
            request: 1,
            ..Approving::new(n, &client, user.id, session)
        })
        .collect();
    let results = join_all(approvals.iter().map(|a| a.send(store)).collect()).await;
    let won = results.iter().filter(|result| **result == DONE).count();
    let lost = results.iter().filter(|result| **result == GONE).count();
    assert_eq!((won, lost), (1, 7), "{results:?}");
    let mut codes = 0;
    for approving in &approvals {
        codes += u8::from(approving.has_code(store).await);
    }
    assert_eq!(codes, 1);
}

/// OAP-7: decisions of one user for one client and one resource at the same time give one
/// consent with all of their scopes, also for the issuer.
pub async fn oap_7_concurrent_decisions_give_one_consent_with_all_the_scopes<S: ConformanceStore>(
    case: S,
) where
    S::Store: OAuthProviderStore,
{
    let store = case.store();
    let resource = given_resource(store, 1).await;
    let client = given_client(store, 1, &[1]).await;
    let user = given_user(store, 1).await;
    let session = given_session(store, 1, user.id).await.id;
    let mut approvals = Vec::new();
    for n in 1..=8 {
        given_request(store, n, &client, None).await;
        let scope = format!("scope{n}");
        let approving = Approving::new(n, &client, user.id, session).scopes(&[&scope]);
        approvals.push(if n % 2 == 0 {
            approving.resource(&resource)
        } else {
            approving
        });
    }
    let results = join_all(approvals.iter().map(|a| a.send(store)).collect()).await;
    assert_eq!(results, [DONE; 8]);
    let of_issuer = consent_of(store, user.id, &client, None).await.unwrap();
    let odd = ["scope1", "scope3", "scope5", "scope7"];
    assert_eq!(of_issuer.scopes, texts(&odd));
    let of_resource = consent_of(store, user.id, &client, Some(resource.id)).await;
    let even = ["scope2", "scope4", "scope6", "scope8"];
    assert_eq!(of_resource.unwrap().scopes, texts(&even));
    assert_eq!(
        store.list_consents(user.id, None, 9).await.unwrap().len(),
        2
    );
}

/// OAP-7: a code stops with its session. The consent stays.
pub async fn oap_7_a_code_is_gone_with_its_session_and_the_consent_stays<S: ConformanceStore>(
    case: S,
) where
    S::Store: OAuthProviderStore,
{
    let store = case.store();
    let client = given_client(store, 1, &[]).await;
    let user = given_user(store, 1).await;
    let ended = given_session(store, 1, user.id).await.id;
    let other = given_session(store, 2, user.id).await.id;
    given_request(store, 1, &client, None).await;
    given_request(store, 2, &client, None).await;
    let first = Approving::new(1, &client, user.id, ended);
    let second = Approving::new(2, &client, user.id, other);
    assert_eq!(first.send(store).await, DONE);
    assert_eq!(second.send(store).await, SAME_CONSENT);
    store.delete_session(user.id, ended).await.unwrap();
    assert!(!first.has_code(store).await);
    second.assert_written(store).await;
    assert!(consent_of(store, user.id, &client, None).await.is_some());
}

/// API-8, OAP-7: the list has each consent of the user one time, with the names.
pub async fn api_8_list_consents_gives_each_consent_of_the_user_one_time_across_pages<
    S: ConformanceStore,
>(
    case: S,
) where
    S::Store: OAuthProviderStore,
{
    let store = case.store();
    let resource = given_resource(store, 1).await;
    let ada = given_user(store, 1).await;
    let bob = given_user(store, 2).await;
    let session_a = given_session(store, 1, ada.id).await.id;
    let session_b = given_session(store, 2, bob.id).await.id;
    let mut expected = Vec::new();
    for n in 1..=5 {
        let client = given_client(store, n, &[1]).await;
        given_request(store, n, &client, None).await;
        let mut approving = Approving::new(n, &client, ada.id, session_a);
        if n % 2 == 0 {
            approving = approving.resource(&resource);
        }
        assert_eq!(approving.send(store).await, DONE);
        expected.push(ListedConsent {
            consent: StoredConsent {
                id: consent_id(n),
                user_id: ada.id,
                client_id: client.id,
                resource_id: approving.code.resource_id,
                scopes: texts(&["Project", "email"]),
                created_at: at(60),
                updated_at: at(60),
            },
            client_name: client.name.clone(),
            resource: (n % 2 == 0).then(|| (resource.identifier.clone(), resource.name.clone())),
        });
        if n == 3 {
            given_request(store, 6, &client, None).await;
            let of_bob = Approving::new(6, &client, bob.id, session_b);
            assert_eq!(of_bob.send(store).await, DONE);
        }
    }
    let mut pages = Vec::new();
    let mut after = None;
    for size in [2, 2, 1, 0] {
        let page = store.list_consents(ada.id, after, 2).await.unwrap();
        assert_eq!(page.len(), size);
        after = page.last().map(|row| row.consent.id).or(after);
        pages.extend(page);
    }
    assert_eq!(pages, expected);
    let of_bob = store.list_consents(bob.id, None, 9).await.unwrap();
    assert_eq!(of_bob.len(), 1);
}

/// OAP-7: the removal gives the consent, and it deletes the open codes of the same user, client
/// and resource. A code that a caller consumed stays, because the token endpoint must see a
/// second use of it.
pub async fn oap_7_delete_consent_deletes_the_open_codes_of_the_same_resource<S: ConformanceStore>(
    case: S,
) where
    S::Store: OAuthProviderStore,
{
    let store = case.store();
    let resource = given_resource(store, 1).await;
    let first = given_client(store, 1, &[1]).await;
    let second = given_client(store, 2, &[1]).await;
    let ada = given_user(store, 1).await;
    let bob = given_user(store, 2).await;
    let session_a = given_session(store, 1, ada.id).await.id;
    let session_b = given_session(store, 2, bob.id).await.id;
    for n in 1..=6 {
        given_request(store, n, &first, None).await;
    }
    let open = Approving::new(1, &first, ada.id, session_a);
    let used = Approving::new(2, &first, ada.id, session_a);
    let of_resource = Approving::new(3, &first, ada.id, session_a).resource(&resource);
    let of_client = Approving::new(4, &second, ada.id, session_a);
    let of_bob = Approving::new(5, &first, bob.id, session_b);
    for approving in [&open, &used, &of_resource, &of_client, &of_bob] {
        assert!(matches!(
            approving.send(store).await,
            Ok(Approved::Done { .. })
        ));
    }
    let claimed = store.claim_challenge(used.challenge.id, at(61)).await;
    assert_eq!(claimed, Ok(true));
    let consent = consent_of(store, ada.id, &first, None).await.unwrap();

    assert_eq!(store.delete_consent(bob.id, consent.id).await, Ok(None));
    assert!(open.has_code(store).await);
    let removed = store.delete_consent(ada.id, consent.id).await;
    assert_eq!(removed, Ok(Some(consent.clone())));
    assert_eq!(store.delete_consent(ada.id, consent.id).await, Ok(None));
    assert_eq!(consent_of(store, ada.id, &first, None).await, None);
    assert!(!open.has_code(store).await);
    for approving in [&used, &of_resource, &of_client, &of_bob] {
        assert!(approving.has_code(store).await, "{}", approving.request);
    }

    // The same for the consent of a resource.
    let consent = consent_of(store, ada.id, &first, Some(resource.id)).await;
    let consent = consent.unwrap();
    let removed = store.delete_consent(ada.id, consent.id).await;
    assert_eq!(removed, Ok(Some(consent)));
    assert!(!of_resource.has_code(store).await);
    assert!(of_client.has_code(store).await);
    // A new decision writes a new consent.
    let again = Approving::new(6, &first, ada.id, session_a).scopes(&["openid"]);
    assert_eq!(again.send(store).await, DONE);
    let consent = consent_of(store, ada.id, &first, None).await.unwrap();
    assert_eq!(consent.scopes, texts(&["openid"]));
}

/// STO-14, OAP-7: the end of a session deletes the rows of its codes, but not their challenges.
/// Thus the deletion of the consent finds no such code, and the challenge stays until the cleanup.
pub async fn sto_14_delete_consent_keeps_the_challenge_of_a_code_whose_session_ended<
    S: ConformanceStore,
>(
    case: S,
) where
    S::Store: OAuthProviderStore,
{
    let store = case.store();
    let client = given_client(store, 1, &[]).await;
    let user = given_user(store, 1).await;
    let ended = given_session(store, 1, user.id).await.id;
    let other = given_session(store, 2, user.id).await.id;
    given_request(store, 1, &client, None).await;
    given_request(store, 2, &client, None).await;
    let gone = Approving::new(1, &client, user.id, ended);
    let open = Approving::new(2, &client, user.id, other);
    assert_eq!(gone.send(store).await, DONE);
    assert_eq!(open.send(store).await, SAME_CONSENT);
    assert_eq!(store.delete_session(user.id, ended).await, Ok(true));
    let removed = store.delete_consent(user.id, consent_id(1)).await;
    assert!(matches!(removed, Ok(Some(_))), "{removed:?}");
    for (approving, stays) in [(&gone, true), (&open, false)] {
        let claimed = store.claim_challenge(approving.challenge.id, at(61)).await;
        assert_eq!(claimed, Ok(stays), "{}", approving.request);
    }
}

/// STO-19, OAP-7: a deleted user has no consent that a call can delete. The consent comes back
/// with the user.
pub async fn sto_19_delete_consent_finds_no_consent_of_a_deleted_user<S: ConformanceStore>(case: S)
where
    S::Store: OAuthProviderStore,
{
    let store = case.store();
    let client = given_client(store, 1, &[]).await;
    let user = given_user(store, 1).await;
    let session = given_session(store, 1, user.id).await.id;
    given_request(store, 1, &client, None).await;
    let approving = Approving::new(1, &client, user.id, session);
    assert_eq!(approving.send(store).await, DONE);
    let consent = consent_of(store, user.id, &client, None).await;
    case.mark_user_deleted(user.id, at(61)).await;
    let removed = store.delete_consent(user.id, consent_id(1)).await;
    assert_eq!(removed, Ok(None));
    assert_eq!(store.restore_user(user.id).await, Ok(true));
    assert_eq!(consent_of(store, user.id, &client, None).await, consent);
    assert!(consent.is_some() && approving.has_code(store).await);
}

/// OAP-7: each user, client and resource has its own consent. The examination and the write of one
/// consent do not use the scopes of the others.
pub async fn oap_7_approve_request_uses_only_the_consent_of_its_user_client_and_resource<
    S: ConformanceStore,
>(
    case: S,
) where
    S::Store: OAuthProviderStore,
{
    let store = case.store();
    let resource = given_resource(store, 1).await;
    let first = given_client(store, 1, &[1]).await;
    let second = given_client(store, 2, &[1]).await;
    let ada = given_user(store, 1).await.id;
    let bob = given_user(store, 2).await.id;
    let session_a = given_session(store, 1, ada).await.id;
    let session_b = given_session(store, 2, bob).await.id;
    for n in 1..=9 {
        given_request(store, n, &first, None).await;
    }
    for approving in [
        Approving::new(1, &first, ada, session_a).scopes(&["own"]),
        Approving::new(2, &first, bob, session_b).scopes(&["of a user"]),
        Approving::new(3, &second, ada, session_a).scopes(&["of a client"]),
        Approving::new(4, &first, ada, session_a)
            .scopes(&["of a resource"])
            .resource(&resource),
    ] {
        assert_eq!(approving.send(store).await, DONE);
    }
    for (n, scope) in [(5, "of a user"), (6, "of a client"), (7, "of a resource")] {
        let examine = Approving::new(n, &first, ada, session_a)
            .scopes(&[scope])
            .consent(ConsentStep::Examine);
        assert_eq!(examine.send(store).await, STALE, "{scope}");
    }
    let write = Approving::new(8, &first, ada, session_a).scopes(&["new"]);
    assert_eq!(write.at(70).send(store).await, DONE);
    for (user, client, resource, scopes, updated) in [
        (ada, &first, None, &["new", "own"][..], 70),
        (bob, &first, None, &["of a user"], 60),
        (ada, &second, None, &["of a client"], 60),
        (ada, &first, Some(resource.id), &["of a resource"], 60),
    ] {
        let found = consent_of(store, user, client, resource).await.unwrap();
        assert_eq!(found.scopes, texts(scopes));
        assert_eq!(found.updated_at, at(updated), "{scopes:?}");
    }
}

/// OAP-7, SES-2: the batch examines the two limits of the session.
pub async fn oap_7_approve_request_gives_no_code_at_the_absolute_limit_of_the_session<
    S: ConformanceStore,
>(
    case: S,
) where
    S::Store: OAuthProviderStore,
{
    let store = case.store();
    let client = given_client(store, 1, &[]).await;
    let user = given_user(store, 1).await.id;
    let session = Session {
        absolute_expires_at: at(100),
        ..session(1, user)
    };
    let id = session.id;
    let written = store.create_session(&rows(session, 1, Vec::new())).await;
    assert_eq!(written, Ok(()));
    given_request(store, 1, &client, None).await;
    let approving = Approving::new(1, &client, user, id);
    assert_eq!(approving.at(100).send(store).await, GONE);
    assert!(is_open(store, 1).await);
}

/// OAP-7: a code with no scope also needs a consent with the step `Examine`. A decision with no
/// scope writes a consent one time.
pub async fn oap_7_approve_request_examines_the_consent_of_a_code_with_no_scope<
    S: ConformanceStore,
>(
    case: S,
) where
    S::Store: OAuthProviderStore,
{
    let store = case.store();
    let resource = given_resource(store, 1).await;
    let client = given_client(store, 1, &[1]).await;
    let second = given_client(store, 2, &[1]).await;
    let user = given_user(store, 1).await;
    let bob = given_user(store, 2).await;
    let session = given_session(store, 1, user.id).await.id;
    let session_b = given_session(store, 2, bob.id).await.id;
    for n in 1..=7 {
        given_request(store, n, &client, None).await;
    }
    let bare = |n| Approving::new(n, &client, user.id, session).scopes(&[]);
    let refused = bare(1).consent(ConsentStep::Examine);
    assert_eq!(refused.send(store).await, STALE);
    assert!(is_open(store, 1).await && !refused.has_code(store).await);
    assert_eq!(bare(2).send(store).await, DONE);
    assert_eq!(bare(3).at(61).send(store).await, SAME_CONSENT);
    let consent = consent_of(store, user.id, &client, None).await.unwrap();
    assert_eq!(
        (consent.id, consent.scopes, consent.updated_at),
        (consent_id(2), Vec::new(), at(60))
    );
    // The consent is only of this user, this client and the issuer.
    let refused = [
        bare(5).resource(&resource),
        Approving::new(6, &second, user.id, session).scopes(&[]),
        Approving::new(7, &client, bob.id, session_b).scopes(&[]),
    ];
    for approving in refused.map(|approving| approving.consent(ConsentStep::Examine)) {
        assert_eq!(approving.send(store).await, STALE, "{}", approving.request);
    }
    let accepted = bare(4).consent(ConsentStep::Examine);
    assert_eq!(accepted.send(store).await, SAME_CONSENT);
}

/// STO-14: the deletion of a client or a resource deletes its requests, codes and consents. A new
/// row with the same identifier has none of them.
pub async fn sto_14_delete_client_and_delete_resource_delete_the_authorizations<
    S: ConformanceStore,
>(
    case: S,
) where
    S::Store: OAuthProviderStore,
{
    let store = case.store();
    let resource = given_resource(store, 1).await;
    let first = given_client(store, 1, &[1]).await;
    let second = given_client(store, 2, &[1]).await;
    let user = given_user(store, 1).await;
    let session = given_session(store, 1, user.id).await.id;
    for n in 1..=6 {
        let client = if n % 2 == 0 { &second } else { &first };
        given_request(store, n, client, (n > 4).then_some(1)).await;
    }
    let of_first = Approving::new(1, &first, user.id, session);
    let of_second = Approving::new(2, &second, user.id, session);
    let of_resource = Approving::new(4, &second, user.id, session).resource(&resource);
    for approving in [&of_first, &of_second, &of_resource] {
        assert_eq!(approving.send(store).await, DONE);
    }

    store.delete_resource(resource.id).await.unwrap();
    given_resource(store, 1).await;
    assert!(!of_resource.has_code(store).await);
    assert!(!is_open(store, 5).await && !is_open(store, 6).await);
    let found = consent_of(store, user.id, &second, Some(resource.id)).await;
    assert_eq!(found, None);

    store.delete_client(first.id).await.unwrap();
    let again = given_client(store, 1, &[]).await;
    assert!(!of_first.has_code(store).await && !is_open(store, 3).await);
    assert_eq!(consent_of(store, user.id, &again, None).await, None);
    assert!(of_second.has_code(store).await);
    assert!(consent_of(store, user.id, &second, None).await.is_some());
}

/// STO-14, STO-19: the plan of the purge counts the rows of the user, and the purge deletes them.
pub async fn sto_19_count_purge_counts_the_codes_and_the_consents_of_the_user<S: ConformanceStore>(
    case: S,
) where
    S::Store: OAuthProviderStore,
{
    let store = case.store();
    let resource = given_resource(store, 1).await;
    let client = given_client(store, 1, &[1]).await;
    let ada = given_user(store, 1).await;
    let bob = given_user(store, 2).await;
    let session_a = given_session(store, 1, ada.id).await.id;
    let session_b = given_session(store, 2, bob.id).await.id;
    for n in 1..=3 {
        given_request(store, n, &client, None).await;
    }
    let approvals = [
        Approving::new(1, &client, ada.id, session_a),
        Approving::new(2, &client, ada.id, session_a)
            .resource(&resource)
            .scopes(&["openid"]),
        Approving::new(3, &client, bob.id, session_b),
    ];
    for approving in &approvals {
        assert_eq!(approving.send(store).await, DONE);
    }
    // The fixture keeps the session. Thus the plan counts the codes.
    case.mark_user_deleted(ada.id, at(61)).await;
    let plan = store.count_purge(ada.id).await.unwrap().unwrap();
    for (table, rows) in [
        ("pqauth_oauth_authorization_codes", 2),
        ("pqauth_oauth_authorization_code_scopes", 3),
        ("pqauth_oauth_consents", 2),
        ("pqauth_oauth_consent_scopes", 3),
    ] {
        assert!(plan.contains(&TableRows { table, rows }), "{plan:?}");
    }
    let [first, second, of_bob] = &approvals;
    assert!(!first.has_code(store).await);
    case.delete_principal(PrincipalId::from(ada.id)).await;
    assert!(!first.has_code(store).await && !second.has_code(store).await);
    of_bob.assert_written(store).await;
    let found = consent_of(store, ada.id, &client, None).await;
    assert_eq!(found, None);
    assert!(consent_of(store, bob.id, &client, None).await.is_some());
}
