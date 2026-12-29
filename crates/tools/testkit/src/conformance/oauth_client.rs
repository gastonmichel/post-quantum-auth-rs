//! The cases of `OAuthClientStore`: the flows, the identities and the sealed tokens (OAC-1,
//! OAC-5, OAC-6, STO-12, STO-14, STO-19).

use pqauth_core::challenge::{Challenge, ChallengePurpose, ChallengeStore as _};
use pqauth_core::maintenance::MaintenanceStore as _;
use pqauth_core::session::SessionStore as _;
use pqauth_core::store::StoreError;
use pqauth_core::user::{TableRows, User, UserStore as _};
use pqauth_crypto::seal::Sealed;
use pqauth_oauth_client::store::{
    Identity, LinkGuard, LinkStart, OAuthClientStore, OAuthFlow, SealedTokens,
};
use pqauth_types::{Email, IdentityId, PrincipalId, UserId};

use super::ConformanceStore;
use super::fixtures::{
    assert_same_challenge, at, challenge, digest, given_session, given_user, session_id, user,
    user_id,
};
use super::join::join_all;

fn state(n: u8) -> Challenge {
    Challenge {
        purpose: ChallengePurpose::OAuthState,
        max_attempts: 1,
        ..challenge(n, None)
    }
}

/// A sealed blob under the key version `version`, with the bytes `n`.
fn sealed(version: u8, n: u8) -> Sealed {
    let mut blob = vec![1, 1, 0, 0, 0, version];
    blob.extend_from_slice(&[n; 56]);
    Sealed::from_bytes(&blob)
}

fn flow(n: u8, link: Option<LinkStart>) -> OAuthFlow {
    OAuthFlow {
        provider: String::from("github"),
        verifier: sealed(7, n),
        binding_digest: digest(n.wrapping_add(100)),
        redirect_to: String::from("https://app.example/welcome"),
        error_redirect_to: String::from("https://app.example/sign-in?tab=1#top"),
        link,
        step_up: None,
        scopes: scopes(&["user:email", "gist"]),
    }
}

fn assert_same_flow(found: &OAuthFlow, expected: &OAuthFlow) {
    assert_eq!(found.provider, expected.provider);
    assert_eq!(found.verifier, expected.verifier);
    assert_eq!(
        found.binding_digest.as_bytes(),
        expected.binding_digest.as_bytes()
    );
    assert_eq!(found.redirect_to, expected.redirect_to);
    assert_eq!(found.error_redirect_to, expected.error_redirect_to);
    assert_eq!(found.link, expected.link);
    assert_eq!(found.step_up, expected.step_up);
    // The scopes come back in alphabetical sequence (STO-11).
    let mut scopes = expected.scopes.clone();
    scopes.sort_unstable();
    assert_eq!(found.scopes, scopes);
}

fn tokens(version: u8, n: u8) -> SealedTokens {
    SealedTokens {
        access: sealed(version, n),
        refresh: Some(sealed(version, n + 1)),
        access_expires_at: Some(at(900)),
    }
}

/// The identity `n` of `user` at GitHub, with the subject `n` and sealed tokens.
fn identity(n: u8, user: UserId) -> Identity {
    Identity {
        id: IdentityId::new(at(0), [n; 10]).unwrap(),
        user_id: user,
        provider: String::from("github"),
        subject: n.to_string(),
        email: Some(Email::new(format!("User{n}@Provider.example"))),
        email_verified: true,
        tokens: Some(tokens(7, n)),
        created_at: at(i64::from(n)),
        updated_at: at(i64::from(n)),
    }
}

/// An identity with `None` in each nullable column.
fn bare(n: u8, user: UserId) -> Identity {
    Identity {
        email: None,
        email_verified: false,
        tokens: None,
        ..identity(n, user)
    }
}

fn scopes(names: &[&str]) -> Vec<String> {
    names.iter().map(|name| (*name).to_owned()).collect()
}

/// Links the identity `n` to `user` through the verified address of the fixture.
async fn given_identity<S: OAuthClientStore>(store: &S, row: &Identity, user: &User) {
    let email = user.email.as_ref().unwrap();
    let linked = store
        .link_identity(row, &scopes(&["b", "a"]), LinkGuard::VerifiedEmail(email))
        .await;
    assert_eq!(linked, Ok(true));
}

async fn ids<S: OAuthClientStore>(store: &S, user: UserId) -> Vec<IdentityId> {
    let rows = store.list_identities(user).await.unwrap();
    rows.into_iter().map(|(row, _)| row.id).collect()
}

/// STO-12, STO-18: one batch writes the challenge and the flow row. One join reads them by
/// the digest of the state, also the null columns and the two columns of a link.
pub async fn oac_1_create_flow_then_find_flow_gives_both_rows<S: ConformanceStore>(case: S)
where
    S::Store: OAuthClientStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    let session = given_session(store, 1, ada.id).await;
    let link = LinkStart {
        user_id: ada.id,
        session_id: session.id,
    };
    for (n, link) in [(11, None), (12, Some(link))] {
        let (row, pending) = (state(n), flow(n, link));
        store.create_flow(&row, &pending).await.unwrap();
        let (found, found_flow) = store.find_flow(&digest(n)).await.unwrap().unwrap();
        assert_same_challenge(&found, &row);
        assert_eq!(found.purpose, ChallengePurpose::OAuthState);
        assert_same_flow(&found_flow, &pending);
    }
    assert!(store.find_flow(&digest(13)).await.unwrap().is_none());
    // A flow with no scope also comes back.
    let no_scope = OAuthFlow {
        scopes: Vec::new(),
        ..flow(15, None)
    };
    store.create_flow(&state(15), &no_scope).await.unwrap();
    let (_, found) = store.find_flow(&digest(15)).await.unwrap().unwrap();
    assert_same_flow(&found, &no_scope);
    // A challenge with no flow row is not a flow.
    store.create_challenge(&state(14)).await.unwrap();
    assert!(store.find_flow(&digest(14)).await.unwrap().is_none());
}

/// STO-3: a duplicate digest, an unknown session or an unknown user writes no row.
pub async fn sto_3_a_flow_that_breaks_a_constraint_writes_nothing<S: ConformanceStore>(case: S)
where
    S::Store: OAuthClientStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    store.create_flow(&state(1), &flow(1, None)).await.unwrap();
    let duplicate = Challenge {
        secret_digest: Some(digest(1)),
        ..state(2)
    };
    assert_eq!(
        store.create_flow(&duplicate, &flow(2, None)).await,
        Err(StoreError::Constraint)
    );
    let unknown = LinkStart {
        user_id: ada.id,
        session_id: session_id(9),
    };
    assert_eq!(
        store.create_flow(&state(3), &flow(3, Some(unknown))).await,
        Err(StoreError::Constraint)
    );
    // The batch wrote no challenge: the same challenge is free.
    store.create_flow(&state(3), &flow(3, None)).await.unwrap();
}

/// OAC-5, STO-14: a link flow ends with its session. Thus a callback cannot use it.
pub async fn oac_5_a_link_flow_goes_away_with_its_session<S: ConformanceStore>(case: S)
where
    S::Store: OAuthClientStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    let session = given_session(store, 1, ada.id).await;
    let link = LinkStart {
        user_id: ada.id,
        session_id: session.id,
    };
    store
        .create_flow(&state(1), &flow(1, Some(link)))
        .await
        .unwrap();
    store.create_flow(&state(2), &flow(2, None)).await.unwrap();
    store.delete_session(ada.id, session.id).await.unwrap();
    assert!(store.find_flow(&digest(1)).await.unwrap().is_none());
    assert!(store.find_flow(&digest(2)).await.unwrap().is_some());
}

/// SES-5, STO-14: the flow of a step-up has its session, and it ends with its session.
pub async fn ses_5_a_step_up_flow_has_its_session_and_goes_away_with_it<S: ConformanceStore>(
    case: S,
) where
    S::Store: OAuthClientStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    let session = given_session(store, 1, ada.id).await;
    let step_up = |n, session| OAuthFlow {
        step_up: Some(session),
        ..flow(n, None)
    };
    let unknown = step_up(2, session_id(9));
    assert_eq!(
        store.create_flow(&state(2), &unknown).await,
        Err(StoreError::Constraint)
    );
    let pending = step_up(1, session.id);
    store.create_flow(&state(1), &pending).await.unwrap();
    let (_, found) = store.find_flow(&digest(1)).await.unwrap().unwrap();
    assert_same_flow(&found, &pending);
    store.delete_session(ada.id, session.id).await.unwrap();
    assert!(store.find_flow(&digest(1)).await.unwrap().is_none());
}

/// OAC-1, ARC-6: exactly one of the callbacks at the same time claims a flow.
pub async fn oac_1_exactly_one_of_n_concurrent_callbacks_claims_a_flow<S: ConformanceStore>(case: S)
where
    S::Store: OAuthClientStore,
{
    let store = case.store();
    let row = state(1);
    store.create_flow(&row, &flow(1, None)).await.unwrap();
    let claims = join_all(
        (0..8)
            .map(|_| store.claim_challenge(row.id, at(1)))
            .collect(),
    )
    .await;
    let lost = claims.iter().filter(|claim| **claim == Ok(false));
    assert_eq!(lost.count(), 7, "{claims:?}");
    let won = claims.into_iter().filter(|claim| *claim == Ok(true));
    assert_eq!(won.count(), 1);
    let (found, _) = store.find_flow(&digest(1)).await.unwrap().unwrap();
    assert_eq!(found.consumed_at, Some(at(1)));
}

/// OAC-5, STO-3: one batch writes the user, the identity and the scopes. The identity reads
/// back with each column, also the null columns (STO-18).
pub async fn oac_5_create_user_with_identity_then_find_gives_the_same_rows<S: ConformanceStore>(
    case: S,
) where
    S::Store: OAuthClientStore,
{
    let store = case.store();
    let ada = user(1, Some("ada@example.com"));
    let row = identity(1, ada.id);
    let granted = scopes(&["user:email", "read:user"]);
    let written = store
        .create_user_with_identity(&ada, &row, &granted, at(0))
        .await;
    assert_eq!(written, Ok(()));
    assert_eq!(store.find_user(ada.id).await, Ok(Some(ada.clone())));
    assert_eq!(
        store.find_identity("github", "1").await,
        Ok(Some(row.clone()))
    );
    assert_eq!(store.find_identity("discord", "1").await, Ok(None));
    assert_eq!(store.find_identity("github", "2").await, Ok(None));
    assert_eq!(
        store.list_identities(ada.id).await,
        Ok(vec![(row, scopes(&["read:user", "user:email"]))])
    );
    let bob = user(2, None);
    let row = bare(2, bob.id);
    let written = store
        .create_user_with_identity(&bob, &row, &[], at(0))
        .await;
    assert_eq!(written, Ok(()));
    assert_eq!(
        store.list_identities(bob.id).await,
        Ok(vec![(row, Vec::new())])
    );
}

/// OAC-5: the pair `(provider, subject)` is unique. A second user with the pair, or a second
/// user with the address, writes no row.
pub async fn oac_5_an_identity_is_unique_on_provider_and_subject<S: ConformanceStore>(case: S)
where
    S::Store: OAuthClientStore,
{
    let store = case.store();
    let ada = user(1, Some("ada@example.com"));
    let row = identity(1, ada.id);
    store
        .create_user_with_identity(&ada, &row, &[], at(0))
        .await
        .unwrap();
    let bob = user(2, Some("bob@example.com"));
    let same_subject = Identity {
        subject: row.subject.clone(),
        ..identity(2, bob.id)
    };
    let refused = store
        .create_user_with_identity(&bob, &same_subject, &[], at(0))
        .await;
    assert_eq!(refused, Err(StoreError::Constraint));
    assert_eq!(store.find_user(bob.id).await, Ok(None));
    let same_address = user(2, Some("ADA@example.com"));
    let refused = store
        .create_user_with_identity(&same_address, &identity(2, bob.id), &[], at(0))
        .await;
    assert_eq!(refused, Err(StoreError::Constraint));
    assert_eq!(store.find_identity("github", "2").await, Ok(None));
    // The subjects are case-sensitive, and the same subject at a different provider is free.
    let mut other = identity(3, ada.id);
    other.subject = row.subject;
    other.provider = String::from("discord");
    given_identity(store, &other, &ada).await;
}

/// OAC-5: concurrent first sign-ins of one person write one user and one identity.
pub async fn oac_5_concurrent_sign_ups_of_one_subject_write_one_identity<S: ConformanceStore>(
    case: S,
) where
    S::Store: OAuthClientStore,
{
    let store = case.store();
    let rows: Vec<(User, Identity)> = (1..=4)
        .map(|n| {
            let person = user(n, None);
            let mut row = identity(n, person.id);
            row.subject = String::from("same");
            (person, row)
        })
        .collect();
    let written = join_all(
        rows.iter()
            .map(|(person, row)| store.create_user_with_identity(person, row, &[], at(0)))
            .collect(),
    )
    .await;
    assert_eq!(written.iter().filter(|w| w.is_ok()).count(), 1);
    assert!(
        written
            .iter()
            .all(|w| matches!(w, Ok(()) | Err(StoreError::Constraint)))
    );
    let winner = store
        .find_identity("github", "same")
        .await
        .unwrap()
        .unwrap();
    for (person, _) in &rows {
        let exists = store.find_user(person.id).await.unwrap().is_some();
        assert_eq!(exists, person.id == winner.user_id);
    }
}

/// OAC-5: an explicit link writes the identity only while the session of that user exists.
pub async fn oac_5_link_identity_needs_the_session_of_the_user<S: ConformanceStore>(case: S)
where
    S::Store: OAuthClientStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    let bob = given_user(store, 2).await;
    let session = given_session(store, 1, ada.id).await;
    let guard = LinkGuard::Session(session.id);
    let granted = scopes(&["a"]);
    // The session of a different user is not sufficient.
    let row = identity(1, bob.id);
    assert_eq!(store.link_identity(&row, &granted, guard).await, Ok(false));
    let row = identity(1, ada.id);
    assert_eq!(store.link_identity(&row, &granted, guard).await, Ok(true));
    assert_eq!(
        store.list_identities(ada.id).await,
        Ok(vec![(row, granted.clone())])
    );
    store.delete_session(ada.id, session.id).await.unwrap();
    let row = identity(2, ada.id);
    assert_eq!(store.link_identity(&row, &granted, guard).await, Ok(false));
    assert_eq!(store.find_identity("github", "2").await, Ok(None));
    assert_eq!(ids(store, bob.id).await, []);
}

/// OAC-5: an implicit link writes the identity only if the user has the address, the address
/// is verified and the user is not deleted.
pub async fn oac_5_link_identity_needs_the_verified_address_of_the_user<S: ConformanceStore>(
    case: S,
) where
    S::Store: OAuthClientStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    let unverified = User {
        email_verified_at: None,
        ..user(2, Some("user2@example.com"))
    };
    store.create_user(&unverified, at(0)).await.unwrap();
    let gone = given_user(store, 3).await;
    case.mark_user_deleted(gone.id, at(1)).await;
    let link = async |n: u8, user: UserId, address: &str| {
        let email = Email::new(address);
        store
            .link_identity(&identity(n, user), &[], LinkGuard::VerifiedEmail(&email))
            .await
    };
    assert_eq!(link(1, ada.id, "user2@example.com").await, Ok(false));
    assert_eq!(link(2, unverified.id, "user2@example.com").await, Ok(false));
    assert_eq!(link(3, gone.id, "user3@example.com").await, Ok(false));
    assert_eq!(link(1, ada.id, "USER1@example.com").await, Ok(true));
    assert_eq!(ids(store, ada.id).await, [identity(1, ada.id).id]);
    assert_eq!(store.find_identity("github", "2").await, Ok(None));
}

/// OAC-5: the verified address of a different live user does not let the user link an identity.
pub async fn oac_5_link_identity_refuses_the_verified_address_of_a_different_user<
    S: ConformanceStore,
>(
    case: S,
) where
    S::Store: OAuthClientStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    let bob = given_user(store, 2).await;
    let email = bob.email.clone().unwrap();
    let guard = LinkGuard::VerifiedEmail(&email);
    let row = identity(1, ada.id);
    let linked = store.link_identity(&row, &scopes(&["a"]), guard).await;
    assert_eq!(linked, Ok(false));
    assert_eq!(store.find_identity("github", "1").await, Ok(None));
    assert_eq!(ids(store, ada.id).await, []);
    assert_eq!(ids(store, bob.id).await, []);
}

/// OAC-5, STO-3: a link of an identity that exists writes no row, also for a deleted owner.
pub async fn oac_5_a_link_of_an_identity_that_exists_is_a_constraint_error<S: ConformanceStore>(
    case: S,
) where
    S::Store: OAuthClientStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    let bob = given_user(store, 2).await;
    given_identity(store, &identity(1, ada.id), &ada).await;
    let mut copy = identity(2, bob.id);
    copy.subject = String::from("1");
    let email = bob.email.clone().unwrap();
    let guard = LinkGuard::VerifiedEmail(&email);
    let granted = scopes(&["a"]);
    assert_eq!(
        store.link_identity(&copy, &granted, guard).await,
        Err(StoreError::Constraint)
    );
    case.mark_user_deleted(ada.id, at(1)).await;
    assert_eq!(
        store.link_identity(&copy, &granted, guard).await,
        Err(StoreError::Constraint)
    );
    assert_eq!(ids(store, bob.id).await, []);
}

/// OAC-6: a sign-in replaces the address, the tokens and the scopes of the identity.
pub async fn oac_6_update_identity_replaces_the_address_the_tokens_and_the_scopes<
    S: ConformanceStore,
>(
    case: S,
) where
    S::Store: OAuthClientStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    let row = identity(1, ada.id);
    given_identity(store, &row, &ada).await;
    let other = identity(2, ada.id);
    given_identity(store, &other, &ada).await;
    let newer = Identity {
        email: Some(Email::new("new@provider.example")),
        email_verified: false,
        tokens: Some(tokens(8, 50)),
        updated_at: at(100),
        ..row
    };
    let granted = scopes(&["b", "c"]);
    assert_eq!(store.update_identity(&newer, &granted).await, Ok(true));
    let expected = vec![(newer.clone(), granted), (other, scopes(&["a", "b"]))];
    assert_eq!(store.list_identities(ada.id).await, Ok(expected));
    // OAC-6: the setting that disables the storage removes the tokens of the row.
    let cleared = Identity {
        email: None,
        tokens: None,
        ..newer
    };
    assert_eq!(store.update_identity(&cleared, &[]).await, Ok(true));
    assert_eq!(
        store.find_identity("github", "1").await,
        Ok(Some(cleared.clone()))
    );
    let unknown = bare(9, ada.id);
    assert_eq!(
        store.update_identity(&unknown, &scopes(&["a"])).await,
        Ok(false)
    );
}

/// OAC-5: the list has the identities of one user, and the first-linked identity is first.
pub async fn oac_5_list_identities_gives_the_first_linked_identity_first<S: ConformanceStore>(
    case: S,
) where
    S::Store: OAuthClientStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    let bob = given_user(store, 2).await;
    let late = Identity {
        created_at: at(90),
        ..identity(1, ada.id)
    };
    let early = identity(2, ada.id);
    given_identity(store, &late, &ada).await;
    given_identity(store, &early, &ada).await;
    given_identity(store, &identity(3, bob.id), &bob).await;
    assert_eq!(ids(store, ada.id).await, [early.id, late.id]);
    assert_eq!(ids(store, user_id(9)).await, []);
}

/// OAC-5, OAC-6: a delete removes the row, its scopes and its tokens, only for its user.
pub async fn oac_5_delete_identity_deletes_one_identity_of_the_user<S: ConformanceStore>(case: S)
where
    S::Store: OAuthClientStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    let bob = given_user(store, 2).await;
    let (first, second) = (identity(1, ada.id), identity(2, ada.id));
    given_identity(store, &first, &ada).await;
    given_identity(store, &second, &ada).await;
    assert_eq!(
        store.delete_identity(bob.id, first.id, None).await,
        Ok(false)
    );
    assert_eq!(
        store.delete_identity(ada.id, first.id, None).await,
        Ok(true)
    );
    assert_eq!(
        store.delete_identity(ada.id, first.id, None).await,
        Ok(false)
    );
    assert_eq!(ids(store, ada.id).await, [second.id]);
    assert_eq!(store.count_sealed_with_key_version(7).await, Ok(1));
    // The same person can link the provider again.
    given_identity(store, &first, &ada).await;
}

/// OAC-5: with `other`, a delete occurs only if that identity of the same user exists.
pub async fn oac_5_delete_identity_needs_the_other_identity<S: ConformanceStore>(case: S)
where
    S::Store: OAuthClientStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    let bob = given_user(store, 2).await;
    let (first, second) = (identity(1, ada.id), identity(2, ada.id));
    let of_bob = identity(3, bob.id);
    given_identity(store, &first, &ada).await;
    given_identity(store, &second, &ada).await;
    given_identity(store, &of_bob, &bob).await;
    let delete = |id, other| store.delete_identity(ada.id, id, Some(other));
    assert_eq!(delete(first.id, of_bob.id).await, Ok(false));
    assert_eq!(delete(first.id, first.id).await, Ok(false));
    assert_eq!(delete(first.id, second.id).await, Ok(true));
    assert_eq!(delete(second.id, first.id).await, Ok(false));
    assert_eq!(ids(store, ada.id).await, [second.id]);
}

/// OAC-5: two unlink requests at the same time never delete the two last identities.
pub async fn oac_5_two_concurrent_deletes_leave_one_identity<S: ConformanceStore>(case: S)
where
    S::Store: OAuthClientStore,
{
    let store = case.store();
    for round in 0..8 {
        let person = given_user(store, round + 1).await;
        let (first, second) = (
            identity(2 * round + 1, person.id),
            identity(2 * round + 2, person.id),
        );
        given_identity(store, &first, &person).await;
        given_identity(store, &second, &person).await;
        let deleted = join_all(vec![
            store.delete_identity(person.id, first.id, Some(second.id)),
            store.delete_identity(person.id, second.id, Some(first.id)),
        ])
        .await;
        assert_eq!(deleted.iter().filter(|d| **d == Ok(true)).count(), 1);
        assert!(deleted.contains(&Ok(false)), "{deleted:?}");
        assert_eq!(ids(store, person.id).await.len(), 1);
    }
}

/// OAC-6: one caller claims a refresh. A claim ends at its time, and a claim for an earlier
/// refresh token fails.
pub async fn oac_6_claim_refresh_gives_one_claim_until_its_end<S: ConformanceStore>(case: S)
where
    S::Store: OAuthClientStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    let row = identity(1, ada.id);
    given_identity(store, &row, &ada).await;
    let refresh = sealed(7, 2);
    let claims = join_all(
        (0..8)
            .map(|_| store.claim_refresh(row.id, &refresh, at(10), at(40)))
            .collect(),
    )
    .await;
    assert_eq!(claims.iter().filter(|c| **c == Ok(true)).count(), 1);
    let lost = claims.iter().filter(|c| **c == Ok(false)).count();
    assert_eq!(lost, 7, "{claims:?}");
    let claim = async |blob: &Sealed, now, until| {
        store.claim_refresh(row.id, blob, at(now), at(until)).await
    };
    assert_eq!(claim(&refresh, 39, 70).await, Ok(false));
    assert_eq!(claim(&sealed(7, 99), 40, 70).await, Ok(false));
    assert_eq!(claim(&refresh, 40, 70).await, Ok(true));
    // A release ends the claim only for the same refresh token.
    store
        .release_refresh(row.id, &sealed(7, 99), at(70))
        .await
        .unwrap();
    assert_eq!(claim(&refresh, 41, 70).await, Ok(false));
    store
        .release_refresh(row.id, &refresh, at(70))
        .await
        .unwrap();
    assert_eq!(claim(&refresh, 41, 70).await, Ok(true));
}

/// OAC-6: a caller can be longer than its claim. Its late release does not end the claim of the
/// caller that came after it.
pub async fn oac_6_release_refresh_ends_only_the_claim_of_its_caller<S: ConformanceStore>(case: S)
where
    S::Store: OAuthClientStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    let row = identity(1, ada.id);
    given_identity(store, &row, &ada).await;
    let refresh = sealed(7, 2);
    let claim = async |now, until| {
        let claimed = store.claim_refresh(row.id, &refresh, at(now), at(until));
        claimed.await.unwrap()
    };
    let release = async |until| {
        let released = store.release_refresh(row.id, &refresh, at(until));
        released.await.unwrap();
    };
    assert!(claim(10, 40).await);
    assert!(claim(40, 70).await);
    release(40).await;
    assert!(!claim(41, 71).await, "the claim of the second caller ended");
    release(70).await;
    assert!(claim(41, 71).await);
}

/// OAC-6: the result of a refresh replaces the tokens only if the refresh token is still the
/// token that the caller used. It ends the claim.
pub async fn oac_6_finish_refresh_never_replaces_newer_tokens<S: ConformanceStore>(case: S)
where
    S::Store: OAuthClientStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    let row = identity(1, ada.id);
    given_identity(store, &row, &ada).await;
    let (old, newer) = (sealed(7, 2), tokens(8, 60));
    let claimed = store.claim_refresh(row.id, &old, at(10), at(40)).await;
    assert_eq!(claimed, Ok(true));
    let finished = store
        .finish_refresh(row.id, &old, &newer, Some(&scopes(&["z"])), at(11))
        .await;
    assert_eq!(finished, Ok(true));
    let expected = Identity {
        tokens: Some(newer.clone()),
        updated_at: at(11),
        ..row.clone()
    };
    assert_eq!(
        store.list_identities(ada.id).await,
        Ok(vec![(expected, scopes(&["z"]))])
    );
    // The claim ended, and the earlier refresh token operates no more.
    let next = sealed(8, 61);
    assert_eq!(
        store.claim_refresh(row.id, &next, at(12), at(40)).await,
        Ok(true)
    );
    let late = store
        .finish_refresh(row.id, &old, &tokens(7, 70), None, at(13))
        .await;
    assert_eq!(late, Ok(false));
    // With no new list, the scopes stay. With no refresh token, the row keeps none.
    let last = SealedTokens {
        refresh: None,
        access_expires_at: None,
        ..tokens(8, 80)
    };
    let finished = store
        .finish_refresh(row.id, &next, &last, None, at(14))
        .await;
    assert_eq!(finished, Ok(true));
    let expected = Identity {
        tokens: Some(last),
        updated_at: at(14),
        ..row
    };
    assert_eq!(
        store.list_identities(ada.id).await,
        Ok(vec![(expected, scopes(&["z"]))])
    );
}

/// OAC-6: a sign-in during a refresh wins. The late result of the refresh changes no row.
pub async fn oac_6_a_sign_in_during_a_refresh_keeps_its_tokens<S: ConformanceStore>(case: S)
where
    S::Store: OAuthClientStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    let row = identity(1, ada.id);
    given_identity(store, &row, &ada).await;
    let old = sealed(7, 2);
    let claimed = store.claim_refresh(row.id, &old, at(10), at(40)).await;
    assert_eq!(claimed, Ok(true));
    let signed_in = Identity {
        tokens: Some(tokens(7, 30)),
        updated_at: at(12),
        ..row.clone()
    };
    assert_eq!(store.update_identity(&signed_in, &[]).await, Ok(true));
    let late = store
        .finish_refresh(row.id, &old, &tokens(7, 70), None, at(13))
        .await;
    assert_eq!(late, Ok(false));
    assert_eq!(
        store.find_identity("github", "1").await,
        Ok(Some(signed_in))
    );
    // The sign-in also ended the claim of the earlier refresh.
    assert_eq!(
        store
            .claim_refresh(row.id, &sealed(7, 31), at(13), at(40))
            .await,
        Ok(true)
    );
}

/// CRY-3: the count has each identity with tokens and each flow of the key version.
pub async fn cry_3_count_sealed_with_key_version_counts_the_identities_and_the_flows<
    S: ConformanceStore,
>(
    case: S,
) where
    S::Store: OAuthClientStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    given_identity(store, &identity(1, ada.id), &ada).await;
    given_identity(store, &identity(2, ada.id), &ada).await;
    given_identity(store, &bare(3, ada.id), &ada).await;
    let older = Identity {
        tokens: Some(tokens(6, 40)),
        ..identity(4, ada.id)
    };
    given_identity(store, &older, &ada).await;
    store.create_flow(&state(1), &flow(1, None)).await.unwrap();
    assert_eq!(store.count_sealed_with_key_version(7).await, Ok(3));
    assert_eq!(store.count_sealed_with_key_version(6).await, Ok(1));
    assert_eq!(store.count_sealed_with_key_version(8).await, Ok(0));
}

/// OAC-6, STO-19: the delete of a user erases the sealed tokens. The identity stays for a
/// restore, and no call finds it before the restore.
pub async fn oac_6_delete_user_erases_the_tokens_and_hides_the_identities<S: ConformanceStore>(
    case: S,
) where
    S::Store: OAuthClientStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    let bob = given_user(store, 2).await;
    let row = identity(1, ada.id);
    given_identity(store, &row, &ada).await;
    let of_bob = identity(2, bob.id);
    given_identity(store, &of_bob, &bob).await;
    assert_eq!(store.delete_user(ada.id, at(1)).await, Ok(true));
    assert_eq!(store.find_identity("github", "1").await, Ok(None));
    assert_eq!(store.list_identities(ada.id).await, Ok(Vec::new()));
    assert_eq!(store.count_sealed_with_key_version(7).await, Ok(1));
    // A callback that read the row before the delete writes no token.
    assert_eq!(store.update_identity(&row, &[]).await, Ok(false));
    assert_eq!(store.delete_identity(ada.id, row.id, None).await, Ok(false));
    assert_eq!(store.count_sealed_with_key_version(7).await, Ok(1));
    assert_eq!(store.restore_user(ada.id).await, Ok(true));
    let restored = Identity {
        tokens: None,
        ..row
    };
    assert_eq!(store.find_identity("github", "1").await, Ok(Some(restored)));
    assert_eq!(store.find_identity("github", "2").await, Ok(Some(of_bob)));
}

/// CRD-1, STO-19: one find gives a live user, and one find gives a deleted user. The two
/// compare the lowercase form of the address.
pub async fn oac_5_the_finds_by_address_tell_a_live_user_from_a_deleted_user<S: ConformanceStore>(
    case: S,
) where
    S::Store: OAuthClientStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    let gone = given_user(store, 2).await;
    case.mark_user_deleted(gone.id, at(1)).await;
    let live = async |text: &str| store.find_user_by_email(&Email::new(text)).await;
    let deleted = async |text: &str| store.find_deleted_user_by_email(&Email::new(text)).await;
    assert_eq!(live("User1@Example.com").await, Ok(Some(ada)));
    assert_eq!(deleted("user1@example.com").await, Ok(None));
    assert_eq!(live("user2@example.com").await, Ok(None));
    assert_eq!(deleted("USER2@example.com").await, Ok(Some(gone.id)));
    assert_eq!(live("user3@example.com").await, Ok(None));
    assert_eq!(deleted("user3@example.com").await, Ok(None));
}

/// STO-14: a purge deletes the identities, the scopes and the link flows of the user.
pub async fn sto_14_deleting_the_principal_deletes_the_identities<S: ConformanceStore>(case: S)
where
    S::Store: OAuthClientStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    given_identity(store, &identity(1, ada.id), &ada).await;
    let session = given_session(store, 1, ada.id).await;
    let link = LinkStart {
        user_id: ada.id,
        session_id: session.id,
    };
    store
        .create_flow(&state(1), &flow(1, Some(link)))
        .await
        .unwrap();
    case.delete_principal(PrincipalId::from(ada.id)).await;
    assert!(store.find_flow(&digest(1)).await.unwrap().is_none());
    assert_eq!(store.count_sealed_with_key_version(7).await, Ok(0));
    // The pair is free again.
    let bob = given_user(store, 2).await;
    let mut row = identity(2, bob.id);
    row.subject = String::from("1");
    given_identity(store, &row, &bob).await;
}

/// STO-19: the plan of a purge counts the rows of the feature.
pub async fn sto_19_count_purge_counts_the_rows_of_the_provider_sign_in<S: ConformanceStore>(
    case: S,
) where
    S::Store: OAuthClientStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    let bob = given_user(store, 2).await;
    given_identity(store, &identity(1, ada.id), &ada).await;
    given_identity(store, &bare(2, ada.id), &ada).await;
    given_identity(store, &identity(3, bob.id), &bob).await;
    let session = given_session(store, 1, ada.id).await;
    let link = LinkStart {
        user_id: ada.id,
        session_id: session.id,
    };
    store
        .create_flow(&state(1), &flow(1, Some(link)))
        .await
        .unwrap();
    store.create_flow(&state(2), &flow(2, None)).await.unwrap();
    // The fixture keeps the session. Thus the flow row stays and the plan counts it.
    case.mark_user_deleted(ada.id, at(1)).await;
    let plan = store.count_purge(ada.id).await.unwrap().unwrap();
    for (table, rows) in [
        ("pqauth_identities", 2),
        ("pqauth_identity_scopes", 4),
        ("pqauth_oauth_states", 1),
        ("pqauth_oauth_state_scopes", 2),
    ] {
        assert!(plan.contains(&TableRows { table, rows }), "{plan:?}");
    }
}

/// STO-9: the cleanup of the expired challenges also deletes the flow rows.
pub async fn sto_9_the_cleanup_deletes_the_flow_of_an_expired_challenge<S: ConformanceStore>(
    case: S,
) where
    S::Store: OAuthClientStore,
{
    let store = case.store();
    store.create_flow(&state(1), &flow(1, None)).await.unwrap();
    store.delete_expired_challenges(at(601), 10).await.unwrap();
    assert!(store.find_flow(&digest(1)).await.unwrap().is_none());
    assert_eq!(store.count_sealed_with_key_version(7).await, Ok(0));
}

/// The open nonce challenge `n` of a sign-in with an ID token (OAC-14). It has no user.
fn id_token_challenge(n: u8) -> Challenge {
    Challenge {
        purpose: ChallengePurpose::IdTokenSignIn,
        max_attempts: 1,
        ..challenge(n, None)
    }
}

/// OAC-14: the find gives the nonce challenge of the digest, also after a claim. A challenge
/// with a different purpose or a different digest is not found, and the nonce challenge is
/// not a flow of the redirect flow.
pub async fn oac_14_find_id_token_challenge_gives_the_challenge_of_its_digest<S: ConformanceStore>(
    case: S,
) where
    S::Store: OAuthClientStore,
{
    let store = case.store();
    let written = id_token_challenge(1);
    store.create_challenge(&written).await.unwrap();
    store.create_flow(&state(2), &flow(2, None)).await.unwrap();
    store.create_challenge(&state(3)).await.unwrap();

    let found = store.find_id_token_challenge(&digest(1)).await.unwrap();
    assert_same_challenge(&found.unwrap(), &written);
    for other in [2, 3, 4] {
        let found = store.find_id_token_challenge(&digest(other)).await.unwrap();
        assert!(found.is_none(), "{other}");
    }
    assert!(store.find_flow(&digest(1)).await.unwrap().is_none());

    assert_eq!(store.claim_challenge(written.id, at(5)).await, Ok(true));
    let found = store.find_id_token_challenge(&digest(1)).await.unwrap();
    let claimed = Challenge {
        consumed_at: Some(at(5)),
        ..written
    };
    assert_same_challenge(&found.unwrap(), &claimed);
}
