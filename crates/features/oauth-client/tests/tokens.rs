//! The server-side function `provider_token` and the refresh of the tokens (OAC-6).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod world;

use core::pin::pin;
use core::task::{Context, Poll, Waker};
use core::time::Duration;

use pqauth_codec::form::Form;
use pqauth_core::ports::{HttpClientError, UrlSource};
use pqauth_core::{AuthError, ErrorCode};
use pqauth_oauth_client::store::OAuthClientStore as _;
use pqauth_oauth_client::{ProviderToken, ProviderTokens as _};
use pqauth_types::UserId;
use serde_json::{Value, json};
use world::{Browser, GITHUB_TOKEN, World, answer, provider, run};

/// Gives a token answer with the access token `a{n}` and the refresh token `r{n}`.
fn tokens(n: u8) -> Value {
    json!({
        "access_token": format!("a{n}"),
        "refresh_token": format!("r{n}"),
        "token_type": "bearer",
        "expires_in": 3600,
    })
}

/// Signs in a person at GitHub with the token answer `answer`.
fn signed_in(world: &World, answer: &Value) -> UserId {
    world.github_with(5, "octo@example.com", true);
    world.idp.always(GITHUB_TOKEN, answer);
    Browser::default().sign_in(world, "github");
    world.idp.take_requests();
    world.identity("github", "5").unwrap().user_id
}

fn ask(world: &World, user: UserId) -> Result<String, ErrorCode> {
    access(run(world.auth.provider_token(user, "github")))
}

fn access(result: Result<ProviderToken, AuthError>) -> Result<String, ErrorCode> {
    result
        .map(|token| token.access_token.expose_secret().clone())
        .map_err(|error| error.code())
}

/// Gives the refresh token of each refresh request, and removes the requests.
fn refreshes(world: &World) -> Vec<String> {
    let requests = world.idp.take_requests();
    requests
        .iter()
        .filter(|request| request.url == GITHUB_TOKEN)
        .map(|request| {
            let form = Form::parse(&request.body).unwrap();
            assert_eq!(form.get("grant_type"), Some("refresh_token"));
            form.get("refresh_token").unwrap().to_owned()
        })
        .collect()
}

const HOUR: Duration = Duration::from_hours(1);

#[test]
fn oac_6_a_valid_token_comes_from_the_store_with_no_request() {
    let world = World::new();
    let user = signed_in(&world, &tokens(1));
    let token = run(world.auth.provider_token(user, "github")).unwrap();
    assert_eq!(token.access_token.expose_secret(), "a1");
    assert_eq!(token.scopes, ["read:user", "user:email"]);
    let life = token.expires_at.unwrap().unix_micros() - world.now().unix_micros();
    assert_eq!(life, 3_600_000_000);
    assert!(!format!("{token:?}").contains("a1"));
    world.ports.clock.advance(Duration::from_secs(3539));
    assert_eq!(ask(&world, user), Ok("a1".into()));
    assert_eq!(world.idp.take_requests().len(), 0);
}

#[test]
fn oac_6_a_token_with_no_expiry_is_valid_until_the_provider_says_no() {
    let world = World::new();
    let answer = json!({ "access_token": "a1", "token_type": "bearer" });
    let user = signed_in(&world, &answer);
    world.ports.clock.advance(HOUR * 24 * 365);
    assert_eq!(ask(&world, user), Ok("a1".into()));
    assert_eq!(world.idp.take_requests().len(), 0);
}

#[test]
fn oac_6_an_expired_token_is_refreshed_and_the_new_refresh_token_is_stored() {
    let world = World::new();
    let user = signed_in(&world, &tokens(1));
    world.ports.clock.advance(Duration::from_mins(59));
    let mut second = tokens(2);
    second["scope"] = json!("user:email");
    world.idp.next(GITHUB_TOKEN, Ok(answer(200, &second)));
    let token = run(world.auth.provider_token(user, "github")).unwrap();
    assert_eq!(token.access_token.expose_secret(), "a2");
    assert_eq!(token.scopes, ["user:email"]);
    let requests = world.idp.take_requests();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].url_source, UrlSource::Configuration);
    let form = Form::parse(&requests[0].body).unwrap();
    assert_eq!(form.get("refresh_token"), Some("r1"));
    assert_eq!(form.get("client_id"), Some("github-client"));
    assert_eq!(form.get("client_secret"), Some("github-secret"));
    let row = world.identity("github", "5").unwrap();
    assert_eq!(row.updated_at, world.now());
    // The address of the identity stays.
    assert!(row.email.is_some());
    // The next refresh uses the new refresh token. An answer with no refresh token and no
    // scope keeps the earlier values.
    world.ports.clock.advance(HOUR);
    let third = json!({ "access_token": "a3", "token_type": "bearer", "expires_in": 3600 });
    world.idp.next(GITHUB_TOKEN, Ok(answer(200, &third)));
    let token = run(world.auth.provider_token(user, "github")).unwrap();
    assert_eq!(token.access_token.expose_secret(), "a3");
    assert_eq!(token.scopes, ["user:email"]);
    assert_eq!(refreshes(&world), ["r2"]);
    world.ports.clock.advance(HOUR);
    world.idp.next(GITHUB_TOKEN, Ok(answer(200, &tokens(4))));
    assert_eq!(ask(&world, user), Ok("a4".into()));
    assert_eq!(refreshes(&world), ["r2"]);
}

#[test]
fn oac_6_two_refreshes_at_the_same_time_send_the_refresh_token_one_time() {
    let world = World::new();
    let user = signed_in(&world, &tokens(1));
    world.ports.clock.advance(HOUR);
    world.idp.always(GITHUB_TOKEN, &tokens(2));
    let mut first = pin!(world.auth.provider_token(user, "github"));
    let mut second = pin!(world.auth.provider_token(user, "github"));
    let mut cx = Context::from_waker(Waker::noop());
    // The first caller waits for the provider. The second caller waits for the first caller.
    assert!(first.as_mut().poll(&mut cx).is_pending());
    assert!(second.as_mut().poll(&mut cx).is_pending());
    assert!(second.as_mut().poll(&mut cx).is_pending());
    let Poll::Ready(result) = first.as_mut().poll(&mut cx) else {
        panic!("the first refresh does not complete");
    };
    assert_eq!(access(result), Ok("a2".into()));
    world.ports.clock.advance(Duration::from_millis(250));
    let Poll::Ready(result) = second.as_mut().poll(&mut cx) else {
        panic!("the second caller does not read the new token");
    };
    assert_eq!(access(result), Ok("a2".into()));
    assert_eq!(refreshes(&world), ["r1"]);
}

#[test]
fn oac_6_a_caller_that_stops_does_not_block_the_refresh_for_more_than_its_claim() {
    let world = World::new();
    let user = signed_in(&world, &tokens(1));
    world.ports.clock.advance(HOUR);
    world.idp.always(GITHUB_TOKEN, &tokens(2));
    let mut cx = Context::from_waker(Waker::noop());
    {
        let mut stopped = pin!(world.auth.provider_token(user, "github"));
        assert!(stopped.as_mut().poll(&mut cx).is_pending());
    }
    assert_eq!(refreshes(&world), ["r1"]);
    let mut next = pin!(world.auth.provider_token(user, "github"));
    for _ in 0..119 {
        assert!(next.as_mut().poll(&mut cx).is_pending());
        world.ports.clock.advance(Duration::from_millis(250));
    }
    assert_eq!(refreshes(&world).len(), 0);
    assert!(next.as_mut().poll(&mut cx).is_pending());
    world.ports.clock.advance(Duration::from_millis(250));
    assert_eq!(access(run(next)), Ok("a2".into()));
    assert_eq!(refreshes(&world), ["r1"]);
}

#[test]
fn oac_6_a_refresh_stops_when_the_claim_of_a_different_caller_never_ends() {
    let world = World::new();
    let user = signed_in(&world, &tokens(1));
    world.ports.clock.advance(HOUR);
    let row = world.identity("github", "5").unwrap();
    let sealed = row.tokens.unwrap().refresh.unwrap();
    let late = pqauth_types::Timestamp::from_unix_micros(world.now().unix_micros() * 2).unwrap();
    assert!(
        run(world
            .ports
            .store
            .claim_refresh(row.id, &sealed, world.now(), late))
        .unwrap()
    );
    let mut waits = pin!(world.auth.provider_token(user, "github"));
    let mut cx = Context::from_waker(Waker::noop());
    for _ in 0..200 {
        if let Poll::Ready(result) = waits.as_mut().poll(&mut cx) {
            assert_eq!(access(result), Err(ErrorCode::Unavailable));
            assert_eq!(refreshes(&world).len(), 0);
            return;
        }
        world.ports.clock.advance(Duration::from_millis(250));
    }
    panic!("the function has no limit");
}

#[test]
fn oac_6_a_failed_refresh_keeps_the_tokens_and_ends_the_claim() {
    let world = World::new();
    let user = signed_in(&world, &tokens(1));
    world.ports.clock.advance(HOUR);
    world
        .idp
        .next(GITHUB_TOKEN, Err(HttpClientError::Transport));
    assert_eq!(ask(&world, user), Err(ErrorCode::Unavailable));
    let refused = json!({ "error": "invalid_grant", "error_description": "idp-text" });
    world.idp.next(GITHUB_TOKEN, Ok(answer(400, &refused)));
    assert_eq!(ask(&world, user), Err(ErrorCode::InvalidToken));
    // No time passes: the claim of each failed refresh is at its end.
    world.idp.next(GITHUB_TOKEN, Ok(answer(200, &tokens(2))));
    assert_eq!(ask(&world, user), Ok("a2".into()));
    assert_eq!(refreshes(&world), ["r1", "r1", "r1"]);
}

#[test]
fn oac_6_a_failed_refresh_after_its_claim_does_not_end_the_claim_of_a_later_caller() {
    let world = World::new();
    let user = signed_in(&world, &tokens(1));
    world.ports.clock.advance(HOUR);
    let mut slow = pin!(world.auth.provider_token(user, "github"));
    let mut later = pin!(world.auth.provider_token(user, "github"));
    let mut third = pin!(world.auth.provider_token(user, "github"));
    let mut cx = Context::from_waker(Waker::noop());
    world
        .idp
        .next(GITHUB_TOKEN, Err(HttpClientError::Transport));
    assert!(slow.as_mut().poll(&mut cx).is_pending());
    // The claim of the first caller is at its end, and the second caller claims the token.
    world.ports.clock.advance(Duration::from_secs(30));
    world.idp.next(GITHUB_TOKEN, Ok(answer(200, &tokens(2))));
    assert!(later.as_mut().poll(&mut cx).is_pending());
    assert_eq!(refreshes(&world), ["r1", "r1"]);
    let Poll::Ready(result) = slow.as_mut().poll(&mut cx) else {
        panic!("the first refresh does not complete");
    };
    assert_eq!(access(result), Err(ErrorCode::Unavailable));
    // The third caller waits for the second caller. It sends no request.
    assert!(third.as_mut().poll(&mut cx).is_pending());
    assert_eq!(refreshes(&world).len(), 0);
    assert_eq!(access(run(later)), Ok("a2".into()));
    world.ports.clock.advance(Duration::from_millis(250));
    assert_eq!(access(run(third)), Ok("a2".into()));
}

#[test]
fn cry_6_a_sealed_refresh_token_does_not_open_as_an_access_token() {
    let world = World::new();
    let user = signed_in(&world, &tokens(1));
    // A person with write access to the database exchanges the two blobs of the row.
    let mut row = world.identity("github", "5").unwrap();
    let sealed = row.tokens.as_mut().unwrap();
    core::mem::swap(&mut sealed.access, sealed.refresh.as_mut().unwrap());
    assert!(run(world.ports.store.update_identity(&row, &[])).unwrap());
    assert_eq!(ask(&world, user), Err(ErrorCode::Internal));
    // The server also does not send the access token as a refresh token.
    world.ports.clock.advance(HOUR);
    assert_eq!(ask(&world, user), Err(ErrorCode::Internal));
    assert_eq!(world.idp.take_requests().len(), 0);
}

#[test]
fn oac_6_an_expired_token_with_no_refresh_token_is_not_valid() {
    let world = World::new();
    let answer = json!({ "access_token": "a1", "token_type": "bearer", "expires_in": 3600 });
    let user = signed_in(&world, &answer);
    assert_eq!(ask(&world, user), Ok("a1".into()));
    world.ports.clock.advance(HOUR);
    assert_eq!(ask(&world, user), Err(ErrorCode::InvalidToken));
    assert_eq!(world.idp.take_requests().len(), 0);
}

#[test]
fn oac_6_the_tokens_of_a_sign_in_during_a_refresh_stay() {
    let world = World::new();
    let user = signed_in(&world, &tokens(1));
    world.ports.clock.advance(HOUR);
    let mut refresh = pin!(world.auth.provider_token(user, "github"));
    let mut cx = Context::from_waker(Waker::noop());
    world.idp.next(GITHUB_TOKEN, Ok(answer(200, &tokens(2))));
    assert!(refresh.as_mut().poll(&mut cx).is_pending());
    world.idp.next(GITHUB_TOKEN, Ok(answer(200, &tokens(3))));
    Browser::default().sign_in(&world, "github");
    assert_eq!(access(run(refresh)), Ok("a3".into()));
    assert_eq!(ask(&world, user), Ok("a3".into()));
}

#[test]
fn oac_6_an_unlink_during_a_refresh_stores_no_token() {
    let world = World::new();
    let user = signed_in(&world, &tokens(1));
    world.ports.clock.advance(HOUR);
    let id = world.identity("github", "5").unwrap().id;
    let store = world.ports.store.clone();
    world.idp.during(GITHUB_TOKEN, move || {
        assert!(run(store.delete_identity(user, id, None)).unwrap());
    });
    assert_eq!(ask(&world, user), Err(ErrorCode::NotFound));
    assert_eq!(world.identities(user), []);
}

#[test]
fn oac_6_there_is_no_token_for_an_unknown_provider_user_or_identity() {
    let world = World::configured(|config| provider(config, "discord").store_tokens = false);
    let user = signed_in(&world, &tokens(1));
    for provider in ["discord", "gitlab", ""] {
        let result = run(world.auth.provider_token(user, provider));
        assert_eq!(access(result), Err(ErrorCode::NotFound), "{provider}");
    }
    let other = world.user(8, true);
    assert_eq!(ask(&world, other), Err(ErrorCode::NotFound));
    let ports = pqauth_testkit::TestPorts::new();
    let auth = pqauth_testkit::builder(&ports).unwrap().build().unwrap();
    let result = run(auth.provider_token(user, "github"));
    assert_eq!(access(result), Err(ErrorCode::NotFound));
}

#[test]
fn oac_6_only_the_server_gets_a_provider_token() {
    use pqauth_core::feature::{FeatureId, RawInput};
    use pqauth_core::{Caller, Cx};
    let world = World::new();
    let user = signed_in(&world, &tokens(1));
    let operation = world
        .auth
        .routes()
        .find(|route| route.operation.as_str() == "oauth_client.provider_token");
    assert!(operation.is_none());
    let feature = world
        .auth
        .features()
        .find(|feature| feature.id() == FeatureId::OAuthClient)
        .unwrap();
    let body = json!({ "user": user, "provider": "github" }).to_string();
    let id = pqauth_core::operation::OperationId::new("oauth_client.provider_token");
    let raw = RawInput {
        body: body.as_bytes(),
    };
    let cx = Cx::new(&world.auth, Caller::default());
    let error = run(feature.call(&cx, id, raw)).err().unwrap();
    assert_eq!(error.code(), ErrorCode::NotFound);
}
