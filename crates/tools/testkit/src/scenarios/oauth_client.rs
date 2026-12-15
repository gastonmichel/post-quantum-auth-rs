//! The flows of the sign-in with a provider: a first sign-in, a link, an unlink and the
//! refresh of the tokens (OAC-1, OAC-5, OAC-6).

use core::cell::Cell;
use core::pin::pin;
use core::time::Duration;
use std::sync::Arc;

use pqauth_core::feature::{FeatureId, RawInput};
use pqauth_core::operation::{Effects, Operation as _, OperationId};
use pqauth_core::ports::{OutboundMethod, OutboundRequest, OutboundResponse};
use pqauth_core::route::Requirement;
use pqauth_core::sessions::require;
use pqauth_core::sign_in::OAUTH_FLOW_COOKIE;
use pqauth_core::{Auth, Caller, Cx, ErrorCode, Store};
use pqauth_oauth_client::identities::{ListIdentities, UnlinkIdentity};
use pqauth_oauth_client::start::{LinkIdentity, StartSignIn, StartStepUp};
use pqauth_oauth_client::store::{Identity, OAuthClientStore};
use pqauth_oauth_client::{
    DISCORD, GITHUB, OAuthClient, OAuthClientConfig, ProviderConfig, ProviderTokens as _,
};
use pqauth_types::{Secret, UserId};
use serde_json::{Value, json};

use super::credentials::{Browser, query};
use crate::MemoryKeyValue;
use crate::builder::{TestPorts, fixtures};
use crate::http::FakeHttpClient;

const GITHUB_TOKEN: &str = "https://github.com/login/oauth/access_token";

/// The world of one scenario: the feature on one store, and the recorded answers of GitHub
/// and Discord. The two providers give the same person.
struct World<S> {
    ports: TestPorts,
    http: FakeHttpClient,
    auth: Auth,
    store: S,
}

/// A browser with its session and its flow cookie.
#[derive(Default, Clone)]
struct Client {
    session: Browser,
    flow: Option<String>,
}

impl Client {
    fn caller(&self) -> Caller {
        Caller {
            oauth_flow: self.flow.clone().map(Secret::new),
            ..self.session.caller()
        }
    }

    /// Keeps the effects, and gives the target of the redirect.
    fn apply(&mut self, effects: Effects) -> Option<String> {
        for state in &effects.client_state {
            if state.name == OAUTH_FLOW_COOKIE {
                self.flow.clone_from(&state.value);
            }
        }
        let target = effects.redirect.as_ref().map(|t| t.as_str().to_owned());
        self.session.apply(effects);
        target
    }
}

fn recorded() -> FakeHttpClient {
    let token = json!({
        "access_token": "access",
        "refresh_token": "refresh",
        "token_type": "bearer",
        "expires_in": 3600,
        "scope": "read:user user:email",
    });
    let discord =
        json!({ "id": "77", "username": "ada", "email": "ada@example.com", "verified": true });
    let emails = json!([{ "email": "ada@example.com", "primary": true, "verified": true }]);
    let post = OutboundMethod::Post;
    let get = OutboundMethod::Get;
    let answers = [
        (post, GITHUB_TOKEN, token.clone()),
        (
            get,
            "https://api.github.com/user",
            json!({ "id": 5, "login": "ada" }),
        ),
        (get, "https://api.github.com/user/emails", emails),
        (post, "https://discord.com/api/oauth2/token", token),
        (get, "https://discord.com/api/users/@me", discord),
    ];
    answers
        .into_iter()
        .fold(FakeHttpClient::new(), |http, (method, url, body)| {
            let response = OutboundResponse {
                status: 200,
                headers: Vec::new(),
                body: body.to_string().into_bytes(),
            };
            http.answer(method, url, response)
        })
}

impl<S: Store + OAuthClientStore + Clone> World<S> {
    fn new(store: S) -> Self {
        let ports = TestPorts::new();
        let http = recorded();
        let secret = || Secret::new(String::from("client-secret"));
        let config = OAuthClientConfig::new([
            ProviderConfig::new(GITHUB, "client", secret()),
            ProviderConfig::new(DISCORD, "client", secret()),
        ]);
        let auth = Auth::builder()
            .base_url(fixtures::BASE_URL)
            .unwrap()
            .store(store.clone())
            .keyring(fixtures::keyring())
            .runtime(ports.runtime())
            .entropy(ports.entropy())
            .http_client(http.clone())
            .mailer(ports.outbox.clone())
            .key_value(MemoryKeyValue::new(Arc::new(ports.clock.clone())))
            .feature(OAuthClient::new(config, store.clone()))
            .build()
            .unwrap();
        Self {
            ports,
            http,
            auth,
            store,
        }
    }

    /// Calls the operation `op` from `client`, after the requirement of its route. Gives the
    /// body and the target of the redirect, or the code of the error.
    async fn call(
        &self,
        client: &mut Client,
        op: OperationId,
        input: Value,
    ) -> Result<(Value, Option<String>), ErrorCode> {
        let cx = Cx::resolve(&self.auth, client.caller()).await.unwrap();
        let route = self.auth.routes().find(|route| route.operation == op);
        require(&cx, route.unwrap().requires).map_err(|error| error.code())?;
        let feature = self
            .auth
            .features()
            .find(|feature| feature.id() == FeatureId::OAuthClient)
            .unwrap();
        let body = input.to_string();
        let raw = RawInput {
            body: body.as_bytes(),
        };
        let reply = feature.call(&cx, op, raw).await;
        let reply = reply.map_err(|error| error.code())?;
        let target = client.apply(reply.effects);
        Ok((serde_json::from_slice(&reply.body).unwrap(), target))
    }

    /// Starts a flow with `op`, and gives the input of its callback.
    async fn start(&self, client: &mut Client, op: OperationId, provider: &str) -> Value {
        let input = json!({
            "provider": provider,
            "redirect_to": "/done",
            "error_redirect_to": "/failed",
        });
        let (body, _) = self.call(client, op, input).await.unwrap();
        let state = query(body["authorization_url"].as_str().unwrap(), "state");
        json!({ "provider": provider, "state": state, "code": "code" })
    }

    /// Completes a flow, and gives the target of the redirect.
    async fn callback(&self, client: &mut Client, input: Value) -> String {
        let op = OperationId::new("oauth_client.callback");
        self.call(client, op, input).await.unwrap().1.unwrap()
    }

    async fn sign_in(&self, client: &mut Client, provider: &str) -> String {
        let input = self.start(client, StartSignIn::ID, provider).await;
        self.callback(client, input).await
    }

    /// Gives the user of the session of `client`.
    async fn user(&self, client: &Client) -> Option<UserId> {
        let cx = Cx::resolve(&self.auth, client.caller()).await.unwrap();
        cx.session().map(|resolved| resolved.user.id)
    }

    async fn identities(&self, user: UserId) -> Vec<Identity> {
        let rows = self.store.list_identities(user).await.unwrap();
        rows.into_iter().map(|(row, _)| row).collect()
    }
}

const DONE: &str = "https://app.example/done";

/// Runs the two futures in turns until both are complete.
async fn both<T>(a: impl Future<Output = T>, b: impl Future<Output = T>) -> (T, T) {
    let (mut a, mut b) = (pin!(a), pin!(b));
    let (mut first, mut second) = (None, None);
    core::future::poll_fn(|cx| {
        if first.is_none()
            && let core::task::Poll::Ready(value) = a.as_mut().poll(cx)
        {
            first = Some(value);
        }
        if second.is_none()
            && let core::task::Poll::Ready(value) = b.as_mut().poll(cx)
        {
            second = Some(value);
        }
        match (first.take(), second.take()) {
            (Some(a), Some(b)) => core::task::Poll::Ready((a, b)),
            (a, b) => {
                (first, second) = (a, b);
                core::task::Poll::Pending
            }
        }
    })
    .await
}

/// OAC-1, OAC-5: a first sign-in creates the user. A second sign-in gives the same user. A
/// replay gives no session. A different provider with the same address gives no session.
pub async fn oac_1_scenario_a_provider_signs_up_and_signs_in<S>(store: S)
where
    S: Store + OAuthClientStore + Clone,
{
    let world = World::new(store);
    let mut client = Client::default();
    let input = world.start(&mut client, StartSignIn::ID, "github").await;
    let mut copy = client.clone();
    assert_eq!(world.callback(&mut client, input.clone()).await, DONE);
    let user = world.user(&client).await.unwrap();
    let replay = world.callback(&mut copy, input).await;
    assert!(replay.ends_with("error=challenge_consumed"), "{replay}");
    assert_eq!(world.user(&copy).await, None);
    let mut second = Client::default();
    assert_eq!(world.sign_in(&mut second, "github").await, DONE);
    assert_eq!(world.user(&second).await, Some(user));
    let mut other = Client::default();
    let target = world.sign_in(&mut other, "discord").await;
    assert!(target.ends_with("error=account_link_required"), "{target}");
    assert_eq!(world.user(&other).await, None);
    assert_eq!(world.identities(user).await.len(), 1);
}

/// OAC-5: a user links a second provider. Two unlink requests at the same time keep one
/// identity.
pub async fn oac_5_scenario_link_and_two_unlinks_at_the_same_time<S>(store: S)
where
    S: Store + OAuthClientStore + Clone,
{
    let world = World::new(store);
    let mut client = Client::default();
    assert_eq!(world.sign_in(&mut client, "github").await, DONE);
    let user = world.user(&client).await.unwrap();
    let only = world.identities(user).await[0].id;
    let refused = world
        .call(&mut client, UnlinkIdentity::ID, json!({ "id": only }))
        .await;
    assert_eq!(refused.unwrap_err(), ErrorCode::LastSignInMethod);
    world.ports.clock.advance(Duration::from_secs(1));
    let input = world.start(&mut client, LinkIdentity::ID, "discord").await;
    assert_eq!(world.callback(&mut client, input).await, DONE);
    let (list, _) = world
        .call(&mut client, ListIdentities::ID, Value::Null)
        .await
        .unwrap();
    assert_eq!(list["identities"][0]["provider"], "github");
    assert_eq!(list["identities"][1]["provider"], "discord");
    let rows = world.identities(user).await;
    let (mut a, mut b) = (client.clone(), client.clone());
    let (first, second) = both(
        world.call(&mut a, UnlinkIdentity::ID, json!({ "id": rows[0].id })),
        world.call(&mut b, UnlinkIdentity::ID, json!({ "id": rows[1].id })),
    )
    .await;
    assert_ne!(first.is_ok(), second.is_ok());
    let refused = first.err().or(second.err());
    assert_eq!(refused, Some(ErrorCode::LastSignInMethod));
    assert_eq!(world.identities(user).await.len(), 1);
}

/// OAC-5: two first sign-ins of one person at the same time give one user.
pub async fn oac_5_scenario_two_first_sign_ins_at_the_same_time<S>(store: S)
where
    S: Store + OAuthClientStore + Clone,
{
    let world = World::new(store);
    let (mut a, mut b) = (Client::default(), Client::default());
    let first = world.start(&mut a, StartSignIn::ID, "github").await;
    let second = world.start(&mut b, StartSignIn::ID, "github").await;
    let targets = both(
        world.callback(&mut a, first),
        world.callback(&mut b, second),
    )
    .await;
    assert_eq!(targets, (DONE.to_owned(), DONE.to_owned()));
    let user = world.user(&a).await.unwrap();
    assert_eq!(world.user(&b).await, Some(user));
    assert_eq!(world.identities(user).await.len(), 1);
}

/// OAC-6: two callers of an expired token send the refresh token one time.
pub async fn oac_6_scenario_two_refreshes_at_the_same_time<S>(store: S)
where
    S: Store + OAuthClientStore + Clone,
{
    let world = World::new(store);
    let mut client = Client::default();
    assert_eq!(world.sign_in(&mut client, "github").await, DONE);
    let user = world.user(&client).await.unwrap();
    world.ports.clock.advance(Duration::from_hours(1));
    let complete = Cell::new(0);
    let call = async || {
        let token = world.auth.provider_token(user, "github").await;
        complete.set(complete.get() + 1);
        token
    };
    let ticking = async {
        // The caller that waits sleeps on the fake clock. It can start to sleep late. Thus the
        // clock moves in small steps from the end of the refresh until the caller is complete.
        while complete.get() < 2 {
            if complete.get() == 1 {
                world.ports.clock.advance(Duration::from_micros(100));
            }
            super::credentials::YieldNow(false).await;
        }
    };
    let calls = both(call(), call());
    let mut tokens = None;
    both(async { tokens = Some(calls.await) }, ticking).await;
    let (first, second) = tokens.unwrap();
    for token in [first.unwrap(), second.unwrap()] {
        assert_eq!(token.access_token.expose_secret(), "access");
    }
    let is_refresh = |request: &&OutboundRequest| {
        let body = String::from_utf8_lossy(&request.body);
        request.url == GITHUB_TOKEN && body.contains("grant_type=refresh_token")
    };
    assert_eq!(world.http.requests().iter().filter(is_refresh).count(), 1);
}

/// SES-5: a user with only a provider proves presence again. Discord gives an identity that is
/// not linked, thus it changes nothing. A revoked session ends its flow.
pub async fn ses_5_scenario_a_provider_makes_a_session_fresh<S>(store: S)
where
    S: Store + OAuthClientStore + Clone,
{
    let world = World::new(store);
    let mut client = Client::default();
    assert_eq!(world.sign_in(&mut client, "github").await, DONE);
    let user = world.user(&client).await.unwrap();
    world.ports.clock.advance(Duration::from_mins(20));
    let is_fresh = async |client: &Client| {
        let cx = Cx::resolve(&world.auth, client.caller()).await.unwrap();
        require(&cx, Requirement::FreshSession).is_ok()
    };
    assert!(!is_fresh(&client).await);
    let input = world.start(&mut client, StartStepUp::ID, "discord").await;
    let target = world.callback(&mut client, input).await;
    assert!(target.ends_with("error=invalid_credentials"), "{target}");
    assert!(!is_fresh(&client).await);

    let input = world.start(&mut client, StartStepUp::ID, "github").await;
    let old = client.clone();
    assert_eq!(world.callback(&mut client, input).await, DONE);
    assert!(is_fresh(&client).await);
    assert_eq!(world.user(&client).await, Some(user));
    assert_eq!(world.user(&old).await, None);
    assert_eq!(world.identities(user).await.len(), 1);

    let input = world.start(&mut client, StartStepUp::ID, "github").await;
    let revoked = world.store.delete_sessions(user, None).await.unwrap();
    assert_eq!(revoked.len(), 1);
    let target = world.callback(&mut client, input).await;
    assert!(target.ends_with("error=invalid_token"), "{target}");
}
