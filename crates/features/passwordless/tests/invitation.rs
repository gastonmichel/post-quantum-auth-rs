//! The email link that creates accounts in the invitation-only mode (ARC-13, PWL-3, ORG-3).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod world;

use core::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use pqauth_core::contracts::{Contracts, Invitations};
use pqauth_core::feature::{Feature, FeatureId, RawInput, RawReply};
use pqauth_core::hooks::{HookDecision, HookError, Hooks, UserCreating, UserCreatingChanges};
use pqauth_core::operation::OperationId;
use pqauth_core::ports::BoxFuture;
use pqauth_core::route::Route;
use pqauth_core::store::TokenDigest;
use pqauth_core::user::User;
use pqauth_core::users::{SignUpMode, SignUpSource};
use pqauth_core::{AuthError, Cx, ErrorCode};
use pqauth_organizations::{OrganizationsConfig, OrganizationsFeature};
use pqauth_passwordless::store::PasswordlessStore as _;
use pqauth_testkit::{Invited, now_or_never};
use pqauth_types::{Email, OrganizationId};
use world::{Browser, World, json, problem};

const ADA: &str = "ada@example.com";
const EVE: &str = "eve@example.com";
const SESSION: &str = "__Host-pqauth.session";

/// A hook that keeps the source of each new user.
#[derive(Clone, Default)]
struct Sources(Arc<Mutex<Vec<SignUpSource>>>);

impl Sources {
    fn seen(&self) -> Vec<SignUpSource> {
        self.0.lock().unwrap().clone()
    }
}

impl Hooks for Sources {
    fn user_creating<'a>(
        &'a self,
        user: &'a UserCreating,
    ) -> BoxFuture<'a, Result<HookDecision<UserCreatingChanges>, HookError>> {
        self.0.lock().unwrap().push(user.source);
        Box::pin(async { Ok(HookDecision::Continue(UserCreatingChanges::default())) })
    }
}

/// A server with the organizations feature, and an invitation to [`ADA`].
struct Team {
    world: World,
    invited: Invited,
    sources: Sources,
}

impl Team {
    fn new(mode: SignUpMode, allow_sign_up: bool) -> Self {
        let sources = Sources::default();
        let world = World::with(
            |mut config| {
                config.allow_sign_up = allow_sign_up;
                config
            },
            |builder| {
                let store = builder.store_value().clone();
                let config = OrganizationsConfig::default();
                builder
                    .sign_up_mode(mode)
                    .hooks(sources.clone())
                    .feature(OrganizationsFeature::new(config, store))
            },
        );
        let invited = Invited::new(&world.ports.store, 101, ADA, world.now()).unwrap();
        Self {
            world,
            invited,
            sources,
        }
    }

    fn user(&self, email: &str) -> Option<User> {
        let email = Email::new(email);
        let found = self.world.ports.store.find_user_by_email(&email);
        now_or_never(found).unwrap().unwrap()
    }
}

/// Each header of a response: the name and the bytes of the value.
type Headers = Vec<(String, Vec<u8>)>;

/// Gives the status, each header and the body of a response, as bytes.
fn wire(response: &http::Response<pqauth_http::Buffered>) -> (u16, Headers, Vec<u8>) {
    let headers = response.headers().iter();
    let headers = headers.map(|(name, value)| (name.to_string(), value.as_bytes().to_vec()));
    let body = response.body().bytes().to_vec();
    (response.status().as_u16(), headers.collect(), body)
}

#[test]
fn arc_13_only_an_open_invitation_gives_a_message_and_the_answer_is_the_same() {
    let mut answers = Vec::new();
    for (mode, allow_sign_up, email, expected) in [
        (SignUpMode::InvitationOnly, true, ADA, 1),
        (SignUpMode::InvitationOnly, true, "ADA@Example.com", 1),
        (SignUpMode::InvitationOnly, true, EVE, 0),
        (SignUpMode::InvitationOnly, false, ADA, 0),
        (SignUpMode::Closed, true, ADA, 0),
    ] {
        let team = Team::new(mode, allow_sign_up);
        let response = Browser::default().ask(&team.world, email);
        let count = team.world.messages().len();
        assert_eq!(count, expected, "{mode:?} {allow_sign_up} {email}");
        answers.push((wire(&response), team.world.ports.store.challenges().len()));
    }
    for answer in &answers {
        assert_eq!(answer.0.0, 202);
        // QA-7: the response and the count of the rows are the same.
        assert_eq!(*answer, answers[0]);
    }
}

#[test]
fn arc_13_an_invitation_that_does_not_operate_gives_no_message() {
    let team = Team::new(SignUpMode::InvitationOnly, true);
    team.invited.set_inviter_role("member");
    Browser::default().ask(&team.world, ADA);
    assert_eq!(team.world.messages(), []);
}

/// The person sees the invitation after the sign-in, and then accepts it.
#[test]
fn arc_13_org_3_an_email_link_creates_the_account_of_an_invited_person() {
    let team = Team::new(SignUpMode::InvitationOnly, true);
    let mut browser = Browser::default();
    browser.ask(&team.world, ADA);
    let token = team.world.link_token();
    let response = browser.open_link(&team.world, &token);
    assert_eq!(response.status(), 200);
    assert_eq!(json(&response)["status"], "complete");
    assert!(browser.cookie(SESSION).is_some());
    assert_eq!(team.sources.seen(), [SignUpSource::Invitation]);
    let user = team.user(ADA).unwrap();
    assert!(user.email_verified_at.is_some());
    assert_eq!(team.invited.roles(user.id), [""; 0]);
    assert!(team.invited.is_open(team.world.now()));
}

#[test]
fn arc_13_the_server_examines_the_invitation_again_when_it_creates_the_account() {
    let stops: [fn(&Invited); 2] = [Invited::cancel, |invited| {
        invited.set_inviter_role("member");
    }];
    for stop in stops {
        let team = Team::new(SignUpMode::InvitationOnly, true);
        let mut browser = Browser::default();
        browser.ask(&team.world, ADA);
        stop(&team.invited);
        let token = team.world.link_token();
        let response = browser.open_link(&team.world, &token);
        let expected = (403, String::from("sign_up_not_permitted"));
        assert_eq!(problem(&response), expected);
        assert_eq!(team.user(ADA), None);
        assert_eq!(browser.cookie(SESSION), None);
    }
}

#[test]
fn arc_13_the_open_mode_does_not_use_the_invitation() {
    let team = Team::new(SignUpMode::Open, true);
    for email in [ADA, EVE] {
        let mut browser = Browser::default();
        browser.ask(&team.world, email);
        let token = team.world.link_token();
        assert_eq!(browser.open_link(&team.world, &token).status(), 200);
    }
    assert_eq!(team.sources.seen(), [SignUpSource::SignUp; 2]);
}

/// A feature with an invitation to each address. The search fails while the value is `true`.
#[derive(Clone, Default)]
struct Search(Arc<AtomicBool>);

impl Invitations for Search {
    fn operates<'a>(
        &'a self,
        _cx: &'a Cx<'a>,
        _email: &'a Email,
        _token: Option<&'a TokenDigest>,
    ) -> BoxFuture<'a, Result<bool, AuthError>> {
        let fails = self.0.load(Ordering::SeqCst);
        Box::pin(async move {
            if fails {
                return Err(AuthError::new(ErrorCode::Internal));
            }
            Ok(true)
        })
    }

    fn accept<'a>(
        &'a self,
        _cx: &'a Cx<'a>,
        _user: &'a User,
        _token: &'a TokenDigest,
    ) -> BoxFuture<'a, Result<OrganizationId, AuthError>> {
        Box::pin(async { Err(AuthError::new(ErrorCode::Internal)) })
    }
}

impl Feature for Search {
    fn id(&self) -> FeatureId {
        FeatureId::Organizations
    }

    fn routes(&self) -> &'static [Route] {
        &[]
    }

    fn contracts(&self, reg: &mut Contracts) {
        reg.manage_invitations(Arc::new(self.clone()));
    }

    fn call<'a>(
        &'a self,
        _cx: &'a Cx<'a>,
        _op: OperationId,
        _input: RawInput<'a>,
    ) -> BoxFuture<'a, Result<RawReply, AuthError>> {
        Box::pin(async { Err(AuthError::new(ErrorCode::NotFound)) })
    }
}

#[test]
fn pwl_1_the_earlier_link_operates_after_a_request_whose_search_failed() {
    // QA-7: the sequence is the same for a known address and for an unknown address.
    for email in ["user1@example.com", ADA] {
        let search = Search::default();
        let world = World::with(
            |mut config| {
                config.allow_sign_up = true;
                config
            },
            |builder| {
                builder
                    .sign_up_mode(SignUpMode::InvitationOnly)
                    .feature(search.clone())
            },
        );
        world.user(1);
        let mut browser = Browser::default();
        assert_eq!(browser.ask(&world, email).status(), 202);
        let token = world.link_token();
        search.0.store(true, Ordering::SeqCst);
        let failed = browser.ask(&world, email);
        assert_eq!(problem(&failed), (500, String::from("internal")), "{email}");
        search.0.store(false, Ordering::SeqCst);
        let response = browser.open_link(&world, &token);
        assert_eq!(response.status(), 200, "{email}: {:?}", json(&response));
        assert!(browser.cookie(SESSION).is_some());
    }
}
