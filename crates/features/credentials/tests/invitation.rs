//! The password sign-up with an invitation, and the three sign-up modes (ORG-3, ARC-13, CRD-1).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod world;

use std::sync::{Arc, Mutex};

use http::Response;
use pqauth_codec::origin::TrustedOrigins;
use pqauth_core::contracts::{Contracts, Invitations};
use pqauth_core::events::EventKind;
use pqauth_core::feature::{Feature, FeatureId, RawInput, RawReply};
use pqauth_core::hooks::{HookDecision, HookError, Hooks, UserCreating, UserCreatingChanges};
use pqauth_core::mail::OutboundEmail;
use pqauth_core::operation::OperationId;
use pqauth_core::ports::BoxFuture;
use pqauth_core::route::Route;
use pqauth_core::store::TokenDigest;
use pqauth_core::user::User;
use pqauth_core::users::{SignUpMode, SignUpSource};
use pqauth_core::{AuthBuilder, AuthError, BaseUrl, Cx, ErrorCode, WithStore};
use pqauth_credentials::store::CredentialStore as _;
use pqauth_credentials::{Credentials, CredentialsConfig};
use pqauth_http::{AuthService, Buffered, ClientAddressSource};
use pqauth_organizations::{OrganizationsConfig, OrganizationsFeature};
use pqauth_testkit::{Invited, MemoryEventSink, MemoryStore, TestPorts, now_or_never};
use pqauth_types::{Email, OrganizationId};
use serde_json::{Value, json};
use world::{Browser, SMALL, World, problem};

const SIGN_UP: &str = "/v1/sign-up/password";
const VERIFY: &str = "/v1/email/verify";
const SESSION: &str = "__Host-pqauth.session";
const GOOD: &str = "correct horse battery staple";
const ADA: &str = "ada@example.com";
const EVE: &str = "eve@example.com";
const MODES: [SignUpMode; 3] = [
    SignUpMode::Open,
    SignUpMode::InvitationOnly,
    SignUpMode::Closed,
];

type Builder = AuthBuilder<BaseUrl, WithStore<MemoryStore>>;

/// A server on `ports`. Two servers on the same ports share the store and the clock.
fn server(ports: &TestPorts, configure: impl FnOnce(Builder) -> Builder) -> World {
    let mut config = CredentialsConfig::default();
    config.argon2 = SMALL;
    let feature = Credentials::new(config, ports.store.clone());
    let builder = pqauth_testkit::builder(ports).unwrap().no_breach_check();
    let auth = configure(builder.feature(feature)).build().unwrap();
    let service = AuthService::builder(auth.clone())
        .client_address(ClientAddressSource::Socket)
        .bearer_transport(TrustedOrigins::default())
        .build()
        .unwrap();
    World {
        ports: ports.clone(),
        auth,
        service,
    }
}

fn organizations(store: &MemoryStore) -> OrganizationsFeature {
    OrganizationsFeature::new(OrganizationsConfig::default(), store.clone())
}

/// A server with the organizations feature and the mode `mode`, and an invitation to
/// [`ADA`].
struct Team {
    world: World,
    invited: Invited,
    events: MemoryEventSink,
}

impl Team {
    fn new(mode: SignUpMode) -> Self {
        Self::with(mode, |builder| builder)
    }

    fn with(mode: SignUpMode, configure: impl FnOnce(Builder) -> Builder) -> Self {
        let ports = TestPorts::new();
        let events = MemoryEventSink::new();
        let world = server(&ports, |builder| {
            let builder = builder.sign_up_mode(mode).event_sink(events.clone());
            configure(builder.feature(organizations(&ports.store)))
        });
        let invited = Invited::new(&ports.store, 101, ADA, world.now()).unwrap();
        Self {
            world,
            invited,
            events,
        }
    }

    /// Signs up `email` with the token of the invitation in a new browser.
    fn sign_up(&self, email: &str) -> Browser {
        let mut browser = Browser::default();
        let token = self.invited.token.as_str();
        sign_up(&self.world, &mut browser, email, Some(token));
        browser
    }

    /// Opens the link of the last message.
    fn verify(&self, browser: &mut Browser) -> Response<Buffered> {
        let body = json!({"token": self.world.verify_token(), "password": GOOD});
        browser.post(&self.world, VERIFY, &body.to_string())
    }

    fn user(&self, email: &str) -> Option<User> {
        let email = Email::new(email);
        let found = self.world.ports.store.find_user_by_email(&email);
        now_or_never(found).unwrap().unwrap()
    }

    fn assert_member(&self, email: &str) {
        let user = self.user(email).unwrap();
        assert_eq!(self.invited.roles(user.id), ["member"]);
    }

    /// Makes sure that `email` has an account that is not a member.
    fn assert_no_member(&self, email: &str) {
        let user = self.user(email).unwrap();
        assert_eq!(self.invited.roles(user.id), [""; 0]);
    }
}

fn sign_up(
    world: &World,
    browser: &mut Browser,
    email: &str,
    token: Option<&str>,
) -> Response<Buffered> {
    let mut body = json!({"email": email});
    if let Some(token) = token {
        body["invitation"] = json!(token);
    }
    let response = browser.post(world, SIGN_UP, &body.to_string());
    assert_eq!(response.status(), 202, "{}", world::text(&response));
    response
}

/// Gives the body of a successful response.
fn success(response: &Response<Buffered>) -> Value {
    assert_eq!(response.status(), 200, "{}", world::text(response));
    world::json(response)
}

#[test]
fn org_3_a_sign_up_with_an_invitation_gives_the_organization_and_a_session() {
    for mode in [SignUpMode::Open, SignUpMode::InvitationOnly] {
        let team = Team::new(mode);
        // ORG-3: the address has no sequence of uppercase and lowercase.
        let mut browser = team.sign_up("Ada@Example.com");
        assert!(matches!(
            team.world.messages().as_slice(),
            [OutboundEmail::VerifyEmail(message)] if message.to == Email::new("Ada@Example.com")
        ));
        let output = success(&team.verify(&mut browser));
        assert_eq!(output["status"], "complete", "{mode:?}");
        assert_eq!(
            output["organization_id"],
            team.invited.organization.to_string()
        );
        assert!(browser.cookie(SESSION).is_some());
        team.assert_member(ADA);
    }
}

#[test]
fn org_3_the_acceptance_comes_after_the_new_user_and_before_the_sign_in() {
    let team = Team::new(SignUpMode::InvitationOnly);
    let mut browser = team.sign_up(ADA);
    success(&team.verify(&mut browser));
    let kinds: Vec<_> = team.events.events().into_iter().map(|e| e.kind).collect();
    let position = |find: fn(&EventKind) -> bool| kinds.iter().position(find).unwrap();
    let created = position(|kind| matches!(kind, EventKind::UserCreated));
    let accepted = position(|kind| matches!(kind, EventKind::InvitationAccepted(_)));
    let added = position(|kind| matches!(kind, EventKind::MemberAdded(_)));
    let signed_in = position(|kind| matches!(kind, EventKind::SignIn));
    assert!(
        created < accepted && accepted < added && added < signed_in,
        "{kinds:?}"
    );
}

#[test]
fn org_3_a_sign_up_with_a_forwarded_invitation_gives_no_membership() {
    let team = Team::new(SignUpMode::Open);
    let mut browser = team.sign_up(EVE);
    let output = success(&team.verify(&mut browser));
    assert_eq!(output["status"], "complete");
    assert_eq!(output.get("organization_id"), None);
    team.assert_no_member(EVE);
    assert!(team.invited.is_open(team.world.now()));
}

#[test]
fn org_3_arc_13_a_forwarded_invitation_gives_no_account_in_the_invitation_only_mode() {
    let team = Team::new(SignUpMode::InvitationOnly);
    team.sign_up(EVE);
    assert_eq!(team.world.messages(), []);
    assert_eq!(team.user(EVE), None);
    assert!(team.invited.is_open(team.world.now()));
}

/// Each header of a response: the name and the bytes of the value.
type Headers = Vec<(String, Vec<u8>)>;

/// Gives the status, each header and the body of a response, as bytes.
fn wire(response: &Response<Buffered>) -> (u16, Headers, Vec<u8>) {
    let headers = response.headers().iter();
    let headers = headers.map(|(name, value)| (name.to_string(), value.as_bytes().to_vec()));
    let body = response.body().bytes().to_vec();
    (response.status().as_u16(), headers.collect(), body)
}

#[test]
fn org_3_crd_1_the_answer_of_the_sign_up_is_the_same_for_each_token_and_address() {
    let unknown = format!("pqc_{}", "A".repeat(43));
    for mode in MODES {
        let mut answers = Vec::new();
        for has_account in [false, true] {
            for case in ["valid", "unknown", "malformed", "different", "none"] {
                let team = Team::new(mode);
                let different = Invited::new(&team.world.ports.store, 111, EVE, team.world.now());
                let different = different.unwrap();
                let email = if has_account {
                    team.world.user(1);
                    "user1@example.com"
                } else {
                    "user2@example.com"
                };
                let own = Invited::new(&team.world.ports.store, 121, email, team.world.now());
                let own = own.unwrap();
                let token = match case {
                    "valid" => Some(own.token.as_str()),
                    "unknown" => Some(unknown.as_str()),
                    "malformed" => Some("not a token"),
                    "different" => Some(different.token.as_str()),
                    _ => None,
                };
                let response = sign_up(&team.world, &mut Browser::default(), email, token);
                let sends = match mode {
                    SignUpMode::Open => true,
                    SignUpMode::InvitationOnly => case == "valid",
                    _ => false,
                };
                let messages = team.world.messages();
                let name = format!("{mode:?} {case} {has_account} {messages:?}");
                match messages.as_slice() {
                    [] => assert!(!sends, "{name}"),
                    [OutboundEmail::VerifyEmail(_)] => assert!(sends && !has_account, "{name}"),
                    [OutboundEmail::AccountExists(_)] => assert!(sends && has_account, "{name}"),
                    _ => panic!("{name}"),
                }
                // QA-7: each path writes the same count of rows.
                let rows = team.world.ports.store.challenges().len();
                answers.push((name, wire(&response), rows));
            }
        }
        for (name, answer, rows) in &answers {
            assert_eq!(*answer, answers[0].1, "{name}");
            assert_eq!(*rows, answers[0].2, "{name}");
        }
    }
}

/// The two changes that stop the invitation of a [`Team`].
const STOPS: [fn(&Invited); 2] = [Invited::cancel, |invited| {
    invited.set_inviter_role("member");
}];

#[test]
fn org_3_an_invitation_that_stops_before_the_verification_gives_no_account() {
    for stop in STOPS {
        let team = Team::new(SignUpMode::InvitationOnly);
        let mut browser = team.sign_up(ADA);
        stop(&team.invited);
        let response = team.verify(&mut browser);
        assert_eq!(
            problem(&response),
            (403, String::from("sign_up_not_permitted"))
        );
        assert_eq!(team.user(ADA), None);
        // The server did not use the link.
        let challenges = team.world.ports.store.challenges();
        assert_eq!(challenges.len(), 1);
        assert_eq!(challenges[0].consumed_at, None);
    }
}

#[test]
fn org_3_the_link_operates_again_when_the_invitation_operates_again() {
    let team = Team::new(SignUpMode::InvitationOnly);
    let mut browser = team.sign_up(ADA);
    team.invited.set_inviter_role("member");
    assert_eq!(team.verify(&mut browser).status(), 403);
    team.invited.set_inviter_role("admin");
    assert_eq!(success(&team.verify(&mut browser))["status"], "complete");
    team.assert_member(ADA);
}

#[test]
fn org_3_in_the_open_mode_an_invitation_that_stops_gives_an_account_with_no_membership() {
    for stop in STOPS {
        let team = Team::new(SignUpMode::Open);
        let mut browser = team.sign_up(ADA);
        stop(&team.invited);
        let output = success(&team.verify(&mut browser));
        assert_eq!(output["status"], "complete");
        assert_eq!(output.get("organization_id"), None);
        team.assert_no_member(ADA);
    }
}

#[test]
fn org_3_ses_11_a_different_browser_accepts_the_invitation_and_gets_no_session() {
    for mode in [SignUpMode::Open, SignUpMode::InvitationOnly] {
        let team = Team::new(mode);
        team.sign_up(ADA);
        let mut other = Browser::default();
        let output = success(&team.verify(&mut other));
        let organization = team.invited.organization.to_string();
        let expected = json!({"status": "verified", "organization_id": organization});
        assert_eq!(output, expected);
        assert_eq!(other.cookie(SESSION), None);
        team.assert_member(ADA);
        let user = team.user(ADA).unwrap().id;
        assert_eq!(team.world.ports.store.session_count(user), 0);
    }
}

#[test]
fn arc_13_the_closed_mode_creates_no_account_with_a_valid_invitation() {
    let team = Team::new(SignUpMode::Closed);
    team.sign_up(ADA);
    assert_eq!(team.world.messages(), []);
    // The application closes the sign-up after the message.
    let team = Team::new(SignUpMode::Open);
    let mut browser = team.sign_up(ADA);
    let token = team.world.verify_token();
    let ports = &team.world.ports;
    let closed = server(ports, |builder| {
        let builder = builder.sign_up_mode(SignUpMode::Closed);
        builder.feature(organizations(&ports.store))
    });
    let body = json!({"token": token, "password": GOOD}).to_string();
    let response = browser.post(&closed, VERIFY, &body);
    let expected = (403, String::from("sign_up_not_permitted"));
    assert_eq!(problem(&response), expected);
    assert_eq!(team.user(ADA), None);
    assert!(team.invited.is_open(team.world.now()));
}

/// CRD-1: a person who does not have the token cannot end the link of the invited person.
#[test]
fn org_3_crd_1_a_sign_up_with_no_invitation_keeps_the_link_of_the_invited_person() {
    let team = Team::new(SignUpMode::InvitationOnly);
    let mut browser = team.sign_up(ADA);
    sign_up(&team.world, &mut Browser::default(), ADA, None);
    assert_eq!(team.world.messages().len(), 1);
    assert_eq!(success(&team.verify(&mut browser))["status"], "complete");
}

#[test]
fn org_3_crd_1_only_a_valid_invitation_reports_the_address_of_a_deleted_account() {
    for (mode, token, expected) in [
        (SignUpMode::Open, false, 1),
        (SignUpMode::InvitationOnly, true, 1),
        (SignUpMode::InvitationOnly, false, 0),
    ] {
        let team = Team::new(mode);
        let user = team.world.user(1);
        team.world.ports.store.soft_delete_user(user);
        let store = &team.world.ports.store;
        let own = Invited::new(store, 111, "user1@example.com", team.world.now()).unwrap();
        let token = token.then_some(own.token.as_str());
        let mut browser = Browser::default();
        sign_up(&team.world, &mut browser, "user1@example.com", token);
        assert_eq!(team.world.messages(), []);
        let mut events = team.events.events();
        events.retain(|event| event.kind == EventKind::SignUpForDeletedAccount);
        assert_eq!(events.len(), expected, "{mode:?} {token:?}");
    }
}

#[test]
fn arc_13_with_no_organizations_feature_the_invitation_only_mode_creates_no_account() {
    let ports = TestPorts::new();
    let invitation_only = |builder: Builder| builder.sign_up_mode(SignUpMode::InvitationOnly);
    let world = server(&ports, invitation_only);
    let invited = Invited::new(&ports.store, 101, ADA, world.now()).unwrap();
    sign_up(
        &world,
        &mut Browser::default(),
        ADA,
        Some(invited.token.as_str()),
    );
    assert_eq!(world.messages(), []);
}

/// A feature with an invitation to each address, which nobody can accept.
#[derive(Clone)]
struct NoAcceptance;

impl Invitations for NoAcceptance {
    fn operates<'a>(
        &'a self,
        _cx: &'a Cx<'a>,
        _email: &'a Email,
        _token: Option<&'a TokenDigest>,
    ) -> BoxFuture<'a, Result<bool, AuthError>> {
        Box::pin(async { Ok(true) })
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

impl Feature for NoAcceptance {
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
fn org_3_a_failure_of_the_acceptance_keeps_the_account_and_the_sign_in() {
    let ports = TestPorts::new();
    let world = server(&ports, |builder| {
        builder
            .sign_up_mode(SignUpMode::InvitationOnly)
            .feature(NoAcceptance)
    });
    let mut browser = Browser::default();
    let token = format!("pqc_{}", "A".repeat(43));
    sign_up(&world, &mut browser, ADA, Some(&token));
    let body = json!({"token": world.verify_token(), "password": GOOD});
    let output = success(&browser.post(&world, VERIFY, &body.to_string()));
    assert_eq!(output["status"], "complete");
    assert_eq!(output.get("organization_id"), None);
    assert!(browser.cookie(SESSION).is_some());
}

/// A hook that keeps the source of each new user.
#[derive(Clone, Default)]
struct Sources(Arc<Mutex<Vec<SignUpSource>>>);

impl Hooks for Sources {
    fn user_creating<'a>(
        &'a self,
        user: &'a UserCreating,
    ) -> BoxFuture<'a, Result<HookDecision<UserCreatingChanges>, HookError>> {
        self.0.lock().unwrap().push(user.source);
        Box::pin(async { Ok(HookDecision::Continue(UserCreatingChanges::default())) })
    }
}

#[test]
fn org_3_arc_8_the_hook_sees_the_source_invitation_only_for_a_valid_invitation() {
    for (email, stop, expected) in [
        (ADA, false, SignUpSource::Invitation),
        (ADA, true, SignUpSource::SignUp),
        (EVE, false, SignUpSource::SignUp),
    ] {
        let sources = Sources::default();
        let team = Team::with(SignUpMode::Open, |builder| builder.hooks(sources.clone()));
        let mut browser = team.sign_up(email);
        if stop {
            team.invited.cancel();
        }
        success(&team.verify(&mut browser));
        assert_eq!(*sources.0.lock().unwrap(), [expected], "{email} {stop}");
    }
}

#[test]
fn org_3_pol_8_the_token_of_the_invitation_is_in_no_response_event_or_debug_output() {
    let team = Team::new(SignUpMode::InvitationOnly);
    let token = team.invited.token.as_str();
    let body = json!({"email": ADA, "invitation": token}).to_string();
    let input: pqauth_credentials::sign_up::SignUpInput = serde_json::from_str(&body).unwrap();
    let mut browser = Browser::default();
    let first = sign_up(&team.world, &mut browser, ADA, Some(token));
    let messages = format!("{:?}", team.world.messages());
    let second = team.verify(&mut browser);
    let responses = [first, second].map(|response| {
        let (_, headers, body) = wire(&response);
        let body = String::from_utf8(body).unwrap();
        let headers = headers.into_iter().map(|(_, value)| value);
        let headers = headers.map(|value| String::from_utf8(value).unwrap());
        format!("{body} {}", headers.collect::<Vec<_>>().join(" "))
    });
    let events = format!("{:?}", team.events.events());
    for text in [&format!("{input:?}"), &messages, &events]
        .into_iter()
        .chain(&responses)
    {
        assert!(!text.contains(&token[4..]), "{text}");
    }
    assert!(events.contains("InvitationAccepted"), "{events}");
}
