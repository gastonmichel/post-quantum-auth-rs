//! The contract that gives the pending sign-up of a link to a different feature (PKY-13, CRD-4,
//! ORG-3, ARC-5).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod world;

use pqauth_codec::origin::TrustedOrigins;
use pqauth_core::contracts::{SignUpLink, sign_up_link};
use pqauth_core::users::{SignUpMode, SignUpSource};
use pqauth_core::{AuthError, Caller, Cx, ErrorCode, Transport};
use pqauth_credentials::store::CredentialStore as _;
use pqauth_credentials::{Credentials, CredentialsConfig};
use pqauth_crypto::token::{self, SecretToken, TokenKind};
use pqauth_http::{AuthService, ClientAddressSource};
use pqauth_organizations::{OrganizationsConfig, OrganizationsFeature};
use pqauth_testkit::{FakeEntropy, Invited, TestPorts, now_or_never};
use pqauth_types::{Email, Secret};
use serde_json::json;
use world::{Browser, SMALL, World};

const SIGN_UP: &str = "/v1/sign-up/password";
const VERIFY: &str = "/v1/email/verify";
const BINDING: &str = "__Host-pqauth.challenge";
const ADA: &str = "ada@example.com";

/// Signs up `ada@example.com` with the name `Ada` and the invitation `invitation`, and gives
/// the browser and the token of the link.
fn signed_up(world: &World, invitation: Option<&str>) -> (Browser, String) {
    let mut browser = Browser::default();
    let mut body = json!({"email": ADA, "name": "Ada"});
    if let Some(invitation) = invitation {
        body["invitation"] = json!(invitation);
    }
    let response = browser.post(world, SIGN_UP, &body.to_string());
    assert_eq!(response.status(), 202);
    (browser, world.verify_token())
}

/// The caller of a request of `browser` with the transport `transport`.
fn caller(browser: &Browser, transport: Transport) -> Caller {
    let binding = browser.cookie(BINDING).map(|v| Secret::new(v.to_owned()));
    Caller {
        transport,
        challenge_binding: binding,
        ..Caller::default()
    }
}

/// Calls the contract for the token `token`.
fn link(world: &World, token: &str, caller: Caller) -> Result<SignUpLink, AuthError> {
    let token = SecretToken::parse(TokenKind::OneTime, token).unwrap();
    let cx = Cx::new(&world.auth, caller);
    now_or_never(sign_up_link(&cx, &token)).unwrap()
}

fn code(result: Result<SignUpLink, AuthError>) -> ErrorCode {
    result.err().map(|error| error.code()).unwrap()
}

#[test]
fn pky_13_the_contract_gives_the_pending_sign_up_of_a_link() {
    let world = World::new();
    let (browser, text) = signed_up(&world, None);
    let found = link(&world, &text, caller(&browser, Transport::Cookie)).unwrap();
    let token = SecretToken::parse(TokenKind::OneTime, &text).unwrap();
    let row = now_or_never(
        world
            .ports
            .store
            .find_pending_sign_up(&token::digest(&token)),
    );
    let (challenge, _) = row.unwrap().unwrap().unwrap();
    assert_eq!(found.challenge, challenge.id);
    assert_eq!(found.expires_at, challenge.expires_at);
    assert_eq!(found.email, Email::new(ADA));
    assert_eq!(found.name.as_deref(), Some("Ada"));
    assert_eq!(found.source, SignUpSource::SignUp);
    assert!(found.invitation.is_none());
    assert!(found.signs_in);
    // PKY-13: the contract does not use the link.
    let again = link(&world, &text, caller(&browser, Transport::Cookie));
    assert_eq!(again.unwrap().challenge, challenge.id);
}

#[test]
fn pky_13_only_the_browser_that_signed_up_signs_in() {
    let world = World::new();
    let (browser, text) = signed_up(&world, None);
    let other = Browser::default();
    assert!(
        !link(&world, &text, caller(&other, Transport::Cookie))
            .unwrap()
            .signs_in
    );
    // A client with the body transport gets no session (CRD-4, SES-11).
    assert!(
        !link(&world, &text, caller(&browser, Transport::Body))
            .unwrap()
            .signs_in
    );
    let world = World::with(
        |mut config| {
            config.auto_sign_in = false;
            config
        },
        |builder| builder,
    );
    let (browser, text) = signed_up(&world, None);
    assert!(
        !link(&world, &text, caller(&browser, Transport::Cookie))
            .unwrap()
            .signs_in
    );
}

#[test]
fn pky_13_an_unknown_token_gives_invalid_token() {
    let world = World::new();
    let _ = signed_up(&world, None);
    let unknown = token::generate(TokenKind::OneTime, &FakeEntropy::with_seed(77)).unwrap();
    let found = link(&world, unknown.expose_secret(), Caller::default());
    assert_eq!(code(found), ErrorCode::InvalidToken);
}

#[test]
fn pky_13_the_link_of_an_existing_user_gives_invalid_token() {
    let world = World::new();
    world.unverified_password_user(1, "correct horse battery staple");
    let mut browser = Browser::default();
    let body = json!({"email": "user1@example.com", "password": "correct horse battery staple"});
    let response = browser.post(&world, "/v1/sign-in/password", &body.to_string());
    assert_eq!(response.status(), 403, "{}", world::text(&response));
    let found = link(&world, &world.verify_token(), Caller::default());
    assert_eq!(code(found), ErrorCode::InvalidToken);
}

#[test]
fn pky_13_a_used_link_gives_challenge_consumed() {
    let world = World::new();
    let (mut browser, text) = signed_up(&world, None);
    let body = json!({"token": text, "password": "correct horse battery staple"});
    let response = browser.post(&world, VERIFY, &body.to_string());
    assert_eq!(response.status(), 200, "{}", world::text(&response));
    let found = link(&world, &text, Caller::default());
    assert_eq!(code(found), ErrorCode::ChallengeConsumed);
}

#[test]
fn pky_13_an_expired_link_and_a_replaced_link_give_challenge_expired() {
    let world = World::new();
    let (_, first) = signed_up(&world, None);
    let (_, second) = signed_up(&world, None);
    assert_eq!(
        code(link(&world, &first, Caller::default())),
        ErrorCode::ChallengeExpired
    );
    assert!(link(&world, &second, Caller::default()).is_ok());
    world
        .ports
        .clock
        .advance(core::time::Duration::from_secs(3_600));
    assert_eq!(
        code(link(&world, &second, Caller::default())),
        ErrorCode::ChallengeExpired
    );
}

/// A server with the organizations feature in the mode `mode`, and an invitation to `ADA`.
fn team(mode: SignUpMode) -> (World, Invited) {
    let ports = TestPorts::new();
    let mut config = CredentialsConfig::default();
    config.argon2 = SMALL;
    let organizations =
        OrganizationsFeature::new(OrganizationsConfig::default(), ports.store.clone());
    let auth = pqauth_testkit::builder(&ports)
        .unwrap()
        .no_breach_check()
        .sign_up_mode(mode)
        .feature(Credentials::new(config, ports.store.clone()))
        .feature(organizations)
        .build()
        .unwrap();
    let service = AuthService::builder(auth.clone())
        .client_address(ClientAddressSource::Socket)
        .bearer_transport(TrustedOrigins::default())
        .build()
        .unwrap();
    let world = World {
        ports: ports.clone(),
        auth,
        service,
    };
    let invited = Invited::new(&ports.store, 101, ADA, world.now()).unwrap();
    (world, invited)
}

#[test]
fn pky_13_org_3_the_contract_examines_the_invitation_again() {
    for mode in [SignUpMode::Open, SignUpMode::InvitationOnly] {
        let (world, invited) = team(mode);
        let (_, text) = signed_up(&world, Some(&invited.token));
        let found = link(&world, &text, Caller::default()).unwrap();
        assert_eq!(found.source, SignUpSource::Invitation, "{mode:?}");
        let digest = SecretToken::parse(TokenKind::OneTime, &invited.token).unwrap();
        let digest = token::digest(&digest);
        assert_eq!(
            found.invitation.as_ref().map(|d| *d.as_bytes()),
            Some(*digest.as_bytes())
        );
        invited.cancel();
        let found = link(&world, &text, Caller::default());
        if mode == SignUpMode::Open {
            let found = found.unwrap();
            assert_eq!(found.source, SignUpSource::SignUp);
            assert!(found.invitation.is_none());
        } else {
            assert_eq!(code(found), ErrorCode::SignUpNotPermitted);
        }
    }
}
