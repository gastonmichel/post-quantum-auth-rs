//! The first sign-in through a provider in the invitation-only mode (ARC-13, ORG-3).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod world;

use std::sync::{Arc, Mutex};

use pqauth_core::hooks::{HookDecision, HookError, Hooks, UserCreating, UserCreatingChanges};
use pqauth_core::ports::BoxFuture;
use pqauth_core::user::User;
use pqauth_core::users::{SignUpMode, SignUpSource};
use pqauth_oauth_client::store::{Identity, OAuthClientStore as _};
use pqauth_organizations::{OrganizationsConfig, OrganizationsFeature};
use pqauth_testkit::{Invited, fixtures};
use pqauth_types::{Email, IdentityId};
use serde_json::json;
use world::{Browser, WELCOME, World, oops, provider, run};

const ADA: &str = "ada@example.com";
const EVE: &str = "eve@example.com";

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
    fn new(mode: SignUpMode, require_email: bool) -> Self {
        let sources = Sources::default();
        let world = World::with(
            |config| provider(config, "github").require_email = require_email,
            |builder, ports| {
                let config = OrganizationsConfig::default();
                let organizations = OrganizationsFeature::new(config, ports.store.clone());
                let builder = builder.sign_up_mode(mode).hooks(sources.clone());
                builder.feature(organizations)
            },
        );
        let invited = Invited::new(&world.ports.store, 101, ADA, world.now()).unwrap();
        Self {
            world,
            invited,
            sources,
        }
    }
}

/// The person sees the invitation after the sign-in, and then accepts it.
#[test]
fn arc_13_org_3_a_provider_creates_the_account_of_an_invited_person() {
    let team = Team::new(SignUpMode::InvitationOnly, true);
    team.world.github_with(5, "Ada@Example.com", true);
    let mut browser = Browser::default();
    assert_eq!(browser.sign_in(&team.world, "github"), WELCOME);
    assert_eq!(team.sources.seen(), [SignUpSource::Invitation]);
    let user = team.world.find_user(ADA).unwrap();
    assert_eq!(team.world.signed_in(&browser), Some(user.id));
    assert!(user.email_verified_at.is_some());
    assert_eq!(team.invited.roles(user.id), [""; 0]);
    assert!(team.invited.is_open(team.world.now()));
}

#[test]
fn arc_13_a_provider_creates_no_account_without_an_open_invitation() {
    let stops: [fn(&Invited); 2] = [Invited::cancel, |invited| {
        invited.set_inviter_role("member");
    }];
    for (email, stop) in [(EVE, None), (ADA, Some(stops[0])), (ADA, Some(stops[1]))] {
        let team = Team::new(SignUpMode::InvitationOnly, true);
        if let Some(stop) = stop {
            stop(&team.invited);
        }
        team.world.github_with(5, email, true);
        let mut browser = Browser::default();
        let target = browser.sign_in(&team.world, "github");
        assert_eq!(target, oops("sign_up_not_permitted"));
        assert_eq!(team.world.find_user(email), None);
        assert_eq!(team.world.signed_in(&browser), None);
    }
}

#[test]
fn arc_13_an_address_that_the_provider_did_not_verify_gives_no_account() {
    for require_email in [true, false] {
        let team = Team::new(SignUpMode::InvitationOnly, require_email);
        team.world.github_with(5, ADA, false);
        let mut browser = Browser::default();
        let target = browser.sign_in(&team.world, "github");
        assert_eq!(target, oops("sign_up_not_permitted"), "{require_email}");
        assert!(team.world.identity("github", "5").is_none());
        assert_eq!(team.world.find_user(ADA), None);
        assert_eq!(team.world.signed_in(&browser), None);
        assert_eq!(team.sources.seen(), []);
    }
}

#[test]
fn arc_13_a_person_with_no_address_at_the_provider_gets_no_account() {
    for (require_email, code) in [(true, "email_required"), (false, "sign_up_not_permitted")] {
        let team = Team::new(SignUpMode::InvitationOnly, require_email);
        team.world.github(5, &json!([]));
        let mut browser = Browser::default();
        assert_eq!(browser.sign_in(&team.world, "github"), oops(code));
        assert!(team.world.identity("github", "5").is_none());
    }
}

#[test]
fn arc_13_the_open_mode_does_not_use_the_invitation() {
    let team = Team::new(SignUpMode::Open, true);
    for (id, email) in [(5, ADA), (6, EVE)] {
        team.world.github_with(id, email, true);
        let mut browser = Browser::default();
        assert_eq!(browser.sign_in(&team.world, "github"), WELCOME);
    }
    assert_eq!(team.sources.seen(), [SignUpSource::SignUp; 2]);
    team.world.github_with(7, "bob@example.com", false);
    let target = Browser::default().sign_in(&team.world, "github");
    assert_eq!(target, oops("email_not_verified"));
}

#[test]
fn arc_13_the_closed_mode_creates_no_account_for_an_invited_person() {
    let team = Team::new(SignUpMode::Closed, true);
    team.world.github_with(5, ADA, true);
    let target = Browser::default().sign_in(&team.world, "github");
    assert_eq!(target, oops("sign_up_not_permitted"));
    assert_eq!(team.world.find_user(ADA), None);
}

/// Two callbacks of one new person find no identity and no account. The first one creates the
/// account, and the invitation closes. The second one finds no invitation.
#[test]
fn oac_5_two_first_sign_ins_of_an_invited_person_at_the_same_time_give_one_user() {
    let team = Team::new(SignUpMode::InvitationOnly, true);
    team.world.github_with(5, ADA, true);
    let (id, at) = (fixtures::user_id(9), team.world.now());
    let user = User {
        id,
        email: Some(Email::new(ADA)),
        email_verified_at: Some(at),
        name: None,
    };
    let row = Identity {
        id: IdentityId::new(at, [9; 10]).unwrap(),
        user_id: id,
        provider: "github".into(),
        subject: "5".into(),
        email: Some(Email::new(ADA)),
        email_verified: true,
        tokens: None,
        created_at: at,
        updated_at: at,
    };
    let invited = team.invited.clone();
    // This is the last search of the second callback before it looks for an invitation.
    let last_search = "find_deleted_user_by_email";
    team.world.double.before(last_search, move |store| {
        run(store.create_user_with_identity(&user, &row, &[], at)).unwrap();
        invited.cancel();
    });
    let mut browser = Browser::default();
    assert_eq!(browser.sign_in(&team.world, "github"), WELCOME);
    assert_eq!(team.world.signed_in(&browser), Some(id));
    assert_eq!(team.world.identities(id).len(), 1);
    assert_eq!(team.sources.seen(), []);
}
