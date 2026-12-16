//! The links to set a password that an administrator sends, through the contract of the kernel
//! (ADM-4, CRD-5, ARC-7).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod world;

use core::time::Duration;
use std::sync::{Arc, Mutex};

use pqauth_core::challenge::{ChallengePurpose, ChallengeStore as _};
use pqauth_core::contracts::{Contracts, KernelEvent, Listener};
use pqauth_core::feature::{Feature, FeatureId, RawInput, RawReply};
use pqauth_core::mail::OutboundEmail;
use pqauth_core::operation::OperationId;
use pqauth_core::ports::BoxFuture;
use pqauth_core::route::Route;
use pqauth_core::user::{User, UserStore as _};
use pqauth_core::{AuthError, Caller, Cx, ErrorCode};
use pqauth_credentials::store::CredentialStore;
use pqauth_testkit::{fixtures, now_or_never};
use pqauth_types::{Email, UserId};
use world::{Browser, Hooked, World, json, problem};

const RESET: &str = "/v1/password/reset";
const SIGN_IN: &str = "/v1/sign-in/password";
const GOOD: &str = "correct horse battery staple";
const NEW: &str = "a new and long enough password";
const WEEK: Duration = Duration::from_hours(7 * 24);

fn find(world: &World, user: UserId) -> User {
    let found = now_or_never(world.ports.store.find_user(user)).unwrap();
    found.unwrap().unwrap()
}

/// Writes the user `n` with no password. The address is verified only if `verified` is `true`.
fn user(world: &World, n: u8, email: Option<&str>, verified: bool) -> User {
    let user = User {
        id: fixtures::user_id(n),
        email: email.map(Email::new),
        email_verified_at: verified.then(|| world.now()),
        name: Some(format!("User {n}")),
    };
    world.ports.store.insert_user(user.clone());
    user
}

/// Sends a link to `user`, as the admin feature does for an administrator.
fn send(world: &World, user: &User) -> Result<(), AuthError> {
    let request = Cx::new(
        &world.auth,
        Caller {
            locale: Some(String::from("fr-FR")),
            ..Caller::default()
        },
    );
    let cx = Cx::administrator(&request, fixtures::user_id(99));
    let links = world.auth.contracts().password_links().unwrap();
    now_or_never(links.send(&cx, user)).unwrap()
}

fn code(result: Result<(), AuthError>) -> Result<(), ErrorCode> {
    result.map_err(|error| error.code())
}

fn token(link: &str) -> String {
    let (page, token) = link.split_once("?token=").unwrap();
    assert_eq!(page, "https://app.example/reset-password");
    token.to_owned()
}

fn set_password(
    world: &World,
    token: &str,
    password: &str,
) -> http::Response<pqauth_http::Buffered> {
    let body = serde_json::json!({"token": token, "password": password});
    Browser::default().post(world, RESET, &body.to_string())
}

#[test]
fn adm_4_a_user_with_a_password_gets_the_reset_link_with_the_usual_life() {
    let world = World::new();
    let ada = world.password_user(1, GOOD);
    let ada = find(&world, ada);
    send(&world, &ada).unwrap();
    let messages = world.messages();
    let [OutboundEmail::AdminPasswordReset(message)] = messages.as_slice() else {
        panic!("{messages:?}");
    };
    assert_eq!(message.to, Email::new("user1@example.com"));
    assert_eq!(message.display_name.as_deref(), Some("User 1"));
    // The locale of the administrator is not the locale of the user.
    assert_eq!(message.locale, None);
    let life = world.auth.session_config().password_reset_lifetime;
    let seconds = i64::try_from(life.as_micros()).unwrap();
    let until = world.now().unix_micros() + seconds;
    assert_eq!(message.expires_at.unix_micros(), until);
    // The password operates until the user sets a new one.
    let response = set_password(&world, &token(&message.link), NEW);
    assert_eq!(response.status(), 204, "{}", world::text(&response));
}

#[test]
fn adm_4_a_user_with_no_password_gets_the_link_to_set_a_first_password_for_7_days() {
    for (verified, late) in [(false, false), (true, false), (false, true)] {
        let world = World::new();
        let ada = user(&world, 1, Some("user1@example.com"), verified);
        send(&world, &ada).unwrap();
        let messages = world.messages();
        let [OutboundEmail::SetPasswordInvitation(message)] = messages.as_slice() else {
            panic!("{messages:?}");
        };
        let week = i64::try_from(WEEK.as_micros()).unwrap();
        let until = world.now().unix_micros() + week;
        assert_eq!(message.expires_at.unix_micros(), until);
        let token = token(&message.link);
        world
            .ports
            .clock
            .advance(WEEK.checked_sub(Duration::from_secs(1)).unwrap());
        if late {
            world.ports.clock.advance(Duration::from_secs(1));
            let response = set_password(&world, &token, NEW);
            let expired = (410, String::from("challenge_expired"));
            assert_eq!(problem(&response), expired);
            assert_eq!(find(&world, ada.id).email_verified_at, None);
            continue;
        }
        let mut browser = Browser::default();
        let body = serde_json::json!({"token": token, "password": NEW}).to_string();
        let response = browser.post(&world, RESET, &body);
        assert_eq!(response.status(), 204, "{}", world::text(&response));
        assert!(find(&world, ada.id).email_verified_at.is_some());
        let body = serde_json::json!({"email": "user1@example.com", "password": NEW});
        let response = browser.post(&world, SIGN_IN, &body.to_string());
        assert_eq!(json(&response)["status"], "complete");
    }
}

#[test]
fn adm_4_a_second_link_ends_the_first_one() {
    let world = World::new();
    let ada = user(&world, 1, Some("user1@example.com"), false);
    send(&world, &ada).unwrap();
    send(&world, &ada).unwrap();
    let messages = world.messages();
    let tokens = messages.iter().map(|message| match message {
        OutboundEmail::SetPasswordInvitation(message) => token(&message.link),
        other => panic!("{other:?}"),
    });
    let tokens: Vec<String> = tokens.collect();
    let response = set_password(&world, &tokens[0], NEW);
    assert_eq!(problem(&response), (410, String::from("challenge_expired")));
    assert_eq!(set_password(&world, &tokens[1], NEW).status(), 204);
}

#[test]
fn adm_4_a_user_who_cannot_get_a_link_gives_conflict_and_the_server_writes_nothing() {
    let world = World::new();
    let nobody = user(&world, 1, None, false);
    // The owner of the mailbox and the person with the password can be two persons.
    let other = world.unverified_password_user(2, GOOD);
    for ada in [nobody, find(&world, other)] {
        assert_eq!(code(send(&world, &ada)), Err(ErrorCode::Conflict));
    }
    assert!(world.ports.store.challenges().is_empty());
    assert_eq!(world.messages().len(), 0);
}

#[test]
fn adm_4_arc_7_over_the_limit_of_the_recipient_the_link_gives_rate_limited() {
    let world = World::new();
    let ada = user(&world, 1, Some("user1@example.com"), false);
    for _ in 0..3 {
        send(&world, &ada).unwrap();
    }
    let error = send(&world, &ada).unwrap_err();
    assert_eq!(error.code(), ErrorCode::RateLimited);
    assert!(error.retry_after().is_some());
    assert_eq!(world.messages().len(), 3);
    assert_eq!(world.ports.store.challenges().len(), 3);
}

/// The message goes to the address that the server read. A change of the address at the same time
/// must not let the old mailbox verify the new address.
#[test]
fn adm_4_a_change_of_the_address_or_a_deletion_at_the_same_time_stops_the_link() {
    for delete in [false, true] {
        let world = World::with_store(move |store| {
            Hooked::new(store, move |store, user| {
                let at = pqauth_types::Timestamp::from_unix_micros(1).unwrap();
                if delete {
                    let _ = now_or_never(store.delete_user(user, at)).unwrap();
                } else {
                    let email = Email::new("new@example.com");
                    let _ = now_or_never(store.set_user_email(user, &email, at)).unwrap();
                }
            })
        });
        let ada = user(&world, 1, Some("user1@example.com"), false);
        let expected = if delete {
            ErrorCode::NotFound
        } else {
            ErrorCode::Conflict
        };
        assert_eq!(code(send(&world, &ada)), Err(expected));
        assert_eq!(world.messages().len(), 0);
        let now = world.now();
        let open =
            world.ports.store.challenges().into_iter().filter(|row| {
                row.purpose == ChallengePurpose::PasswordReset && row.expires_at > now
            });
        assert_eq!(open.count(), 0);
    }
}

#[test]
fn adm_4_the_invitation_of_a_new_user_writes_nothing_and_shows_no_token_in_its_debug_form() {
    let world = World::new();
    let cx = Cx::system(&world.auth);
    let links = world.auth.contracts().password_links().unwrap();
    let mut ada = User {
        id: fixtures::user_id(1),
        email: Some(Email::new("user1@example.com")),
        email_verified_at: None,
        name: Some(String::from("Ada")),
    };
    let made = links.invitation(&cx, &ada, world.now()).unwrap();
    assert!(world.ports.store.challenges().is_empty());
    assert_eq!(world.messages().len(), 0);
    let OutboundEmail::SetPasswordInvitation(message) = &made.message else {
        panic!("{:?}", made.message);
    };
    let token = token(&message.link);
    let text = format!("{made:?}");
    assert!(!text.contains(&token[4..]), "{text}");
    assert_eq!(made.challenge.user_id, Some(ada.id));
    assert_eq!(made.challenge.expires_at, message.expires_at);
    let week = i64::try_from(WEEK.as_micros()).unwrap();
    let life = made.challenge.expires_at.unix_micros() - world.now().unix_micros();
    assert_eq!(life, week);
    // The link operates when the caller wrote the user and the challenge.
    world.ports.store.insert_user(ada.clone());
    now_or_never(world.ports.store.create_challenge(&made.challenge))
        .unwrap()
        .unwrap();
    assert_eq!(set_password(&world, &token, NEW).status(), 204);
    ada.email = None;
    let error = links.invitation(&cx, &ada, world.now()).unwrap_err();
    assert_eq!(error.code(), ErrorCode::Conflict);
}

struct Log(Arc<Mutex<Vec<KernelEvent>>>);

impl Listener for Log {
    fn on<'a>(
        &'a self,
        _cx: &'a Cx<'a>,
        event: &'a KernelEvent,
    ) -> BoxFuture<'a, Result<(), AuthError>> {
        self.0.lock().unwrap().push(event.clone());
        Box::pin(async { Ok(()) })
    }
}

impl Feature for Log {
    fn id(&self) -> FeatureId {
        FeatureId::Passkeys
    }

    fn routes(&self) -> &'static [Route] {
        &[]
    }

    fn contracts(&self, reg: &mut Contracts) {
        reg.listener(Arc::new(Self(Arc::clone(&self.0))));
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

/// A listener of the verification, for example in the application, must get the event.
#[test]
fn adm_4_a_reset_that_verifies_the_address_emits_email_verified_one_time() {
    let events = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&events);
    let world = World::with(|config| config, move |builder| builder.feature(Log(log)));
    let ada = user(&world, 1, Some("user1@example.com"), false);
    for expected in [1, 1] {
        send(&world, &find(&world, ada.id)).unwrap();
        let messages = world.messages();
        let last = messages.iter().rev().find_map(|message| match message {
            OutboundEmail::SetPasswordInvitation(message) => Some(token(&message.link)),
            OutboundEmail::AdminPasswordReset(message) => Some(token(&message.link)),
            _ => None,
        });
        assert_eq!(set_password(&world, &last.unwrap(), NEW).status(), 204);
        let events = events.lock().unwrap();
        let verified = events
            .iter()
            .filter(|event| **event == KernelEvent::EmailVerified(ada.id));
        assert_eq!(verified.count(), expected);
    }
}

/// The action that [`Checker`] runs during the breach check.
type Action = Arc<Mutex<Option<Box<dyn Fn() + Send + Sync>>>>;

/// A breach checker that runs an action. The check is between the read of the user and the batch.
struct Checker(Action);

impl pqauth_core::breach::BreachChecker for Checker {
    fn is_breached<'a>(
        &'a self,
        _password: &'a pqauth_types::Secret<String>,
    ) -> BoxFuture<'a, Result<bool, pqauth_core::breach::BreachCheckError>> {
        if let Some(action) = self.0.lock().unwrap().as_ref() {
            action();
        }
        Box::pin(async { Ok(false) })
    }
}

/// The request that verified the address emits the event. Thus the reset must not emit it again.
#[test]
fn adm_4_crd_5_a_reset_emits_no_email_verified_if_a_different_request_verified_the_address() {
    let events = Arc::new(Mutex::new(Vec::new()));
    let (log, action) = (Arc::clone(&events), Action::default());
    let checker = Checker(Arc::clone(&action));
    let world = World::with(
        |config| config,
        move |builder| builder.breach_checker(checker).feature(Log(log)),
    );
    let ada = user(&world, 1, Some("user1@example.com"), false);
    send(&world, &ada).unwrap();
    let messages = world.messages();
    let [OutboundEmail::SetPasswordInvitation(message)] = messages.as_slice() else {
        panic!("{messages:?}");
    };
    let (store, id, at) = (world.ports.store.clone(), ada.id, world.now());
    *action.lock().unwrap() = Some(Box::new(move || {
        let verified = CredentialStore::mark_email_verified(&store, id, at);
        assert_eq!(now_or_never(verified).unwrap(), Ok(true));
    }));
    let response = set_password(&world, &token(&message.link), NEW);
    assert_eq!(response.status(), 204, "{}", world::text(&response));
    let events = events.lock().unwrap();
    assert!(events.contains(&KernelEvent::PasswordChanged(id)));
    assert!(
        !events.contains(&KernelEvent::EmailVerified(id)),
        "{events:?}"
    );
}

/// Makes the link to set a first password again, as the command `admin create` does.
fn invite_again(world: &World, user: &User) -> Result<Option<OutboundEmail>, ErrorCode> {
    let links = world.auth.contracts().password_links().unwrap();
    let cx = Cx::system(&world.auth);
    now_or_never(links.invite_again(&cx, user))
        .unwrap()
        .map_err(|error| error.code())
}

#[test]
fn adm_4_the_link_made_again_is_not_sent_and_ends_the_earlier_links() {
    let world = World::new();
    let ada = user(&world, 1, Some("user1@example.com"), false);
    send(&world, &ada).unwrap();
    let Some(OutboundEmail::SetPasswordInvitation(message)) = invite_again(&world, &ada).unwrap()
    else {
        panic!("no invitation");
    };
    let messages = world.messages();
    let [OutboundEmail::SetPasswordInvitation(first)] = messages.as_slice() else {
        panic!("{messages:?}");
    };
    let response = set_password(&world, &token(&first.link), NEW);
    assert_eq!(problem(&response), (410, String::from("challenge_expired")));
    let response = set_password(&world, &token(&message.link), NEW);
    assert_eq!(response.status(), 204, "{}", world::text(&response));
}

#[test]
fn adm_4_a_user_with_a_method_to_sign_in_gets_no_link_again() {
    let world = World::new();
    let ada = world.unverified_password_user(1, GOOD);
    let ada = find(&world, ada);
    // The rule comes before the limit of the recipient (ARC-7).
    for _ in 0..4 {
        assert_eq!(invite_again(&world, &ada).map(|m| m.is_none()), Ok(true));
    }
    assert!(world.ports.store.challenges().is_empty());
}

#[test]
fn adm_4_a_change_of_the_address_before_the_second_link_gives_conflict_and_ends_it() {
    let world = World::new();
    let mut ada = user(&world, 1, Some("user1@example.com"), false);
    // The caller read the user before the change.
    ada.email = Some(Email::new("old@example.com"));
    let result = invite_again(&world, &ada).map(|_| ());
    assert_eq!(result, Err(ErrorCode::Conflict));
    let challenges = world.ports.store.challenges();
    assert_eq!(challenges.len(), 1);
    assert!(challenges[0].expires_at <= world.now());
}
