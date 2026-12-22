//! The deletion of the passkeys that a user added during a denied sign-in (PKY-11).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod world;

use std::sync::{Arc, Mutex};

use pqauth_core::contracts::{Authenticated, FactorKind};
use pqauth_core::events::{EventKind, PasskeyChange, Principal};
use pqauth_core::feature::RawInput;
use pqauth_core::mail::{OutboundEmail, PasskeyAction};
use pqauth_core::operation::SessionEffect;
use pqauth_core::session::{AuthMethod, Strength};
use pqauth_core::sign_in::{
    CHALLENGE_COOKIE, VerifyChallengeInput, complete_sign_in, sign_in_reply, verify_challenge,
};
use pqauth_core::{Caller, Cx};
use pqauth_testkit::now_or_never;
use pqauth_types::{ChallengeId, PasskeyId, Secret, SessionId, Timestamp, UserId};
use serde_json::json;
use world::{Authenticator, Client, World};

/// Calls each deletion of the new passkeys of the kernel, as a deny does. Gives the deleted
/// sessions.
fn revoke(world: &World, user: UserId, since: Timestamp) -> Vec<SessionId> {
    let cx = now_or_never(Cx::resolve(&world.auth, Caller::default()))
        .unwrap()
        .unwrap();
    let revocations = world.auth.contracts().passkey_revocations();
    assert_eq!(revocations.len(), 1);
    let mut sessions = Vec::new();
    for revocation in revocations {
        let revoked = revocation.delete_added_since(&cx, user, since, world.now());
        let revoked = now_or_never(revoked).unwrap().unwrap();
        sessions.extend(revoked.into_result().unwrap());
    }
    sessions
}

/// Gives the passkeys of each deletion event. The user 1 is the subject of each event.
fn deleted(world: &World) -> Vec<PasskeyId> {
    let user = Principal::from(pqauth_testkit::fixtures::user_id(1));
    let events = world.passkey_events().into_iter();
    events
        .filter_map(|event| match event.kind {
            EventKind::PasskeyDeleted(PasskeyChange { passkey_id, .. }) => {
                assert_eq!(event.subject, Some(user.clone()));
                Some(passkey_id)
            }
            _ => None,
        })
        .collect()
}

/// Gives the name of each deletion notice.
fn deletion_notices(world: &World) -> Vec<String> {
    let messages = world.messages().into_iter();
    messages
        .filter_map(|message| match message {
            OutboundEmail::PasskeyChanged(notice) if notice.change == PasskeyAction::Deleted => {
                Some(notice.passkey_name)
            }
            _ => None,
        })
        .collect()
}

#[test]
fn pky_11_the_deletion_removes_only_the_passkeys_added_since_the_start() {
    let world = World::new();
    let ada = world.client(1);
    ada.register(&world, &Authenticator::new(1));
    world.advance(60);
    let since = world.now();
    let new = ada.register(&world, &Authenticator::new(2));
    let new: PasskeyId = new["id"].as_str().unwrap().parse().unwrap();
    // The batch also deletes the sessions of the user (PKY-11).
    assert_eq!(revoke(&world, ada.user, since), [ada.session]);
    let kept: Vec<_> = world
        .stored(ada.user)
        .iter()
        .map(|p| p.credential_id.clone())
        .collect();
    assert_eq!(kept, [vec![1; 16]]);
    assert_eq!(deleted(&world), [new]);
    assert_eq!(deletion_notices(&world), ["Passkey"]);
    // The batch is safe to repeat. A repeat deletes nothing and sends no notice.
    assert_eq!(revoke(&world, ada.user, since), []);
    assert_eq!(deleted(&world), [new]);
    assert_eq!(deletion_notices(&world), ["Passkey"]);
    assert_eq!(world.stored(ada.user).len(), 1);
}

#[test]
fn pky_11_the_deletion_removes_also_the_last_sign_in_method() {
    let world = World::passkeys_only();
    let ada = world.client(1);
    let since = world.now();
    ada.register(&world, &Authenticator::new(1));
    revoke(&world, ada.user, since);
    assert_eq!(world.stored(ada.user).len(), 0);
    assert_eq!(deleted(&world).len(), 1);
}

/// Signs `user` in with a password on a new browser, and confirms the browser with the link
/// (SES-10). Gives the challenge, the token of the link "this was not me" and a client with the
/// session of the sign-in.
fn confirmed_sign_in(world: &World, user: UserId) -> (ChallengeId, String, Client) {
    let cx = now_or_never(Cx::resolve(&world.auth, Caller::default()))
        .unwrap()
        .unwrap();
    let attempt = Authenticated::new(user).method(AuthMethod::Password, Strength::Symmetric);
    let outcome = now_or_never(complete_sign_in(&cx, attempt))
        .unwrap()
        .unwrap();
    let reply = sign_in_reply(&cx, outcome).unwrap();
    let state = reply.effects.client_state.iter();
    let binding = state
        .into_iter()
        .find(|s| s.name == CHALLENGE_COOKIE)
        .unwrap();
    let messages = world.messages();
    let Some(OutboundEmail::DeviceConfirmation(message)) = messages.last() else {
        panic!("the sign-in sends a confirmation link");
    };
    let query = message.link.split_once('?').unwrap().1;
    let value = |name: &str| {
        let prefix = format!("{name}=");
        let mut pairs = query.split('&');
        pairs
            .find_map(|pair| pair.strip_prefix(&prefix))
            .unwrap()
            .to_owned()
    };
    let (id, token): (ChallengeId, String) = (value("challenge").parse().unwrap(), value("token"));
    let caller = Caller {
        challenge_binding: binding.value.clone().map(Secret::new),
        ..Caller::default()
    };
    let cx = now_or_never(Cx::resolve(&world.auth, caller))
        .unwrap()
        .unwrap();
    let input = VerifyChallengeInput {
        method: FactorKind::DeviceConfirmation,
        token: Some(token.clone()),
        trust_device: false,
    };
    let body = RawInput { body: b"{}" };
    let reply = now_or_never(verify_challenge(&cx, id, &input, body))
        .unwrap()
        .unwrap();
    let SessionEffect::Issue(issued) = reply.effects.session else {
        panic!("the confirmation gives a session");
    };
    let client = Client {
        user,
        session: issued.id,
        secret: issued.token.expose_secret().to_owned(),
    };
    (id, token, client)
}

/// Sends "this was not me" for the challenge `id` with the link token `token`.
fn deny_route(world: &World, id: ChallengeId, token: &str) -> u16 {
    let path = format!("/v1/challenges/{id}/deny");
    world
        .anonymous(&path, &json!({"token": token}), None)
        .answer
        .status
}

#[test]
fn pky_11_a_registration_between_two_steps_of_the_deny_leaves_no_new_passkey() {
    let world = Arc::new(World::new());
    let ada = world.client(1);
    ada.register(&world, &Authenticator::new(1));
    world.advance(60);
    let (id, token, attacker) = confirmed_sign_in(&world, ada.user);
    attacker.register(&world, &Authenticator::new(2));
    // The attacker registers one more passkey while the deny runs, after the deletion of the
    // new passkeys.
    let registered = Arc::new(Mutex::new(None));
    let step = {
        let (world, registered) = (Arc::clone(&world), Arc::clone(&registered));
        move || {
            let options = attacker.options(&world);
            let mut status = options.status;
            if status == 200 {
                let credential = Authenticator::new(3).create(&options.body);
                status = attacker.verify(&world, &credential, None).status;
            }
            *registered.lock().unwrap() = Some(status);
        }
    };
    world.hooks.after_delete(step);
    assert_eq!(deny_route(&world, id, &token), 204);
    assert!(registered.lock().unwrap().is_some(), "the step did not run");
    let kept: Vec<_> = world
        .stored(ada.user)
        .into_iter()
        .map(|p| p.credential_id)
        .collect();
    assert_eq!(kept, [vec![1; 16]]);
    assert_eq!(world.ports.store.session_count(ada.user), 0);
}

/// Signs in with the new passkey of `authenticator` while the batch of a deny runs. The step
/// runs after the record of the use, thus the sign-in writes its session or its challenge after
/// the batch (PKY-10, PKY-11). Gives the response of the sign-in.
fn sign_in_during_the_deny(world: &World, authenticator: &Authenticator) -> world::Anonymous {
    let ada = world.client(1);
    let since = world.now();
    ada.register(world, authenticator);
    let revocation = {
        let auth = world.auth.clone();
        let (user, now) = (ada.user, world.now());
        move || {
            let cx = now_or_never(Cx::resolve(&auth, Caller::default()))
                .unwrap()
                .unwrap();
            let revocations = auth.contracts().passkey_revocations();
            let revoked = revocations[0].delete_added_since(&cx, user, since, now);
            now_or_never(revoked)
                .unwrap()
                .unwrap()
                .into_result()
                .unwrap();
        }
    };
    world.hooks.after_use(revocation);
    world.passkey_sign_in(authenticator, ada.user)
}

/// The purpose of each challenge of the store that is open.
fn open_challenges(world: &World) -> Vec<pqauth_core::challenge::ChallengePurpose> {
    let challenges = world.ports.store.challenges().into_iter();
    challenges
        .filter(|c| c.consumed_at.is_none() && c.expires_at > world.now())
        .map(|c| c.purpose)
        .collect()
}

#[test]
fn pky_10_pky_11_a_session_written_after_the_batch_of_a_deny_does_not_stay() {
    let world = World::new();
    let reply = sign_in_during_the_deny(&world, &Authenticator::new(1));
    assert_eq!(reply.answer.code(), (401, "invalid_credentials"));
    let user = pqauth_testkit::fixtures::user_id(1);
    assert_eq!(world.ports.store.session_count(user), 0);
    assert!(world.stored(user).is_empty());
    assert_eq!(open_challenges(&world), []);
}

#[test]
fn pky_10_pky_11_a_second_factor_challenge_written_after_the_batch_of_a_deny_does_not_stay() {
    let world = World::with_second_factor();
    let mut authenticator = Authenticator::new(1);
    authenticator.flags = world::authenticator::UP;
    let reply = sign_in_during_the_deny(&world, &authenticator);
    assert_eq!(reply.answer.code(), (401, "invalid_credentials"));
    let user = pqauth_testkit::fixtures::user_id(1);
    assert_eq!(world.ports.store.session_count(user), 0);
    // The sign-in wrote its challenge after the batch, and it ended the challenge.
    let pending = world.ports.store.challenges().into_iter();
    let pending: Vec<_> = pending
        .filter(|c| c.purpose == pqauth_core::challenge::ChallengePurpose::SignInPending)
        .collect();
    assert_eq!(pending.len(), 1);
    assert_eq!(open_challenges(&world), []);
}
