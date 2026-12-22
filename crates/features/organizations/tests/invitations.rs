//! The invitations: the creation, the list, the cancellation and the answers (ORG-3).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod world;

use core::cell::Cell;
use core::sync::atomic::{AtomicUsize, Ordering};
use core::time::Duration;
use std::sync::Arc;

use http::Method;
use pqauth_access::RoleBuilder;
use pqauth_core::contracts::{accept_invitation, invitation_operates};
use pqauth_core::events::{Actor, EventKind, InvitationChange, MemberChange, Principal};
use pqauth_core::feature::{Feature as _, RequiredPort};
use pqauth_core::limits::{Limit, RateLimits};
use pqauth_core::mail::{OrganizationInvitation, OutboundEmail};
use pqauth_core::store::TokenDigest;
use pqauth_core::user::UserStore as _;
use pqauth_core::{Caller, Cx, ErrorCode};
use pqauth_crypto::token::{self, SecretToken, TokenKind};
use pqauth_organizations::store::{
    Acceptance, Answered, Authority, InvitationStore as _, NewInvitation, OrganizationStore as _,
    Written,
};
use pqauth_organizations::{
    AccessControl, AnswerInvitationInput, ORGANIZATION_RESOURCES, OrganizationsConfig,
    OrganizationsFeature,
};
use pqauth_testkit::{FakeEntropy, MemoryStore, now_or_never};
use pqauth_types::{Email, InvitationId, OrganizationId, Timestamp};
use serde_json::{Value, json};
use world::{Answer, CONFLICT, Client, DAY, DENIED, NOT_FOUND, REAUTHENTICATE, TAKEN, World};

const RECEIVED: &str = "/v1/invitations";
const ACCEPT: &str = "/v1/invitations/accept";
const REJECT: &str = "/v1/invitations/reject";
const INVALID_TOKEN: (u16, &str) = (401, "invalid_token");
const LIMITED: (u16, &str) = (429, "rate_limited");
const NOT_VERIFIED: (u16, &str) = (403, "email_not_verified");

/// The definition of a role in the configuration.
type Role = fn(RoleBuilder) -> RoleBuilder;

/// The owner 1, the administrator 2 and the member 3 of one organization, and the person 4 who is
/// not a member.
struct Team {
    world: World,
    org: String,
    owner: Client,
    admin: Client,
    member: Client,
    eve: Client,
}

impl Team {
    fn new() -> Self {
        Self::in_world(World::new())
    }

    fn in_world(world: World) -> Self {
        let [owner, admin, member, eve] = [1, 2, 3, 4].map(|n| world.client(n));
        let org = owner.create(&world, "example");
        world.join(&org, &admin, &["admin"]);
        world.join(&org, &member, &["member"]);
        Self {
            world,
            org,
            owner,
            admin,
            member,
            eve,
        }
    }

    /// A team with the roles of `add` in the configuration.
    fn with_roles(add: &[(&str, Role)]) -> Self {
        Self::in_world(World::with(
            |config| {
                let mut access = AccessControl::builder()
                    .resources(ORGANIZATION_RESOURCES)
                    .organization_roles();
                for (name, role) in add {
                    access = access.role(name, role);
                }
                config.access = access.build().unwrap();
            },
            |builder| builder,
        ))
    }

    fn path(&self, rest: &str) -> String {
        format!("/v1/organizations/{}/invitations{rest}", self.org)
    }

    fn invite(&self, caller: &Client, email: &str, roles: &[&str]) -> Answer {
        let body = json!({"email": email, "roles": roles});
        caller.post(&self.world, &self.path(""), &body)
    }

    /// Invites the person 4, and gives the identifier and the token of the invitation.
    fn invited(&self, caller: &Client, roles: &[&str]) -> Invited {
        let answer = self.invite(caller, "user4@example.com", roles);
        assert_eq!(answer.status, 200, "{answer:?}");
        Invited {
            id: answer.body["id"].as_str().unwrap().to_owned(),
            token: link_token(&self.messages().pop().unwrap()),
        }
    }

    fn messages(&self) -> Vec<OrganizationInvitation> {
        // The server sends a message after the response.
        self.world.ports.spawner.run_until_idle();
        let messages = self.world.ports.outbox.messages().into_iter();
        messages
            .map(|message| match message {
                OutboundEmail::OrganizationInvitation(message) => message,
                other => panic!("{other:?}"),
            })
            .collect()
    }

    fn answer(&self, caller: &Client, path: &str, body: &Value) -> (u16, String) {
        let answer = caller.post(&self.world, path, body);
        (answer.status, answer.code().1.to_owned())
    }

    /// Makes sure that the invitation gives the answers of an invitation that is not open.
    fn assert_closed(&self, invited: &Invited) {
        for path in [ACCEPT, REJECT] {
            let token = self.answer(&self.eve, path, &invited.by_token());
            assert_eq!(token, code(INVALID_TOKEN), "{path}");
            let id = self.answer(&self.eve, path, &invited.by_id());
            assert_eq!(id, code(NOT_FOUND), "{path}");
        }
        let list = self.eve.get(&self.world, RECEIVED);
        assert_eq!(list.body, json!({"items": []}));
    }

    fn assert_open(&self) {
        let list = self.eve.get(&self.world, RECEIVED);
        assert_eq!(list.body["items"].as_array().unwrap().len(), 1);
    }

    fn assert_not_member(&self) {
        assert_eq!(self.world.roles(&self.org, &self.eve), None);
    }

    fn status(&self, id: &str) -> Value {
        let answer = self.owner.get(&self.world, &self.path(&format!("/{id}")));
        assert_eq!(answer.status, 200, "{answer:?}");
        answer.body["status"].clone()
    }
}

struct Invited {
    id: String,
    token: String,
}

impl Invited {
    fn by_token(&self) -> Value {
        json!({"token": self.token})
    }

    fn by_id(&self) -> Value {
        json!({"id": self.id})
    }
}

fn link_token(message: &OrganizationInvitation) -> String {
    let (_, token) = message.link.split_once("?token=").unwrap();
    token.to_owned()
}

fn code(expected: (u16, &str)) -> (u16, String) {
    (expected.0, expected.1.to_owned())
}

fn unknown() -> String {
    let at = Timestamp::from_unix_micros(0).unwrap();
    InvitationId::new(at, [9; 10]).unwrap().to_string()
}

fn later(world: &World, seconds: i64) -> Timestamp {
    let micros = world.now().unix_micros() + seconds * 1_000_000;
    Timestamp::from_unix_micros(micros).unwrap()
}

#[test]
fn org_3_a_creation_gives_the_invitation_and_sends_one_message() {
    let team = Team::new();
    let answer = team.invite(&team.owner, "User4@Example.com", &["member", "admin"]);
    assert_eq!(answer.status, 200, "{answer:?}");
    let expires_at = later(&team.world, 7 * 86_400);
    assert_eq!(
        answer.body,
        json!({
            "id": answer.body["id"],
            "email": "user4@example.com",
            "roles": ["admin", "member"],
            "status": "pending",
            "expired": false,
            "inviter_id": team.owner.user,
            "created_at": team.world.now(),
            "expires_at": expires_at,
        })
    );
    let messages = team.messages();
    assert_eq!(messages.len(), 1);
    let message = &messages[0];
    assert_eq!(message.to.as_str().to_lowercase(), "user4@example.com");
    assert_eq!(message.expires_at, expires_at);
    assert_eq!(message.organization_name, "Example");
    assert_eq!(message.inviter_name.as_deref(), Some("User 1"));
    assert!(link_token(message).starts_with("pqc_"));
    let page = format!(
        "{}/invitations/accept?token={}",
        pqauth_testkit::fixtures::BASE_URL,
        link_token(message)
    );
    assert_eq!(message.link, page);
}

#[test]
fn org_3_the_application_sets_the_life_and_the_page_of_the_link() {
    let team = Team::in_world(World::with(
        |config| {
            config.invitation_lifetime = Duration::from_secs(DAY);
            config.invitation_page = String::from("/join");
        },
        |builder| builder,
    ));
    let invited = team.invited(&team.owner, &["member"]);
    let message = team.messages().pop().unwrap();
    assert_eq!(message.expires_at, later(&team.world, 86_400));
    let start = format!("{}/join?token=", pqauth_testkit::fixtures::BASE_URL);
    assert!(message.link.starts_with(&start), "{}", message.link);
    team.world.advance(DAY - 1);
    team.assert_open();
    team.world.advance(1);
    team.assert_closed(&invited);
}

#[test]
fn org_3_the_feature_must_have_a_mailer() {
    let feature = OrganizationsFeature::new(OrganizationsConfig::default(), MemoryStore::new());
    assert_eq!(feature.required_ports(), [RequiredPort::Mailer]);
}

/// The token is only in the message. The store has only its digest.
#[test]
fn org_3_the_token_is_only_in_the_message() {
    let team = Team::new();
    let created = team.invite(&team.owner, "user4@example.com", &["member"]);
    let id = created.body["id"].as_str().unwrap().to_owned();
    let token = link_token(&team.messages()[0]);
    let secret = token.strip_prefix("pqc_").unwrap();
    let world = &team.world;
    let input: AnswerInvitationInput = serde_json::from_value(json!({"token": token})).unwrap();
    let refused = team.member.post(world, ACCEPT, &json!({"token": token}));
    assert_eq!(refused.code(), DENIED);
    let mut texts = vec![
        created.body.to_string(),
        refused.body.to_string(),
        team.owner.get(world, &team.path("")).body.to_string(),
        team.owner
            .get(world, &team.path(&format!("/{id}")))
            .body
            .to_string(),
        team.eve.get(world, RECEIVED).body.to_string(),
        format!("{input:?}"),
    ];
    let accepted = team.eve.post(world, ACCEPT, &json!({"token": token}));
    assert_eq!(accepted.status, 200);
    texts.push(accepted.body.to_string());
    texts.push(format!("{:?}", world.ports.store));
    texts.push(format!("{:?}", world.events.events()));
    texts.push(serde_json::to_string(&world.events.events()).unwrap());
    for text in texts {
        assert!(!text.contains(secret), "{text}");
    }
}

#[test]
fn org_3_the_events_have_the_identifier_of_the_invitation_and_no_address() {
    let team = Team::new();
    let before = team.world.organization_events().len();
    let first = team.invited(&team.owner, &["member"]);
    let second = team.invited(&team.admin, &["member"]);
    let path = team.path(&format!("/{}", second.id));
    assert_eq!(team.owner.delete(&team.world, &path).status, 204);
    let third = team.invited(&team.owner, &["member"]);
    let rejected = team.answer(&team.eve, REJECT, &third.by_id());
    assert_eq!(rejected.0, 204);
    team.world.advance(3_600);
    let fourth = team.invited(&team.owner, &["member"]);
    assert_eq!(team.answer(&team.eve, ACCEPT, &fourth.by_id()).0, 200);
    let events = team.world.organization_events().split_off(before);
    let of = |invited: &Invited| InvitationChange {
        invitation_id: invited.id.parse().unwrap(),
    };
    let [owner, admin, eve] =
        [&team.owner, &team.admin, &team.eve].map(|client| Actor::User(client.user));
    let member = MemberChange {
        user_id: team.eve.user,
    };
    let expected = [
        (EventKind::InvitationCreated(of(&first)), owner),
        // The second invitation replaces the first one.
        (EventKind::InvitationCanceled(of(&first)), admin),
        (EventKind::InvitationCreated(of(&second)), admin),
        (EventKind::InvitationCanceled(of(&second)), owner),
        (EventKind::InvitationCreated(of(&third)), owner),
        (EventKind::InvitationRejected(of(&third)), eve),
        (EventKind::InvitationCreated(of(&fourth)), owner),
        (EventKind::InvitationAccepted(of(&fourth)), eve),
        (EventKind::MemberAdded(member), eve),
    ];
    let found = events.iter().map(|event| (event.kind.clone(), event.actor));
    assert_eq!(found.collect::<Vec<_>>(), expected);
    let subject = Principal::from(team.org.parse::<OrganizationId>().unwrap());
    for event in &events {
        assert_eq!(event.subject, Some(subject.clone()));
        let text = serde_json::to_string(event).unwrap();
        assert!(!text.contains('@'), "{text}");
    }
    assert_eq!(
        serde_json::to_value(&events[0].kind).unwrap(),
        json!({"invitation_created": {"invitation_id": first.id}})
    );
}

#[test]
fn org_3_a_creation_needs_invitation_create_and_correct_fields() {
    let team = Team::new();
    // A caller with no permission gets no problem of a field.
    let refused = team.invite(&team.member, "x", &[]);
    assert_eq!(refused.code(), DENIED);
    for email in ["", "x", "a b@example.com"] {
        let answer = team.invite(&team.admin, email, &["member"]);
        assert_eq!(answer.field(), ("email", "invalid"), "{email}");
    }
    let empty = team.invite(&team.admin, "user4@example.com", &[]);
    assert_eq!(empty.field(), ("roles", "required"));
    let unknown = team.invite(&team.admin, "user4@example.com", &["member", "boss"]);
    assert_eq!(unknown.field(), ("roles", "unknown"));
    let double = team.invite(&team.admin, "user4@example.com", &["member", "member"]);
    assert_eq!(double.body["roles"], json!(["member"]));
    assert_eq!(team.messages().len(), 1);
}

#[test]
fn org_3_a_caller_cannot_give_a_permission_that_the_caller_does_not_have() {
    let team = Team::with_roles(&[
        ("recruiter", |r| {
            r.allow("invitation", ["create"]).allow("member", ["read"])
        }),
        ("key_admin", |r| r.allow("api_key", ["create"])),
    ]);
    let bob = team.world.client(5);
    team.world.join(&team.org, &bob, &["recruiter"]);
    let address = "user4@example.com";
    for roles in [
        ["admin"].as_slice(),
        &["key_admin"],
        &["recruiter", "admin"],
    ] {
        let answer = team.invite(&bob, address, roles);
        assert_eq!(answer.code(), DENIED, "{roles:?}");
    }
    assert_eq!(team.messages(), []);
    assert_eq!(team.invite(&bob, address, &["recruiter"]).status, 200);
    // The permissions of the roles add together.
    let store = &team.world.ports.store;
    let org = team.org.parse().unwrap();
    store.replace_roles(org, bob.user, &["recruiter", "key_admin"]);
    assert_eq!(team.invite(&bob, address, &["key_admin"]).status, 200);
}

#[test]
fn org_3_only_an_owner_with_a_fresh_session_can_invite_an_owner() {
    let team = Team::with_roles(&[("chief", RoleBuilder::all)]);
    let chief = team.world.client(5);
    team.world.join(&team.org, &chief, &["chief"]);
    let address = "user4@example.com";
    for caller in [&chief, &team.admin] {
        let answer = team.invite(caller, address, &["member", "owner"]);
        assert_eq!(answer.code(), DENIED);
    }
    assert_eq!(team.invite(&chief, address, &["chief"]).status, 200);
    team.world.advance(DAY);
    let old = team.invite(&team.owner, address, &["owner"]);
    assert_eq!(old.code(), REAUTHENTICATE);
    assert_eq!(team.invite(&team.owner, address, &["admin"]).status, 200);
    let fresh = team.world.session(team.owner.user, 6);
    assert_eq!(team.invite(&fresh, address, &["owner"]).status, 200);
    let id = team.eve.get(&team.world, RECEIVED).body["items"][0]["id"].clone();
    let accepted = team.eve.post(&team.world, ACCEPT, &json!({"id": id}));
    assert_eq!(accepted.body["roles"], json!(["owner"]));
    // The organization has two owners. Thus the first one can leave.
    assert_eq!(fresh.leave(&team.world, &team.org).status, 204);
}

/// The answer, the event and the message are the same for an address with and with no account.
#[test]
fn org_3_the_answer_does_not_tell_that_an_address_has_an_account() {
    let team = Team::new();
    let deleted = team.world.client(6);
    team.world.delete_user(&deleted);
    let mut seen = team.world.events.events().len();
    let mut answers = Vec::new();
    for address in [
        "user4@example.com",
        "nobody@example.com",
        "user6@example.com",
    ] {
        let mut answer = team.invite(&team.owner, address, &["member"]);
        assert_eq!(answer.status, 200);
        assert_eq!(answer.body["email"], address);
        answer.body["id"] = Value::Null;
        answer.body["email"] = Value::Null;
        let events = team.world.new_events(&mut seen).into_iter();
        let kinds = events.map(|event| matches!(event.kind, EventKind::InvitationCreated(_)));
        answers.push((answer, kinds.collect::<Vec<_>>()));
    }
    assert_eq!(answers[0].1, [true]);
    assert_eq!(answers[0], answers[1]);
    assert_eq!(answers[0], answers[2]);
    assert_eq!(team.messages().len(), 3);
}

#[test]
fn org_3_only_a_caller_with_member_read_learns_that_the_address_has_a_member() {
    let team = Team::with_roles(&[("inviter", |r| r.allow("invitation", ["create"]))]);
    let bob = team.world.client(5);
    team.world.join(&team.org, &bob, &["inviter"]);
    let known = team.invite(&team.admin, "User3@example.com", &["member"]);
    assert_eq!(known.code(), TAKEN);
    assert_eq!(team.messages(), []);
    let usual = team.invite(&bob, "user3@example.com", &["inviter"]);
    assert_eq!(usual.status, 200, "{usual:?}");
    assert_eq!(usual.body["status"], "pending");
    assert_eq!(team.messages().len(), 1);
    // The address of a person with no verified address is not the address of a member.
    let eve = team.world.client_with(7, false);
    team.world.join(&team.org, &eve, &["member"]);
    let answer = team.invite(&team.admin, "user7@example.com", &["member"]);
    assert_eq!(answer.status, 200);
}

/// The person accepts the earlier invitation between the read and the write of the new one.
#[test]
fn org_3_a_person_who_becomes_a_member_before_the_write_gets_no_new_invitation() {
    let team = Team::new();
    let invited = team.invited(&team.owner, &["member"]);
    let before = team.world.organization_events().len();
    let (org, owner, eve) = (team.org.parse().unwrap(), team.owner.user, team.eve.user);
    let (id, now) = (invited.id.parse().unwrap(), team.world.now());
    let mut done = false;
    team.world.before_write(move |store| {
        let acceptance = Acceptance {
            invitation: id,
            organization: org,
            inviter: Authority {
                caller: owner,
                roles: &[String::from("owner")],
            },
            user: eve,
            roles: &[String::from("member")],
            now,
        };
        if !core::mem::replace(&mut done, true) {
            let accepted = now_or_never(store.accept_invitation(&acceptance));
            assert_eq!(accepted.unwrap(), Ok(Answered::Done));
        }
    });
    let answer = team.invite(&team.owner, "user4@example.com", &["admin"]);
    assert_eq!(answer.code(), TAKEN);
    assert_eq!(team.messages().len(), 1);
    assert_eq!(team.world.organization_events().len(), before);
    let list = team.owner.get(&team.world, &team.path(""));
    assert_eq!(list.body["items"].as_array().unwrap().len(), 1);
    assert_eq!(team.status(&invited.id), "accepted");
}

#[test]
fn org_3_a_new_invitation_to_the_same_address_stops_the_earlier_link() {
    let team = Team::new();
    let first = team.invited(&team.owner, &["admin"]);
    let second = team.invited(&team.admin, &["member"]);
    let body = first.by_token();
    let refused = team.answer(&team.eve, ACCEPT, &body);
    assert_eq!(refused, code(INVALID_TOKEN));
    assert_eq!(team.status(&first.id), "canceled");
    assert_eq!(team.status(&second.id), "pending");
    let accepted = team.eve.post(&team.world, ACCEPT, &second.by_token());
    assert_eq!(accepted.body["roles"], json!(["member"]));
}

/// STO-3: the store commits the new invitation, but the identifier of the replaced one is not
/// readable. The server records the creation and sends the message. Then it gives the error.
#[test]
fn sto_3_org_3_a_replaced_invitation_that_is_not_readable_does_not_stop_the_steps() {
    let team = Team::new();
    let first = team.invited(&team.owner, &["admin"]);
    team.world.corrupt_rows();
    let mut seen = team.world.events.events().len();
    let sent = team.messages().len();
    let answer = team.invite(&team.owner, "user4@example.com", &["member"]);
    assert_eq!(answer.status, 500, "{answer:?}");
    assert_eq!(team.status(&first.id), "canceled");
    let list = team.owner.get(&team.world, &team.path(""));
    let items = list.body["items"].as_array().unwrap().iter();
    let mut pending = items.filter(|item| item["status"] == "pending");
    let second: InvitationId = pending.next().unwrap()["id"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    let events = team.world.new_events(&mut seen).into_iter();
    let kinds: Vec<_> = events.map(|event| event.kind).collect();
    let created = InvitationChange {
        invitation_id: second,
    };
    assert_eq!(kinds, [EventKind::InvitationCreated(created)]);
    let mut messages = team.messages();
    assert_eq!(messages.len(), sent + 1);
    let message = messages.pop().unwrap();
    assert_eq!(message.to.as_str().to_lowercase(), "user4@example.com");
    let second = Invited {
        id: second.to_string(),
        token: link_token(&message),
    };
    let accepted = team.eve.post(&team.world, ACCEPT, &second.by_token());
    assert_eq!(accepted.body["roles"], json!(["member"]));
}

#[test]
fn org_3_an_organization_has_a_maximum_count_of_open_invitations() {
    let team = Team::in_world(World::with(
        |config| config.max_open_invitations = 2,
        |builder| builder,
    ));
    let invite = |n: u8| {
        let address = format!("person{n}@example.com");
        team.invite(&team.owner, &address, &["member"])
    };
    assert_eq!(invite(1).status, 200);
    assert_eq!(invite(2).status, 200);
    assert_eq!(invite(3).code(), CONFLICT);
    assert_eq!(team.messages().len(), 2);
    // A replacement does not add an open invitation.
    assert_eq!(invite(2).status, 200);
    // An invitation that expired does not count.
    team.world.advance(7 * DAY);
    assert_eq!(invite(3).status, 200);
}

/// ARC-7: over the limit of the recipient, the answer is the same.
#[test]
fn org_3_over_the_limit_of_the_recipient_the_server_sends_no_message() {
    let team = Team::new();
    let mut shapes = Vec::new();
    for _ in 0..4 {
        let mut answer = team.invite(&team.owner, "user4@example.com", &["member"]);
        answer.body["id"] = Value::Null;
        shapes.push(answer);
    }
    assert_eq!(shapes[0].status, 200);
    assert_eq!(shapes[0], shapes[3]);
    assert_eq!(team.messages().len(), 3);
    // The invitation exists. The person can answer it with the identifier.
    team.assert_open();
}

#[test]
fn org_3_a_creation_has_the_rate_class_of_the_routes_that_send() {
    // The creation of the organization has the same class.
    let two = Limit::new(2, Duration::from_mins(1));
    let team = Team::in_world(World::with(
        |_| {},
        |builder| {
            builder.rate_limits(RateLimits {
                send: two,
                ..RateLimits::default()
            })
        },
    ));
    let first = team.invite(&team.owner, "a@example.com", &["member"]);
    assert_eq!(first.status, 200);
    let second = team.invite(&team.owner, "b@example.com", &["member"]);
    assert_eq!(second.code(), (429, "rate_limited"));
    assert_eq!(team.owner.get(&team.world, &team.path("")).status, 200);
}

/// A team with the default limits. Each invitation then comes from a different client address.
struct Senders {
    team: Team,
    count: Cell<u8>,
}

impl Senders {
    fn new() -> Self {
        let limits = |builder: world::Builder| builder.rate_limits(RateLimits::default());
        Self {
            team: Team::in_world(World::with(|_| {}, limits)),
            count: Cell::new(0),
        }
    }

    /// Invites a new person from a new client address.
    fn invite(&self, caller: &Client, roles: &[&str]) -> Answer {
        let n = self.count.get() + 1;
        self.count.set(n);
        self.team.world.address.set([198, 51, 100, n].into());
        let email = format!("person{n}@example.com");
        self.team.invite(caller, &email, roles)
    }
}

#[test]
fn arc_7_org_3_an_inviter_with_many_addresses_gets_rate_limited() {
    let senders = Senders::new();
    let team = &senders.team;
    for _ in 0..3 {
        assert_eq!(senders.invite(&team.owner, &["member"]).status, 200);
    }
    let before = team.world.organization_events().len();
    let refused = senders.invite(&team.owner, &["member"]);
    assert_eq!(refused.code(), LIMITED);
    assert_eq!(team.messages().len(), 3);
    assert_eq!(team.world.organization_events().len(), before);
    let list = team.owner.get(&team.world, &team.path(""));
    assert_eq!(list.body["items"].as_array().unwrap().len(), 3);
    // A different inviter has a different counter.
    assert_eq!(senders.invite(&team.admin, &["member"]).status, 200);
    team.world.advance(60);
    assert_eq!(senders.invite(&team.owner, &["member"]).status, 200);
}

#[test]
fn arc_7_org_3_only_a_request_that_passes_the_rules_counts_for_the_inviter() {
    let senders = Senders::new();
    let team = &senders.team;
    for _ in 0..3 {
        assert_eq!(senders.invite(&team.admin, &["owner"]).code(), DENIED);
        let unknown = senders.invite(&team.admin, &["boss"]);
        assert_eq!(unknown.field(), ("roles", "unknown"));
        assert_eq!(senders.invite(&team.member, &["member"]).code(), DENIED);
    }
    for _ in 0..3 {
        assert_eq!(senders.invite(&team.admin, &["member"]).status, 200);
    }
    assert_eq!(senders.invite(&team.admin, &["member"]).code(), LIMITED);
    // The answer of the rules comes before the answer of the limit.
    assert_eq!(senders.invite(&team.admin, &["owner"]).code(), DENIED);
}

/// The first write of each request meets a change of the roles. Thus the request reads again.
#[test]
fn arc_7_org_3_a_creation_that_reads_again_counts_one_time() {
    let senders = Senders::new();
    let team = &senders.team;
    let (org, admin) = (team.org.parse().unwrap(), team.admin.user);
    let writes = Arc::new(AtomicUsize::new(0));
    let count = writes.clone();
    team.world.before_write(move |store| {
        let roles: &[&str] = match count.fetch_add(1, Ordering::Relaxed) % 4 {
            0 | 1 => &["admin", "member"],
            _ => &["admin"],
        };
        store.replace_roles(org, admin, roles);
    });
    for _ in 0..3 {
        assert_eq!(senders.invite(&team.admin, &["member"]).status, 200);
    }
    assert_eq!(writes.load(Ordering::Relaxed), 6);
    assert_eq!(senders.invite(&team.admin, &["member"]).code(), LIMITED);
    assert_eq!(writes.load(Ordering::Relaxed), 6);
}

#[test]
fn org_3_the_list_needs_invitation_read_and_shows_the_expiry() {
    let team = Team::with_roles(&[("guest", |r| r)]);
    let guest = team.world.client(5);
    team.world.join(&team.org, &guest, &["guest"]);
    let invited = team.invited(&team.owner, &["member"]);
    let one = team.path(&format!("/{}", invited.id));
    for path in [team.path(""), one.clone()] {
        assert_eq!(guest.get(&team.world, &path).code(), DENIED);
        assert_eq!(team.eve.get(&team.world, &path).code(), NOT_FOUND);
    }
    let row = team.admin.get(&team.world, &one);
    assert_eq!(row.body["status"], "pending");
    assert_eq!(row.body["expired"], false);
    let list = team.admin.get(&team.world, &team.path(""));
    assert_eq!(list.body, json!({"items": [row.body]}));
    team.world.advance(7 * DAY);
    let row = team.admin.get(&team.world, &one);
    assert_eq!(row.body["status"], "pending");
    assert_eq!(row.body["expired"], true);
    let path = team.path(&format!("/{}", unknown()));
    assert_eq!(team.admin.get(&team.world, &path).code(), NOT_FOUND);
}

#[test]
fn org_3_an_organization_does_not_show_or_cancel_the_invitation_of_a_different_one() {
    let team = Team::new();
    let invited = team.invited(&team.owner, &["member"]);
    let other = team.eve.create(&team.world, "other");
    let path = format!("/v1/organizations/{other}/invitations/{}", invited.id);
    assert_eq!(team.eve.get(&team.world, &path).code(), NOT_FOUND);
    assert_eq!(team.eve.delete(&team.world, &path).code(), NOT_FOUND);
    let path = format!("/v1/organizations/{other}/invitations");
    let list = team.eve.get(&team.world, &path);
    assert_eq!(list.body, json!({"items": []}));
    team.assert_open();
}

#[test]
fn org_3_only_a_pending_invitation_can_be_canceled() {
    let team = Team::with_roles(&[("inviter", |r| r.allow("invitation", ["create", "read"]))]);
    let bob = team.world.client(5);
    team.world.join(&team.org, &bob, &["inviter"]);
    let cancel = |caller: &Client, id: &str| {
        let answer = caller.delete(&team.world, &team.path(&format!("/{id}")));
        (answer.status, answer.code().1.to_owned())
    };
    let invited = team.invited(&team.owner, &["member"]);
    assert_eq!(cancel(&bob, &invited.id), code(DENIED));
    assert_eq!(cancel(&team.eve, &invited.id), code(NOT_FOUND));
    assert_eq!(cancel(&team.admin, &unknown()), code(NOT_FOUND));
    team.assert_open();
    assert_eq!(cancel(&team.admin, &invited.id).0, 204);
    assert_eq!(team.status(&invited.id), "canceled");
    team.assert_closed(&invited);
    assert_eq!(cancel(&team.admin, &invited.id), code(CONFLICT));
    let accepted = team.invited(&team.owner, &["member"]);
    let answer = team.answer(&team.eve, ACCEPT, &accepted.by_id());
    assert_eq!(answer.0, 200);
    assert_eq!(cancel(&team.admin, &accepted.id), code(CONFLICT));
    assert_eq!(team.status(&accepted.id), "accepted");
}

#[test]
fn org_3_the_person_accepts_with_the_token_or_with_the_identifier() {
    for by_token in [true, false] {
        let team = Team::new();
        let invited = team.invited(&team.admin, &["admin", "member"]);
        let body = if by_token {
            invited.by_token()
        } else {
            invited.by_id()
        };
        let accepted = team.eve.post(&team.world, ACCEPT, &body);
        assert_eq!(accepted.status, 200, "{accepted:?}");
        assert_eq!(accepted.body["id"], team.org);
        assert_eq!(accepted.body["roles"], json!(["admin", "member"]));
        let path = format!("/v1/organizations/{}", team.org);
        assert_eq!(team.eve.get(&team.world, &path).body, accepted.body);
        assert_eq!(team.status(&invited.id), "accepted");
        // The invitation operates one time.
        team.assert_closed(&invited);
    }
}

/// A person who gets a forwarded message cannot join with a different account.
#[test]
fn org_3_a_user_with_a_different_address_cannot_accept_or_reject() {
    let team = Team::new();
    let invited = team.invited(&team.owner, &["owner"]);
    let mallory = team.world.client(5);
    for path in [ACCEPT, REJECT] {
        let by_token = team.answer(&mallory, path, &invited.by_token());
        assert_eq!(by_token, code(DENIED), "{path}");
        let by_id = team.answer(&mallory, path, &invited.by_id());
        assert_eq!(by_id, code(NOT_FOUND), "{path}");
        let unknown = team.answer(&mallory, path, &json!({"id": unknown()}));
        assert_eq!(by_id, unknown, "{path}");
    }
    assert_eq!(team.world.roles(&team.org, &mallory), None);
    let list = mallory.get(&team.world, RECEIVED);
    assert_eq!(list.body, json!({"items": []}));
    team.assert_open();
}

#[test]
fn org_3_a_user_with_no_verified_address_cannot_accept_or_reject() {
    let team = Team::new();
    let bob = team.world.client_with(5, false);
    let answer = team.invite(&team.owner, "user5@example.com", &["member"]);
    let id = answer.body["id"].as_str().unwrap().to_owned();
    let token = link_token(&team.messages()[0]);
    let invited = Invited { id, token };
    for path in [ACCEPT, REJECT] {
        for body in [
            invited.by_token(),
            invited.by_id(),
            json!({"id": unknown()}),
        ] {
            let answer = team.answer(&bob, path, &body);
            assert_eq!(answer, code(NOT_VERIFIED), "{path} {body}");
        }
    }
    assert_eq!(team.world.roles(&team.org, &bob), None);
    assert_eq!(team.status(&invited.id), "pending");
    let list = bob.get(&team.world, RECEIVED);
    assert_eq!(list.body, json!({"items": []}));
}

#[test]
fn org_3_an_answer_has_exactly_one_of_the_token_and_the_identifier() {
    let team = Team::new();
    let invited = team.invited(&team.owner, &["member"]);
    for path in [ACCEPT, REJECT] {
        let both = json!({"token": invited.token, "id": invited.id});
        for body in [json!({}), both, json!({"token": null, "id": null})] {
            let answer = team.eve.post(&team.world, path, &body);
            assert_eq!(answer.code(), (422, "validation_failed"), "{path} {body}");
        }
        let other = format!("pqs_{}", invited.token.strip_prefix("pqc_").unwrap());
        for token in ["", "pqc_x", &invited.id, &other] {
            let answer = team.answer(&team.eve, path, &json!({"token": token}));
            assert_eq!(answer, code(INVALID_TOKEN), "{path} {token}");
        }
        let answer = team.answer(&team.eve, path, &json!({"id": "x"}));
        assert_eq!(answer, code((400, "malformed_request")));
    }
    team.assert_open();
}

#[test]
fn org_3_an_invitation_stops_at_its_expiry_time() {
    let team = Team::new();
    let invited = team.invited(&team.owner, &["member"]);
    team.world.advance(7 * DAY - 1);
    team.assert_open();
    team.world.advance(1);
    team.assert_closed(&invited);
    team.assert_not_member();
}

#[test]
fn org_3_a_member_who_accepts_keeps_the_roles() {
    let team = Team::new();
    let invited = team.invited(&team.owner, &["owner"]);
    team.world.join(&team.org, &team.eve, &["member"]);
    for body in [invited.by_token(), invited.by_id()] {
        let answer = team.answer(&team.eve, ACCEPT, &body);
        assert_eq!(answer, code(TAKEN));
    }
    let expected = Some(vec![String::from("member")]);
    assert_eq!(team.world.roles(&team.org, &team.eve), expected);
}

#[test]
fn org_3_the_invited_person_can_reject() {
    let team = Team::new();
    let invited = team.invited(&team.owner, &["member"]);
    let rejected = team.answer(&team.eve, REJECT, &invited.by_token());
    assert_eq!(rejected.0, 204);
    assert_eq!(team.status(&invited.id), "rejected");
    team.assert_closed(&invited);
    team.assert_not_member();
}

/// The server examines the inviter again at the acceptance. A person who lost a role must not
/// keep a way to add members.
#[test]
fn org_3_an_invitation_does_not_operate_after_the_inviter_loses_the_role() {
    let team = Team::with_roles(&[
        ("inviter", |r| r.allow("invitation", ["create"])),
        ("chief", RoleBuilder::all),
    ]);
    let chief = team.world.client(5);
    team.world.join(&team.org, &chief, &["chief"]);
    let store = &team.world.ports.store;
    let org = team.org.parse().unwrap();
    let set = |roles: &[&str]| store.replace_roles(org, chief.user, roles);
    let invited = team.invited(&chief, &["admin"]);
    team.assert_open();
    // No `invitation:create`, then not each permission of the role, then an unknown role.
    for roles in [["member"].as_slice(), &["inviter"], &["retired"]] {
        set(roles);
        team.assert_closed(&invited);
    }
    set(&["chief"]);
    team.assert_open();
    set(&["owner"]);
    let owner_invitation = team.invited(&chief, &["owner"]);
    team.assert_open();
    // All permissions are not sufficient for the role owner.
    set(&["chief"]);
    team.assert_closed(&owner_invitation);
    team.assert_not_member();
}

#[test]
fn org_3_an_invitation_does_not_operate_after_the_inviter_leaves() {
    let team = Team::new();
    let invited = team.invited(&team.admin, &["member"]);
    let removed = team.owner.remove(&team.world, &team.org, &team.admin);
    assert_eq!(removed.status, 204);
    team.assert_closed(&invited);
    team.assert_not_member();
    // The organization continues to show the invitation.
    assert_eq!(team.status(&invited.id), "pending");
}

#[test]
fn org_3_an_invitation_does_not_operate_after_the_deletion_of_the_inviter() {
    let team = Team::new();
    let invited = team.invited(&team.admin, &["member"]);
    team.world.delete_user(&team.admin);
    team.assert_closed(&invited);
    let purged = team.world.ports.store.purge_user(team.admin.user);
    assert_eq!(now_or_never(purged).unwrap(), Ok(true));
    team.assert_closed(&invited);
    let path = team.path(&format!("/{}", invited.id));
    let row = team.owner.get(&team.world, &path);
    assert_eq!(row.body.get("inviter_id"), None, "{row:?}");
}

#[test]
fn org_3_an_invitation_of_a_deleted_organization_does_not_operate() {
    let team = Team::new();
    let invited = team.invited(&team.owner, &["member"]);
    let path = format!("/v1/organizations/{}", team.org);
    assert_eq!(team.owner.delete(&team.world, &path).status, 204);
    team.assert_closed(&invited);
}

/// A role that the configuration does not have now gives nothing (ACC-1). The store has the
/// invitation from a time when the configuration had the role.
#[test]
fn org_3_an_invitation_with_a_role_that_the_configuration_lost_does_not_operate() {
    let team = Team::new();
    let secret = token::generate(TokenKind::OneTime, &FakeEntropy::with_seed(99)).unwrap();
    let invitation = NewInvitation {
        id: unknown().parse().unwrap(),
        organization: team.org.parse().unwrap(),
        inviter: Authority {
            caller: team.owner.user,
            roles: &[String::from("owner")],
        },
        can_read_members: true,
        email: &Email::new("user4@example.com"),
        roles: &[String::from("retired")],
        token_digest: &token::digest(&secret),
        created_at: team.world.now(),
        expires_at: later(&team.world, 1),
        max_open: 100,
    };
    let written = team.world.ports.store.create_invitation(&invitation);
    assert!(now_or_never(written).unwrap().is_ok());
    team.assert_closed(&Invited {
        id: unknown(),
        token: secret.expose_secret().to_owned(),
    });
    team.assert_not_member();
}

#[test]
fn org_3_an_inviter_who_loses_the_role_before_the_write_adds_no_member() {
    let team = Team::new();
    let invited = team.invited(&team.admin, &["member"]);
    let (org, admin) = (team.org.parse().unwrap(), team.admin.user);
    team.world
        .before_write(move |store| store.replace_roles(org, admin, &["member"]));
    let answer = team.answer(&team.eve, ACCEPT, &invited.by_token());
    assert_eq!(answer, code(INVALID_TOKEN));
    team.assert_not_member();
    assert_eq!(team.status(&invited.id), "pending");
}

/// The owner deletes the organization between the read and the write of the rejection.
#[test]
fn org_3_a_rejection_after_the_deletion_of_the_organization_changes_nothing() {
    for (by_token, expected) in [(true, INVALID_TOKEN), (false, NOT_FOUND)] {
        let team = Team::new();
        let invited = team.invited(&team.owner, &["member"]);
        let before = team.world.organization_events().len();
        let (org, now) = (team.org.parse().unwrap(), team.world.now());
        team.world.before_write(move |store| {
            let deleted = store.delete_organization(org, None, now);
            assert_eq!(now_or_never(deleted).unwrap(), Ok(Written::Done));
        });
        let body = if by_token {
            invited.by_token()
        } else {
            invited.by_id()
        };
        assert_eq!(team.answer(&team.eve, REJECT, &body), code(expected));
        assert_eq!(team.world.organization_events().len(), before);
        let restored = team.world.ports.store.restore_organization(org);
        assert_eq!(now_or_never(restored).unwrap(), Ok(true));
        assert_eq!(team.status(&invited.id), "pending");
    }
}

/// The address of the person changes between the read and the write. Thus each read of this
/// request finds the invitation, and no write can claim it.
#[test]
fn org_3_an_invitation_that_closes_before_the_write_gives_the_answer_of_a_closed_one() {
    for path in [ACCEPT, REJECT] {
        for (by_token, expected) in [(true, INVALID_TOKEN), (false, NOT_FOUND)] {
            let team = Team::new();
            let invited = team.invited(&team.owner, &["member"]);
            let before = team.world.organization_events().len();
            let (eve, now) = (team.eve.user, team.world.now());
            let writes = Arc::new(AtomicUsize::new(0));
            let count = writes.clone();
            team.world.before_write(move |store| {
                count.fetch_add(1, Ordering::Relaxed);
                let email = Email::new("other@example.com");
                let changed = now_or_never(store.set_user_email(eve, &email, now));
                assert!(changed.unwrap().unwrap().is_some());
            });
            let body = if by_token {
                invited.by_token()
            } else {
                invited.by_id()
            };
            assert_eq!(
                team.answer(&team.eve, path, &body),
                code(expected),
                "{path}"
            );
            assert_eq!(writes.load(Ordering::Relaxed), 1, "{path}");
            assert_eq!(team.world.organization_events().len(), before);
            assert_eq!(team.status(&invited.id), "pending");
            team.assert_not_member();
        }
    }
}

#[test]
fn org_3_a_caller_who_loses_the_role_before_the_write_cannot_invite_or_cancel() {
    let team = Team::new();
    let invited = team.invited(&team.owner, &["member"]);
    let (org, admin) = (team.org.parse().unwrap(), team.admin.user);
    team.world
        .before_write(move |store| store.replace_roles(org, admin, &["member"]));
    let answer = team.invite(&team.admin, "new@example.com", &["member"]);
    assert_eq!(answer.code(), DENIED);
    assert_eq!(team.messages().len(), 1);
    team.world.ports.store.replace_roles(org, admin, &["admin"]);
    let path = team.path(&format!("/{}", invited.id));
    assert_eq!(team.admin.delete(&team.world, &path).code(), DENIED);
    team.assert_open();
}

/// The inviter has sufficient roles after each change. Thus one retry completes.
#[test]
fn org_3_an_answer_that_always_meets_a_different_change_gives_conflict() {
    let team = Team::new();
    let invited = team.invited(&team.admin, &["member"]);
    let (org, admin) = (team.org.parse().unwrap(), team.admin.user);
    let mut count = 0;
    team.world.before_write(move |store| {
        count += 1;
        let roles: &[&str] = if count % 2 == 0 {
            &["admin"]
        } else {
            &["admin", "member"]
        };
        store.replace_roles(org, admin, roles);
    });
    let answer = team.answer(&team.eve, ACCEPT, &invited.by_token());
    assert_eq!(answer, code(CONFLICT));
    team.assert_not_member();
    team.world
        .before_write(move |store| store.replace_roles(org, admin, &["admin", "member"]));
    let answer = team.answer(&team.eve, ACCEPT, &invited.by_token());
    assert_eq!(answer.0, 200);
}

#[test]
fn org_3_the_caller_sees_the_open_invitations_to_the_verified_address() {
    let team = Team::new();
    let path = format!("/v1/organizations/{}", team.org);
    let logo = json!({"logo_url": "https://example.com/logo.png"});
    assert_eq!(team.owner.patch(&team.world, &path, &logo).status, 200);
    let invited = team.invited(&team.admin, &["member"]);
    let other = team.invite(&team.owner, "new@example.com", &["member"]);
    assert_eq!(other.status, 200);
    let list = team.eve.get(&team.world, RECEIVED);
    let expected = json!({"items": [{
        "id": invited.id,
        "organization": {
            "id": team.org,
            "name": "Example",
            "slug": "example",
            "logo_url": "https://example.com/logo.png",
        },
        "roles": ["member"],
        "inviter_name": "User 2",
        "created_at": team.world.now(),
        "expires_at": later(&team.world, 7 * 86_400),
    }]});
    assert_eq!(list.body, expected);
}

#[test]
fn api_8_the_invitations_come_in_pages() {
    let team = Team::new();
    let mut ids = Vec::new();
    for n in 0..5 {
        // The identifiers have the sequence of the time.
        team.world.advance(1);
        let answer = team.invite(&team.owner, &format!("p{n}@example.com"), &["member"]);
        ids.push(answer.body["id"].clone());
    }
    let mut found = Vec::new();
    let mut path = team.path("?limit=2");
    loop {
        let page = team.admin.get(&team.world, &path);
        let items = page.body["items"].as_array().unwrap();
        assert!(items.len() <= 2);
        found.extend(items.iter().map(|item| item["id"].clone()));
        let Some(cursor) = page.body["next_cursor"].as_str() else {
            break;
        };
        path = team.path(&format!("?limit=2&cursor={cursor}"));
    }
    assert_eq!(found, ids);
    for path in [team.path(""), RECEIVED.to_owned()] {
        let answer = team.owner.get(&team.world, &format!("{path}?limit=0"));
        assert_eq!(answer.field(), ("limit", "out_of_range"), "{path}");
        let answer = team.owner.get(&team.world, &format!("{path}?cursor=x"));
        assert_eq!(answer.field(), ("cursor", "invalid"), "{path}");
    }
}

/// An invitation that does not operate is not in the list. The next page continues after it.
#[test]
fn api_8_the_received_invitations_come_in_pages() {
    let team = Team::new();
    let mut ids = Vec::new();
    for n in 0..3 {
        team.world.advance(3_600);
        let org = team.owner.create(&team.world, &format!("other-{n}"));
        team.world.join(&org, &team.admin, &["admin"]);
        let path = format!("/v1/organizations/{org}/invitations");
        let body = json!({"email": "user4@example.com", "roles": ["member"]});
        let answer = team.admin.post(&team.world, &path, &body);
        assert_eq!(answer.status, 200);
        ids.push(answer.body["id"].clone());
        if n == 1 {
            let store = &team.world.ports.store;
            store.replace_roles(org.parse().unwrap(), team.admin.user, &["member"]);
        }
    }
    let first = team.eve.get(&team.world, &format!("{RECEIVED}?limit=2"));
    let items = first.body["items"].as_array().unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["id"], ids[0]);
    let cursor = first.body["next_cursor"].as_str().unwrap();
    let second = format!("{RECEIVED}?limit=2&cursor={cursor}");
    let second = team.eve.get(&team.world, &second);
    assert_eq!(second.body["items"][0]["id"], ids[2]);
    assert_eq!(second.body.get("next_cursor"), None);
}

#[test]
fn org_3_the_maintenance_deletes_an_invitation_30_days_after_its_expiry_time() {
    let team = Team::new();
    let invited = team.invited(&team.owner, &["member"]);
    let path = team.path(&format!("/{}", invited.id));
    let run = || {
        now_or_never(team.world.auth.maintenance())
            .unwrap()
            .unwrap();
        team.owner.get(&team.world, &path).status
    };
    team.world.advance(37 * DAY - 1);
    assert_eq!(run(), 200);
    team.world.advance(1);
    assert_eq!(run(), 404);
}

#[test]
fn api_2_a_malformed_identifier_of_an_invitation_gives_malformed_request() {
    let team = Team::new();
    let path = team.path("/x");
    for method in [Method::GET, Method::DELETE] {
        let answer = team.owner.send(&team.world, method, &path, &json!({}));
        assert_eq!(answer.code(), (400, "malformed_request"));
    }
}

#[test]
fn org_3_the_routes_of_the_invited_person_need_a_session() {
    let team = Team::new();
    let invited = team.invited(&team.owner, &["member"]);
    let mut anonymous = team.eve.clone();
    anonymous.secret = String::from("pqs_x");
    for (method, path) in [
        (Method::GET, RECEIVED),
        (Method::POST, ACCEPT),
        (Method::POST, REJECT),
    ] {
        let answer = anonymous.send(&team.world, method, path, &invited.by_token());
        assert_eq!(answer.code(), (401, "unauthenticated"), "{path}");
    }
}

/// Asks the contract of the kernel if an invitation to `email` operates (ARC-5).
fn operates(world: &World, email: &str, token: Option<&str>) -> bool {
    let cx = Cx::new(&world.auth, Caller::default());
    let token = token.map(digest);
    let email = Email::new(email);
    let found = invitation_operates(&cx, &email, token.as_ref());
    now_or_never(found).unwrap().unwrap()
}

fn digest(token: &str) -> TokenDigest {
    token::digest(&SecretToken::parse(TokenKind::OneTime, token).unwrap())
}

#[test]
fn org_3_the_contract_finds_only_an_invitation_to_the_address() {
    let team = Team::new();
    let invited = team.invited(&team.admin, &["member"]);
    let other = team.invite(&team.admin, "user5@example.com", &["member"]);
    assert_eq!(other.status, 200);
    let token = Some(invited.token.as_str());
    let unknown = format!("pqc_{}", "A".repeat(43));
    for (email, token, expected) in [
        ("user4@example.com", token, true),
        ("USER4@Example.com", token, true),
        ("user4@example.com", None, true),
        ("USER4@Example.com", None, true),
        // A different person has an invitation, but not this one.
        ("user5@example.com", token, false),
        ("user4@example.com", Some(unknown.as_str()), false),
        ("user6@example.com", None, false),
        ("user6@example.com", token, false),
    ] {
        let found = operates(&team.world, email, token);
        assert_eq!(found, expected, "{email} {token:?}");
    }
}

#[test]
fn org_3_the_contract_does_not_give_an_invitation_that_does_not_operate() {
    let email = "user4@example.com";
    let ends: [fn(&Team, &str); 4] = [
        |team, id| {
            let path = team.path(&format!("/{id}"));
            assert_eq!(team.owner.delete(&team.world, &path).status, 204);
        },
        |team, _| {
            let org = team.org.as_str();
            let set = team
                .owner
                .set_roles(&team.world, org, &team.admin, &["member"]);
            assert_eq!(set.status, 200);
        },
        |team, _| team.world.advance(7 * DAY),
        |team, _| {
            let path = format!("/v1/organizations/{}", team.org);
            assert_eq!(team.owner.delete(&team.world, &path).status, 204);
        },
    ];
    for (n, end) in ends.into_iter().enumerate() {
        let team = Team::new();
        let invited = team.invited(&team.admin, &["member"]);
        assert!(operates(&team.world, email, Some(&invited.token)));
        end(&team, &invited.id);
        assert!(!operates(&team.world, email, Some(&invited.token)), "{n}");
        assert!(!operates(&team.world, email, None), "{n}");
    }
}

/// The store gives the invitations in pages. The contract continues after a page in which no
/// invitation operates.
#[test]
fn org_3_the_contract_finds_an_invitation_after_many_that_do_not_operate() {
    let team = Team::in_world(World::with(
        |config| config.max_owned = 100,
        |builder| builder,
    ));
    let mut orgs = Vec::new();
    for n in 0..60 {
        team.world.advance(1);
        let org = team.owner.create(&team.world, &format!("other-{n}"));
        team.world.join(&org, &team.admin, &["admin"]);
        let path = format!("/v1/organizations/{org}/invitations");
        let body = json!({"email": "user4@example.com", "roles": ["member"]});
        assert_eq!(team.admin.post(&team.world, &path, &body).status, 200);
        let store = &team.world.ports.store;
        store.replace_roles(org.parse().unwrap(), team.admin.user, &["member"]);
        orgs.push(org);
    }
    assert!(!operates(&team.world, "user4@example.com", None));
    let store = &team.world.ports.store;
    let last = orgs.last().unwrap().parse().unwrap();
    store.replace_roles(last, team.admin.user, &["admin"]);
    assert!(operates(&team.world, "user4@example.com", None));
}

/// An address with no invitation and an address with invitations that do not operate cause the
/// same count of store calls.
#[test]
fn qa_7_the_count_of_the_store_calls_does_not_show_invitations_that_do_not_operate() {
    let team = Team::in_world(World::with(
        |config| config.max_owned = 100,
        |builder| builder,
    ));
    let store = &team.world.ports.store;
    let mut searches = Vec::new();
    for count in 0..50 {
        if count > 0 {
            team.world.advance(1);
            let org = team.owner.create(&team.world, &format!("other-{count}"));
            team.world.join(&org, &team.admin, &["admin"]);
            let path = format!("/v1/organizations/{org}/invitations");
            let body = json!({"email": "user4@example.com", "roles": ["member"]});
            assert_eq!(team.admin.post(&team.world, &path, &body).status, 200);
            store.replace_roles(org.parse().unwrap(), team.admin.user, &["member"]);
        }
        let before = team.world.open_searches();
        assert!(!operates(&team.world, "user4@example.com", None));
        searches.push(team.world.open_searches() - before);
    }
    assert_eq!(searches, [1; 50]);
}

#[test]
fn org_3_the_contract_accepts_the_invitation_for_a_user_with_no_session() {
    let team = Team::new();
    let invited = team.invited(&team.admin, &["member"]);
    let cx = Cx::new(&team.world.auth, Caller::default());
    let token = digest(&invited.token);
    let user = |client: &Client| {
        let found = team.world.ports.store.find_user(client.user);
        now_or_never(found).unwrap().unwrap().unwrap()
    };
    let other = team.world.client(5);
    let refused = now_or_never(accept_invitation(&cx, &user(&other), &token)).unwrap();
    assert_eq!(refused.unwrap_err().code(), ErrorCode::PermissionDenied);
    assert_eq!(team.world.roles(&team.org, &other), None);
    let accepted = now_or_never(accept_invitation(&cx, &user(&team.eve), &token)).unwrap();
    let accepted = accepted.unwrap().unwrap();
    assert_eq!(accepted.to_string(), team.org);
    let roles = team.world.roles(&team.org, &team.eve).unwrap();
    assert_eq!(roles, ["member"]);
    assert_eq!(team.status(&invited.id), "accepted");
}
