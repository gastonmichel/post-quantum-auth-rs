//! The test world of the organizations: an `Auth` value with the fake ports, the feature, the
//! HTTP service, and clients with a session.
#![allow(dead_code, unreachable_pub)]

use core::cell::Cell;
use core::net::IpAddr;
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use core::time::Duration;
use std::sync::{Arc, Mutex};

use http::header::{AUTHORIZATION, CONTENT_TYPE, COOKIE, ORIGIN};
use http::{Method, Request, Response};
use pqauth_core::events::{AuditEvent, EventKind};
use pqauth_core::limits::{Limit, RateLimits};
use pqauth_core::ports::{BoxFuture, Clock as _};
use pqauth_core::session::{
    AuthMethod, MethodRecord, Session, SessionRows, SessionStore as _, Strength,
};
use pqauth_core::store::{Committed, StoreError};
use pqauth_core::user::{TableRows, User, UserStore as _};
use pqauth_core::{Auth, AuthBuilder, BaseUrl, WithStore};
use pqauth_crypto::token::{self, TokenKind};
use pqauth_http::{AuthService, Buffered, ClientAddressSource, PeerAddress};
use pqauth_organizations::store::{
    Acceptance, Answered, Authority, Created, InvitationKey, InvitationStore, Invited,
    MemberPosition, MemberUpdate, Membership, NewInvitation, OpenInvitation, OrganizationChanges,
    OrganizationStore, StoredInvitation, StoredMember, StoredOrganization, Written,
};
use pqauth_organizations::{OrganizationsConfig, OrganizationsFeature};
use pqauth_testkit::{
    FakeEntropy, MemoryEventSink, MemoryStore, TestPorts, fixtures, now_or_never,
};
use pqauth_types::{Email, InvitationId, OrganizationId, SessionId, Timestamp, UserId};
use serde_json::{Value, json};

pub type Builder = AuthBuilder<BaseUrl, WithStore<MemoryStore>>;
type Change = Box<dyn FnMut(&MemoryStore) + Send>;

/// One day in seconds.
pub const DAY: u64 = 86_400;

/// The store in memory, with a change that a different request does between the read and the
/// write of a request (ORG-4).
#[derive(Clone)]
pub struct Racing {
    store: MemoryStore,
    before_write: Arc<Mutex<Option<Change>>>,
    /// The count of the searches for the open invitations to an address.
    open_searches: Arc<AtomicUsize>,
    /// If `true`, a creation of an invitation commits, and then gives the error of a row that is
    /// not readable, as SQLite and D1 do with a corrupt row (STO-3).
    corrupt_rows: Arc<AtomicBool>,
}

impl Racing {
    fn run_change(&self) {
        if let Some(change) = self.before_write.lock().unwrap().as_mut() {
            change(&self.store);
        }
    }
}

type Stored<'a, T> = BoxFuture<'a, Result<T, StoreError>>;

impl OrganizationStore for Racing {
    fn create_organization<'a>(
        &'a self,
        organization: &'a StoredOrganization,
        owner: UserId,
        max_owned: u32,
    ) -> Stored<'a, Created> {
        self.store
            .create_organization(organization, owner, max_owned)
    }
    fn slug_exists<'a>(&'a self, slug: &'a str) -> Stored<'a, bool> {
        self.store.slug_exists(slug)
    }
    fn list_organizations(
        &self,
        user: UserId,
        after: Option<OrganizationId>,
        limit: u32,
    ) -> Stored<'_, Vec<Membership>> {
        self.store.list_organizations(user, after, limit)
    }
    fn find_membership(
        &self,
        organization: OrganizationId,
        user: UserId,
    ) -> Stored<'_, Option<Membership>> {
        self.store.find_membership(organization, user)
    }
    fn list_members(
        &self,
        organization: OrganizationId,
        after: Option<MemberPosition>,
        limit: u32,
    ) -> Stored<'_, Vec<StoredMember>> {
        self.store.list_members(organization, after, limit)
    }
    fn count_members(&self, organization: OrganizationId) -> Stored<'_, u64> {
        self.store.count_members(organization)
    }
    fn find_member(
        &self,
        organization: OrganizationId,
        user: UserId,
    ) -> Stored<'_, Option<StoredMember>> {
        self.store.find_member(organization, user)
    }
    fn list_owners(&self, organization: OrganizationId) -> Stored<'_, Vec<User>> {
        self.store.list_owners(organization)
    }
    fn update_organization<'a>(
        &'a self,
        organization: OrganizationId,
        authority: Authority<'a>,
        changes: &'a OrganizationChanges,
        now: Timestamp,
    ) -> Stored<'a, Written> {
        self.run_change();
        self.store
            .update_organization(organization, authority, changes, now)
    }
    fn update_member<'a>(&'a self, update: &'a MemberUpdate<'a>) -> Stored<'a, Written> {
        self.run_change();
        self.store.update_member(update)
    }
    fn delete_organization<'a>(
        &'a self,
        organization: OrganizationId,
        authority: Option<Authority<'a>>,
        now: Timestamp,
    ) -> Stored<'a, Written> {
        self.run_change();
        self.store.delete_organization(organization, authority, now)
    }
    fn restore_organization(&self, organization: OrganizationId) -> Stored<'_, bool> {
        self.store.restore_organization(organization)
    }
    fn organization_is_active(&self, organization: OrganizationId) -> Stored<'_, bool> {
        self.store.organization_is_active(organization)
    }
    fn count_organization_purge(
        &self,
        organization: OrganizationId,
    ) -> Stored<'_, Option<Vec<TableRows>>> {
        self.store.count_organization_purge(organization)
    }
    fn purge_organization(
        &self,
        organization: OrganizationId,
        deleted_before: Option<Timestamp>,
    ) -> Stored<'_, bool> {
        self.store.purge_organization(organization, deleted_before)
    }
    fn list_deleted_organizations(
        &self,
        before: Timestamp,
        after: Option<OrganizationId>,
        limit: u32,
    ) -> Stored<'_, Vec<OrganizationId>> {
        self.store.list_deleted_organizations(before, after, limit)
    }
    fn set_session_organization(
        &self,
        session: SessionId,
        organization: OrganizationId,
    ) -> Stored<'_, bool> {
        self.store.set_session_organization(session, organization)
    }
    fn clear_session_organization(&self, session: SessionId) -> Stored<'_, ()> {
        self.store.clear_session_organization(session)
    }
    fn find_session_organization(&self, session: SessionId) -> Stored<'_, Option<OrganizationId>> {
        self.store.find_session_organization(session)
    }
}

impl InvitationStore for Racing {
    fn create_invitation<'a>(&'a self, new: &'a NewInvitation<'a>) -> Stored<'a, Invited> {
        self.run_change();
        Box::pin(async move {
            let invited = self.store.create_invitation(new).await?;
            let corrupt = self.corrupt_rows.load(Ordering::SeqCst);
            match invited {
                Invited::Done { .. } if corrupt => Err(StoreError::InvalidRow),
                invited => Ok(invited),
            }
        })
    }
    fn create_invitation_committed<'a>(
        &'a self,
        new: &'a NewInvitation<'a>,
    ) -> Stored<'a, Committed<Invited>> {
        self.run_change();
        Box::pin(async move {
            let invited = self.store.create_invitation(new).await?;
            let corrupt = self.corrupt_rows.load(Ordering::SeqCst);
            Ok(match invited {
                // The identifier of the replaced invitation is not readable.
                Invited::Done { .. } if corrupt => Committed::new(
                    Invited::Done { replaced: None },
                    Err(StoreError::InvalidRow),
                ),
                invited => Committed::readable(invited),
            })
        })
    }
    fn list_invitations(
        &self,
        organization: OrganizationId,
        after: Option<InvitationId>,
        limit: u32,
    ) -> Stored<'_, Vec<StoredInvitation>> {
        self.store.list_invitations(organization, after, limit)
    }
    fn find_invitation(
        &self,
        organization: OrganizationId,
        invitation: InvitationId,
    ) -> Stored<'_, Option<StoredInvitation>> {
        self.store.find_invitation(organization, invitation)
    }
    fn cancel_invitation<'a>(
        &'a self,
        organization: OrganizationId,
        invitation: InvitationId,
        authority: Authority<'a>,
    ) -> Stored<'a, Answered> {
        self.run_change();
        self.store
            .cancel_invitation(organization, invitation, authority)
    }
    fn find_open_invitation<'a>(
        &'a self,
        key: InvitationKey<'a>,
        now: Timestamp,
    ) -> Stored<'a, Option<OpenInvitation>> {
        self.store.find_open_invitation(key, now)
    }
    fn list_open_invitations<'a>(
        &'a self,
        email: &'a Email,
        now: Timestamp,
        after: Option<InvitationId>,
        limit: u32,
    ) -> Stored<'a, Vec<OpenInvitation>> {
        self.open_searches.fetch_add(1, Ordering::SeqCst);
        self.store.list_open_invitations(email, now, after, limit)
    }
    fn accept_invitation<'a>(&'a self, acceptance: &'a Acceptance<'a>) -> Stored<'a, Answered> {
        self.run_change();
        self.store.accept_invitation(acceptance)
    }
    fn reject_invitation(
        &self,
        invitation: InvitationId,
        user: UserId,
        now: Timestamp,
    ) -> Stored<'_, bool> {
        self.run_change();
        self.store.reject_invitation(invitation, user, now)
    }
    fn delete_expired_invitations(&self, before: Timestamp, limit: u32) -> Stored<'_, u64> {
        self.store.delete_expired_invitations(before, limit)
    }
}

pub struct World {
    pub ports: TestPorts,
    pub auth: Auth,
    pub service: AuthService,
    pub events: MemoryEventSink,
    /// The client address of each request.
    pub address: Cell<IpAddr>,
    racing: Racing,
}

impl World {
    pub fn new() -> Self {
        Self::with(|_| {}, |builder| builder)
    }

    /// Makes a world with a change of the configuration and of the builder.
    pub fn with(
        change: impl FnOnce(&mut OrganizationsConfig),
        configure: impl FnOnce(Builder) -> Builder,
    ) -> Self {
        let mut config = OrganizationsConfig::default();
        change(&mut config);
        let ports = TestPorts::new();
        let events = MemoryEventSink::new();
        let racing = Racing {
            store: ports.store.clone(),
            before_write: Arc::default(),
            open_searches: Arc::default(),
            corrupt_rows: Arc::default(),
        };
        let many = Limit::new(1_000, Duration::from_mins(1));
        let builder = pqauth_testkit::builder(&ports)
            .unwrap()
            .entropy(FakeEntropy::with_seed(1))
            .event_sink(events.clone())
            .rate_limits(RateLimits {
                send: many,
                default: many,
                ..RateLimits::default()
            })
            .feature(OrganizationsFeature::new(config, racing.clone()));
        let auth = configure(builder).build().unwrap();
        let service = AuthService::builder(auth.clone())
            .client_address(ClientAddressSource::Socket)
            .mount("/auth")
            .build()
            .unwrap();
        Self {
            ports,
            auth,
            service,
            events,
            address: Cell::new("192.0.2.10".parse().unwrap()),
            racing,
        }
    }

    /// Runs `change` before each change of an organization or a member, after its read.
    pub fn before_write(&self, change: impl FnMut(&MemoryStore) + Send + 'static) {
        *self.racing.before_write.lock().unwrap() = Some(Box::new(change));
    }

    /// After this call, a creation of an invitation commits, and then gives the error of a row
    /// that is not readable (STO-3).
    pub fn corrupt_rows(&self) {
        self.racing.corrupt_rows.store(true, Ordering::SeqCst);
    }

    /// Gives the count of the searches for the open invitations to an address (QA-7).
    pub fn open_searches(&self) -> usize {
        self.racing.open_searches.load(Ordering::SeqCst)
    }

    pub fn now(&self) -> Timestamp {
        let micros = i64::try_from(self.ports.clock.now().as_micros()).unwrap();
        Timestamp::from_unix_micros(micros).unwrap()
    }

    pub fn advance(&self, seconds: u64) {
        self.ports.clock.advance(Duration::from_secs(seconds));
    }

    /// Writes the user `n` with a verified address, and gives a client with a fresh session.
    pub fn client(&self, n: u8) -> Client {
        self.client_with(n, true)
    }

    pub fn client_with(&self, n: u8, verified: bool) -> Client {
        let user = fixtures::user_id(n);
        self.ports.store.insert_user(User {
            id: user,
            email: Some(Email::new(format!("user{n}@example.com"))),
            email_verified_at: verified.then(|| self.now()),
            name: Some(format!("User {n}")),
        });
        self.session(user, n)
    }

    /// Writes a new fresh session of `user`, which lives 1,000 days.
    pub fn session(&self, user: UserId, n: u8) -> Client {
        let now = self.now();
        let seed = u64::try_from(now.unix_micros()).unwrap() + u64::from(n);
        let secret = token::generate(TokenKind::Session, &FakeEntropy::with_seed(seed)).unwrap();
        let by = i64::try_from(1_000 * DAY).unwrap() * 1_000_000;
        let later = Timestamp::from_unix_micros(now.unix_micros() + by).unwrap();
        let session = Session {
            id: SessionId::new(now, [n; 10]).unwrap(),
            user_id: user,
            created_at: now,
            last_seen_at: now,
            idle_expires_at: later,
            absolute_expires_at: later,
            authenticated_at: now,
            assurance: 1,
            fresh_assurance: 1,
            classical: false,
            persistent: true,
            ip: None,
            user_agent: None,
        };
        let rows = SessionRows {
            token_digest: token::digest(&secret),
            methods: vec![MethodRecord {
                method: AuthMethod::Password,
                strength: Strength::Symmetric,
                at: now,
            }],
            session: session.clone(),
        };
        now_or_never(self.ports.store.create_session(&rows))
            .unwrap()
            .unwrap();
        Client {
            user,
            session: session.id,
            secret: secret.expose_secret().to_owned(),
        }
    }

    /// Writes the membership of `client` with `roles`.
    pub fn join(&self, org: &str, client: &Client, roles: &[&str]) {
        let organization = org.parse().unwrap();
        let store = &self.ports.store;
        store.insert_membership(organization, client.user, roles, self.now());
    }

    /// Gives the roles of `client`, or `None` for a user who is not a member.
    pub fn roles(&self, org: &str, client: &Client) -> Option<Vec<String>> {
        let found = self
            .ports
            .store
            .find_member(org.parse().unwrap(), client.user);
        let found = now_or_never(found).unwrap().unwrap();
        found.map(|member| member.roles)
    }

    pub fn delete_user(&self, client: &Client) {
        let deleted = self.ports.store.delete_user(client.user, self.now());
        assert_eq!(now_or_never(deleted).unwrap(), Ok(true));
    }

    pub fn send(&self, mut request: Request<Buffered>) -> Response<Buffered> {
        request
            .extensions_mut()
            .insert(PeerAddress(self.address.get()));
        now_or_never(self.service.handle(request)).expect("the request waits for nothing")
    }

    /// Sends a request with an API key, as a script does.
    pub fn with_key(&self, method: Method, path: &str, key: &str, body: &Value) -> Answer {
        let request = Request::builder()
            .method(method)
            .uri(format!("/auth{path}"))
            .header(CONTENT_TYPE, "application/json")
            .header(AUTHORIZATION, format!("Bearer {key}"));
        let body = Buffered::from(body.to_string().into_bytes());
        Answer::of(&self.send(request.body(body).unwrap()))
    }

    /// Gives the kinds of the events since the last call.
    pub fn new_events(&self, seen: &mut usize) -> Vec<AuditEvent> {
        let all = self.events.events();
        let new = all[*seen..].to_vec();
        *seen = all.len();
        new
    }

    /// Gives the events about organizations and members.
    pub fn organization_events(&self) -> Vec<AuditEvent> {
        let mut events = self.events.events();
        events.retain(|event| {
            matches!(
                event.kind,
                EventKind::OrganizationCreated
                    | EventKind::OrganizationChanged
                    | EventKind::OrganizationDeleted
                    | EventKind::OrganizationRestored
                    | EventKind::OrganizationPurged
                    | EventKind::MemberAdded(_)
                    | EventKind::MemberRemoved(_)
                    | EventKind::MemberRolesChanged(_)
                    | EventKind::InvitationCreated(_)
                    | EventKind::InvitationCanceled(_)
                    | EventKind::InvitationAccepted(_)
                    | EventKind::InvitationRejected(_)
            )
        });
        events
    }
}

/// A client with a session.
#[derive(Clone)]
pub struct Client {
    pub user: UserId,
    pub session: SessionId,
    pub secret: String,
}

impl Client {
    /// Sends a request with the session cookie, as a browser of the application does.
    pub fn send(&self, world: &World, method: Method, path: &str, body: &Value) -> Answer {
        let request = Request::builder()
            .method(method)
            .uri(format!("/auth{path}"))
            .header(CONTENT_TYPE, "application/json")
            .header(ORIGIN, fixtures::BASE_URL)
            .header("sec-fetch-site", "same-origin")
            .header(COOKIE, format!("__Host-pqauth.session={}", self.secret));
        let body = Buffered::from(body.to_string().into_bytes());
        Answer::of(&world.send(request.body(body).unwrap()))
    }

    pub fn get(&self, world: &World, path: &str) -> Answer {
        self.send(world, Method::GET, path, &json!({}))
    }

    pub fn post(&self, world: &World, path: &str, body: &Value) -> Answer {
        self.send(world, Method::POST, path, body)
    }

    pub fn patch(&self, world: &World, path: &str, body: &Value) -> Answer {
        self.send(world, Method::PATCH, path, body)
    }

    pub fn put(&self, world: &World, path: &str, body: &Value) -> Answer {
        self.send(world, Method::PUT, path, body)
    }

    pub fn delete(&self, world: &World, path: &str) -> Answer {
        self.send(world, Method::DELETE, path, &json!({}))
    }

    /// Creates the organization with the slug `slug`, and gives its identifier.
    pub fn create(&self, world: &World, slug: &str) -> String {
        let body = json!({"name": "Example", "slug": slug});
        let answer = self.post(world, "/v1/organizations", &body);
        assert_eq!(answer.status, 200, "{answer:?}");
        answer.body["id"].as_str().unwrap().to_owned()
    }

    /// Sets the roles of `member`.
    pub fn set_roles(&self, world: &World, org: &str, member: &Self, roles: &[&str]) -> Answer {
        let path = member_path(org, member);
        self.patch(world, &path, &json!({"roles": roles}))
    }

    pub fn remove(&self, world: &World, org: &str, member: &Self) -> Answer {
        self.delete(world, &member_path(org, member))
    }

    pub fn leave(&self, world: &World, org: &str) -> Answer {
        let path = format!("/v1/organizations/{org}/leave");
        self.post(world, &path, &json!({}))
    }
}

pub fn member_path(org: &str, member: &Client) -> String {
    format!("/v1/organizations/{org}/members/{}", member.user)
}

/// The status and the JSON body of a response.
#[derive(Debug, Clone, PartialEq)]
pub struct Answer {
    pub status: u16,
    pub body: Value,
}

impl Answer {
    pub fn of(response: &Response<Buffered>) -> Self {
        let bytes = response.body().bytes();
        Self {
            status: response.status().as_u16(),
            body: serde_json::from_slice(bytes).unwrap_or_default(),
        }
    }

    pub fn code(&self) -> (u16, &str) {
        (self.status, self.body["code"].as_str().unwrap_or_default())
    }

    /// Gives the field and the code of the first field error of a `validation_failed`.
    pub fn field(&self) -> (&str, &str) {
        assert_eq!(self.code(), (422, "validation_failed"), "{:?}", self.body);
        let error = &self.body["errors"][0];
        (
            error["field"].as_str().unwrap_or_default(),
            error["code"].as_str().unwrap_or_default(),
        )
    }
}

pub const NOT_FOUND: (u16, &str) = (404, "not_found");
pub const DENIED: (u16, &str) = (403, "permission_denied");
pub const CONFLICT: (u16, &str) = (409, "conflict");
pub const TAKEN: (u16, &str) = (409, "already_exists");
pub const REAUTHENTICATE: (u16, &str) = (403, "reauthentication_required");

/// The method, the path and a correct body of each route that names an organization.
pub fn organization_routes(org: &str, member: &Client) -> Vec<(Method, String, Value)> {
    let path = |rest: &str| format!("/v1/organizations/{org}{rest}");
    let one = format!("/members/{}", member.user);
    // No organization of a test has this identifier.
    let at = Timestamp::from_unix_micros(0).unwrap();
    let invitation = InvitationId::new(at, [9; 10]).unwrap();
    let invitation = format!("/invitations/{invitation}");
    vec![
        (Method::GET, path(""), json!({})),
        (Method::PATCH, path(""), json!({"name": "New"})),
        (Method::GET, path("/members"), json!({})),
        (Method::GET, path("/members/count"), json!({})),
        (Method::GET, path(&one), json!({})),
        (Method::PATCH, path(&one), json!({"roles": ["member"]})),
        (Method::DELETE, path(&one), json!({})),
        (Method::POST, path("/leave"), json!({})),
        (
            Method::POST,
            path("/permissions/check"),
            json!({"permissions": ["member:read"]}),
        ),
        (
            Method::PUT,
            String::from("/v1/session/organization"),
            json!({"organization_id": org}),
        ),
        (
            Method::POST,
            path("/invitations"),
            json!({"email": "new@example.com", "roles": ["member"]}),
        ),
        (Method::GET, path("/invitations"), json!({})),
        (Method::GET, path(&invitation), json!({})),
        (Method::DELETE, path(&invitation), json!({})),
        (Method::DELETE, path(""), json!({})),
    ]
}
