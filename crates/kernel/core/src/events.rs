//! The audit events and the `EventSink` port (PLT-2, ARC-8).
//!
//! Each action that is important for security emits a typed event to the
//! sink of the application. pqauth does not store the events. An event never
//! contains a secret: no password, no token and no key material.

use core::fmt;
use core::future::poll_fn;
use core::net::IpAddr;
use core::task::Poll;
use core::time::Duration;

use pqauth_types::{
    ApiKeyId, ChallengeId, InvitationId, OAuthClientId, OAuthGrantId, OAuthResourceId, PasskeyId,
    SessionId, Timestamp, UserId,
};
use serde::Serialize;

use crate::bearer::Bearer;
pub use crate::bearer::Principal;
use crate::context::Cx;
use crate::hooks::HookName;
use crate::kernel::now;
use crate::limits::LimitScope;
use crate::ports::{BoxFuture, MaybeSend, MaybeSync};
use crate::session::AuthMethod;

/// The time limit of one call to the sink (PLT-2). It is the same as the limit of a hook (ARC-8).
pub const SINK_TIME_LIMIT: Duration = Duration::from_secs(2);

/// The port that receives the audit events (PLT-2).
///
/// The kernel calls the sink in the request and waits for it, with a time
/// limit of [`SINK_TIME_LIMIT`]. A failure of the sink does not fail the
/// request. A sink that does not answer in time counts as a failure. The
/// kernel counts the failures: [`Auth::sink_failures`](crate::Auth::sink_failures).
pub trait EventSink: MaybeSend + MaybeSync {
    /// Receives one event.
    fn record<'a>(&'a self, event: &'a AuditEvent) -> BoxFuture<'a, Result<(), SinkError>>;
}

/// The sink did not keep an event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SinkError;

impl fmt::Display for SinkError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the event sink did not keep the event")
    }
}

impl std::error::Error for SinkError {}

/// One audit event (PLT-2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AuditEvent {
    /// The time of the event.
    pub at: Timestamp,
    /// The kind of the event, with its small typed payload.
    pub kind: EventKind,
    /// The outcome.
    pub outcome: Outcome,
    /// Who did the action.
    pub actor: Actor,
    /// The principal that the action is about, if there is one. For an event about owned
    /// data, it is the owner.
    pub subject: Option<Principal>,
    /// The method of a sign-in or of a challenge, if there is one.
    pub method: Option<AuthMethod>,
    /// The address of the client, if the kernel knows it.
    pub client_address: Option<IpAddr>,
    /// The raw text of the `User-Agent` header, if the request had one.
    pub user_agent: Option<String>,
    /// The identifier of the request, if the binding gave one.
    pub request_id: Option<String>,
}

/// The kind of an audit event, with its payload (PLT-2).
///
/// The features add the kinds of their actions when they come: for example
/// a changed password, a changed factor, a new key or a changed role.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum EventKind {
    /// A sign-in completed or failed.
    SignIn,
    /// The server issued a challenge.
    ChallengeIssued(ChallengeId),
    /// An answer to a challenge failed.
    ChallengeFailed(ChallengeId),
    /// pqauth created a session.
    SessionCreated(SessionId),
    /// pqauth revoked a session.
    SessionRevoked(SessionId),
    /// pqauth created a user (ARC-12, ARC-13).
    UserCreated,
    /// pqauth deleted a user: a soft delete (STO-19, CRD-10).
    UserDeleted,
    /// pqauth restored a deleted user (STO-19, CRD-10).
    UserRestored,
    /// pqauth purged a deleted user (STO-19, CRD-10).
    UserPurged,
    /// A person signed up with the address of a deleted account (CRD-1). The server sent
    /// no message. The application decides what to do.
    SignUpForDeletedAccount,
    /// The email address of a user changed (CRD-6).
    EmailChanged,
    /// An identity of a provider was linked to the user (OAC-5).
    IdentityLinked,
    /// An identity of a provider was unlinked from the user (OAC-5).
    IdentityUnlinked,
    /// An alert: the maintenance call did not purge a deleted user, because a row of the
    /// application references it with `ON DELETE RESTRICT` (STO-9, STO-19). The user stays.
    PurgeBlocked,
    /// An alert: the maintenance call did not purge a deleted user, because the
    /// `user_purging` hook refused or failed for that user (STO-9, STO-19, ARC-8). The user
    /// stays.
    PurgeRefused,
    /// The user said "this was not me" for a sign-in on an unknown browser (SES-11, SES-12).
    SignInDenied,
    /// A hook failed or did not answer in its time limit (ARC-8).
    HookFailed(HookName),
    /// A listener of a kernel event failed after the write (ARC-8). The request did not fail.
    ListenerFailed,
    /// A rate limit or the lock stopped a request (ARC-7).
    RateLimited(LimitScope),
    /// Wrong passwords locked password sign-in for an identifier (ARC-7).
    /// The application can send the notice to the user from this event.
    SignInLocked,
    /// The key-value store is not available. The instance uses its own counters (STO-8).
    KeyValueUnavailable,
    /// The application removed the second factors of a user (TFA-4).
    SecondFactorRemoved,
    /// Wrong answers to second factors stopped second-factor verification for a user
    /// (TFA-7). The kernel also sends the notice `SecondFactorAttempts`.
    SecondFactorLocked,
    /// pqauth created a signing key: the first key, or the new key of a rotation (TOK-2).
    /// The value is the `kid`, which is public.
    SigningKeyCreated(String),
    /// An emergency revocation removed a signing key from the key set (TOK-2).
    /// The value is the `kid`, which is public.
    SigningKeyRevoked(String),
    /// A user created an API key (AKY-1). The value never has the secret.
    ApiKeyCreated(KeyChange),
    /// A user changed the name, the scopes, the limit or the expiry of an API key (AKY-1).
    ApiKeyChanged(KeyChange),
    /// A user revoked an API key (AKY-1).
    ApiKeyRevoked(KeyChange),
    /// A user registered a passkey (PKY-9). The user is the subject. The value never has the
    /// name of the passkey.
    PasskeyCreated(PasskeyChange),
    /// A user changed the name of a passkey (PKY-9).
    PasskeyChanged(PasskeyChange),
    /// A user deleted a passkey (PKY-9).
    PasskeyDeleted(PasskeyChange),
    /// The signature counter of a passkey went backward or stayed at a sign-in (PKY-10). The
    /// passkey can be a clone. The user is the subject.
    PasskeyCloneSuspected(PasskeyChange),
    /// A user created an organization (ORG-1). The organization is the subject of this event
    /// and of each event below.
    OrganizationCreated,
    /// The name, the slug or the logo of an organization changed (ORG-1).
    OrganizationChanged,
    /// pqauth deleted an organization: a soft delete (ORG-4, STO-19).
    OrganizationDeleted,
    /// pqauth restored a deleted organization (ORG-4, STO-19).
    OrganizationRestored,
    /// pqauth purged a deleted organization (ORG-4, STO-19).
    OrganizationPurged,
    /// A user became a member of an organization (ORG-1).
    MemberAdded(MemberChange),
    /// A member left an organization, or a different member removed the member (ORG-4).
    MemberRemoved(MemberChange),
    /// The roles of a member changed (ORG-4).
    MemberRolesChanged(MemberChange),
    /// A member invited a person to an organization (ORG-3). The event never has the address
    /// or the token.
    InvitationCreated(InvitationChange),
    /// A member canceled an invitation, or a new invitation replaced it (ORG-3).
    InvitationCanceled(InvitationChange),
    /// The invited person accepted an invitation (ORG-3). pqauth also emits `MemberAdded`.
    InvitationAccepted(InvitationChange),
    /// The invited person rejected an invitation (ORG-3).
    InvitationRejected(InvitationChange),
    /// The global roles of a user changed (ADM-1).
    GlobalRolesChanged(GlobalRolesChange),
    /// An administrator changed the data of a user (ADM-1). The event has only the names of
    /// the fields.
    UserChanged(UserChange),
    /// An administrator disabled the account of a user (ADM-2). The event never has the reason.
    UserBanned(UserBan),
    /// An administrator ended the ban of a user (ADM-2).
    UserUnbanned,
    /// An administrator sent a link to set a password to a user (ADM-4). The event never has the
    /// address or the token.
    PasswordResetSent,
    /// An administrator revoked all the sessions of a user (ADM-4). The event also occurs if the
    /// user had no session. Each deleted session also has its event `SessionRevoked`.
    UserSessionsRevoked,
    /// A client of the OAuth provider was created (OAP-11). A client is not a principal, thus
    /// this event and each event below have no subject. They never have a secret.
    #[serde(rename = "oauth_client_created")]
    OAuthClientCreated(OAuthClientChange),
    /// The data of a client of the OAuth provider changed (OAP-11).
    #[serde(rename = "oauth_client_changed")]
    OAuthClientChanged(OAuthClientChange),
    /// A client of the OAuth provider got a new secret. The old secret does not operate
    /// (OAP-11).
    #[serde(rename = "oauth_client_secret_rotated")]
    OAuthClientSecretRotated(OAuthClientChange),
    /// A client of the OAuth provider was deleted (OAP-11).
    #[serde(rename = "oauth_client_deleted")]
    OAuthClientDeleted(OAuthClientChange),
    /// A resource of the OAuth provider was created (OAP-11).
    #[serde(rename = "oauth_resource_created")]
    OAuthResourceCreated(OAuthResourceChange),
    /// The data of a resource of the OAuth provider changed (OAP-11).
    #[serde(rename = "oauth_resource_changed")]
    OAuthResourceChanged(OAuthResourceChange),
    /// A resource of the OAuth provider was deleted (OAP-11).
    #[serde(rename = "oauth_resource_deleted")]
    OAuthResourceDeleted(OAuthResourceChange),
    /// A user gave a client of the OAuth provider a consent, or added scopes to one (OAP-7).
    /// The subject is the user. The scopes are the scopes of the decision.
    ConsentGranted(OAuthConsentChange),
    /// A user removed the consent of a client of the OAuth provider (OAP-7). The subject is
    /// the user. The scopes are the scopes of the removed consent.
    ConsentRevoked(OAuthConsentChange),
    /// A client of the OAuth provider sent a refresh token again after the time for a repeated
    /// request (OAP-12). The server revoked the grant. The subject is the user. The event never
    /// has the token.
    RefreshTokenReused(OAuthGrantChange),
    /// A client of the OAuth provider revoked a refresh token (OAP-13). The grant and all its
    /// tokens stopped. The subject is the user. The event never has the token.
    #[serde(rename = "oauth_grant_revoked")]
    OAuthGrantRevoked(OAuthGrantChange),
}

/// The client of an event of the OAuth provider (OAP-11).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OAuthClientChange {
    /// The identifier of the client.
    pub client_id: OAuthClientId,
    /// The names of the changed fields. The list is empty if the event is not a change.
    pub fields: Vec<&'static str>,
}

/// The resource of an event of the OAuth provider (OAP-11).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OAuthResourceChange {
    /// The identifier of the row of the resource.
    pub resource_id: OAuthResourceId,
    /// The names of the changed fields. The list is empty if the event is not a change.
    pub fields: Vec<&'static str>,
}

/// The consent of an event of the OAuth provider (OAP-7).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OAuthConsentChange {
    /// The identifier of the client.
    pub client_id: OAuthClientId,
    /// The identifier of the row of the resource. `None` if the resource is the issuer.
    pub resource_id: Option<OAuthResourceId>,
    /// The names of the scopes, in alphabetical sequence.
    pub scopes: Vec<String>,
}

/// The grant of an event of the OAuth provider (OAP-12).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OAuthGrantChange {
    /// The identifier of the client.
    pub client_id: OAuthClientId,
    /// The identifier of the grant.
    pub grant_id: OAuthGrantId,
}

/// The global roles of a user before and after a change (ADM-1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GlobalRolesChange {
    /// The names of the roles before the change, in alphabetical sequence.
    pub before: Vec<String>,
    /// The names of the roles after the change, in alphabetical sequence.
    pub after: Vec<String>,
}

/// The change of the data of a user (ADM-1). The values are personal data, thus they are not
/// here.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UserChange {
    /// The names of the changed fields.
    pub fields: Vec<&'static str>,
}

/// The ban of an event (ADM-2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct UserBan {
    /// The end time of the ban, or `None` with no end time.
    pub expires_at: Option<Timestamp>,
}

/// The invitation of an event (ORG-3). The organization is the subject of the event (PLT-2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct InvitationChange {
    /// The identifier of the invitation.
    pub invitation_id: InvitationId,
}

/// The member of an event (ORG-1). The organization is the subject of the event (PLT-2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct MemberChange {
    /// The identifier of the member.
    pub user_id: UserId,
}

/// The API key of an event (AKY-1). The owner of the key is the subject of the event (PLT-2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct KeyChange {
    /// The identifier of the key.
    pub key_id: ApiKeyId,
}

/// The passkey of an event (PKY-9). The user of the passkey is the subject of the event
/// (PLT-2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct PasskeyChange {
    /// The identifier of the passkey.
    pub passkey_id: PasskeyId,
    /// The COSE identifier of the algorithm (PKY-2).
    pub algorithm: i32,
}

/// The outcome of the action of an event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    /// The action completed.
    Success,
    /// The action failed, or the kernel refused it.
    Failure,
}

/// Who did the action of an event (PLT-2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(tag = "type", content = "id", rename_all = "snake_case")]
#[non_exhaustive]
pub enum Actor {
    /// A caller with no session.
    Anonymous,
    /// A user.
    User(UserId),
    /// An administrator.
    Administrator(UserId),
    /// An API key (AKY-1). The kernel sets it for each request with a key.
    ApiKey(ApiKeyId),
    /// pqauth itself.
    System,
}

/// An event before the kernel adds the time and the data of the request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Event {
    kind: EventKind,
    outcome: Outcome,
    actor: Option<Actor>,
    subject: Option<Principal>,
    method: Option<AuthMethod>,
}

impl Event {
    /// Makes an event of `kind` with `outcome`.
    ///
    /// The default actor is [`Actor::System`] for a server-side call (PLT-2). Else it is
    /// the user of the session of the request or its API key, or [`Actor::Anonymous`] with
    /// no credential. In a context of [`Cx::administrator`], it is the administrator.
    #[must_use]
    pub fn new(kind: EventKind, outcome: Outcome) -> Self {
        Self {
            kind,
            outcome,
            actor: None,
            subject: None,
            method: None,
        }
    }

    /// Sets the actor.
    #[must_use]
    pub fn actor(mut self, actor: Actor) -> Self {
        self.actor = Some(actor);
        self
    }

    /// Sets the subject: a user, or a principal of a different kind.
    #[must_use]
    pub fn subject(mut self, principal: impl Into<Principal>) -> Self {
        self.subject = Some(principal.into());
        self
    }

    /// Sets the method.
    #[must_use]
    pub fn method(mut self, method: AuthMethod) -> Self {
        self.method = Some(method);
        self
    }
}

/// Gives `event` to the sink of the application, with the time and the data of the request (PLT-2).
///
/// This function does not fail. When the sink fails, the kernel counts the failure.
pub async fn record(cx: &Cx<'_>, event: Event) {
    let auth = cx.auth();
    let Some(sink) = auth.event_sink() else {
        return;
    };
    let Ok(at) = now(auth) else {
        auth.count_sink_failure();
        return;
    };
    let caller = cx.caller();
    let actor = event.actor.unwrap_or_else(|| {
        if cx.is_system() {
            return Actor::System;
        }
        if let Some(administrator) = cx.administrator_id() {
            return Actor::Administrator(administrator);
        }
        if let Some(Bearer::ApiKey { key_id, .. }) = cx.bearer() {
            return Actor::ApiKey(*key_id);
        }
        cx.session()
            .map_or(Actor::Anonymous, |resolved| Actor::User(resolved.user.id))
    });
    let audit = AuditEvent {
        at,
        kind: event.kind,
        outcome: event.outcome,
        actor,
        subject: event.subject,
        method: event.method,
        client_address: caller.client_address,
        user_agent: caller.user_agent.clone(),
        request_id: caller.request_id.clone(),
    };
    let mut call = sink.record(&audit);
    let mut limit = auth.timer().sleep(SINK_TIME_LIMIT);
    let kept = poll_fn(|context| {
        if let Poll::Ready(answer) = call.as_mut().poll(context) {
            return Poll::Ready(answer.is_ok());
        }
        limit.as_mut().poll(context).map(|()| false)
    })
    .await;
    if !kept {
        auth.count_sink_failure();
    }
}
