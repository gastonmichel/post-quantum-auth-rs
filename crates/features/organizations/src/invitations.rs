//! The invitations (ORG-3).
//!
//! The rules of the roles are in [`Service::can_invite`]. The creation examines them, and each
//! answer of the invited person examines them again with the roles that the inviter has at that
//! time. The store writes a change only if the inviter has the roles that this module examined.

use core::time::Duration;

use pqauth_core::contracts::{Invitations, MaintenanceTask};
use pqauth_core::events::{
    Actor, Event, EventKind, InvitationChange, MemberChange, Outcome, record,
};
use pqauth_core::limits::{limit_recipient, limit_sender};
use pqauth_core::mail::{OrganizationInvitation, OutboundEmail};
use pqauth_core::maintenance::MAINTENANCE_BATCH;
use pqauth_core::ports::BoxFuture;
use pqauth_core::route::Requirement;
use pqauth_core::sessions::require;
use pqauth_core::store::TokenDigest;
use pqauth_core::user::User;
use pqauth_core::users::parse_email;
use pqauth_core::{AuthError, Cx, ErrorCode};
use pqauth_crypto::token::{self, SecretToken, TokenKind};
use pqauth_types::{Email, InvitationId, MessageId, OrganizationId, Timestamp, UserId};

use crate::organizations::{ATTEMPTS, Service, busy, organization_id, session};
use crate::page::Page;
use crate::store::{
    Acceptance, Answered, Authority, InvitationKey, InvitationStatus, Invited, Membership,
    NewInvitation, OWNER, OpenInvitation, StoredInvitation,
};
use crate::support::{
    after, before, denied, invalid, malformed, new_id, new_token, not_found, now, send_mail,
};
use crate::types::{
    AnswerInvitationInput, CreateInvitationInput, InvitationInput, InvitationList,
    InvitationListInput, InvitationOutput, ListInput, OrganizationOutput, ReceivedInvitation,
    ReceivedInvitationList,
};

/// The time between the expiry of an invitation and its deletion: 30 days (ORG-3, STO-9).
const KEEP_AFTER_EXPIRY: Duration = Duration::from_hours(30 * 24);

/// The count of the open invitations that the contract reads at one time (ORG-3).
const OPEN_ROWS: u32 = 50;

/// The value of the invited person that names an invitation: the digest of the token, or the
/// identifier.
enum Answer {
    Token(TokenDigest),
    Id(InvitationId),
}

impl Answer {
    /// Parses the body: exactly one of the two fields.
    fn parse(input: &AnswerInvitationInput) -> Result<Self, AuthError> {
        match (&input.token, &input.id) {
            (Some(text), None) => SecretToken::parse(TokenKind::OneTime, text.0.expose_secret())
                .map(|token| Self::Token(token::digest(&token)))
                .map_err(|_| invalid_token()),
            (None, Some(id)) => Ok(Self::Id(invitation_id(id)?)),
            (None, None) => Err(invalid("token", "required")),
            (Some(_), Some(_)) => Err(invalid("token", "conflict")),
        }
    }

    fn key(&self) -> InvitationKey<'_> {
        match self {
            Self::Token(digest) => InvitationKey::Token(digest),
            Self::Id(id) => InvitationKey::Id(*id),
        }
    }
}

fn invitation_id(text: &str) -> Result<InvitationId, AuthError> {
    text.parse().map_err(|_| malformed())
}

fn invalid_token() -> AuthError {
    AuthError::new(ErrorCode::InvalidToken)
}

fn already_member() -> AuthError {
    AuthError::new(ErrorCode::AlreadyExists).with_detail("the person is a member")
}

fn not_pending() -> AuthError {
    AuthError::new(ErrorCode::Conflict).with_detail("the invitation is not pending")
}

/// The error for an invitation that does not operate (ORG-3).
fn closed(key: InvitationKey<'_>) -> AuthError {
    match key {
        InvitationKey::Token(_) => invalid_token(),
        InvitationKey::Id(_) => not_found(),
    }
}

fn change(invitation_id: InvitationId) -> InvitationChange {
    InvitationChange { invitation_id }
}

/// Gives the verified address of `user` (ORG-3).
fn verified_address(user: &User) -> Option<&Email> {
    let email = user.email.as_ref();
    email.filter(|_| user.email_verified_at.is_some())
}

impl Service {
    /// Invites a person: writes the invitation, and then sends the message (ORG-3).
    pub(crate) async fn invite(
        &self,
        cx: &Cx<'_>,
        input: &CreateInvitationInput,
    ) -> Result<InvitationOutput, AuthError> {
        let user = &session(cx, Requirement::Session)?.user;
        let organization = organization_id(&input.org)?;
        let auth = cx.auth();
        let at = now(auth)?;
        let expires_at = after(at, self.config.invitation_lifetime)?;
        let token = new_token(auth)?;
        let token_digest = token::digest(&token);
        let id = new_id(auth, at, InvitationId::new)?;
        for attempt in 0..ATTEMPTS {
            let found = self.membership(organization, user.id).await?;
            self.need(&found, "invitation:create")?;
            // A caller with no permission gets no problem of a field.
            let email = parse_email(&input.email)?;
            let roles = self.checked_roles(&input.roles)?;
            if !self.can_invite(&found.roles, &roles) {
                return Err(denied());
            }
            if has_owner(&roles) {
                require(cx, Requirement::FreshSession)?;
            }
            // ARC-7: one request counts one time, also if it reads the roles again.
            if attempt == 0 {
                limit_sender(cx, user.id).await?;
            }
            let new = NewInvitation {
                id,
                organization,
                inviter: found.authority(user.id),
                // Only a caller who can read the members learns that the address has a member.
                can_read_members: self.need(&found, "member:read").is_ok(),
                email: &email,
                roles: &roles,
                token_digest: &token_digest,
                created_at: at,
                expires_at,
                max_open: self.config.max_open_invitations,
            };
            // STO-3: the batch is committed also if a row is not readable. Thus the steps come
            // first, and then the error of the row.
            let (invited, rows) = self
                .store
                .create_invitation_committed(&new)
                .await?
                .into_parts();
            match invited {
                Invited::Done { replaced } => {
                    if let Some(replaced) = replaced {
                        let kind = EventKind::InvitationCanceled(change(replaced));
                        self.record(cx, kind, organization).await;
                    }
                    let kind = EventKind::InvitationCreated(change(id));
                    self.record(cx, kind, organization).await;
                }
                Invited::AlreadyMember => return Err(already_member()),
                Invited::MaximumOpen => {
                    return Err(AuthError::new(ErrorCode::Conflict).with_detail(
                        "the organization has the maximum count of open invitations",
                    ));
                }
                // The roles changed after the read. The rules apply to the new roles.
                Invited::Stale => continue,
            }
            let invitation = StoredInvitation {
                id,
                organization_id: organization,
                email: Email::new(email.as_str().to_lowercase()),
                roles,
                inviter_id: Some(user.id),
                status: InvitationStatus::Pending,
                created_at: at,
                expires_at,
            };
            let mut sent = Ok(());
            // ARC-7: the answer does not show that the limit of the recipient stopped the message.
            if limit_recipient(cx, email.as_str()).await {
                sent = new_id(auth, at, MessageId::new).and_then(|message_id| {
                    let message = OutboundEmail::OrganizationInvitation(OrganizationInvitation {
                        to: email,
                        // The server does not know the language of the invited person.
                        locale: None,
                        message_id,
                        link: format!(
                            "{}{}?token={}",
                            auth.base_url().as_str(),
                            self.config.invitation_page,
                            token.expose_secret()
                        ),
                        expires_at,
                        organization_name: found.organization.name,
                        inviter_name: user.name.clone(),
                    });
                    send_mail(cx, message)
                });
            }
            rows?;
            sent?;
            return Ok(InvitationOutput::new(invitation, at));
        }
        Err(busy())
    }

    /// Lists the invitations with each state, for a caller with `invitation:read` (API-8).
    pub(crate) async fn list_invitations(
        &self,
        cx: &Cx<'_>,
        input: &InvitationListInput,
    ) -> Result<InvitationList, AuthError> {
        let organization = self.reader(cx, &input.org).await?;
        let page = Page::new(input.limit.as_ref(), input.cursor.as_deref())?;
        let rows = self
            .store
            .list_invitations(organization, page.after, page.rows());
        let mut rows = rows.await?;
        let next_cursor = page.cut(&mut rows, |row| row.id);
        let at = now(cx.auth())?;
        let items = rows.into_iter().map(|row| InvitationOutput::new(row, at));
        Ok(InvitationList {
            items: items.collect(),
            next_cursor,
        })
    }

    /// Gives one invitation, for a caller with `invitation:read`.
    pub(crate) async fn get_invitation(
        &self,
        cx: &Cx<'_>,
        input: &InvitationInput,
    ) -> Result<InvitationOutput, AuthError> {
        let invitation = invitation_id(&input.id)?;
        let organization = self.reader(cx, &input.org).await?;
        let found = self.store.find_invitation(organization, invitation).await?;
        let at = now(cx.auth())?;
        found
            .map(|row| InvitationOutput::new(row, at))
            .ok_or_else(not_found)
    }

    /// Gives the organization `org`, if the caller has `invitation:read` in it.
    async fn reader(&self, cx: &Cx<'_>, org: &str) -> Result<OrganizationId, AuthError> {
        let user = session(cx, Requirement::Session)?.user.id;
        let organization = organization_id(org)?;
        let found = self.membership(organization, user).await?;
        self.need(&found, "invitation:read")?;
        Ok(organization)
    }

    /// Cancels a pending invitation, for a caller with `invitation:cancel`.
    pub(crate) async fn cancel_invitation(
        &self,
        cx: &Cx<'_>,
        input: &InvitationInput,
    ) -> Result<(), AuthError> {
        let user = session(cx, Requirement::Session)?.user.id;
        let organization = organization_id(&input.org)?;
        let id = invitation_id(&input.id)?;
        for _ in 0..ATTEMPTS {
            let found = self.membership(organization, user).await?;
            self.need(&found, "invitation:cancel")?;
            let invitation = self.store.find_invitation(organization, id).await?;
            if invitation.ok_or_else(not_found)?.status != InvitationStatus::Pending {
                return Err(not_pending());
            }
            let authority = found.authority(user);
            let written = self.store.cancel_invitation(organization, id, authority);
            match written.await? {
                Answered::Done => {
                    let kind = EventKind::InvitationCanceled(change(id));
                    self.record(cx, kind, organization).await;
                    return Ok(());
                }
                Answered::Closed => return Err(not_pending()),
                Answered::Stale | Answered::AlreadyMember => {}
            }
        }
        Err(busy())
    }

    /// Lists the open invitations to the verified address of the caller.
    ///
    /// The server examines each inviter. Thus a page can have fewer items than the limit.
    pub(crate) async fn list_received(
        &self,
        cx: &Cx<'_>,
        input: &ListInput,
    ) -> Result<ReceivedInvitationList, AuthError> {
        let user = &session(cx, Requirement::Session)?.user;
        let page = Page::new(input.limit.as_ref(), input.cursor.as_deref())?;
        let Some(email) = verified_address(user) else {
            return Ok(ReceivedInvitationList {
                items: Vec::new(),
                next_cursor: None,
            });
        };
        let at = now(cx.auth())?;
        let rows = self
            .store
            .list_open_invitations(email, at, page.after, page.rows());
        let mut rows = rows.await?;
        let next_cursor = page.cut(&mut rows, |row| row.id);
        rows.retain(|open| self.can_invite(&open.inviter_roles, &open.roles));
        Ok(ReceivedInvitationList {
            items: rows.into_iter().map(ReceivedInvitation::from).collect(),
            next_cursor,
        })
    }

    /// Accepts an invitation for the caller, and gives the organization.
    pub(crate) async fn accept(
        &self,
        cx: &Cx<'_>,
        input: &AnswerInvitationInput,
    ) -> Result<OrganizationOutput, AuthError> {
        let user = &session(cx, Requirement::Session)?.user;
        self.accept_for(cx, user, Answer::parse(input)?.key()).await
    }

    /// Accepts the invitation `key` for `user`, and emits the two events (ORG-3, PLT-2).
    ///
    /// The function uses no session. Thus a sign-up with a token can also call it.
    pub(crate) async fn accept_for(
        &self,
        cx: &Cx<'_>,
        user: &User,
        key: InvitationKey<'_>,
    ) -> Result<OrganizationOutput, AuthError> {
        for _ in 0..ATTEMPTS {
            let at = now(cx.auth())?;
            let open = self.invitation_to(user, key, at).await?;
            let organization = open.organization.id;
            let acceptance = Acceptance {
                invitation: open.id,
                organization,
                inviter: Authority {
                    caller: open.inviter_id,
                    roles: &open.inviter_roles,
                },
                user: user.id,
                roles: &open.roles,
                now: at,
            };
            match self.store.accept_invitation(&acceptance).await? {
                Answered::Done => {
                    let accepted = EventKind::InvitationAccepted(change(open.id));
                    record_for(cx, accepted, organization, user.id).await;
                    let member = MemberChange { user_id: user.id };
                    let added = EventKind::MemberAdded(member);
                    record_for(cx, added, organization, user.id).await;
                    let membership = Membership {
                        organization: open.organization,
                        roles: open.roles,
                    };
                    return Ok(membership.into());
                }
                Answered::AlreadyMember => return Err(already_member()),
                Answered::Closed => return Err(closed(key)),
                // A different change came first. The next read gives the answer.
                Answered::Stale => {}
            }
        }
        Err(busy())
    }

    /// Rejects an invitation for the caller.
    pub(crate) async fn reject(
        &self,
        cx: &Cx<'_>,
        input: &AnswerInvitationInput,
    ) -> Result<(), AuthError> {
        let user = &session(cx, Requirement::Session)?.user;
        let answer = Answer::parse(input)?;
        let key = answer.key();
        let at = now(cx.auth())?;
        let open = self.invitation_to(user, key, at).await?;
        if !self.store.reject_invitation(open.id, user.id, at).await? {
            return Err(closed(key));
        }
        let kind = EventKind::InvitationRejected(change(open.id));
        record_for(cx, kind, open.organization.id, user.id).await;
        Ok(())
    }

    /// Finds an invitation that operates at the time `at` (ORG-3).
    ///
    /// The invitation is open, its organization and its inviter are active, and the inviter can
    /// give the roles at this time.
    pub(crate) async fn open_invitation(
        &self,
        key: InvitationKey<'_>,
        at: Timestamp,
    ) -> Result<Option<OpenInvitation>, AuthError> {
        let open = self.store.find_open_invitation(key, at).await?;
        Ok(open.filter(|open| self.can_invite(&open.inviter_roles, &open.roles)))
    }

    /// Gives `true` if an invitation to the address `email` operates at this time (ORG-3). With
    /// `token`, the invitation must have this token.
    async fn has_invitation(
        &self,
        cx: &Cx<'_>,
        email: &Email,
        token: Option<&TokenDigest>,
    ) -> Result<bool, AuthError> {
        let at = now(cx.auth())?;
        if let Some(token) = token {
            let open = self
                .open_invitation(InvitationKey::Token(token), at)
                .await?;
            let address = email.as_str().to_lowercase();
            return Ok(open.is_some_and(|open| open.email.as_str() == address));
        }
        let mut after = None;
        loop {
            let rows = self
                .store
                .list_open_invitations(email, at, after, OPEN_ROWS)
                .await?;
            if rows
                .iter()
                .any(|open| self.can_invite(&open.inviter_roles, &open.roles))
            {
                return Ok(true);
            }
            // QA-7: a page that is not full is the last page. Thus the count of the store calls
            // is the same as for an address with no invitation.
            if rows.len() < OPEN_ROWS as usize {
                return Ok(false);
            }
            after = rows.last().map(|open| open.id);
        }
    }

    /// Finds an invitation that operates, and makes sure that it is for `user` (ORG-3).
    async fn invitation_to(
        &self,
        user: &User,
        key: InvitationKey<'_>,
        at: Timestamp,
    ) -> Result<OpenInvitation, AuthError> {
        let address = verified_address(user);
        let address = address.ok_or_else(|| AuthError::new(ErrorCode::EmailNotVerified))?;
        let open = self.open_invitation(key, at).await?;
        let open = open.ok_or_else(|| closed(key))?;
        if open.email.as_str() == address.as_str().to_lowercase() {
            return Ok(open);
        }
        // A correct token shows that this person has the message. Thus the answer can tell the
        // person to use the correct account. An identifier shows nothing.
        Err(match key {
            InvitationKey::Token(_) => denied(),
            InvitationKey::Id(_) => not_found(),
        })
    }

    /// Gives `true` if a member with the roles `inviter` can invite a person with `roles`.
    ///
    /// The configuration must have each role. The inviter must have `invitation:create` and each
    /// permission of the roles. Only an owner can give the role owner, because a different role
    /// can also have all permissions (ORG-4).
    fn can_invite(&self, inviter: &[String], roles: &[String]) -> bool {
        let access = &self.config.access;
        let held = access.held_permissions(inviter);
        let can_create = "invitation:create"
            .parse()
            .is_ok_and(|permission| held.contains(&permission));
        can_create
            && (has_owner(inviter) || !has_owner(roles))
            && access
                .grant_permissions(roles)
                .is_ok_and(|given| given.is_subset(&held))
    }
}

fn has_owner(roles: &[String]) -> bool {
    roles.iter().any(|role| role == OWNER)
}

/// Emits the event `kind` with the invited person as the actor (PLT-2).
async fn record_for(cx: &Cx<'_>, kind: EventKind, organization: OrganizationId, user: UserId) {
    let event = Event::new(kind, Outcome::Success).subject(organization);
    record(cx, event.actor(Actor::User(user))).await;
}

/// The contract of the kernel for a sign-up with an invitation (ARC-5, ARC-13).
impl Invitations for Service {
    fn operates<'a>(
        &'a self,
        cx: &'a Cx<'a>,
        email: &'a Email,
        token: Option<&'a TokenDigest>,
    ) -> BoxFuture<'a, Result<bool, AuthError>> {
        Box::pin(self.has_invitation(cx, email, token))
    }

    fn accept<'a>(
        &'a self,
        cx: &'a Cx<'a>,
        user: &'a User,
        token: &'a TokenDigest,
    ) -> BoxFuture<'a, Result<OrganizationId, AuthError>> {
        Box::pin(async move {
            let key = InvitationKey::Token(token);
            Ok(self.accept_for(cx, user, key).await?.id)
        })
    }
}

/// The maintenance task of the invitations (ORG-3, STO-9).
pub(crate) struct ExpiredInvitations(pub(crate) Service);

impl MaintenanceTask for ExpiredInvitations {
    /// Deletes each invitation 30 days after its expiry time, in batches.
    fn run<'a>(&'a self, cx: &'a Cx<'a>) -> BoxFuture<'a, Result<(), AuthError>> {
        Box::pin(async move {
            let limit = before(now(cx.auth())?, KEEP_AFTER_EXPIRY)?;
            let store = &self.0.store;
            while store
                .delete_expired_invitations(limit, MAINTENANCE_BATCH)
                .await?
                >= u64::from(MAINTENANCE_BATCH)
            {}
            Ok(())
        })
    }
}
