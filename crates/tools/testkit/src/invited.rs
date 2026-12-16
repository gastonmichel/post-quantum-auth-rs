//! An open invitation in the memory store, for the tests of a sign-up with an invitation (ORG-3).

use core::time::Duration;

use pqauth_core::user::{User, UserStore as _};
use pqauth_crypto::token::{self, TokenKind};
use pqauth_organizations::store::{
    Authority, InvitationKey, InvitationStore as _, NewInvitation, OrganizationStore as _,
    StoredOrganization,
};
use pqauth_types::{Email, InvitationId, OrganizationId, Timestamp, UserId};

use crate::{FakeEntropy, MemoryStore, fixtures, now_or_never};

const LIFE: Duration = Duration::from_hours(7 * 24);

/// An open invitation with the role `member`, from an administrator of the organization.
///
/// The fixture uses no entropy of the ports. Thus it does not change the tokens of a server.
#[derive(Debug, Clone)]
pub struct Invited {
    /// The organization.
    pub organization: OrganizationId,
    /// The administrator who invited the person.
    pub inviter: UserId,
    /// The text of the `pqc_` token.
    pub token: String,
    id: InvitationId,
    store: MemoryStore,
}

impl Invited {
    /// Writes an organization with an owner and an administrator, and an invitation to `email`.
    ///
    /// The two users have the numbers `n` and `n + 1`, and the organization has the number `n + 2`.
    /// Gives `None` if the store does not write the rows.
    #[must_use]
    pub fn new(store: &MemoryStore, n: u8, email: &str, at: Timestamp) -> Option<Self> {
        let [owner, inviter] = [n, n.checked_add(1)?].map(fixtures::user_id);
        for id in [owner, inviter] {
            let user = User {
                id,
                email: Some(Email::new(format!("{id}@inviter.example"))),
                email_verified_at: Some(at),
                name: None,
            };
            now_or_never(store.create_user(&user, at))?.ok()?;
        }
        // An organization and a user are principals. Thus they have different identifiers.
        let organization = OrganizationId::new(at, [n.checked_add(2)?; 10]).ok()?;
        let row = StoredOrganization {
            id: organization,
            name: String::from("Example"),
            slug: format!("example-{n}"),
            logo_url: None,
            created_at: at,
            updated_at: at,
        };
        now_or_never(store.create_organization(&row, owner, 1))?.ok()?;
        store.insert_membership(organization, inviter, &["admin"], at);
        let token = token::generate(
            TokenKind::OneTime,
            &FakeEntropy::with_seed(9_000 + u64::from(n)),
        )
        .ok()?;
        let life = i64::try_from(LIFE.as_micros()).ok()?;
        let id = InvitationId::new(at, [n; 10]).ok()?;
        let new = NewInvitation {
            id,
            organization,
            inviter: Authority {
                caller: inviter,
                roles: &[String::from("admin")],
            },
            can_read_members: false,
            email: &Email::new(email),
            roles: &[String::from("member")],
            token_digest: &token::digest(&token),
            created_at: at,
            expires_at: Timestamp::from_unix_micros(at.unix_micros() + life).ok()?,
            max_open: 1,
        };
        now_or_never(store.create_invitation(&new))?.ok()?;
        Some(Self {
            organization,
            inviter,
            token: token.expose_secret().to_owned(),
            id,
            store: store.clone(),
        })
    }

    /// Cancels the invitation, as an administrator does.
    pub fn cancel(&self) {
        let roles = [String::from("admin")];
        let authority = Authority {
            caller: self.inviter,
            roles: &roles,
        };
        let canceled = self
            .store
            .cancel_invitation(self.organization, self.id, authority);
        let _ = now_or_never(canceled);
    }

    /// Replaces the roles of the inviter. With only `member`, the invitation does not operate.
    pub fn set_inviter_role(&self, role: &str) {
        self.store
            .replace_roles(self.organization, self.inviter, &[role]);
    }

    /// Gives the roles of `user` in the organization, or no role for a user who is not a member.
    #[must_use]
    pub fn roles(&self, user: UserId) -> Vec<String> {
        let found = now_or_never(self.store.find_member(self.organization, user));
        let found = found.and_then(Result::ok).flatten();
        found.map(|member| member.roles).unwrap_or_default()
    }

    /// Gives `true` if the store has the invitation as an open one at the time `at`.
    #[must_use]
    pub fn is_open(&self, at: Timestamp) -> bool {
        let found = self
            .store
            .find_open_invitation(InvitationKey::Id(self.id), at);
        now_or_never(found).is_some_and(|found| matches!(found, Ok(Some(_))))
    }
}
