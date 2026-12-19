//! The bans of users (ADM-2).

use pqauth_core::contracts::{
    AccountStatus, Authenticated, Disabled, GateDecision, KernelEvent, SignInGate,
};
use pqauth_core::events::{Event, EventKind, Outcome, UserBan, record};
use pqauth_core::ports::BoxFuture;
use pqauth_core::sessions::emit;
use pqauth_core::{AuthError, Cx};
use pqauth_types::UserId;

use crate::access::{ATTEMPTS, By, OwnAccount, busy};
use crate::feature::Service;
use crate::store::{StoredBan, Written};
use crate::support::{invalid, not_found, now, user_id};
use crate::types::{BanUserInput, UserInput};

/// The maximum count of characters in the reason of a ban (ADM-2).
const MAX_REASON_LEN: usize = 500;

/// Examines the reason of a ban: 1 to 500 characters, and not blank (ADM-2). A line break and a
/// tab are permitted, because the reason is a note.
fn checked_reason(reason: String) -> Result<String, AuthError> {
    if reason.trim().is_empty() {
        return Err(invalid("reason", "required"));
    }
    if reason.chars().count() > MAX_REASON_LEN {
        return Err(invalid("reason", "too_long"));
    }
    let refused = |c: char| c.is_control() && !matches!(c, '\n' | '\r' | '\t');
    if reason.chars().any(refused) {
        return Err(invalid("reason", "invalid"));
    }
    Ok(reason)
}

impl Service {
    /// Bans a user, and revokes the sessions (ADM-2).
    pub(crate) async fn ban_user(
        &self,
        cx: &Cx<'_>,
        mut by: By,
        input: BanUserInput,
    ) -> Result<(), AuthError> {
        let user = user_id(&input.id)?;
        let reason = checked_reason(input.reason)?;
        let created_at = now(cx.auth())?;
        if input.expires_at.is_some_and(|at| at <= created_at) {
            return Err(invalid("expires_at", "too_early"));
        }
        let ban = StoredBan {
            reason,
            banned_by: by.id(),
            created_at,
            expires_at: input.expires_at,
        };
        for _ in 0..ATTEMPTS {
            let found = self.active(cx, user).await?;
            self.examine(&by, &found, &[], OwnAccount::Refused)?;
            let written = self.store.ban_user_committed(by.target(&found), &ban);
            let (written, rows) = written.await?.into_parts();
            if let Written::Done(sessions) = written {
                let action = by.cx(cx);
                let kind = EventKind::UserBanned(UserBan {
                    expires_at: ban.expires_at,
                });
                record(&action, Event::new(kind, Outcome::Success).subject(user)).await;
                for session in sessions {
                    emit(&action, &KernelEvent::SessionRevoked(session)).await;
                }
                // OAP-12: the audit event of the ban is above. This event is for the listeners.
                emit(&action, &KernelEvent::UserBanned(user)).await;
                // STO-3: the error of a corrupt row comes after the steps.
                return Ok(rows?);
            }
            by = self.again(cx, by).await?;
        }
        Err(busy())
    }

    /// Ends the ban of a user (ADM-2).
    pub(crate) async fn unban_user(
        &self,
        cx: &Cx<'_>,
        mut by: By,
        input: &UserInput,
    ) -> Result<(), AuthError> {
        let user = user_id(&input.id)?;
        for _ in 0..ATTEMPTS {
            let found = self.active(cx, user).await?;
            self.examine(&by, &found, &[], OwnAccount::Refused)?;
            let written = self.store.unban_user(by.target(&found), now(cx.auth())?);
            match written.await? {
                Written::Done(true) => {
                    let event = Event::new(EventKind::UserUnbanned, Outcome::Success);
                    record(&by.cx(cx), event.subject(user)).await;
                    return Ok(());
                }
                Written::Done(false) => return Err(not_found()),
                Written::Stale => by = self.again(cx, by).await?,
            }
        }
        Err(busy())
    }

    async fn ban_of(&self, cx: &Cx<'_>, user: UserId) -> Result<Option<Disabled>, AuthError> {
        let ban = self.store.find_ban(user, now(cx.auth())?).await?;
        Ok(ban.map(|ban| Disabled {
            until: ban.expires_at,
        }))
    }
}

impl AccountStatus for Service {
    fn disabled<'a>(
        &'a self,
        cx: &'a Cx<'a>,
        user: UserId,
    ) -> BoxFuture<'a, Result<Option<Disabled>, AuthError>> {
        Box::pin(self.ban_of(cx, user))
    }
}

/// The gate runs after a correct first factor. Thus a wrong password gives the usual error, and
/// the ban does not show that an account exists (ADM-2).
impl SignInGate for Service {
    fn check<'a>(
        &'a self,
        cx: &'a Cx<'a>,
        attempt: &'a Authenticated,
    ) -> BoxFuture<'a, Result<GateDecision, AuthError>> {
        Box::pin(async move {
            let ban = self.ban_of(cx, attempt.user_id).await?;
            Ok(ban.map_or(GateDecision::Permit, |ban| GateDecision::Refuse(ban.into())))
        })
    }
}
