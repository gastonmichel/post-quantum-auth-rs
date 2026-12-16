//! The revocation of the grants, the maintenance of the tokens and the use of the root key
//! (OAP-12, STO-9, CRY-3).

use core::time::Duration;

use pqauth_core::contracts::{KernelEvent, KeyUse, Listener, MaintenanceTask};
use pqauth_core::maintenance::MAINTENANCE_BATCH;
use pqauth_core::ports::BoxFuture;
use pqauth_core::{AuthError, Cx};

use crate::feature::Service;
use crate::grants::GRACE;
use crate::support::{before, id, now};
use crate::types::IdInput;

/// The time that a row stays after its end. A request that started before the end can use the
/// row at the same time.
const KEEP_AFTER_END: Duration = Duration::from_hours(1);

impl Service {
    /// Revokes all grants of a user. No route has this operation.
    pub(crate) async fn revoke_user_grants(
        &self,
        cx: &Cx<'_>,
        input: &IdInput,
    ) -> Result<u64, AuthError> {
        let now = now(cx.auth())?;
        Ok(self.store.revoke_user_grants(id(&input.id)?, now).await?)
    }
}

impl Listener for Service {
    /// Revokes all grants of the user after an event that stops each access of a different person
    /// (OAP-12). The end of a ban and the restore of a user bring no grant back.
    fn on<'a>(
        &'a self,
        cx: &'a Cx<'a>,
        event: &'a KernelEvent,
    ) -> BoxFuture<'a, Result<(), AuthError>> {
        Box::pin(async move {
            let (KernelEvent::PasswordChanged(user)
            | KernelEvent::UserDeleted(user)
            | KernelEvent::UserBanned(user)
            | KernelEvent::EmailChanged(user)
            | KernelEvent::UserSessionsRevoked(user)
            | KernelEvent::SignInDenied(user)) = event
            else {
                return Ok(());
            };
            let now = now(cx.auth())?;
            self.store.revoke_user_grants(*user, now).await?;
            Ok(())
        })
    }
}

impl MaintenanceTask for Service {
    /// Deletes the expired tokens and then the grants that ended, in batches (STO-9).
    fn run<'a>(&'a self, cx: &'a Cx<'a>) -> BoxFuture<'a, Result<(), AuthError>> {
        Box::pin(async move {
            let end = before(now(cx.auth())?, KEEP_AFTER_END)?;
            let (store, limit) = (&self.store, MAINTENANCE_BATCH);
            let full = u64::from(limit);
            while store.delete_expired_access_tokens(end, limit).await? >= full {}
            while store.delete_expired_refresh_tokens(end, limit).await? >= full {}
            while store.delete_ended_grants(end, limit).await? >= full {}
            Ok(())
        })
    }
}

impl KeyUse for Service {
    /// Counts the successors that a repeated request can ask for again (OAP-2). After the grace
    /// window, the server does not derive a successor. Thus an older row does not use the key.
    fn count<'a>(&'a self, cx: &'a Cx<'a>, version: u32) -> BoxFuture<'a, Result<u64, AuthError>> {
        Box::pin(async move {
            let used_after = before(now(cx.auth())?, GRACE)?;
            let count = self.store.count_successor_key_version(version, used_after);
            Ok(count.await?)
        })
    }
}
