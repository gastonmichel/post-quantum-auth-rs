//! The task of the maintenance call: the expiry notices, and the deletion of old keys
//! (AKY-1, STO-9).

use core::time::Duration;

use pqauth_core::contracts::MaintenanceTask;
use pqauth_core::mail::{ApiKeyExpiring, OutboundEmail};
use pqauth_core::maintenance::MAINTENANCE_BATCH;
use pqauth_core::ports::BoxFuture;
use pqauth_core::{AuthError, Cx, ErrorCode};
use pqauth_types::{MessageId, Timestamp};

use crate::keys::{Keys, verified_address};
use crate::store::ExpiringKey;
use crate::support::{after, before, new_id, now};

/// The server sends the notice this time before the expiry (AKY-1).
pub(crate) const NOTICE_TIME: Duration = Duration::from_hours(7 * 24);
/// An expired key stays in the list for this time (AKY-1).
pub(crate) const EXPIRED_KEY_TIME: Duration = Duration::from_hours(30 * 24);

impl Keys {
    /// Sends the notice of each key that expires in the next 7 days.
    ///
    /// A notice that fails does not stop the other notices. Gives the first error.
    async fn send_expiry_notices(&self, cx: &Cx<'_>, now: Timestamp) -> Result<(), AuthError> {
        let until = after(now, NOTICE_TIME)?;
        let mut result = Ok(());
        let mut cursor = None;
        loop {
            let batch = self
                .store
                .list_expiring_api_keys(now, until, cursor, MAINTENANCE_BATCH)
                .await?;
            cursor = batch.last().map(|key| key.id);
            let full = u32::try_from(batch.len()).is_ok_and(|len| len >= MAINTENANCE_BATCH);
            for key in batch {
                result = result.and(self.send_expiry_notice(cx, &key, now).await);
            }
            if !full {
                return result;
            }
        }
    }

    /// Sends the notice of `key` to each recipient of the policy, if no other call sends it.
    async fn send_expiry_notice(
        &self,
        cx: &Cx<'_>,
        key: &ExpiringKey,
        now: Timestamp,
    ) -> Result<(), AuthError> {
        let auth = cx.auth();
        let Some(policy) = auth.contracts().policy_of(&key.owner.kind) else {
            return Ok(());
        };
        let mailer = auth.mailer();
        let mailer = mailer.ok_or_else(|| AuthError::new(ErrorCode::Unavailable))?;
        let users = policy
            .notice_recipients(cx, &key.owner, key.created_by)
            .await?;
        let mut messages = Vec::new();
        for user in users {
            if let Some(to) = verified_address(&user) {
                messages.push(OutboundEmail::ApiKeyExpiring(ApiKeyExpiring {
                    to,
                    locale: None,
                    message_id: new_id(auth, now, MessageId::new)?,
                    display_name: user.name,
                    key_name: key.name.clone(),
                    key_prefix: key.display_prefix.clone(),
                    expires_at: key.expires_at,
                }));
            }
        }
        // ARC-6: the claim comes before the messages. Thus two instances send one notice. A key
        // with no recipient keeps its claim for a later call.
        if messages.is_empty()
            || !self
                .store
                .claim_expiry_notice(key.id, key.expires_at, now)
                .await?
        {
            return Ok(());
        }
        let mut result = Ok(());
        for message in messages {
            // The call waits for the mailer. The process of a cron job stops after the call.
            let sent = mailer.send(&message).await;
            result = result.and(
                sent.map_err(|error| AuthError::new(ErrorCode::Unavailable).with_source(error)),
            );
        }
        result
    }

    /// Deletes each key that expired 30 days ago or earlier, in batches (STO-9).
    async fn delete_expired_keys(&self, now: Timestamp) -> Result<(), AuthError> {
        let limit = before(now, EXPIRED_KEY_TIME)?;
        while self
            .store
            .delete_expired_api_keys(limit, MAINTENANCE_BATCH)
            .await?
            >= u64::from(MAINTENANCE_BATCH)
        {}
        Ok(())
    }
}

impl MaintenanceTask for Keys {
    fn run<'a>(&'a self, cx: &'a Cx<'a>) -> BoxFuture<'a, Result<(), AuthError>> {
        Box::pin(async move {
            let now = now(cx.auth())?;
            let notices = self.send_expiry_notices(cx, now).await;
            // A mailer that fails does not stop the deletion.
            notices.and(self.delete_expired_keys(now).await)
        })
    }
}
