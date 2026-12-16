//! The resolution of a key at each request, and the count of the active keys (AKY-1, ARC-5).

use pqauth_core::contracts::{ActiveKeys, Bearer, CredentialResolver, check_account};
use pqauth_core::limits::limit_api_key;
use pqauth_core::ports::BoxFuture;
use pqauth_core::{AuthError, Cx, ErrorCode};
use pqauth_crypto::token::{self, SecretToken, TokenKind};
use pqauth_types::UserId;

use crate::keys::{Keys, TOUCH_INTERVAL};
use crate::support::{before, now};

impl Keys {
    /// Gives the bearer of the key `text`.
    ///
    /// Each key that the server does not accept gives the same `None`: a malformed key, an
    /// unknown key, an expired key, a revoked key, a key of a deleted owner (AKY-1) and a key of
    /// a disabled user (ADM-2). An error of the policy or of the account status refuses the
    /// request. It never gives a bearer with more scopes.
    async fn bearer(&self, cx: &Cx<'_>, text: &str) -> Result<Option<Bearer>, AuthError> {
        let Ok(secret) = SecretToken::parse(TokenKind::ApiKey, text) else {
            return Ok(None);
        };
        let digest = token::digest(&secret);
        let Some((key, owner)) = self.store.find_api_key_by_digest(&digest).await? else {
            return Ok(None);
        };
        let now = now(cx.auth())?;
        if key.expires_at.is_some_and(|at| at <= now) {
            return Ok(None);
        }
        // AKY-3: a kind with no policy has no keys.
        let Some(policy) = cx.auth().contracts().policy_of(&owner.kind) else {
            return Ok(None);
        };
        if let Some(user) = owner.user() {
            match check_account(cx, user).await {
                Ok(()) => {}
                // ADM-2: the key does not operate while the account is disabled. The server
                // does not delete it.
                Err(error) if error.code() == ErrorCode::AccountDisabled => return Ok(None),
                Err(error) => return Err(error),
            }
        }
        if let Some(max) = key.rate_limit {
            limit_api_key(cx, key.id, u64::from(max)).await?;
        }
        let effective = policy.effective(cx, &owner, &key.scopes).await?;
        // The answer of the policy is only a filter. A policy cannot add a scope.
        let mut scopes = key.scopes;
        scopes.retain(|scope| effective.contains(scope));
        let older_than = before(now, TOUCH_INTERVAL)?;
        if key.last_used_at.is_none_or(|at| at <= older_than) {
            self.store.touch_api_key(key.id, now, older_than).await?;
        }
        Ok(Some(Bearer::ApiKey {
            key_id: key.id,
            owner,
            scopes,
        }))
    }
}

impl CredentialResolver for Keys {
    fn resolve<'a>(
        &'a self,
        cx: &'a Cx<'a>,
        credential: &'a str,
    ) -> BoxFuture<'a, Result<Option<Bearer>, AuthError>> {
        Box::pin(self.bearer(cx, credential))
    }
}

impl ActiveKeys for Keys {
    fn count_active_keys<'a>(
        &'a self,
        cx: &'a Cx<'a>,
        user: UserId,
    ) -> BoxFuture<'a, Result<u64, AuthError>> {
        Box::pin(async move {
            let now = now(cx.auth())?;
            Ok(self.store.count_active_api_keys(user.into(), now).await?)
        })
    }
}
