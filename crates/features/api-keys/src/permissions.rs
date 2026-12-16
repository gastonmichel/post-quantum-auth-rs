//! The permissions of a user, the policy of the kind `user`, and the scopes of a bearer
//! (AKY-1, AKY-3, ARC-5).

use core::fmt;
use core::future::poll_fn;
use core::task::Poll;

use pqauth_access::{Permission, PermissionSet};
use pqauth_core::contracts::{Bearer, KeyAction, KeyOwner, KeyOwnerPolicy};
use pqauth_core::ports::{BoxFuture, MaybeSend, MaybeSync};
use pqauth_core::user::User;
use pqauth_core::{AuthError, Cx, ErrorCode};
use pqauth_types::{PrincipalKind, UserId};

use crate::config::PermissionSource;
use crate::support::not_found;

/// The callback of the application that gives the permissions of a user (AKY-1).
///
/// The application implements this trait for its own type. The feature calls it when a user
/// gives scopes to a key, and at each request with a key of a user. Thus a user who loses a
/// permission loses it on each key at the next request. Keep the callback fast.
///
/// The callback has the time limit of the hooks (ARC-8). If it fails or does not answer in
/// time, the server refuses the request with `unavailable`.
pub trait UserPermissions: MaybeSend + MaybeSync {
    /// Gives each permission that `user` has at this time.
    fn permissions(&self, user: UserId) -> BoxFuture<'_, Result<PermissionSet, PermissionsError>>;
}

/// The application cannot give the permissions of the user.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PermissionsError;

impl fmt::Display for PermissionsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the permissions callback did not give the permissions of the user")
    }
}

impl std::error::Error for PermissionsError {}

/// The policy for the keys of a user (AKY-3).
pub(crate) struct UserKeyPolicy {
    /// `None` only in a configuration that `build` refuses.
    pub(crate) source: Option<PermissionSource>,
}

impl UserKeyPolicy {
    /// Gives the scopes of `scopes` that `owner` has at this time.
    async fn held(
        &self,
        cx: &Cx<'_>,
        owner: &KeyOwner,
        scopes: &[String],
    ) -> Result<Vec<String>, AuthError> {
        let user = owner.user().ok_or_else(not_found)?;
        let callback;
        let held = match &self.source {
            Some(PermissionSource::Fixed(held)) => held,
            Some(PermissionSource::Callback(source)) => {
                let auth = cx.auth();
                let mut call = source.permissions(user);
                let mut limit = auth.timer().sleep(auth.hook_time_limit());
                callback = poll_fn(|context| {
                    if let Poll::Ready(answer) = call.as_mut().poll(context) {
                        return Poll::Ready(answer);
                    }
                    limit.as_mut().poll(context).map(|()| Err(PermissionsError))
                })
                .await
                .map_err(|error| AuthError::new(ErrorCode::Unavailable).with_source(error))?;
                &callback
            }
            None => return Err(AuthError::new(ErrorCode::Unavailable)),
        };
        let is_held = |scope: &&String| {
            let permission = scope.parse::<Permission>();
            permission.is_ok_and(|permission| held.contains(&permission))
        };
        Ok(scopes.iter().filter(is_held).cloned().collect())
    }
}

impl KeyOwnerPolicy for UserKeyPolicy {
    fn kind(&self) -> PrincipalKind {
        PrincipalKind::USER
    }

    /// Only the user manages the keys of the user, with each action (AKY-3).
    fn can_manage<'a>(
        &'a self,
        _cx: &'a Cx<'a>,
        caller: UserId,
        owner: &'a KeyOwner,
        _action: KeyAction,
    ) -> BoxFuture<'a, Result<bool, AuthError>> {
        let same = owner.user() == Some(caller);
        Box::pin(async move { Ok(same) })
    }

    fn grantable<'a>(
        &'a self,
        cx: &'a Cx<'a>,
        _caller: UserId,
        owner: &'a KeyOwner,
        _action: KeyAction,
        scopes: &'a [String],
    ) -> BoxFuture<'a, Result<Vec<String>, AuthError>> {
        Box::pin(self.held(cx, owner, scopes))
    }

    fn effective<'a>(
        &'a self,
        cx: &'a Cx<'a>,
        owner: &'a KeyOwner,
        scopes: &'a [String],
    ) -> BoxFuture<'a, Result<Vec<String>, AuthError>> {
        Box::pin(self.held(cx, owner, scopes))
    }

    fn notice_recipients<'a>(
        &'a self,
        cx: &'a Cx<'a>,
        owner: &'a KeyOwner,
        _created_by: Option<UserId>,
    ) -> BoxFuture<'a, Result<Vec<User>, AuthError>> {
        Box::pin(async move {
            let Some(user) = owner.user() else {
                return Ok(Vec::new());
            };
            let user = cx.auth().store().find_user(user).await?;
            Ok(user.into_iter().collect())
        })
    }
}

/// Gives the scopes of a [`Bearer`] as a set of the access engine (AKY-1, ACC-1).
///
/// ```
/// use pqauth_api_keys::BearerPermissions as _;
/// # fn example(bearer: &pqauth_core::contracts::Bearer) -> bool {
/// let update = "project:update".parse().expect("a correct permission");
/// bearer.permissions().contains(&update)
/// # }
/// ```
pub trait BearerPermissions {
    /// Gives each permission that the bearer has in this request.
    fn permissions(&self) -> PermissionSet;
}

impl BearerPermissions for Bearer {
    fn permissions(&self) -> PermissionSet {
        let scopes = match self {
            Self::ApiKey { scopes, .. } => scopes.as_slice(),
            _ => &[],
        };
        // A text that is not a permission gives no access.
        scopes
            .iter()
            .filter_map(|scope| scope.parse::<Permission>().ok())
            .collect()
    }
}
