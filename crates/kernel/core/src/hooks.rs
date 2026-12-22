//! The typed lifecycle hooks of the application (ARC-8).
//!
//! A hook is an async callback for one lifecycle point. It receives a
//! read-only view, and it can set a small set of fields. A hook never sees a
//! password, a token or key material.
//!
//! Each hook has a time limit: 2 seconds by default. If a hook returns an
//! error or does not answer in the time limit, the operation stops with
//! `hook_unavailable`, and the kernel emits an event. Thus a hook failure
//! never lets a user in.

use core::fmt;
use core::future::poll_fn;
use core::net::IpAddr;
use core::task::Poll;
use core::time::Duration;
use std::borrow::Cow;

use pqauth_types::{Email, UserId};
use serde::Serialize;

use crate::context::Cx;
use crate::error::{AuthError, ErrorCode};
use crate::events::{Event, EventKind, Outcome, record};
use crate::ports::{BoxFuture, MaybeSend, MaybeSync};
use crate::session::AuthMethod;
use crate::user::User;
use crate::users::SignUpSource;

/// The default time limit of a hook (ARC-8).
pub const DEFAULT_TIME_LIMIT: Duration = Duration::from_secs(2);

/// The decision of a hook.
#[derive(Debug)]
#[non_exhaustive]
pub enum HookDecision<T = ()> {
    /// The operation continues, with the fields that the hook sets.
    Continue(T),
    /// The operation stops with the problem document of this refusal.
    Refuse(Refusal),
}

/// The refusal of a hook: one of four codes, and the detail text (ARC-8).
///
/// A refusal is a decision of the application, and it is not a failure. A hook
/// cannot refuse with a different code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    /// `permission_denied`, for a rule of the application.
    PermissionDenied(Cow<'static, str>),
    /// `validation_failed`, for data of the user that the application does not accept.
    ValidationFailed(Cow<'static, str>),
    /// `sign_up_not_permitted`, for a person who cannot have an account.
    SignUpNotPermitted(Cow<'static, str>),
    /// `account_disabled`, for an account that the application blocks.
    AccountDisabled(Cow<'static, str>),
}

impl Refusal {
    /// Gives the code of the refusal.
    #[must_use]
    pub fn code(&self) -> ErrorCode {
        match self {
            Self::PermissionDenied(_) => ErrorCode::PermissionDenied,
            Self::ValidationFailed(_) => ErrorCode::ValidationFailed,
            Self::SignUpNotPermitted(_) => ErrorCode::SignUpNotPermitted,
            Self::AccountDisabled(_) => ErrorCode::AccountDisabled,
        }
    }

    /// Gives the detail text of the refusal.
    #[must_use]
    pub fn detail(&self) -> &str {
        match self {
            Self::PermissionDenied(detail)
            | Self::ValidationFailed(detail)
            | Self::SignUpNotPermitted(detail)
            | Self::AccountDisabled(detail) => detail,
        }
    }
}

impl From<Refusal> for AuthError {
    fn from(refusal: Refusal) -> Self {
        let code = refusal.code();
        let detail = match refusal {
            Refusal::PermissionDenied(detail)
            | Refusal::ValidationFailed(detail)
            | Refusal::SignUpNotPermitted(detail)
            | Refusal::AccountDisabled(detail) => detail,
        };
        AuthError::new(code).with_detail(detail)
    }
}

/// The codes that each route that runs a hook declares (ARC-8, API-10).
///
/// The four codes of a [`Refusal`], and `hook_unavailable` for a hook that fails.
/// Declare them with [`OperationDoc::runs_hooks`](crate::route::OperationDoc::runs_hooks).
pub const HOOK_ERRORS: [ErrorCode; 5] = [
    ErrorCode::PermissionDenied,
    ErrorCode::ValidationFailed,
    ErrorCode::SignUpNotPermitted,
    ErrorCode::AccountDisabled,
    ErrorCode::HookUnavailable,
];

/// The hook failed. The operation stops with `hook_unavailable`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HookError;

impl fmt::Display for HookError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the hook failed")
    }
}

impl std::error::Error for HookError {}

/// The name of a lifecycle point (ARC-8).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HookName {
    /// Before the kernel writes a new user.
    UserCreating,
    /// Before a sign-in completes.
    SignInCompleting,
    /// Before the kernel writes a new session.
    SessionCreating,
    /// Before a feature deletes a user.
    UserDeleting,
    /// Before a feature purges a deleted user.
    UserPurging,
}

/// The view of a new user for the `user_creating` hook.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct UserCreating {
    /// The email address, if the user has one.
    pub email: Option<Email>,
    /// `true` if the sign-up method verified the address.
    pub email_verified: bool,
    /// The display name, if the user has one.
    pub name: Option<String>,
    /// The path that creates the account.
    pub source: SignUpSource,
}

/// The fields that the `user_creating` hook can set.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UserCreatingChanges {
    /// A new display name. `None` keeps the name.
    pub name: Option<String>,
}

/// The view of a sign-in for the `sign_in_completing` hook.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct SignInCompleting {
    /// The user.
    pub user: User,
    /// The methods of the sign-in.
    pub methods: Vec<AuthMethod>,
    /// The address of the client, if the kernel knows it.
    pub client_address: Option<IpAddr>,
    /// The raw text of the `User-Agent` header, if the request had one.
    pub user_agent: Option<String>,
}

/// The view of a new session for the `session_creating` hook.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct SessionCreating {
    /// The user of the session.
    pub user_id: UserId,
    /// The methods of the session.
    pub methods: Vec<AuthMethod>,
    /// The assurance of the session (SES-4).
    pub assurance: u8,
    /// `false` for "do not remember me" (SES-2).
    pub persistent: bool,
}

/// The lifecycle hooks of the application (ARC-8).
///
/// Each method has a default that continues. The application implements
/// only the hooks that it uses.
pub trait Hooks: MaybeSend + MaybeSync {
    /// Rejects or adjusts a sign-up. It runs after the check of the sign-up mode (ARC-13).
    fn user_creating<'a>(
        &'a self,
        user: &'a UserCreating,
    ) -> BoxFuture<'a, Result<HookDecision<UserCreatingChanges>, HookError>> {
        let _ = user;
        Box::pin(async { Ok(HookDecision::Continue(UserCreatingChanges::default())) })
    }

    /// Blocks a sign-in.
    fn sign_in_completing<'a>(
        &'a self,
        sign_in: &'a SignInCompleting,
    ) -> BoxFuture<'a, Result<HookDecision, HookError>> {
        let _ = sign_in;
        Box::pin(async { Ok(HookDecision::Continue(())) })
    }

    /// Blocks a new session.
    fn session_creating<'a>(
        &'a self,
        session: &'a SessionCreating,
    ) -> BoxFuture<'a, Result<HookDecision, HookError>> {
        let _ = session;
        Box::pin(async { Ok(HookDecision::Continue(())) })
    }

    /// Blocks the deletion of a user.
    fn user_deleting<'a>(
        &'a self,
        user: &'a User,
    ) -> BoxFuture<'a, Result<HookDecision, HookError>> {
        let _ = user;
        Box::pin(async { Ok(HookDecision::Continue(())) })
    }

    /// Blocks the purge of a deleted user.
    fn user_purging(&self, user: UserId) -> BoxFuture<'_, Result<HookDecision, HookError>> {
        let _ = user;
        Box::pin(async { Ok(HookDecision::Continue(())) })
    }
}

/// Runs the hook `name` with the time limit of the configuration.
///
/// Gives the fields that the hook sets, or `T::default()` when the
/// application configured no hooks.
async fn run<'b, T: Default>(
    cx: &'b Cx<'_>,
    name: HookName,
    call: impl FnOnce(&'b dyn Hooks) -> BoxFuture<'b, Result<HookDecision<T>, HookError>>,
) -> Result<T, AuthError> {
    let auth = cx.auth();
    let Some(hooks) = auth.hooks() else {
        return Ok(T::default());
    };
    let mut hook = call(hooks);
    let mut limit = auth.timer().sleep(auth.hook_time_limit());
    let answer = poll_fn(|context| {
        if let Poll::Ready(answer) = hook.as_mut().poll(context) {
            return Poll::Ready(Some(answer));
        }
        limit.as_mut().poll(context).map(|()| None)
    })
    .await;
    match answer {
        Some(Ok(HookDecision::Continue(changes))) => Ok(changes),
        Some(Ok(HookDecision::Refuse(refusal))) => Err(refusal.into()),
        Some(Err(HookError)) | None => {
            record(
                cx,
                Event::new(EventKind::HookFailed(name), Outcome::Failure),
            )
            .await;
            Err(AuthError::new(ErrorCode::HookUnavailable))
        }
    }
}

/// Runs the `user_creating` hook (ARC-8).
pub(crate) async fn user_creating(
    cx: &Cx<'_>,
    user: &UserCreating,
) -> Result<UserCreatingChanges, AuthError> {
    run(cx, HookName::UserCreating, |hooks| {
        hooks.user_creating(user)
    })
    .await
}

/// Runs the `sign_in_completing` hook (ARC-8).
pub(crate) async fn sign_in_completing(
    cx: &Cx<'_>,
    sign_in: &SignInCompleting,
) -> Result<(), AuthError> {
    run(cx, HookName::SignInCompleting, |hooks| {
        hooks.sign_in_completing(sign_in)
    })
    .await
}

/// Runs the `session_creating` hook (ARC-8).
pub(crate) async fn session_creating(
    cx: &Cx<'_>,
    session: &SessionCreating,
) -> Result<(), AuthError> {
    run(cx, HookName::SessionCreating, |hooks| {
        hooks.session_creating(session)
    })
    .await
}

/// Runs the `user_deleting` hook. A feature calls this function before it deletes `user` (ARC-8).
///
/// # Errors
///
/// Returns the code of a hook that refuses ([`Refusal`]), or `hook_unavailable` for a
/// hook that fails or does not answer in its time limit.
pub async fn user_deleting(cx: &Cx<'_>, user: &User) -> Result<(), AuthError> {
    run(cx, HookName::UserDeleting, |hooks| {
        hooks.user_deleting(user)
    })
    .await
}

/// Runs the `user_purging` hook. A feature calls this function before it purges `user` (ARC-8).
///
/// # Errors
///
/// Returns the code of a hook that refuses ([`Refusal`]), or `hook_unavailable` for a
/// hook that fails or does not answer in its time limit.
pub async fn user_purging(cx: &Cx<'_>, user: UserId) -> Result<(), AuthError> {
    run(cx, HookName::UserPurging, |hooks| hooks.user_purging(user)).await
}
