//! The sign-up mode and the one kernel function that creates a user (ARC-13).
//!
//! Each sign-in method that can create an account calls [`create_user`]:
//! password sign-up, a first sign-in through a provider, and an email link
//! that creates accounts. Thus each method obeys the mode.

use core::future::Future;

use pqauth_types::{Email, Timestamp, UserId};

use crate::context::Cx;
use crate::contracts::KernelEvent;
use crate::error::{AuthError, ErrorCode};
use crate::hooks::{UserCreating, user_creating};
use crate::kernel::{new_id, now};
use crate::sessions::emit;
use crate::store::StoreError;
use crate::user::User;

/// Who can create an account (ARC-13).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum SignUpMode {
    /// Each person, through each enabled sign-up method.
    #[default]
    Open,
    /// Only a person who accepts an invitation.
    InvitationOnly,
    /// Only administrators and the server-side API.
    Closed,
}

/// The path that creates an account (ARC-13).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SignUpSource {
    /// A person signs up: password sign-up, a first sign-in through a
    /// provider, or an email link that creates accounts.
    SignUp,
    /// A person accepts an invitation. The feature that calls
    /// [`create_user`] verified a valid invitation token for the address.
    Invitation,
    /// The server-side API or the CLI command `auth admin create`. This path ignores the mode.
    ServerApi,
}

impl SignUpMode {
    /// Gives `true` if the mode lets `source` create an account.
    fn permits(self, source: SignUpSource) -> bool {
        match (self, source) {
            (_, SignUpSource::ServerApi)
            | (Self::Open, _)
            | (Self::InvitationOnly, SignUpSource::Invitation) => true,
            (Self::InvitationOnly | Self::Closed, _) => false,
        }
    }
}

/// The data of a new user (ARC-12). It holds only the data that pqauth must have.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewUser {
    /// The email address, if the user has one.
    pub email: Option<Email>,
    /// `true` if the sign-up method verified the address.
    pub email_verified: bool,
    /// The display name, if the user has one.
    pub name: Option<String>,
}

/// Creates a user, if the sign-up mode lets `source` create an account (ARC-13).
///
/// The kernel examines the mode first. Then it runs the `user_creating`
/// hook (ARC-8), writes the user, and emits `UserCreated` to the listeners.
///
/// # Errors
///
/// Returns `sign_up_not_permitted` when the mode does not let `source`
/// create an account, the error of a hook that refuses, `hook_unavailable`,
/// `already_exists` when a user has the same address, the error of a
/// listener, or an internal error.
pub async fn create_user(
    cx: &Cx<'_>,
    new: NewUser,
    source: SignUpSource,
) -> Result<User, AuthError> {
    let store = cx.auth().store();
    create_user_with(cx, new, source, |user, at| async move {
        store.create_user(&user, at).await
    })
    .await
}

/// Creates a user as [`create_user`] does, but `write` writes the user (ARC-13, STO-3).
///
/// Use this function when the user and the rows of a feature must be in one batch.
/// For example, password sign-up writes the user and its password together. `write`
/// gets the new user and the time of the sign-up. It must write the principal and the
/// user rows as `UserStore::create_user` does (STO-20). A `Constraint` error of `write`
/// gives `already_exists`.
///
/// # Errors
///
/// The errors of [`create_user`]. The mode check and the hook occur before `write`.
pub async fn create_user_with<W, F>(
    cx: &Cx<'_>,
    new: NewUser,
    source: SignUpSource,
    write: W,
) -> Result<User, AuthError>
where
    W: FnOnce(User, Timestamp) -> F,
    F: Future<Output = Result<(), StoreError>>,
{
    let auth = cx.auth();
    if !auth.sign_up_mode().permits(source) {
        return Err(AuthError::new(ErrorCode::SignUpNotPermitted));
    }
    let view = UserCreating {
        email: new.email,
        email_verified: new.email_verified,
        name: new.name,
        source,
    };
    let changes = user_creating(cx, &view).await?;
    let now = now(auth)?;
    let user = User {
        id: new_id(auth, now, UserId::new)?,
        email: view.email,
        email_verified_at: view.email_verified.then_some(now),
        name: changes.name.or(view.name),
    };
    match write(user.clone(), now).await {
        Ok(()) => {}
        Err(StoreError::Constraint) => return Err(AuthError::new(ErrorCode::AlreadyExists)),
        Err(error) => return Err(error.into()),
    }
    emit(cx, &KernelEvent::UserCreated(user.id)).await?;
    Ok(user)
}
