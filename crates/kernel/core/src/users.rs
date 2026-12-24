//! The sign-up mode and the one kernel function that creates a user (ARC-13).
//!
//! Each sign-in method that can create an account calls [`create_user`]:
//! password sign-up, a first sign-in through a provider, and an email link
//! that creates accounts. Thus each method obeys the mode.

use core::future::Future;

use pqauth_types::{ChallengeId, Email, Timestamp, UserId};

use crate::context::Cx;
use crate::contracts::KernelEvent;
use crate::error::{AuthError, ErrorCode, FieldError};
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
    /// Only a person with an invitation that operates for the address (ORG-3).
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
    /// A person with an invitation signs up. The feature that calls [`create_user`] made sure
    /// that the invitation operates for the address, with
    /// [`invitation_operates`](crate::contracts::invitation_operates) or
    /// [`sign_up_source`](crate::contracts::sign_up_source).
    Invitation,
    /// The server-side API or the CLI command `auth admin create`. This path ignores the mode.
    ServerApi,
}

impl SignUpMode {
    /// Gives `true` if the mode lets `source` create an account.
    #[must_use]
    pub fn permits(self, source: SignUpSource) -> bool {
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

/// Examines an email address of a request or of the application, and gives the address
/// that pqauth stores, looks for and sends to (CRD-1).
///
/// This is the one function for each feature. It removes ASCII white space at the start and
/// at the end of the text. An international domain gets its ASCII form.
/// The error is the same for each address, and the function does not read the store.
///
/// # Errors
///
/// Returns `validation_failed` with the field `email` for a text that CRD-1 does not permit.
pub fn parse_email(text: &str) -> Result<Email, AuthError> {
    pqauth_codec::email::canonical(text)
        .map(Email::new)
        .map_err(|_| {
            AuthError::new(ErrorCode::ValidationFailed)
                .with_field(FieldError::new("email", "invalid"))
        })
}

/// Examines the address of `user` again after the write of the challenges `links` (ADM-4).
///
/// A flow reads the user, writes a challenge, and then sends its secret to the address that it
/// read. A change of the address ends only the challenges that are already in the store. Thus the
/// flow must call this function after the write and before the message. The batch that writes the
/// challenge and the batch that changes the address wait for each other. Thus this read finds the
/// change, or the change ends the challenge.
///
/// Gives `false` if the user now has a different address or is deleted. Then the function ended
/// `links` at `at`, and the flow must send no message.
///
/// # Errors
///
/// Returns an internal error if the store fails. Then the function also ended `links`, if the
/// store let it.
pub async fn keeps_address(
    cx: &Cx<'_>,
    user: &User,
    links: &[ChallengeId],
    at: Timestamp,
) -> Result<bool, AuthError> {
    let store = cx.auth().store();
    let current = store.find_user(user.id).await;
    if let Ok(Some(found)) = &current
        && found.email == user.email
    {
        return Ok(true);
    }
    for link in links {
        store.expire_challenge(*link, at).await?;
    }
    current?;
    Ok(false)
}

/// Creates a user, if the sign-up mode lets `source` create an account (ARC-13).
///
/// The kernel examines the mode first, and then the address with [`parse_email`] (CRD-1).
/// Then it runs the `user_creating` hook (ARC-8), writes the user, and emits `UserCreated`
/// to the listeners.
///
/// # Errors
///
/// Returns `sign_up_not_permitted` when the mode does not let `source`
/// create an account, `validation_failed` for an address that CRD-1 does not permit, the
/// error of a hook that refuses, `hook_unavailable`,
/// `already_exists` when a user has the same address, or an internal error.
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
/// The errors of [`create_user`]. The mode check, the address check and the hook occur
/// before `write`.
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
    create_user_as(cx, None, new, source, write).await
}

/// Creates a user with the identifier `id`, as [`create_user_with`] does (ARC-13, PKY-13).
///
/// Use this function when a flow must know the identifier before the user exists. For
/// example, the user handle of a passkey contains it. The caller makes `id` from the clock
/// port and the entropy port (STO-5).
///
/// # Errors
///
/// The errors of [`create_user_with`].
pub async fn create_user_with_id<W, F>(
    cx: &Cx<'_>,
    id: UserId,
    new: NewUser,
    source: SignUpSource,
    write: W,
) -> Result<User, AuthError>
where
    W: FnOnce(User, Timestamp) -> F,
    F: Future<Output = Result<(), StoreError>>,
{
    create_user_as(cx, Some(id), new, source, write).await
}

/// The steps of [`create_user_with`]. With no `id`, the kernel makes a new identifier.
async fn create_user_as<W, F>(
    cx: &Cx<'_>,
    id: Option<UserId>,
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
    let email = new.email.map(|email| parse_email(email.as_str()));
    let view = UserCreating {
        email: email.transpose()?,
        email_verified: new.email_verified,
        name: new.name,
        source,
    };
    let changes = user_creating(cx, &view).await?;
    let now = now(auth)?;
    let user = User {
        id: match id {
            Some(id) => id,
            None => new_id(auth, now, UserId::new)?,
        },
        email: view.email,
        email_verified_at: view.email_verified.then_some(now),
        name: changes.name.or(view.name),
    };
    match write(user.clone(), now).await {
        Ok(()) => {}
        Err(StoreError::Constraint) => return Err(AuthError::new(ErrorCode::AlreadyExists)),
        Err(error) => return Err(error.into()),
    }
    emit(cx, &KernelEvent::UserCreated(user.id)).await;
    Ok(user)
}
