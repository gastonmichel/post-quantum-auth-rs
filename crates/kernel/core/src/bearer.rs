//! The bearer of a credential that is not a session, and the contracts of the API keys
//! (ARC-5, AKY-1, AKY-3).
//!
//! The kernel does not depend on the access engine (WS-2). Thus it holds a scope as text. The
//! feature of the API keys parses the text to a permission.

use pqauth_crypto::token::TokenKind;
use pqauth_types::{ApiKeyId, OrganizationId, PrincipalId, PrincipalKind, UserId};
use serde::Serialize;

use crate::context::{Caller, Cx};
use crate::error::AuthError;
use crate::ports::{BoxFuture, MaybeSend, MaybeSync};
use crate::user::User;

/// The prefix of each API key (AKY-1, CRY-5). A binding uses it to find a key in the header
/// `Authorization`.
pub const API_KEY_PREFIX: &str = TokenKind::ApiKey.prefix();

/// The bearer of a credential that is not a session (ARC-5, AKY-1).
///
/// A request with a bearer has no session, and a bearer never becomes a session. Thus a route
/// that must have a session refuses it.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Bearer {
    /// An API key (AKY-1). Each kind of owner has this variant (AKY-3).
    ApiKey {
        /// The identifier of the key. It is not a secret.
        key_id: ApiKeyId,
        /// The owner of the key. A route that must have a user examines the kind.
        owner: KeyOwner,
        /// What the key can do in this request: `resource:action` text.
        ///
        /// For a key of a user, the list has only the scopes that the user also has at the
        /// time of the request.
        scopes: Vec<String>,
    },
}

/// A principal: its identifier and its kind (STO-20).
///
/// It is the owner of an API key (AKY-3) and the subject of an audit event (PLT-2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Principal {
    /// The identifier of the principal.
    pub id: PrincipalId,
    /// The kind of the principal.
    pub kind: PrincipalKind,
}

/// The principal that owns an API key (AKY-3).
pub type KeyOwner = Principal;

impl Principal {
    /// Gives the user of a principal of the kind `user`, or `None` for each other kind.
    #[must_use]
    pub fn user(&self) -> Option<UserId> {
        if self.kind != PrincipalKind::USER {
            return None;
        }
        // The identifier of a user is the identifier of its principal (STO-20).
        self.id.to_string().parse().ok()
    }
}

impl From<UserId> for Principal {
    fn from(user: UserId) -> Self {
        Self {
            id: user.into(),
            kind: PrincipalKind::USER,
        }
    }
}

/// What a user wants to do with the API keys of a principal (AKY-3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum KeyAction {
    /// Make a key.
    Create,
    /// Read one key or the list of the keys.
    Read,
    /// Change a key.
    Update,
    /// Revoke a key.
    Delete,
}

impl From<OrganizationId> for Principal {
    fn from(organization: OrganizationId) -> Self {
        Self {
            id: organization.into(),
            kind: PrincipalKind::ORGANIZATION,
        }
    }
}

/// The rules for the API keys of one kind of principal (ARC-5, AKY-3).
///
/// The feature that owns the kind registers this contract. If no feature registers a policy
/// for a kind, a principal of that kind cannot have a key.
pub trait KeyOwnerPolicy: MaybeSend + MaybeSync {
    /// Gives the kind of principal that this policy is for.
    fn kind(&self) -> PrincipalKind;

    /// Gives `true` if the user `caller`, who has a session, can do `action` with the keys of
    /// `owner`.
    ///
    /// For `false`, the caller gets the same `not_found` as for an unknown principal.
    fn can_manage<'a>(
        &'a self,
        cx: &'a Cx<'a>,
        caller: UserId,
        owner: &'a KeyOwner,
        action: KeyAction,
    ) -> BoxFuture<'a, Result<bool, AuthError>>;

    /// Gives the scopes of `scopes` that `caller` can give to a key of `owner` with `action`.
    ///
    /// `action` is [`KeyAction::Create`] or [`KeyAction::Update`]. Examine the permission for
    /// the action and the scopes against one read. If `caller` cannot do `action`, give no
    /// scope. The answer of [`can_manage`](Self::can_manage) comes from an earlier read.
    fn grantable<'a>(
        &'a self,
        cx: &'a Cx<'a>,
        caller: UserId,
        owner: &'a KeyOwner,
        action: KeyAction,
        scopes: &'a [String],
    ) -> BoxFuture<'a, Result<Vec<String>, AuthError>>;

    /// Gives the scopes of `scopes` that a key of `owner` has at the time of a request.
    ///
    /// The feature calls this function for each request with a key. A policy whose scopes are
    /// fixed at the creation of the key gives `scopes` back.
    fn effective<'a>(
        &'a self,
        cx: &'a Cx<'a>,
        owner: &'a KeyOwner,
        scopes: &'a [String],
    ) -> BoxFuture<'a, Result<Vec<String>, AuthError>>;

    /// Gives the users who get the notice that a key of `owner` expires soon.
    ///
    /// `created_by` is the user who made the key, if that user is not purged.
    fn notice_recipients<'a>(
        &'a self,
        cx: &'a Cx<'a>,
        owner: &'a KeyOwner,
        created_by: Option<UserId>,
    ) -> BoxFuture<'a, Result<Vec<User>, AuthError>>;
}

/// The count of the active API keys of a user (AKY-1, ADP-20).
///
/// The feature of the API keys registers this contract. The notice `PasswordChanged` gives
/// the count, because a new password keeps the keys.
pub trait ActiveKeys: MaybeSend + MaybeSync {
    /// Gives the count of the keys of `user` that are not expired.
    fn count_active_keys<'a>(
        &'a self,
        cx: &'a Cx<'a>,
        user: UserId,
    ) -> BoxFuture<'a, Result<u64, AuthError>>;
}

/// Gives the count of the active API keys of `user` for the notice `PasswordChanged` (AKY-1).
///
/// Gives `None` with no feature of the API keys, and also if the count fails. Then the notice
/// goes out with no count.
pub async fn active_key_count(cx: &Cx<'_>, user: UserId) -> Option<u64> {
    let keys = cx.auth().contracts().active_keys()?;
    keys.count_active_keys(cx, user).await.ok()
}

/// Finds the bearer of the API key of `caller`, and makes the context of the call (AKY-1).
///
/// The context has no session, also if the caller sends a session cookie. With no resolver
/// that knows the key, the request is anonymous.
pub(crate) async fn resolve_bearer(
    auth: &crate::auth::Auth,
    mut caller: Caller,
) -> Result<Cx<'_>, AuthError> {
    // A key and a session never come together. Thus no later code can read the session
    // credential of a request with a key.
    caller.credential = None;
    let cx = Cx::new(auth, caller);
    let mut bearer = None;
    if let Some(key) = &cx.caller().api_key {
        for resolver in auth.contracts().credential_resolvers() {
            bearer = resolver.resolve(&cx, key.expose_secret()).await?;
            if bearer.is_some() {
                break;
            }
        }
    }
    Ok(cx.and_bearer(bearer))
}
