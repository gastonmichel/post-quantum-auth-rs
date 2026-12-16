//! The operations of the routes (AKY-1, AKY-3).
//!
//! The two groups of routes use the same functions. The group `/v1/api-keys` gives the user
//! of the session as the owner. The other group finds the owner, and asks the policy of its
//! kind.

use core::time::Duration;
use std::collections::BTreeSet;
use std::sync::Arc;

use pqauth_access::Permission;
use pqauth_core::contracts::{Bearer, KeyAction, KeyOwner, KeyOwnerPolicy};
use pqauth_core::events::{Event, EventKind, KeyChange, Outcome, record};
use pqauth_core::mail::{ApiKeyCreated, OutboundEmail, RequestData};
use pqauth_core::route::Requirement;
use pqauth_core::sessions::require;
use pqauth_core::store::StoreError;
use pqauth_core::user::User;
use pqauth_core::{AuthError, Cx, ErrorCode};
use pqauth_crypto::token::{self, TokenKind};
use pqauth_types::{ApiKeyId, MessageId, PrincipalId, Secret, Timestamp};

use crate::config::{ApiKeysConfig, MIN_LIFETIME};
use crate::store::{ApiKeyStore, KeyChanges, StoredApiKey};
use crate::support::{after, internal, invalid, malformed, new_id, not_found, now};
use crate::types::{
    ApiKeyList, ApiKeyOutput, Change, ChangeKeyInput, CreateKeyInput, CreatedKey, Given,
    IdentityOutput, KeySecret, PrincipalOutput,
};

/// The maximum count of characters in a name (AKY-1).
const MAX_NAME_LEN: usize = 100;
/// The maximum count of scopes of one key.
const MAX_SCOPES: usize = 100;
/// The count of characters of the display prefix (AKY-1).
const DISPLAY_PREFIX_LEN: usize = 8;

/// The store and the configuration of the feature. A clone shares them.
#[derive(Clone)]
pub(crate) struct Keys {
    pub(crate) store: Arc<dyn ApiKeyStore>,
    pub(crate) config: Arc<ApiKeysConfig>,
}

/// The owner of the keys of a route, after the policy permitted the caller.
pub(crate) struct Managed<'a> {
    /// The user of the session.
    caller: &'a User,
    owner: KeyOwner,
    policy: &'a dyn KeyOwnerPolicy,
}

/// Examines the session, and gives the owner whose keys the caller manages.
///
/// `principal` is the identifier in the path, or `None` for the group `/v1/api-keys`. An
/// unknown principal, a kind with no policy and a refusal give the same `not_found` (AKY-3).
pub(crate) async fn managed<'a>(
    cx: &'a Cx<'a>,
    keys: &Keys,
    requires: Requirement,
    principal: Option<&str>,
    action: KeyAction,
) -> Result<Managed<'a>, AuthError> {
    require(cx, requires)?;
    let caller = match cx.session() {
        Some(resolved) => &resolved.user,
        None => return Err(AuthError::new(ErrorCode::Unauthenticated)),
    };
    let owner = match principal {
        None => KeyOwner::from(caller.id),
        Some(text) => {
            let id: PrincipalId = text.parse().map_err(|_| malformed())?;
            let found = keys.store.find_key_owner(id).await?;
            found.ok_or_else(not_found)?
        }
    };
    let policy = cx.auth().contracts().policy_of(&owner.kind);
    let policy = policy.ok_or_else(not_found)?;
    if !policy.can_manage(cx, caller.id, &owner, action).await? {
        return Err(not_found());
    }
    Ok(Managed {
        caller,
        owner,
        policy,
    })
}

impl Managed<'_> {
    /// Parses `scopes`, and makes sure that the caller can give each one to the key (AKY-1).
    ///
    /// The policy examines the permission for `action` again, together with the scopes (AKY-3).
    /// Gives the scopes in alphabetical sequence, one time each.
    async fn grant(
        &self,
        cx: &Cx<'_>,
        action: KeyAction,
        scopes: &[String],
    ) -> Result<Vec<String>, AuthError> {
        if scopes.is_empty() {
            return Err(invalid("scopes", "required"));
        }
        if scopes.len() > MAX_SCOPES {
            return Err(invalid("scopes", "too_many"));
        }
        let parsed: Result<BTreeSet<String>, _> = scopes
            .iter()
            .map(|scope| Ok(scope.parse::<Permission>()?.to_string()))
            .collect::<Result<_, pqauth_access::PermissionError>>();
        let scopes = parsed.map_err(|_| invalid("scopes", "invalid"))?;
        let scopes: Vec<String> = scopes.into_iter().collect();
        let policy = self.policy;
        let granted = policy
            .grantable(cx, self.caller.id, &self.owner, action, &scopes)
            .await?;
        // The answer of the policy is only a filter. A policy cannot add a scope.
        if scopes.iter().all(|scope| granted.contains(scope)) {
            Ok(scopes)
        } else {
            Err(invalid("scopes", "not_permitted"))
        }
    }

    /// Emits the event `kind` of the key `id`, with no secret (AKY-1, PLT-2).
    async fn record(&self, cx: &Cx<'_>, kind: fn(KeyChange) -> EventKind, id: ApiKeyId) {
        let change = KeyChange { key_id: id };
        let event = Event::new(kind(change), Outcome::Success).subject(self.owner.clone());
        record(cx, event).await;
    }
}

impl Keys {
    /// Makes a key for the owner (AKY-1). The output is the only place of the secret.
    pub(crate) async fn create(
        &self,
        cx: &Cx<'_>,
        managed: &Managed<'_>,
        input: CreateKeyInput,
    ) -> Result<CreatedKey, AuthError> {
        let auth = cx.auth();
        let now = now(auth)?;
        let name = checked_name(input.name)?;
        let rate_limit = input.rate_limit.map(checked_limit).transpose()?;
        let expires_at = match (input.no_expiry, input.expires_at) {
            (true, Some(_)) => return Err(invalid("no_expiry", "conflict")),
            (true, None) if self.config.allow_no_expiry => None,
            (true, None) => return Err(invalid("no_expiry", "not_permitted")),
            (false, Some(at)) => Some(self.checked_expiry(at, now)?),
            (false, None) => Some(after(now, self.config.default_lifetime)?),
        };
        let scopes = managed.grant(cx, KeyAction::Create, &input.scopes).await?;

        let secret = token::generate(TokenKind::ApiKey, auth.entropy()).map_err(|_| internal())?;
        let text = secret.expose_secret();
        let shown = text.strip_prefix(TokenKind::ApiKey.prefix());
        let shown = shown.and_then(|text| text.get(..DISPLAY_PREFIX_LEN));
        let key = StoredApiKey {
            id: new_id(auth, now, ApiKeyId::new)?,
            owner_id: managed.owner.id,
            created_by: Some(managed.caller.id),
            name,
            display_prefix: shown.ok_or_else(internal)?.to_owned(),
            scopes,
            rate_limit,
            expires_at,
            last_used_at: None,
            created_at: now,
        };
        let digest = token::digest(&secret);
        let max = self.config.max_keys;
        match self.store.create_api_key(&key, &digest, max).await {
            Ok(true) => {}
            Ok(false) => {
                return Err(AuthError::new(ErrorCode::Conflict)
                    .with_detail("the owner has the maximum count of API keys"));
            }
            // The owner was deleted after the request started.
            Err(StoreError::Deleted) => return Err(not_found()),
            Err(error) => return Err(error.into()),
        }
        managed.record(cx, EventKind::ApiKeyCreated, key.id).await;
        notify_created(cx, managed.caller, &key, now);
        Ok(CreatedKey {
            api_key: key.into(),
            secret: KeySecret(Secret::new(secret.expose_secret().to_owned())),
        })
    }

    /// Lists the keys of the owner, without secrets.
    pub(crate) async fn list(&self, managed: &Managed<'_>) -> Result<ApiKeyList, AuthError> {
        let keys = self.store.list_api_keys(managed.owner.id).await?;
        Ok(ApiKeyList {
            api_keys: keys.into_iter().map(ApiKeyOutput::from).collect(),
        })
    }

    /// Gives one key of the owner.
    pub(crate) async fn get(
        &self,
        managed: &Managed<'_>,
        id: &str,
    ) -> Result<ApiKeyOutput, AuthError> {
        let id = key_id(id)?;
        let found = self.store.find_api_key(managed.owner.id, id).await?;
        found.map(ApiKeyOutput::from).ok_or_else(not_found)
    }

    /// Changes one key of the owner, and gives the new values (AKY-1).
    pub(crate) async fn change(
        &self,
        cx: &Cx<'_>,
        managed: &Managed<'_>,
        input: ChangeKeyInput,
    ) -> Result<ApiKeyOutput, AuthError> {
        let now = now(cx.auth())?;
        let id = key_id(&input.id)?;
        let owner = managed.owner.id;
        // A key that the caller does not have gives `not_found` before a problem of a field.
        let key = self.store.find_api_key(owner, id).await?;
        let key = key.ok_or_else(not_found)?;
        if key.expires_at.is_some_and(|at| at <= now) {
            return Err(expired());
        }
        let Given(name) = input.name;
        let Given(scopes) = input.scopes;
        let changes = KeyChanges {
            name: name.map(checked_name).transpose()?,
            rate_limit: match input.rate_limit {
                Change::Keep => None,
                Change::Clear => Some(None),
                Change::Set(limit) => Some(Some(checked_limit(limit)?)),
            },
            expires_at: match input.expires_at {
                Change::Keep => None,
                Change::Clear if self.config.allow_no_expiry => Some(None),
                Change::Clear => return Err(invalid("expires_at", "required")),
                Change::Set(at) => Some(Some(self.checked_expiry(at, now)?)),
            },
            scopes: match scopes {
                None => None,
                Some(scopes) => Some(managed.grant(cx, KeyAction::Update, &scopes).await?),
            },
        };
        if changes == KeyChanges::default() {
            return Ok(key.into());
        }
        // The batch examines the owner and the expiry again (ARC-6).
        if !self.store.update_api_key(owner, id, &changes, now).await? {
            return Err(not_found());
        }
        managed.record(cx, EventKind::ApiKeyChanged, id).await;
        let key = self.store.find_api_key(owner, id).await?;
        key.map(ApiKeyOutput::from).ok_or_else(not_found)
    }

    /// Revokes one key of the owner. The effect is immediate, because the row is gone (AKY-1).
    pub(crate) async fn revoke(
        &self,
        cx: &Cx<'_>,
        managed: &Managed<'_>,
        id: &str,
    ) -> Result<(), AuthError> {
        let id = key_id(id)?;
        if !self.store.delete_api_key(managed.owner.id, id).await? {
            return Err(not_found());
        }
        managed.record(cx, EventKind::ApiKeyRevoked, id).await;
        Ok(())
    }

    /// Makes sure that the life from `now` to `at` is in the limits (AKY-1).
    fn checked_expiry(&self, at: Timestamp, now: Timestamp) -> Result<Timestamp, AuthError> {
        if at < after(now, MIN_LIFETIME)? {
            return Err(invalid("expires_at", "too_early"));
        }
        if at > after(now, self.config.max_lifetime)? {
            return Err(invalid("expires_at", "too_late"));
        }
        Ok(at)
    }
}

/// Gives the identity of the credential of the request: `GET /v1/identity`.
pub(crate) fn identity(cx: &Cx<'_>) -> Result<IdentityOutput, AuthError> {
    require(cx, Requirement::Credential)?;
    let principal = |owner: KeyOwner| PrincipalOutput {
        id: owner.id,
        kind: owner.kind,
    };
    if let Some(resolved) = cx.session() {
        return Ok(IdentityOutput {
            credential: String::from("session"),
            principal: principal(KeyOwner::from(resolved.user.id)),
            session_id: Some(resolved.session.id),
            key_id: None,
            scopes: None,
        });
    }
    match cx.bearer() {
        Some(Bearer::ApiKey {
            key_id,
            owner,
            scopes,
        }) => Ok(IdentityOutput {
            credential: String::from("api_key"),
            principal: principal(owner.clone()),
            session_id: None,
            key_id: Some(*key_id),
            scopes: Some(scopes.clone()),
        }),
        _ => Err(AuthError::new(ErrorCode::Unauthenticated)),
    }
}

fn key_id(text: &str) -> Result<ApiKeyId, AuthError> {
    text.parse().map_err(|_| malformed())
}

fn expired() -> AuthError {
    AuthError::new(ErrorCode::Conflict).with_detail("an expired API key cannot change")
}

/// Examines a name: 1 to 100 characters, not only spaces, and no control character.
fn checked_name(name: String) -> Result<String, AuthError> {
    if name.trim().is_empty() {
        return Err(invalid("name", "required"));
    }
    if name.chars().count() > MAX_NAME_LEN {
        return Err(invalid("name", "too_long"));
    }
    // The name goes into the messages. A control character could add a line to a message.
    if name.chars().any(char::is_control) {
        return Err(invalid("name", "invalid"));
    }
    Ok(name)
}

/// Examines a limit: a minimum of one request in one minute. The column is a 32-bit integer.
fn checked_limit(limit: u64) -> Result<u32, AuthError> {
    i32::try_from(limit)
        .ok()
        .and_then(|limit| u32::try_from(limit).ok())
        .filter(|limit| *limit > 0)
        .ok_or_else(|| invalid("rate_limit", "out_of_range"))
}

/// Sends the notice `ApiKeyCreated` to the user who made the key (AKY-1, ADP-20).
///
/// The key exists at this time, and only this response has the secret. Thus a message that
/// the server cannot send does not stop the response.
fn notify_created(cx: &Cx<'_>, user: &User, key: &StoredApiKey, at: Timestamp) {
    let Some(to) = verified_address(user) else {
        return;
    };
    let Ok(message_id) = new_id(cx.auth(), at, MessageId::new) else {
        return;
    };
    let message = OutboundEmail::ApiKeyCreated(ApiKeyCreated {
        to,
        locale: cx.caller().locale.clone(),
        message_id,
        display_name: user.name.clone(),
        key_name: key.name.clone(),
        key_prefix: key.display_prefix.clone(),
        expires_at: key.expires_at,
        occurred_at: at,
        request: RequestData {
            client_address: cx.caller().client_address,
            user_agent: cx.caller().user_agent.clone(),
        },
    });
    let auth = cx.auth().clone();
    cx.auth().spawner().spawn(Box::pin(async move {
        if let Some(mailer) = auth.mailer() {
            // ARC-11: a notification has no delivery guarantee in milestone 1.
            let _ = mailer.send(&message).await;
        }
    }));
}

/// Gives the address of `user` for a notice. A user with no verified address gets no notice.
pub(crate) fn verified_address(user: &User) -> Option<pqauth_types::Email> {
    user.email_verified_at?;
    user.email.clone()
}

/// The time between two writes of `last_used_at` (AKY-1).
pub(crate) const TOUCH_INTERVAL: Duration = Duration::from_mins(1);
