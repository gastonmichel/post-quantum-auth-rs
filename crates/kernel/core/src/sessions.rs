//! The session operations of the kernel: how a request finds its session, the
//! requirement of a route, the token change, the step-up and the revocation
//! (SES-1 to SES-6).

use core::fmt;

use pqauth_crypto::token::{self, SecretToken, TokenKind};
use pqauth_types::{DeviceId, OrganizationId, Secret, SessionId, Timestamp, UserId};
use serde::{Deserialize, Deserializer, Serialize};

use crate::auth::Auth;
use crate::bearer::resolve_bearer;
use crate::context::{Caller, Cx, Transport};
use crate::contracts::{
    FactorKind, KernelEvent, SecondFactorRule, SessionContext, check_account, second_factor_rule,
};
use crate::describe::{Describe, Schema};
use crate::device::DEVICE_COOKIE;
use crate::device::KnownDevice;
use crate::error::{AuthError, ErrorCode};
use crate::events::{Actor, Event, EventKind, Outcome, record};
use crate::feature::RawInput;
use crate::hooks::{SessionCreating, SignInCompleting, session_creating, sign_in_completing};
use crate::kernel::{after, before, internal, new_id, new_token, now};
use crate::operation::{ClientState, IssuedSession, Reply, SessionEffect};
use crate::required_factor::{has_accepted_factor, methods_satisfy, verified_passkey};
use crate::route::Requirement;
use crate::session::{
    AuthMethod, MethodRecord, ResolvedSession, Rotation, Session, SessionRows, Strength,
};
use crate::sign_in::{SessionView, UserView, second_factor};
use crate::store::{StoreError, TokenDigest};
use crate::user::User;

/// The maximum count of characters of a stored `User-Agent` text.
const USER_AGENT_LEN: usize = 256;

impl<'a> Cx<'a> {
    /// Makes the context of a call from `caller` on `auth`, with the session of the credential of `caller`.
    ///
    /// A credential that is not a `pqs_` token of the correct length and
    /// alphabet gives no session, and the kernel does not access the store
    /// for it. A session that is missing or past a limit gives no session.
    /// When `last_seen_at` is older than the touch interval, the kernel
    /// writes the use with a conditional write (SES-2).
    ///
    /// A caller with an API key gets no session (AKY-1). The kernel gives the key to the
    /// credential resolvers of the features, and [`Cx::bearer`] gives the result.
    ///
    /// # Errors
    ///
    /// Returns an internal error if the store or the clock fails, and the error of a
    /// credential resolver or of a session enricher.
    pub async fn resolve(auth: &'a Auth, caller: Caller) -> Result<Cx<'a>, AuthError> {
        if caller.api_key.is_some() {
            return resolve_bearer(auth, caller).await;
        }
        let mut session = resolve_session(auth, &caller).await?;
        let enrichers = auth.contracts().session_enrichers();
        if let Some(resolved) = session.as_mut().filter(|_| !enrichers.is_empty()) {
            // ARC-5: the context of the features. The calls get a context with no session.
            let cx = Cx::new(auth, Caller::default());
            for enricher in enrichers {
                enricher
                    .enrich(&cx, resolved.session.id, &mut resolved.context)
                    .await?;
            }
        }
        Ok(Cx::with_session(auth, caller, session))
    }
}

async fn resolve_session(
    auth: &Auth,
    caller: &Caller,
) -> Result<Option<ResolvedSession>, AuthError> {
    let Some(credential) = &caller.credential else {
        return Ok(None);
    };
    let Ok(token) = SecretToken::parse(TokenKind::Session, credential.expose_secret()) else {
        return Ok(None);
    };
    let digest = token::digest(&token);
    let now = now(auth)?;
    let Some((mut session, user)) = auth.store().find_session(&digest, now).await? else {
        return Ok(None);
    };
    let config = auth.session_config();
    let older_than = before(now, config.touch_interval)?;
    let mut refresh_cookie_until = None;
    if session.last_seen_at < older_than {
        let idle = after(now, config.idle_timeout_for(session.persistent))?;
        let idle = idle.min(session.absolute_expires_at);
        if auth
            .store()
            .touch_session(session.id, now, idle, older_than)
            .await?
        {
            session.last_seen_at = now;
            session.idle_expires_at = idle;
            if session.persistent && caller.transport == Transport::Cookie {
                refresh_cookie_until = Some(idle);
            }
        }
    }
    Ok(Some(ResolvedSession {
        session,
        user,
        refresh_cookie_until,
        context: SessionContext::default(),
        digest,
    }))
}

/// Writes a new session for `user` with `methods`, and gives its token (SES-1, SES-4).
///
/// The browser of a sign-in becomes a known device (SES-10). The kernel
/// writes a use of `known_device`, or it writes a new device for a browser
/// with no known device. A bearer client gets no device. With `user_verified`, the session has
/// assurance 2 (PKY-10).
pub(crate) async fn issue_session(
    cx: &Cx<'_>,
    user: User,
    methods: Vec<MethodRecord>,
    persistent: bool,
    known_device: Option<DeviceId>,
    user_verified: bool,
    now: Timestamp,
) -> Result<IssuedSession, AuthError> {
    let auth = cx.auth();
    // PKY-10: a passkey with user verification is two factors.
    let assurance = if user_verified {
        2
    } else {
        assurance(&methods)
    };
    let names: Vec<AuthMethod> = methods.iter().map(|m| m.method).collect();
    let sign_in = SignInCompleting {
        user: user.clone(),
        methods: names.clone(),
        client_address: cx.caller().client_address,
        user_agent: cx.caller().user_agent.clone(),
    };
    let view = SessionCreating {
        user_id: user.id,
        methods: names,
        assurance,
        persistent,
    };
    let hooks = match sign_in_completing(cx, &sign_in).await {
        Ok(()) => session_creating(cx, &view).await,
        Err(error) => Err(error),
    };
    if let Err(error) = hooks {
        let mut failed = Event::new(EventKind::SignIn, Outcome::Failure).subject(user.id);
        if let Some(first) = methods.first() {
            failed = failed.method(first.method);
        }
        record(cx, failed).await;
        return Err(error);
    }
    let config = auth.session_config();
    let token = new_token(auth, TokenKind::Session)?;
    let id = new_id(auth, now, SessionId::new)?;
    let absolute = after(now, config.absolute_timeout)?;
    let idle = after(now, config.idle_timeout_for(persistent))?.min(absolute);
    let session = Session {
        id,
        user_id: user.id,
        created_at: now,
        last_seen_at: now,
        idle_expires_at: idle,
        absolute_expires_at: absolute,
        authenticated_at: now,
        assurance,
        fresh_assurance: assurance,
        classical: methods.iter().any(|m| m.strength == Strength::Classical),
        persistent,
        ip: cx.caller().client_address,
        user_agent: truncated_user_agent(cx.caller(), USER_AGENT_LEN),
    };
    let rows = SessionRows {
        session,
        token_digest: token::digest(&token),
        methods,
    };
    auth.store()
        .create_session(&rows)
        .await
        .map_err(refused_for_a_deleted_user)?;
    // ADM-2: a ban at the same time deletes the sessions that it sees. The read after the
    // write finds a ban that did not see this session. Thus no session stays.
    if let Err(error) = check_account(cx, user.id).await {
        auth.store().delete_session(user.id, id).await?;
        let mut failed = Event::new(EventKind::SignIn, Outcome::Failure).subject(user.id);
        if let Some(first) = rows.methods.first() {
            failed = failed.method(first.method);
        }
        record(cx, failed).await;
        return Err(error);
    }
    let mut sign_in = Event::new(EventKind::SignIn, Outcome::Success)
        .actor(Actor::User(user.id))
        .subject(user.id);
    if let Some(first) = rows.methods.first() {
        sign_in = sign_in.method(first.method);
    }
    record(cx, sign_in).await;
    let created = Event::new(EventKind::SessionCreated(id), Outcome::Success)
        .actor(Actor::User(user.id))
        .subject(user.id);
    record(cx, created).await;
    let device = mark_device(cx, user.id, known_device, now).await?;
    Ok(IssuedSession {
        id,
        token,
        expires_at: idle,
        persistent,
        user,
        methods: rows.methods.iter().map(|m| m.method).collect(),
        assurance,
        device,
        device_extended: known_device.is_some(),
    })
}

/// The `authenticated_at` of a session with no proof of its own, in Unix microseconds (PWL-7).
/// No value of `fresh_for` makes such a session fresh (SES-5).
const NO_PROOF_MICROS: i64 = 0;

/// A new session that copies a session of the same user, before a store wrote it (PWL-7).
pub struct CopiedSession {
    /// The rows of the new session. The feature writes them in its batch (STO-2).
    pub rows: SessionRows,
    token: SecretToken,
}

impl fmt::Debug for CopiedSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CopiedSession")
            .field("session", &self.rows.session)
            .finish_non_exhaustive()
    }
}

impl CopiedSession {
    /// Gives the session for the reply, after the store wrote the rows.
    #[must_use]
    pub fn issued(self, user: User) -> IssuedSession {
        let session = self.rows.session;
        IssuedSession {
            id: session.id,
            token: self.token,
            expires_at: session.expires_at(),
            persistent: session.persistent,
            user,
            methods: self.rows.methods.iter().map(|m| m.method).collect(),
            assurance: session.assurance,
            // PWL-7: the receiver does not become a known device.
            device: None,
            device_extended: false,
        }
    }
}

/// Makes a new session for the caller that copies `source` and its `methods` (PWL-7).
///
/// The new session has the method [`AuthMethod::Handoff`] too. It keeps the strength, the
/// persistence and the absolute expiry of `source`. It is not fresh: `authenticated_at` is
/// the Unix epoch, thus no setting makes it fresh, and `fresh_assurance` is 1. The
/// `session_creating` hook runs. The function writes no row.
///
/// The rule "a second factor is necessary" also applies to the new session (TFA-8). `source`
/// can be older than the rule. Then the user must have a factor that the rule accepts.
///
/// # Errors
///
/// Returns `account_disabled` for a disabled account (ADM-2), `permission_denied` if the rule
/// stops the new session, the error of a rule, the error of the hook, and an internal error if a port fails.
pub async fn copy_session(
    cx: &Cx<'_>,
    source: &Session,
    methods: &[MethodRecord],
) -> Result<CopiedSession, AuthError> {
    let auth = cx.auth();
    check_account(cx, source.user_id).await?;
    let rule = second_factor_rule(cx, source.user_id).await?;
    // PKY-10: a passkey with user verification gives assurance 2 with one method. The strict
    // rule accepts it, but not an email code (TFA-8).
    let verified = match rule {
        SecondFactorRule::NecessaryNotMailbox => verified_passkey(source.assurance, methods),
        _ => source.assurance >= 2,
    };
    if !verified
        && !methods_satisfy(rule, methods)
        && !has_accepted_factor(cx, source.user_id, rule, methods).await?
    {
        return Err(AuthError::new(ErrorCode::PermissionDenied));
    }
    let names = methods.iter().map(|record| record.method);
    let names = names.filter(|method| *method != AuthMethod::Handoff);
    let view = SessionCreating {
        user_id: source.user_id,
        methods: names.chain([AuthMethod::Handoff]).collect(),
        assurance: source.assurance,
        persistent: source.persistent,
    };
    session_creating(cx, &view).await?;
    // The hook takes time. Thus the clock read comes after it.
    let now = now(auth)?;
    let token = new_token(auth, TokenKind::Session)?;
    let idle = after(
        now,
        auth.session_config().idle_timeout_for(source.persistent),
    )?;
    let session = Session {
        id: new_id(auth, now, SessionId::new)?,
        user_id: source.user_id,
        created_at: now,
        last_seen_at: now,
        idle_expires_at: idle.min(source.absolute_expires_at),
        absolute_expires_at: source.absolute_expires_at,
        authenticated_at: Timestamp::from_unix_micros(NO_PROOF_MICROS).map_err(|_| internal())?,
        assurance: source.assurance,
        fresh_assurance: 1,
        classical: source.classical,
        persistent: source.persistent,
        ip: cx.caller().client_address,
        user_agent: truncated_user_agent(cx.caller(), USER_AGENT_LEN),
    };
    // STO-11: a session has one row for each method.
    let mut methods: Vec<MethodRecord> = methods
        .iter()
        .copied()
        .filter(|record| record.method != AuthMethod::Handoff)
        .collect();
    methods.push(MethodRecord {
        method: AuthMethod::Handoff,
        strength: Strength::Symmetric,
        at: now,
    });
    Ok(CopiedSession {
        rows: SessionRows {
            session,
            token_digest: token::digest(&token),
            methods,
        },
        token,
    })
}

/// Makes the browser of the request a new known device of `user` (SES-10, SES-11, CRD-5).
///
/// A feature calls this function when a link proves control of the mailbox in this
/// browser and creates no session. Gives the effect that sets the known-device cookie,
/// or `None` for a client that is not a browser.
///
/// # Errors
///
/// Returns an internal error if a port fails.
pub async fn remember_browser(cx: &Cx<'_>, user: UserId) -> Result<Option<ClientState>, AuthError> {
    let now = now(cx.auth())?;
    let token = mark_device(cx, user, None, now).await?;
    Ok(token.map(|token| ClientState {
        name: DEVICE_COOKIE,
        value: Some(token.expose_secret().to_owned()),
        max_age: cx.auth().session_config().known_device_lifetime,
    }))
}

/// Writes a use of `known_device`, or a new device for a browser. Gives the token of a new device (SES-10, SES-11).
async fn mark_device(
    cx: &Cx<'_>,
    user: UserId,
    known_device: Option<DeviceId>,
    now: Timestamp,
) -> Result<Option<SecretToken>, AuthError> {
    let auth = cx.auth();
    let expires_at = after(now, auth.session_config().known_device_lifetime)?;
    let ip = cx.caller().client_address;
    if let Some(id) = known_device {
        auth.store().touch_device(id, now, expires_at, ip).await?;
        return Ok(None);
    }
    if cx.caller().transport != Transport::Cookie {
        return Ok(None);
    }
    let token = new_token(auth, TokenKind::KnownDevice)?;
    let device = KnownDevice {
        id: new_id(auth, now, DeviceId::new)?,
        user_id: user,
        token_digest: token::digest(&token),
        label: truncated_user_agent(cx.caller(), LABEL_LEN),
        ip,
        created_at: now,
        last_used_at: now,
        expires_at,
        skip_second_factor_until: None,
    };
    auth.store()
        .create_device(&device)
        .await
        .map_err(refused_for_a_deleted_user)?;
    Ok(Some(token))
}

/// Gives `invalid_credentials` when the store refuses a row for a deleted user (STO-19).
///
/// A delete batch can run after the sign-in read the user. Then the sign-in gets the
/// same refusal as a sign-in for a deleted user.
fn refused_for_a_deleted_user(error: StoreError) -> AuthError {
    match error {
        StoreError::Deleted => AuthError::new(ErrorCode::InvalidCredentials),
        other => other.into(),
    }
}

/// The maximum count of characters of the label of a device.
const LABEL_LEN: usize = 128;

fn truncated_user_agent(caller: &Caller, len: usize) -> Option<String> {
    caller
        .user_agent
        .as_deref()
        .map(|text| text.chars().take(len).collect())
}

/// Gives 1 for a single factor and 2 for two independent factors (SES-4).
///
/// An email link and an email code prove the same mailbox. Thus all of them are one factor
/// (TFA-6). The same rule applies to a step-up with an email code (SES-5).
pub(crate) fn assurance(methods: &[MethodRecord]) -> u8 {
    let mailbox =
        |m: &&MethodRecord| matches!(m.method, AuthMethod::EmailLink | AuthMethod::EmailCode);
    let mailboxes = methods.iter().filter(mailbox).count();
    if methods.len() - mailboxes + mailboxes.min(1) >= 2 {
        2
    } else {
        1
    }
}

/// Examines the authorization requirement of a route (SES-5).
///
/// # Errors
///
/// Returns `unauthenticated` with no session, `permission_denied` for an API key on a route
/// that must have a session (AKY-1), `reauthentication_required`
/// for a session that is not fresh, or that is fresh at assurance 1 when the
/// route must have a second factor, and `permission_denied` for a permission.
pub fn require(cx: &Cx<'_>, requirement: Requirement) -> Result<(), AuthError> {
    if requirement == Requirement::Anonymous {
        return Ok(());
    }
    if requirement == Requirement::Credential && cx.bearer().is_some() {
        return Ok(());
    }
    session_for(cx, requirement).map(|_| ())
}

/// Gives the session of the request if it satisfies `requirement` (SES-5).
pub(crate) fn session_for<'c>(
    cx: &'c Cx<'_>,
    requirement: Requirement,
) -> Result<&'c ResolvedSession, AuthError> {
    let Some(resolved) = cx.session() else {
        // AKY-1: a key is never a session.
        return Err(AuthError::new(match cx.bearer() {
            Some(_) => ErrorCode::PermissionDenied,
            None => ErrorCode::Unauthenticated,
        }));
    };
    let session = &resolved.session;
    let fresh = || -> Result<bool, AuthError> {
        if session.authenticated_at.unix_micros() == NO_PROOF_MICROS {
            return Ok(false);
        }
        let until = after(
            session.authenticated_at,
            cx.auth().session_config().fresh_for,
        )?;
        Ok(now(cx.auth())? < until)
    };
    match requirement {
        Requirement::Anonymous | Requirement::Session | Requirement::Credential => Ok(resolved),
        Requirement::FreshSession if fresh()? => Ok(resolved),
        Requirement::FreshSecondFactor if fresh()? && session.fresh_assurance >= 2 => Ok(resolved),
        Requirement::FreshSession | Requirement::FreshSecondFactor => {
            Err(AuthError::new(ErrorCode::ReauthenticationRequired))
        }
        Requirement::Permission(_) => Err(AuthError::new(ErrorCode::PermissionDenied)),
    }
}

/// Gives the session of the request a new token, with no other change (SES-3).
///
/// A feature calls this function when the privilege changes, for example
/// after a password change. One batch writes the digest of the new token and
/// removes the old digest. The token of the request stops at once.
///
/// # Errors
///
/// Returns `unauthenticated` with no session or when the token of the
/// request changed already, and an internal error if a port fails.
pub async fn rotate_token(cx: &Cx<'_>) -> Result<IssuedSession, AuthError> {
    rotate(cx, None).await
}

/// Records a new proof of presence in the session of the request, and gives it a new token (SES-3, SES-5).
///
/// A feature calls this function after it verified the method. A second
/// factor gives a step-up at assurance 2, and each other method a step-up at
/// assurance 1.
///
/// # Errors
///
/// Returns `unauthenticated` with no session or when the token of the
/// request changed already, and an internal error if a port fails.
pub async fn step_up(
    cx: &Cx<'_>,
    method: AuthMethod,
    strength: Strength,
) -> Result<IssuedSession, AuthError> {
    step_up_session(cx, session_for(cx, Requirement::Session)?, method, strength).await
}

/// Finds the session `id` and its user, for a request with no session credential (SES-5).
///
/// The callback of a provider finds its session with the identifier in the flow row. Gives
/// `None` for a session that does not exist or that is past a limit, and for a deleted user
/// (SES-2, STO-19). It does not write a use of the session.
///
/// # Errors
///
/// Returns an internal error if a port fails.
pub async fn find_session(
    cx: &Cx<'_>,
    id: SessionId,
) -> Result<Option<ResolvedSession>, AuthError> {
    let now = now(cx.auth())?;
    let found = cx.auth().store().find_session_by_id(id, now).await?;
    Ok(found.map(|(session, user, digest)| ResolvedSession {
        session,
        user,
        refresh_cookie_until: None,
        context: SessionContext::default(),
        digest,
    }))
}

/// Does the work of [`step_up`] for `resolved`, which is not always the session of the request
/// (SES-3, SES-5).
///
/// # Errors
///
/// Returns `unauthenticated` when the session ended or when its token changed after the read
/// of `resolved`, and an internal error if a port fails.
pub async fn step_up_session(
    cx: &Cx<'_>,
    resolved: &ResolvedSession,
    method: AuthMethod,
    strength: Strength,
) -> Result<IssuedSession, AuthError> {
    let at = now(cx.auth())?;
    let step_up = prepare_step_up(cx, resolved, method, strength, at).await?;
    write_rotation(cx, step_up).await
}

/// A step-up of a session with its new token, before a store wrote it (SES-3, SES-5).
pub struct PreparedStepUp {
    /// The digest of the token at the read of the session. The write compares it.
    pub old: TokenDigest,
    /// The changes to the session row. A feature writes them in its batch (STO-2).
    pub rotation: Rotation,
    issued: IssuedSession,
}

impl fmt::Debug for PreparedStepUp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PreparedStepUp")
            .field("session", &self.issued.id)
            .finish_non_exhaustive()
    }
}

impl PreparedStepUp {
    /// Gives the session for the reply, after the store wrote the rotation.
    #[must_use]
    pub fn issued(self) -> IssuedSession {
        self.issued
    }
}

/// Makes the step-up of `resolved` with `method` at the time `at`, and writes no row (SES-3,
/// SES-5).
///
/// A feature calls this function when its own batch writes the rotation together with a
/// claim (STO-3).
///
/// # Errors
///
/// Returns `account_disabled` for a disabled account (ADM-2), and an internal error if a port
/// fails.
pub async fn prepare_step_up(
    cx: &Cx<'_>,
    resolved: &ResolvedSession,
    method: AuthMethod,
    strength: Strength,
    at: Timestamp,
) -> Result<PreparedStepUp, AuthError> {
    check_account(cx, resolved.user.id).await?;
    let record = MethodRecord {
        method,
        strength,
        at,
    };
    prepare_rotation(cx, resolved, Some(record), false).await
}

async fn rotate(cx: &Cx<'_>, method: Option<MethodRecord>) -> Result<IssuedSession, AuthError> {
    let resolved = session_for(cx, Requirement::Session)?;
    write_rotation(cx, prepare_rotation(cx, resolved, method, false).await?).await
}

/// `user_verified` is `true` for a passkey with user verification (PKY-12).
async fn prepare_rotation(
    cx: &Cx<'_>,
    resolved: &ResolvedSession,
    method: Option<MethodRecord>,
    user_verified: bool,
) -> Result<PreparedStepUp, AuthError> {
    let session = &resolved.session;
    let token = new_token(cx.auth(), TokenKind::Session)?;
    let fresh_assurance = match method {
        Some(record) if matches!(record.method, AuthMethod::Totp | AuthMethod::RecoveryCode) => 2,
        Some(record) if record.method == AuthMethod::EmailCode => {
            email_code_assurance(cx, resolved).await?
        }
        Some(record) if record.method == AuthMethod::Passkey => {
            passkey_assurance(cx, resolved, user_verified).await?
        }
        Some(_) => 1,
        None => session.fresh_assurance,
    };
    let rotation = Rotation {
        new_digest: token::digest(&token),
        authenticated_at: method.map_or(session.authenticated_at, |record| record.at),
        assurance: session.assurance.max(fresh_assurance),
        fresh_assurance,
        classical: session.classical
            || method.is_some_and(|record| record.strength == Strength::Classical),
        method,
    };
    Ok(PreparedStepUp {
        old: resolved.digest,
        issued: IssuedSession {
            id: session.id,
            token,
            expires_at: session.expires_at(),
            persistent: session.persistent,
            user: resolved.user.clone(),
            methods: Vec::new(),
            assurance: rotation.assurance,
            device: None,
            device_extended: false,
        },
        rotation,
    })
}

async fn write_rotation(cx: &Cx<'_>, prepared: PreparedStepUp) -> Result<IssuedSession, AuthError> {
    let PreparedStepUp {
        old,
        rotation,
        issued,
    } = prepared;
    let store = cx.auth().store();
    if !store.rotate_session(issued.id, &old, &rotation).await? {
        return Err(AuthError::new(ErrorCode::Unauthenticated));
    }
    Ok(issued)
}

/// Makes the reply of a step-up: the session view, and the effect that sets the new token
/// (SES-3, SES-5).
#[must_use]
pub fn step_up_reply(issued: IssuedSession) -> Reply<CurrentSession> {
    let mut reply = Reply::new(CurrentSession {
        session: Some(SessionView {
            id: issued.id,
            expires_at: issued.expires_at,
            methods: None,
            assurance: issued.assurance,
        }),
        user: Some(UserView::from(&issued.user)),
        preferred_organization_id: None,
    });
    reply.effects.session = SessionEffect::Issue(issued);
    reply
}

/// Gives the assurance of a step-up with an email code (SES-4, SES-5, TFA-6).
async fn email_code_assurance(cx: &Cx<'_>, resolved: &ResolvedSession) -> Result<u8, AuthError> {
    let second_factor = email_code_is_second_factor(cx, resolved).await?;
    Ok(if second_factor { 2 } else { 1 })
}

/// Gives the assurance of a step-up with a passkey (PKY-12, SES-5).
///
/// With user verification, the passkey is two proofs. Without it, the step-up has assurance 2
/// only if the session has a method that is not a passkey. A handoff copies a session of a
/// different browser, thus it does not count here.
async fn passkey_assurance(
    cx: &Cx<'_>,
    resolved: &ResolvedSession,
    user_verified: bool,
) -> Result<u8, AuthError> {
    if user_verified {
        return Ok(2);
    }
    let methods = session_methods(cx, resolved).await?;
    let other = methods
        .iter()
        .any(|record| !matches!(record.method, AuthMethod::Passkey | AuthMethod::Handoff));
    Ok(if other { 2 } else { 1 })
}

/// Gives the method records of the session `resolved` (SES-4). The list is empty if the session
/// ended after the read of `resolved`.
///
/// # Errors
///
/// Returns an internal error if a port fails.
pub async fn session_methods(
    cx: &Cx<'_>,
    resolved: &ResolvedSession,
) -> Result<Vec<MethodRecord>, AuthError> {
    let now = now(cx.auth())?;
    let rows = cx.auth().store().list_sessions(resolved.user.id, now);
    let own = rows.await?.into_iter();
    Ok(own
        .filter(|(session, _)| session.id == resolved.session.id)
        .flat_map(|(_, methods)| methods)
        .collect())
}

/// Gives `true` if an email code is a second factor for the session `resolved` (SES-5, TFA-6).
///
/// The session must have a password or a provider as a method. After only an email link or an
/// email code, the code proves the same mailbox again.
///
/// # Errors
///
/// Returns an internal error if a port fails.
pub async fn email_code_is_second_factor(
    cx: &Cx<'_>,
    resolved: &ResolvedSession,
) -> Result<bool, AuthError> {
    let sessions = cx
        .auth()
        .store()
        .list_sessions(resolved.user.id, now(cx.auth())?)
        .await?;
    Ok(sessions
        .iter()
        .filter(|(session, _)| session.id == resolved.session.id)
        .flat_map(|(_, methods)| methods)
        .any(|record| matches!(record.method, AuthMethod::Password | AuthMethod::Provider)))
}

crate::described! {
    /// The input of a step-up with a factor (SES-5). [`StepUpInput`] is the input of the route.
    ///
    /// The kernel gives the complete body of the request to the verifier of `method`.
    #[derive(Debug, Deserialize)]
    pub struct ReauthenticateInput {
        /// The method of the answer.
        pub method: FactorKind,
    }
}

/// The method of a request to `POST /v1/reauthenticate` (SES-5).
///
/// This type is not [`FactorKind`], because a password is not a second factor (TFA-1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StepUpInputMethod {
    /// The password of the user.
    Password,
    /// A factor with a [`FactorVerifier`](crate::contracts::FactorVerifier).
    #[serde(untagged)]
    Factor(FactorKind),
}

impl Describe for StepUpInputMethod {
    fn describe() -> Schema {
        Schema::String
    }
}

/// The password in the input of a step-up (SES-5, POL-8). Its `Debug` form does not show it.
#[derive(Debug)]
pub struct StepUpPassword(pub Secret<String>);

impl<'de> Deserialize<'de> for StepUpPassword {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer).map(|text| Self(Secret::new(text)))
    }
}

impl Describe for StepUpPassword {
    fn describe() -> Schema {
        Schema::String
    }
}

crate::described! {
    /// The input of `POST /v1/reauthenticate` on the wire: a factor or the password (SES-5).
    ///
    /// For a factor, the kernel gives the complete body of the request to its verifier.
    #[derive(Debug, Deserialize)]
    pub struct StepUpInput {
        /// The method of the answer.
        pub method: StepUpInputMethod,
        /// The password, for the method `password`.
        #[serde(default)]
        pub password: Option<StepUpPassword>,
    }
}

crate::described! {
    /// The current session and its user, or `null` for an anonymous request (API-13).
    #[derive(Debug, Serialize)]
    pub struct CurrentSession {
        /// The session. The token is never here.
        pub session: Option<SessionView>,
        /// The user of the session.
        #[serde(skip_serializing_if = "Option::is_none")]
        pub user: Option<UserView>,
        /// The organization that the user prefers in this session (ORG-2). Only
        /// `GET /v1/session` gives it, and only while the user is a member. No permission
        /// check uses it.
        #[serde(skip_serializing_if = "Option::is_none")]
        pub preferred_organization_id: Option<OrganizationId>,
    }
}

/// Proves presence again with a factor or with the password: `POST /v1/reauthenticate`
/// (SES-5).
///
/// A step-up with a password has assurance 1. The contract
/// [`PasswordVerifier`](crate::contracts::PasswordVerifier) counts it on the limits and on the
/// lock of a password sign-in (ARC-7). It does not use the lock of the second factor (TFA-7).
///
/// # Errors
///
/// Returns the errors of [`reauthenticate`] for a factor. For the password, returns
/// `unauthenticated` with no session, `validation_failed` with no password in the input or
/// with no feature that verifies it, the error of the feature, or an internal error.
pub async fn reauthenticate_with(
    cx: &Cx<'_>,
    input: &StepUpInput,
    answer: RawInput<'_>,
) -> Result<Reply<CurrentSession>, AuthError> {
    if let StepUpInputMethod::Factor(method) = input.method {
        return reauthenticate(cx, &ReauthenticateInput { method }, answer).await;
    }
    let user = &session_for(cx, Requirement::Session)?.user;
    let verifier = cx.auth().contracts().password_verifiers().first();
    let (Some(StepUpPassword(password)), Some(verifier)) = (&input.password, verifier) else {
        return Err(AuthError::new(ErrorCode::ValidationFailed));
    };
    verifier.verify_password(cx, user, password).await?;
    let issued = step_up(cx, AuthMethod::Password, Strength::Symmetric).await?;
    Ok(step_up_reply(issued))
}

/// Proves presence again with a factor (SES-5).
///
/// The kernel calls the verifier of the method. If the answer is correct,
/// the kernel updates `authenticated_at` and rotates the token.
///
/// # Errors
///
/// Returns `unauthenticated` with no session, `validation_failed` for a
/// method with no verifier, `rate_limited` while the second-factor lock of the
/// user applies (TFA-7), the error of the verifier, or an internal error.
pub async fn reauthenticate(
    cx: &Cx<'_>,
    input: &ReauthenticateInput,
    answer: RawInput<'_>,
) -> Result<Reply<CurrentSession>, AuthError> {
    let user = session_for(cx, Requirement::Session)?.user.id;
    let method = second_factor(input.method);
    let verifier = cx
        .auth()
        .contracts()
        .factor_verifiers()
        .iter()
        .find(|verifier| verifier.kind() == input.method);
    let (Some(method), Some(verifier)) = (method, verifier) else {
        return Err(AuthError::new(ErrorCode::ValidationFailed));
    };
    // PKY-12: a passkey does not count on the user. Its verifier counts the answer on its own
    // challenge (TFA-6).
    let passkey = input.method == FactorKind::Passkey;
    if !passkey {
        // TFA-7: a step-up counts on the same lock as a pending challenge.
        crate::limits::check_second_factor_lock(cx, user).await?;
        crate::limits::count_second_factor_answer(cx, user, None).await?;
    }
    // PKY-12: the verifier gives the strength and the user verification of the factor.
    let proof = match verifier.verify_answer(cx, user, None, answer).await {
        Ok(proof) => proof,
        Err(error) => {
            if !passkey {
                crate::limits::count_wrong_second_factor(cx, user, &error).await?;
            }
            return Err(error);
        }
    };
    let resolved = session_for(cx, Requirement::Session)?;
    let at = now(cx.auth())?;
    check_account(cx, resolved.user.id).await?;
    let record = MethodRecord {
        method,
        strength: proof.strength,
        at,
    };
    let prepared = prepare_rotation(cx, resolved, Some(record), proof.user_verified).await?;
    let issued = write_rotation(cx, prepared).await?;
    Ok(step_up_reply(issued))
}

/// Gives the current session and user: `GET /v1/session` (API-13).
///
/// An anonymous request gets `{"session": null}`. A request with a credential
/// that gives no session also gets the effect that clears the session.
///
/// # Errors
///
/// This function does not fail at this time. The signature keeps the shape of an operation.
#[allow(clippy::unused_async, reason = "the shape of an operation (ARC-1)")]
pub async fn get_session(cx: &Cx<'_>) -> Result<Reply<CurrentSession>, AuthError> {
    let Some(resolved) = cx.session() else {
        let mut reply = Reply::new(CurrentSession {
            session: None,
            user: None,
            preferred_organization_id: None,
        });
        if cx.caller().credential.is_some() {
            reply.effects.session = SessionEffect::Clear;
        }
        return Ok(reply);
    };
    Ok(Reply::new(CurrentSession {
        session: Some(SessionView {
            id: resolved.session.id,
            expires_at: resolved.session.expires_at(),
            methods: None,
            assurance: resolved.session.assurance,
        }),
        user: Some(UserView::from(&resolved.user)),
        preferred_organization_id: resolved.context.preferred_organization,
    }))
}

crate::described! {
    /// One session in the list of the sessions of the user (SES-6). It never contains the token.
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct SessionSummary {
        /// The identifier.
        pub id: SessionId,
        /// `true` for the session of the request.
        pub current: bool,
        /// The time of creation.
        pub created_at: Timestamp,
        /// The last time that the server wrote a use.
        pub last_seen_at: Timestamp,
        /// The expiry if the client does not use the session.
        pub expires_at: Timestamp,
        /// The methods of the session.
        pub methods: Vec<AuthMethod>,
        /// The truncated `User-Agent` text, if the kernel recorded it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub user_agent: Option<String>,
        /// The client address, if the kernel recorded it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub ip: Option<String>,
    }
}

crate::described! {
    /// The sessions of the user (SES-6).
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct SessionList {
        /// The sessions.
        pub items: Vec<SessionSummary>,
    }
}

/// Lists the sessions of the user by identifier: `GET /v1/sessions` (SES-6).
///
/// # Errors
///
/// Returns the error of a fresh-session requirement, or an internal error.
pub async fn list_sessions(cx: &Cx<'_>) -> Result<Reply<SessionList>, AuthError> {
    let resolved = session_for(cx, Requirement::FreshSession)?;
    let list = list_sessions_of(cx, resolved.user.id, Some(resolved.session.id)).await?;
    Ok(Reply::new(list))
}

/// Lists the sessions of `user`, as the route of the user does (SES-6, ADM-4). `current` is the
/// session of the request.
///
/// The function examines no permission. The admin feature calls it for an administrator.
///
/// # Errors
///
/// Returns an internal error if the store fails.
pub async fn list_sessions_of(
    cx: &Cx<'_>,
    user: UserId,
    current: Option<SessionId>,
) -> Result<SessionList, AuthError> {
    let now = now(cx.auth())?;
    let rows = cx.auth().store().list_sessions(user, now).await?;
    let items = rows
        .into_iter()
        .map(|(session, methods)| SessionSummary {
            id: session.id,
            current: Some(session.id) == current,
            created_at: session.created_at,
            last_seen_at: session.last_seen_at,
            expires_at: session.expires_at(),
            methods: methods.iter().map(|m| m.method).collect(),
            user_agent: session.user_agent.clone(),
            ip: session.ip.map(|ip| ip.to_string()),
        })
        .collect();
    Ok(SessionList { items })
}

/// Revokes one session of the user by identifier: `DELETE /v1/sessions/{id}` (SES-6).
///
/// # Errors
///
/// Returns the error of a fresh-session requirement, `not_found` for a
/// session that the user does not have, or an internal error.
pub async fn revoke_session(cx: &Cx<'_>, id: SessionId) -> Result<Reply<()>, AuthError> {
    let resolved = session_for(cx, Requirement::FreshSession)?;
    if !cx
        .auth()
        .store()
        .delete_session(resolved.user.id, id)
        .await?
    {
        return Err(AuthError::new(ErrorCode::NotFound));
    }
    emit(cx, &KernelEvent::SessionRevoked(id)).await;
    let mut reply = Reply::new(());
    if id == resolved.session.id {
        reply.effects.session = SessionEffect::Clear;
    }
    Ok(reply)
}

crate::described! {
    /// The input of `POST /v1/sessions/revoke` (SES-6).
    #[derive(Debug, Deserialize)]
    pub struct RevokeSessionsInput {
        /// `true` to keep the session of the request.
        #[serde(default)]
        pub keep_current: bool,
    }
}

/// Revokes all sessions of the user, or all except the current one: `POST /v1/sessions/revoke` (SES-6).
///
/// # Errors
///
/// Returns the error of a fresh-session requirement, or an internal error.
pub async fn revoke_sessions(
    cx: &Cx<'_>,
    input: &RevokeSessionsInput,
) -> Result<Reply<()>, AuthError> {
    let resolved = session_for(cx, Requirement::FreshSession)?;
    let except = input.keep_current.then_some(resolved.session.id);
    let deleted = cx
        .auth()
        .store()
        .delete_sessions_committed(resolved.user.id, except)
        .await?;
    let (deleted, rows) = deleted.into_parts();
    for id in deleted {
        emit(cx, &KernelEvent::SessionRevoked(id)).await;
    }
    // STO-3: the error of a corrupt row comes after the steps.
    rows?;
    let mut reply = Reply::new(());
    if !input.keep_current {
        reply.effects.session = SessionEffect::Clear;
    }
    Ok(reply)
}

/// Signs out: `DELETE /v1/session` deletes the row of the session (SES-6).
///
/// # Errors
///
/// Returns `unauthenticated` with no session, or an internal error.
pub async fn sign_out(cx: &Cx<'_>) -> Result<Reply<()>, AuthError> {
    let resolved = session_for(cx, Requirement::Session)?;
    let id = resolved.session.id;
    cx.auth()
        .store()
        .delete_session(resolved.user.id, id)
        .await?;
    emit(cx, &KernelEvent::SessionRevoked(id)).await;
    let mut reply = Reply::new(());
    reply.effects.session = SessionEffect::Clear;
    Ok(reply)
}

/// Gives `event` to each listener, in the sequence of registration (ARC-5, ARC-8).
///
/// A listener runs after the write. Thus a failed listener does not fail the request. The
/// kernel runs the other listeners, and emits one `listener_failed` event for each failure.
pub async fn emit(cx: &Cx<'_>, event: &KernelEvent) {
    let audit = match event {
        KernelEvent::SessionRevoked(id) => {
            Some(Event::new(EventKind::SessionRevoked(*id), Outcome::Success))
        }
        KernelEvent::UserCreated(user) => {
            Some(Event::new(EventKind::UserCreated, Outcome::Success).subject(*user))
        }
        KernelEvent::UserDeleted(user) => {
            Some(Event::new(EventKind::UserDeleted, Outcome::Success).subject(*user))
        }
        KernelEvent::UserRestored(user) => {
            Some(Event::new(EventKind::UserRestored, Outcome::Success).subject(*user))
        }
        KernelEvent::UserPurged(user) => {
            Some(Event::new(EventKind::UserPurged, Outcome::Success).subject(*user))
        }
        KernelEvent::SignInDenied(user) => {
            Some(Event::new(EventKind::SignInDenied, Outcome::Success).subject(*user))
        }
        _ => None,
    };
    if let Some(audit) = audit {
        record(cx, audit).await;
    }
    for listener in cx.auth().contracts().listeners() {
        if listener.on(cx, event).await.is_err() {
            record(cx, Event::new(EventKind::ListenerFailed, Outcome::Failure)).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use AuthMethod::{EmailCode, EmailLink, Password, Provider, RecoveryCode, Totp};

    fn of(methods: &[AuthMethod]) -> u8 {
        let records: Vec<MethodRecord> = methods
            .iter()
            .map(|method| MethodRecord {
                method: *method,
                strength: Strength::Symmetric,
                at: Timestamp::from_unix_micros(1).unwrap(),
            })
            .collect();
        assurance(&records)
    }

    #[test]
    fn ses_4_one_factor_gives_assurance_1() {
        for method in [Password, Provider, EmailLink, EmailCode, Totp] {
            assert_eq!(of(&[method]), 1, "{method:?}");
        }
    }

    #[test]
    fn ses_4_tfa_6_two_independent_factors_give_assurance_2() {
        for methods in [
            &[Password, Totp][..],
            &[Password, RecoveryCode],
            &[Password, EmailCode],
            &[Password, EmailLink],
            &[Provider, Totp],
            &[Provider, EmailCode],
            &[Provider, EmailLink],
            &[EmailLink, Totp],
            &[EmailCode, Totp],
            &[Password, EmailLink, Totp],
            &[Provider, EmailLink, Totp],
            &[Password, EmailLink, EmailCode],
            &[EmailLink, EmailCode, Totp],
        ] {
            assert_eq!(of(methods), 2, "{methods:?}");
        }
    }

    #[test]
    fn ses_4_tfa_6_two_proofs_of_the_same_mailbox_give_assurance_1() {
        for methods in [
            &[EmailLink, EmailCode][..],
            &[EmailCode, EmailLink],
            &[EmailCode, EmailCode],
            &[EmailLink, EmailLink],
        ] {
            assert_eq!(of(methods), 1, "{methods:?}");
        }
    }
}
