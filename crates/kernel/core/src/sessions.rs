//! How a request finds its session, and how the kernel issues a session (SES-1, SES-2).

use pqauth_crypto::token::{self, SecretToken, TokenKind};
use pqauth_types::{SessionId, Timestamp};

use crate::auth::Auth;
use crate::context::{Caller, Cx};
use crate::error::AuthError;
use crate::kernel::{after, before, new_id, new_token, now};
use crate::operation::IssuedSession;
use crate::session::{MethodRecord, ResolvedSession, Session, SessionRows, Strength};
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
    /// # Errors
    ///
    /// Returns an internal error if the store or the clock fails.
    pub async fn resolve(auth: &'a Auth, caller: Caller) -> Result<Cx<'a>, AuthError> {
        let session = resolve_session(auth, &caller).await?;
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
        }
    }
    Ok(Some(ResolvedSession {
        session,
        user,
        digest,
    }))
}

/// Writes a new session for `user` with `methods`, and gives its token (SES-1, SES-4).
pub(crate) async fn issue_session(
    cx: &Cx<'_>,
    user: User,
    methods: Vec<MethodRecord>,
    persistent: bool,
    now: Timestamp,
) -> Result<IssuedSession, AuthError> {
    let auth = cx.auth();
    let config = auth.session_config();
    let token = new_token(auth, TokenKind::Session)?;
    let id = new_id(auth, now, SessionId::new)?;
    let absolute = after(now, config.absolute_timeout)?;
    let idle = after(now, config.idle_timeout_for(persistent))?.min(absolute);
    let assurance = assurance(&methods);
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
        user_agent: cx
            .caller()
            .user_agent
            .as_deref()
            .map(|text| text.chars().take(USER_AGENT_LEN).collect()),
    };
    let rows = SessionRows {
        session,
        token_digest: token::digest(&token),
        methods,
    };
    auth.store().create_session(&rows).await?;
    Ok(IssuedSession {
        id,
        token,
        expires_at: idle,
        persistent,
        user,
        methods: rows.methods.iter().map(|m| m.method).collect(),
        assurance,
    })
}

/// Gives 1 for a single factor and 2 for two factors (SES-4).
fn assurance(methods: &[MethodRecord]) -> u8 {
    if methods.len() >= 2 { 2 } else { 1 }
}
