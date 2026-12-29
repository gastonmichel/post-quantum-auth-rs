//! `POST /v1/sign-in/oauth/{provider}/id-token/options` and
//! `POST /v1/sign-in/oauth/{provider}/id-token`: the sign-in with an ID token from the client
//! (OAC-14).
//!
//! The client first asks for a nonce. The answer has the nonce, the client identifier and the
//! time of the end. A browser also gets the nonce in the cookie `__Host-pqauth.id-token`. This
//! cookie is not the cookie of the redirect flow. Thus a request for a nonce does not end a flow
//! of a different tab. The challenge of the nonce has no user and no provider.
//!
//! Then the client sends the ID token and the nonce. The server finds the challenge, compares
//! the cookie, and verifies the token. Then it claims the challenge. The profile comes only
//! from the ID token.

use core::time::Duration;

use pqauth_codec::base64url;
use pqauth_core::challenge::{Challenge, ChallengePurpose};
use pqauth_core::contracts::Authenticated;
use pqauth_core::operation::{ClientState, Operation, OperationId, Reply};
use pqauth_core::session::AuthMethod;
use pqauth_core::sign_in::{ID_TOKEN_COOKIE, SignInOutput, complete_sign_in, sign_in_reply};
use pqauth_core::store::TokenDigest;
use pqauth_core::{AuthError, Cx, ErrorCode, Transport};
use pqauth_crypto::ct_eq;
use pqauth_crypto::digest::sha256;
use pqauth_types::{ChallengeId, Timestamp};
use serde::{Deserialize, Serialize};

use crate::callback::{TokenUser, id_token_user, verify_id_token};
use crate::config::{OAuthClientConfig, ProviderConfig};
use crate::provider::OidcDefinition;
use crate::store::OAuthClientStore;
use crate::support::{SecretText, after, internal, new_id, now};

/// The lifetime of a nonce (OAC-14). No setting changes it.
pub const NONCE_LIFETIME: Duration = Duration::from_mins(10);

/// The fixed label of the digest of a nonce (OAC-14). It separates this digest from the
/// digests of the other secrets.
const NONCE_LABEL: &[u8] = b"pqauth oauth-client id-token nonce\0";

/// The longest nonce in bytes that the sign-in route reads.
const MAX_NONCE: usize = 255;

/// The request for a nonce of a sign-in with an ID token (OAC-14).
#[derive(Debug)]
pub struct IdTokenOptions;

impl Operation for IdTokenOptions {
    const ID: OperationId = OperationId::new("oauth_client.id_token_options");
    type Input = IdTokenOptionsInput;
    type Output = IdTokenOptionsOutput;
}

/// The sign-in with an ID token from the client (OAC-14).
#[derive(Debug)]
pub struct IdTokenSignIn;

impl Operation for IdTokenSignIn {
    const ID: OperationId = OperationId::new("oauth_client.id_token_sign_in");
    type Input = IdTokenSignInInput;
    type Output = SignInOutput;
}

pqauth_core::described! {
    /// The input of the options route. It has no field.
    #[derive(Debug, Deserialize)]
    pub struct IdTokenOptionsInput {}
}

pqauth_core::described! {
    /// The answer of the options route (OAC-14).
    #[derive(Serialize)]
    pub struct IdTokenOptionsOutput {
        /// The nonce. Give it to the script or the SDK of the provider.
        pub nonce: String,
        /// The client identifier of the application at the provider.
        pub client_id: String,
        /// The time of the end of the nonce.
        pub expires_at: Timestamp,
    }
}

impl core::fmt::Debug for IdTokenOptionsOutput {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // POL-8: the nonce is a secret of the browser.
        f.debug_struct("IdTokenOptionsOutput")
            .field("nonce", &"[REDACTED]")
            .field("client_id", &self.client_id)
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

pqauth_core::described! {
    /// The input of the sign-in route (OAC-14). The server ignores each other field, also an
    /// access token or a refresh token.
    #[derive(Debug, Deserialize)]
    pub struct IdTokenSignInInput {
        /// The ID token from the provider.
        id_token: SecretText,
        /// The nonce of the options route.
        nonce: SecretText,
    }
}

/// Gives the provider `id` if it has the setting `id_token_sign_in` (OAC-14). Each other
/// provider gives `not_found`.
fn enabled<'a>(
    config: &'a OAuthClientConfig,
    id: &str,
) -> Result<(&'a ProviderConfig, &'a OidcDefinition), AuthError> {
    config
        .provider(id)
        .filter(|provider| provider.id_token_sign_in)
        .and_then(|provider| Some((provider, provider.definition.oidc.as_ref()?)))
        .ok_or_else(|| AuthError::new(ErrorCode::NotFound))
}

/// Gives the digest of the nonce `nonce` as the store keeps it: the SHA-256 digest of a fixed
/// label and the nonce (OAC-14).
fn digest(nonce: &str) -> TokenDigest {
    TokenDigest::from_bytes(sha256(&[NONCE_LABEL, nonce.as_bytes()].concat()))
}

fn invalid_token() -> AuthError {
    AuthError::new(ErrorCode::InvalidToken)
}

/// `POST /v1/sign-in/oauth/{provider}/id-token/options` (OAC-14).
///
/// The nonce has 256 random bits. The store holds only its digest, in a challenge with no user
/// and no provider. A browser also gets the nonce in a cookie.
pub(crate) async fn options(
    cx: &Cx<'_>,
    config: &OAuthClientConfig,
    provider: &str,
) -> Result<Reply<IdTokenOptionsOutput>, AuthError> {
    let (provider, _) = enabled(config, provider)?;
    let auth = cx.auth();
    let now = now(auth)?;
    let mut bytes = [0; 32];
    auth.entropy().fill(&mut bytes).map_err(|_| internal())?;
    let nonce = base64url::encode(&bytes);
    let expires_at = after(now, NONCE_LIFETIME)?;
    let challenge = Challenge {
        id: new_id(auth, now, ChallengeId::new)?,
        purpose: ChallengePurpose::IdTokenSignIn,
        user_id: None,
        secret_digest: Some(digest(&nonce)),
        attempts: 0,
        max_attempts: 1,
        created_at: now,
        expires_at,
        consumed_at: None,
        denied_after_sign_in: None,
    };
    auth.store().create_challenge(&challenge).await?;
    let mut reply = Reply::new(IdTokenOptionsOutput {
        nonce: nonce.clone(),
        client_id: provider.client_id.clone(),
        expires_at,
    });
    // A client with the body transport gets no cookie.
    if cx.caller().transport == Transport::Cookie {
        reply.effects.client_state.push(ClientState {
            name: ID_TOKEN_COOKIE,
            value: Some(nonce),
            max_age: NONCE_LIFETIME,
        });
    }
    Ok(reply)
}

/// `POST /v1/sign-in/oauth/{provider}/id-token` (OAC-14).
///
/// The server finds the challenge of the nonce, compares the cookie, and verifies the token
/// with the rules of OAC-10, OAC-11 and OAC-13. Then it claims the challenge. Thus a failed
/// check keeps the challenge open, and two requests with one nonce give at most one session.
pub(crate) async fn sign_in(
    cx: &Cx<'_>,
    config: &OAuthClientConfig,
    store: &dyn OAuthClientStore,
    provider: &str,
    input: IdTokenSignInInput,
) -> Result<Reply<SignInOutput>, AuthError> {
    let (provider, oidc) = enabled(config, provider)?;
    let auth = cx.auth();
    let browser = cx.caller().transport == Transport::Cookie;
    let nonce = input.nonce.0.expose_secret();
    if !(1..=MAX_NONCE).contains(&nonce.len()) {
        return Err(invalid_token());
    }
    let found = store
        .find_id_token_challenge(&digest(nonce))
        .await?
        .ok_or_else(invalid_token)?;
    let at = now(auth)?;
    let open = found.consumed_at.is_none()
        && found.denied_after_sign_in.is_none()
        && found.expires_at > at;
    if !open {
        return Err(invalid_token());
    }
    // A different site cannot sign the browser in to an account of an attacker. The digests have
    // the same length, thus the comparison takes the same time for each cookie (QA-7).
    if browser {
        let sent = cx.caller().id_token_nonce.as_ref();
        let same = sent.is_some_and(|sent| {
            let sent = digest(sent.expose_secret());
            ct_eq(sent.as_bytes(), digest(nonce).as_bytes())
        });
        if !same {
            return Err(AuthError::new(ErrorCode::WrongBrowser));
        }
    }
    let token = input.id_token.0.expose_secret();
    let verified = verify_id_token(cx, config, provider, oidc, token, nonce, true).await?;
    // OAC-13: a token with no required claim stops the sign-in before each write.
    if !provider.has_required_claims(verified.claims()) {
        return Err(AuthError::new(ErrorCode::PermissionDenied));
    }
    // The verification takes time. Thus the claim reads the clock again (ARC-6).
    let claimed_at = now(auth)?;
    if !auth.store().claim_challenge(found.id, claimed_at).await? {
        return Err(invalid_token());
    }
    let TokenUser {
        user,
        identity,
        created,
    } = id_token_user(cx, config, store, provider, oidc, &verified).await?;
    let attempt = Authenticated::new(user)
        .method(AuthMethod::Provider, verified.strength())
        .new_account(created)
        // SES-12: a deny of this sign-in unlinks the identity.
        .identity(identity);
    let outcome = complete_sign_in(cx, attempt).await?;
    let mut reply = sign_in_reply(cx, outcome)?;
    if browser {
        reply.effects.client_state.push(ClientState {
            name: ID_TOKEN_COOKIE,
            value: None,
            max_age: Duration::ZERO,
        });
    }
    Ok(reply)
}
