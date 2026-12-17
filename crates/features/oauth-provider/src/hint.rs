//! An ID token as a hint (OAP-14).

use pqauth_core::Auth;
use pqauth_tokens::jose::jws::verify_compact;
use pqauth_tokens::{ID_TOKEN_TYPE, SignToken as _};
use pqauth_types::{OAuthClientId, SessionId};
use serde::Deserialize;

use crate::authorize::{Code, INVALID_REQUEST, SERVER_ERROR};

/// The values of a correct hint. They give no access.
pub(crate) struct Hint {
    pub(crate) client_id: OAuthClientId,
    /// The `sub` of the user for the client.
    pub(crate) subject: String,
    /// The session, if the token has one. A token of an offline grant has none (OAP-12).
    pub(crate) session_id: Option<SessionId>,
}

/// The claims that the server reads. An ID token of this server has one audience.
#[derive(Deserialize)]
struct Claims {
    iss: String,
    aud: String,
    sub: String,
    #[serde(default)]
    sid: Option<String>,
}

/// Verifies the signature, the type and the issuer of an ID token.
///
/// The function does not examine the time, and it accepts a token of a retired key. A relying
/// party sends the token long after the sign-in.
pub(crate) async fn verify(auth: &Auth, token: &str) -> Result<Hint, Code> {
    let keys = auth.each_key().await.map_err(|_| SERVER_ERROR)?;
    let issuer = auth.issuer().await.map_err(|_| SERVER_ERROR)?;
    let verified = verify_compact(token, &keys).map_err(|_| INVALID_REQUEST)?;
    if verified.header().typ() != Some(ID_TOKEN_TYPE) {
        return Err(INVALID_REQUEST);
    }
    let claims: Claims = serde_json::from_slice(verified.payload()).map_err(|_| INVALID_REQUEST)?;
    if claims.iss != issuer {
        return Err(INVALID_REQUEST);
    }
    let session_id = claims.sid.map(|sid| sid.parse()).transpose();
    Ok(Hint {
        client_id: claims.aud.parse().map_err(|_| INVALID_REQUEST)?,
        subject: claims.sub,
        session_id: session_id.map_err(|_| INVALID_REQUEST)?,
    })
}
