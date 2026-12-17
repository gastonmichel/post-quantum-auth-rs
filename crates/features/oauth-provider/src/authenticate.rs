//! The authentication of a client at the endpoints that a client calls (OAP-4, OAP-12).

use pqauth_codec::base64;
use pqauth_codec::percent::percent_decode;
use pqauth_core::{AuthError, Cx, OAuthError};
use pqauth_crypto::token::{self, SecretToken, TokenKind};
use pqauth_types::{OAuthClientId, Secret};

use crate::authorize::single;
use crate::feature::Service;
use crate::store::{ClientAuthMethod, StoredClient};
use crate::types::{OAuthTokenInput, OAuthTokenReference, Param};

/// Gives the value of a parameter. A parameter that occurs two times is an error.
pub(crate) fn value(param: Option<&Param>) -> Result<Option<&str>, AuthError> {
    single(param).map_err(|_| OAuthError::InvalidRequest.into())
}

/// Gives the value of a parameter that must be there.
pub(crate) fn required(param: Option<&Param>) -> Result<&str, AuthError> {
    value(param)?.ok_or_else(|| OAuthError::InvalidRequest.into())
}

impl From<&OAuthTokenReference> for OAuthTokenInput {
    /// Gives the parameters that authenticate the client. Each endpoint of a client has the same
    /// rules (OAP-13).
    fn from(input: &OAuthTokenReference) -> Self {
        Self {
            client_id: input.client_id.clone(),
            client_secret: input.client_secret.clone(),
            client_assertion: input.client_assertion.clone(),
            ..Self::default()
        }
    }
}

/// What a client sent to authenticate.
struct Presented {
    method: ClientAuthMethod,
    id: String,
    secret: Option<Secret<String>>,
}

impl Service {
    /// Finds the client of the request, and examines its method and its secret (OAP-12).
    ///
    /// An unknown client, an incorrect secret and a method that the client did not register give
    /// the same error.
    pub(crate) async fn authenticate(
        &self,
        cx: &Cx<'_>,
        input: &OAuthTokenInput,
    ) -> Result<StoredClient, AuthError> {
        let refused = || AuthError::from(OAuthError::InvalidClient);
        let presented = presented(cx, input)?;
        let id: OAuthClientId = presented.id.parse().map_err(|_| refused())?;
        let client = self.store.find_client(id).await?.ok_or_else(refused)?;
        if client.auth_method != presented.method {
            return Err(refused());
        }
        if client.auth_method.is_confidential() {
            let secret = presented.secret.ok_or_else(refused)?;
            let secret = SecretToken::parse(TokenKind::OAuthClientSecret, secret.expose_secret());
            let digest = token::digest(&secret.map_err(|_| refused())?);
            if !self.store.has_client_secret(id, &digest).await? {
                return Err(refused());
            }
        }
        Ok(client)
    }
}

/// Finds the one method of the request. Two methods in one request are an error (RFC 6749,
/// section 2.3).
fn presented(cx: &Cx<'_>, input: &OAuthTokenInput) -> Result<Presented, AuthError> {
    let basic = cx.caller().client_credentials.as_ref();
    let id = value(input.client_id.as_ref())?;
    let secret = value(input.client_secret.as_ref())?;
    let has_assertion = value(input.client_assertion.as_ref())?.is_some();
    let methods = [basic.is_some(), secret.is_some(), has_assertion];
    if methods.into_iter().filter(|used| *used).count() > 1 {
        return Err(OAuthError::InvalidRequest.into());
    }
    if let Some(basic) = basic {
        let (basic_id, secret) =
            basic_pair(basic.expose_secret()).ok_or(OAuthError::InvalidClient)?;
        if id.is_some_and(|id| id != basic_id) {
            return Err(OAuthError::InvalidRequest.into());
        }
        return Ok(Presented {
            method: ClientAuthMethod::SecretBasic,
            id: basic_id,
            secret: Some(secret),
        });
    }
    if has_assertion {
        return Err(OAuthError::InvalidClient.into());
    }
    Ok(Presented {
        method: match secret {
            Some(_) => ClientAuthMethod::SecretPost,
            None => ClientAuthMethod::None,
        },
        id: id.ok_or(OAuthError::InvalidClient)?.to_owned(),
        secret: secret.map(|secret| Secret::new(secret.to_owned())),
    })
}

/// Reads the pair of the header `Authorization: Basic`. The client encodes the two values as
/// values of a form (RFC 6749, section 2.3.1).
fn basic_pair(credentials: &str) -> Option<(String, Secret<String>)> {
    let pair = Secret::new(base64::decode(credentials).ok()?);
    let (id, secret) = core::str::from_utf8(pair.expose_secret())
        .ok()?
        .split_once(':')?;
    // A plus sign is a space in a form. An identifier and a secret never have one of the two.
    Some((
        percent_decode(id).ok()?,
        Secret::new(percent_decode(secret).ok()?),
    ))
}
