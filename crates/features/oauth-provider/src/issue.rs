//! The tokens that the token endpoint gives: their format, their life and their claims (OAP-2,
//! OAP-3, OAP-11, OAP-12).

use core::time::Duration;

use pqauth_codec::base64url;
use pqauth_core::session::SessionWithMethods;
use pqauth_core::{AuthError, Cx};
use pqauth_crypto::mac::{self, MacPurpose};
use pqauth_crypto::token::{self, TokenKind};
use pqauth_tokens::{ACCESS_TOKEN_TYPE, DEFAULT_LIFETIME, ID_TOKEN_TYPE, SignToken as _, acr, amr};
use pqauth_types::{SessionId, Timestamp, UserId};
use serde_json::{Map, Value};

use crate::clients::sector_of;
use crate::feature::Service;
use crate::grants::NewAccessToken;
use crate::store::{StoredClient, StoredResource, SubjectType, TokenFormat};
use crate::support::{after, internal};

/// The default life of an opaque access token, and the life of a token for the issuer (OAP-2).
const OPAQUE_LIFETIME: Duration = Duration::from_hours(1);
/// The life of an ID token (OAP-2).
const ID_TOKEN_LIFETIME: Duration = Duration::from_mins(10);

/// The data of an access token.
pub(crate) struct AccessToken<'a> {
    pub(crate) client: &'a StoredClient,
    /// `None` is the issuer.
    pub(crate) resource: Option<&'a StoredResource>,
    /// The scopes, in the sequence of their bytes.
    pub(crate) scopes: &'a [String],
    pub(crate) subject: &'a str,
    /// The time of the authentication of the user. A token of a client has no value.
    pub(crate) authenticated_at: Option<Timestamp>,
}

/// An access token with the row that the batch must write.
pub(crate) struct Issued {
    pub(crate) text: String,
    pub(crate) lifetime: Duration,
    /// The row of an opaque token. A JWT has no row.
    pub(crate) row: Option<NewAccessToken>,
}

/// The data of an ID token.
pub(crate) struct IdToken<'a> {
    pub(crate) client: &'a StoredClient,
    pub(crate) subject: &'a str,
    pub(crate) authenticated_at: Timestamp,
    pub(crate) session: Option<SessionId>,
    /// The values that only the first ID token of a grant has.
    pub(crate) first: Option<First<'a>>,
}

/// The values of the authorization request and of the session, for the first ID token.
pub(crate) struct First<'a> {
    pub(crate) nonce: Option<&'a str>,
    pub(crate) session: &'a SessionWithMethods,
}

/// Gives the format and the life of an access token (OAP-11).
///
/// The token is opaque if the client or the resource has this format. The shorter life applies.
/// Only pqauth reads a token for the issuer. Thus such a token is always opaque, and the issuer
/// has a life of one hour (OAP-2).
fn format(client: &StoredClient, resource: Option<&StoredResource>) -> (TokenFormat, Duration) {
    let (format, life) = match resource {
        Some(resource) => (resource.token_format, resource.token_lifetime.map(seconds)),
        None => (TokenFormat::Opaque, Some(OPAQUE_LIFETIME)),
    };
    let is_opaque =
        format == TokenFormat::Opaque || client.token_format == Some(TokenFormat::Opaque);
    let (format, default) = if is_opaque {
        (TokenFormat::Opaque, OPAQUE_LIFETIME)
    } else {
        (TokenFormat::Jwt, DEFAULT_LIFETIME)
    };
    let lives = [life, client.token_lifetime.map(seconds)];
    (format, lives.into_iter().flatten().min().unwrap_or(default))
}

fn seconds(life: u32) -> Duration {
    Duration::from_secs(life.into())
}

impl Service {
    /// Gives the `sub` of a user for the client (OAP-3).
    ///
    /// For a pair-wise client, the input of the MAC is the sector, a colon and the identifier of
    /// the user. The text of the identifier always has 36 characters. Thus two different pairs
    /// never give the same input.
    pub(crate) fn subject(
        &self,
        cx: &Cx<'_>,
        client: &StoredClient,
        user: UserId,
    ) -> Result<String, AuthError> {
        if client.subject_type == SubjectType::Public {
            return Ok(user.to_string());
        }
        let version = self.config.subject_key_version.ok_or_else(internal)?;
        let sector = sector_of(client).ok_or_else(internal)?;
        let message = format!("{sector}:{user}");
        let ring = cx.auth().keyring();
        let tag = mac::tag_at(
            ring,
            MacPurpose::PairwiseSubject,
            version,
            message.as_bytes(),
        );
        Ok(base64url::encode(tag.map_err(|_| internal())?.as_bytes()))
    }
}

/// Makes an access token. An opaque token has only a digest in the store (CRY-5).
pub(crate) async fn access_token(
    cx: &Cx<'_>,
    data: &AccessToken<'_>,
    now: Timestamp,
) -> Result<Issued, AuthError> {
    let auth = cx.auth();
    let (format, lifetime) = format(data.client, data.resource);
    if let (TokenFormat::Jwt, Some(resource)) = (format, data.resource) {
        let mut claims = claims([
            ("sub", data.subject.into()),
            ("aud", resource.identifier.as_str().into()),
            ("client_id", data.client.id.to_string().into()),
            ("scope", data.scopes.join(" ").into()),
        ]);
        if let Some(at) = data.authenticated_at {
            claims.insert(String::from("auth_time"), unix_seconds(at));
        }
        let signed = auth.sign_token(ACCESS_TOKEN_TYPE, lifetime, claims).await?;
        return Ok(Issued {
            text: signed.expose_secret().clone(),
            lifetime,
            row: None,
        });
    }
    let secret = token::generate(TokenKind::OAuthAccess, auth.entropy()).map_err(|_| internal())?;
    Ok(Issued {
        text: secret.expose_secret().to_owned(),
        lifetime,
        row: Some(NewAccessToken {
            digest: token::digest(&secret),
            resource_id: data.resource.map(|resource| resource.id),
            scopes: data.scopes.to_vec(),
            created_at: now,
            expires_at: after(now, lifetime)?,
        }),
    })
}

/// Makes an ID token, if the access token of the response has the scope `openid`. The ID token has
/// no `jti`, no `at_hash` and no data of the profile (OAP-12).
pub(crate) async fn id_token(
    cx: &Cx<'_>,
    data: &IdToken<'_>,
    scopes: &[String],
) -> Result<Option<String>, AuthError> {
    if !scopes.iter().any(|scope| scope == "openid") {
        return Ok(None);
    }
    let mut claims = claims([
        ("sub", data.subject.into()),
        ("aud", data.client.id.to_string().into()),
        ("auth_time", unix_seconds(data.authenticated_at)),
    ]);
    let mut add = |name: &str, value: Value| claims.insert(name.to_owned(), value);
    if let Some(session) = data.session {
        add("sid", session.to_string().into());
    }
    if let Some(First { nonce, session }) = &data.first {
        let (session, methods) = session;
        if let Some(nonce) = nonce {
            add("nonce", (*nonce).into());
        }
        add(
            "amr",
            amr(methods.iter().map(|record| record.method)).into(),
        );
        add("acr", acr(session.assurance));
    }
    let signed = cx
        .auth()
        .sign_token(ID_TOKEN_TYPE, ID_TOKEN_LIFETIME, claims)
        .await?;
    Ok(Some(signed.expose_secret().clone()))
}

fn claims<const N: usize>(claims: [(&str, Value); N]) -> Map<String, Value> {
    claims
        .into_iter()
        .map(|(name, value)| (name.to_owned(), value))
        .collect()
}

fn unix_seconds(at: Timestamp) -> Value {
    at.unix_micros().div_euclid(1_000_000).into()
}
