//! The issue of a token and the key set (TOK-1, TOK-2).

use core::future::poll_fn;
use core::task::Poll;
use core::time::Duration;

use pqauth_codec::base64url;
use pqauth_core::describe::{Describe, Schema, SchemaField};
use pqauth_core::feature::RawReply;
use pqauth_core::limits::{forget_token, limit_token};
use pqauth_core::operation::{Effects, Operation, OperationId, Reply};
use pqauth_core::route::Requirement;
use pqauth_core::session::SessionWithMethods;
use pqauth_core::sessions::require;
use pqauth_core::{Auth, AuthError, Cx, ErrorCode};
use pqauth_jose::jws::{MAX_TOKEN_LEN, Unsigned};
use pqauth_types::{SessionId, UserId};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::claims::{ClaimsError, ClaimsRequest, REGISTERED_CLAIMS, acr, amr, complete, reserved};
use crate::config::{DEFAULT_LIFETIME, TokensConfig, is_lifetime};
use crate::keys::{KEY_SET_LIFETIME, Keys};
use crate::store::StoredSigningKey;
use crate::support::{internal, invalid, now};
use crate::{ACCESS_TOKEN_TYPE, ID_TOKEN_TYPE};

/// The maximum length of the subject of a token for a service, in bytes.
const MAX_SUBJECT_LEN: usize = 255;

/// The claims that [`sign`] writes. The caller gives each other claim.
const SERVER_CLAIMS: [&str; 4] = ["iss", "iat", "exp", "jti"];

pqauth_core::described! {
    /// The input of `POST /v1/token` (TOK-1).
    #[derive(Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct TokenInput {
        /// The audience of the token. It must be on the list of the configuration.
        pub audience: String,
    }
}

pqauth_core::described! {
    /// The output of `POST /v1/token` (TOK-1).
    #[derive(Serialize)]
    pub struct TokenOutput {
        /// The compact JWS. Send it in the header `Authorization: Bearer` (TOK-5).
        pub token: String,
        /// The life of the token in seconds.
        pub expires_in: u64,
    }
}

/// The `Debug` form does not show the token (POL-8).
impl core::fmt::Debug for TokenOutput {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("TokenOutput")
            .field("token", &"[REDACTED]")
            .field("expires_in", &self.expires_in)
            .finish()
    }
}

/// The operation of `POST /v1/token`.
#[derive(Debug)]
pub struct CreateToken;

impl Operation for CreateToken {
    const ID: OperationId = OperationId::new("tokens.create");
    type Input = TokenInput;
    type Output = TokenOutput;
}

/// The operation of `GET /v1/jwks`.
#[derive(Debug)]
pub struct GetKeySet;

impl Operation for GetKeySet {
    const ID: OperationId = OperationId::new("tokens.jwks");
    type Input = ();
    type Output = KeySetOutput;
}

/// The operation of `GET /.well-known/jwks.json`. It gives the same key set.
#[derive(Debug)]
pub struct GetWellKnownKeySet;

impl Operation for GetWellKnownKeySet {
    const ID: OperationId = OperationId::new("tokens.well_known_jwks");
    type Input = ();
    type Output = KeySetOutput;
}

/// The description of the key set: public AKP keys of RFC 9964 (CRY-8, TOK-2).
///
/// `pqauth-jose` writes the body.
#[derive(Debug, Serialize)]
pub struct KeySetOutput {
    keys: Vec<()>,
}

impl Describe for KeySetOutput {
    fn describe() -> Schema {
        let fields = ["kty", "alg", "pub", "kid", "use"].map(|name| SchemaField {
            name,
            schema: Schema::String,
        });
        Schema::Object {
            name: "KeySetOutput",
            fields: vec![SchemaField {
                name: "keys",
                schema: Schema::Array(Box::new(Schema::Object {
                    name: "PublicKey",
                    fields: fields.into(),
                })),
            }],
        }
    }
}

/// Gives the key set, with the only cacheable response of the API (TOK-2).
pub(crate) async fn key_set(cx: &Cx<'_>, keys: &Keys) -> Result<RawReply, AuthError> {
    Ok(RawReply {
        body: keys.key_set(cx).await?.to_json().into_bytes(),
        effects: Effects {
            cache_for: Some(KEY_SET_LIFETIME),
            ..Effects::default()
        },
    })
}

/// Issues a token for the session of the request and one audience (TOK-1).
pub(crate) async fn create_token(
    cx: &Cx<'_>,
    keys: &Keys,
    input: TokenInput,
) -> Result<Reply<TokenOutput>, AuthError> {
    require(cx, Requirement::Session)?;
    let resolved = cx
        .session()
        .ok_or_else(|| AuthError::new(ErrorCode::Unauthenticated))?;
    // The error does not contain the value of the client.
    let audience = keys
        .config
        .audience(&input.audience)
        .ok_or_else(|| invalid("audience", "not_permitted"))?;
    let (user, session) = (&resolved.user, &resolved.session);
    // This read also makes sure that no one revoked the session or deleted the user after the
    // start of the request.
    let first = live_session(cx, user.id, session.id).await?;

    let key = keys.active(cx).await?;
    // The name contains the key. Thus a client gets a token of the new key at once after an
    // emergency revocation (TOK-2).
    let name = format!("{}:{}:{}", session.id, key.kid, audience.id);
    limit_token(cx, &name, audience.lifetime / 2).await?;

    let request = ClaimsRequest {
        user,
        session: &first.0,
        audience: &audience.id,
    };
    let result = async {
        let mut claims = application_claims(cx, &keys.config, &request).await?;
        // The session and the key can change while the callback operates (TOK-1).
        let last = if keys.config.claims.is_some() {
            let session = live_session(cx, user.id, session.id).await?;
            Some((session, keys.active(cx).await?))
        } else {
            None
        };
        let ((session, methods), key) = match &last {
            Some((session, key)) => (session, key),
            None => (&first, &key),
        };
        claims.extend(session_claims(
            user.id,
            session.id,
            &audience.id,
            amr(methods.iter().map(|record| record.method)),
            session.assurance,
        ));
        sign(cx, keys, key, ACCESS_TOKEN_TYPE, audience.lifetime, claims).await
    }
    .await;
    match result {
        Ok(token) => Ok(Reply::new(TokenOutput {
            token,
            expires_in: audience.lifetime.as_secs(),
        })),
        Err(error) => {
            forget_token(cx, &name).await;
            Err(error)
        }
    }
}

/// Reads the session `id` of `user` and its methods. Gives `unauthenticated` if it ended.
async fn live_session(
    cx: &Cx<'_>,
    user: UserId,
    id: SessionId,
) -> Result<SessionWithMethods, AuthError> {
    let at = now(cx.auth())?;
    let sessions = cx.auth().store().list_sessions(user, at).await?;
    sessions
        .into_iter()
        .find(|(session, _)| session.id == id)
        .ok_or_else(|| AuthError::new(ErrorCode::Unauthenticated))
}

/// Calls the callback of the application, with the time limit of the hooks (TOK-1, ARC-8).
async fn application_claims(
    cx: &Cx<'_>,
    config: &TokensConfig,
    request: &ClaimsRequest<'_>,
) -> Result<Map<String, Value>, AuthError> {
    let Some(provider) = &config.claims else {
        return Ok(Map::new());
    };
    let auth = cx.auth();
    let mut call = provider.claims(request);
    let mut limit = auth.timer().sleep(auth.hook_time_limit());
    let claims = poll_fn(|context| {
        if let Poll::Ready(answer) = call.as_mut().poll(context) {
            return Poll::Ready(answer);
        }
        limit.as_mut().poll(context).map(|()| Err(ClaimsError))
    })
    .await
    .map_err(|error| AuthError::new(ErrorCode::HookUnavailable).with_source(error))?;
    if reserved(&claims, &REGISTERED_CLAIMS) {
        return Err(internal().with_source("the claims callback gave a registered claim"));
    }
    Ok(claims)
}

fn session_claims(
    user: UserId,
    session: SessionId,
    audience: &str,
    amr: Vec<Value>,
    assurance: u8,
) -> [(String, Value); 5] {
    [
        ("sub".into(), user.to_string().into()),
        ("aud".into(), audience.into()),
        ("sid".into(), session.to_string().into()),
        ("amr".into(), amr.into()),
        ("acr".into(), acr(assurance)),
    ]
}

/// The input of [`Tokens::mint`](crate::Tokens::mint), between the function and the operation.
#[derive(Serialize, Deserialize)]
pub(crate) struct MintInput {
    pub(crate) subject: String,
    pub(crate) audience: String,
    pub(crate) claims: Map<String, Value>,
    pub(crate) lifetime: Duration,
}

/// Issues a token for a service identity (TOK-1).
pub(crate) async fn mint(cx: &Cx<'_>, keys: &Keys, input: MintInput) -> Result<String, AuthError> {
    let MintInput {
        subject,
        audience,
        mut claims,
        lifetime,
    } = input;
    if subject.is_empty() || subject.len() > MAX_SUBJECT_LEN {
        return Err(invalid("subject", "invalid"));
    }
    if keys.config.audience(&audience).is_none() {
        return Err(invalid("audience", "not_permitted"));
    }
    if reserved(&claims, &REGISTERED_CLAIMS) {
        return Err(invalid("claims", "reserved"));
    }
    claims.insert("sub".into(), subject.into());
    claims.insert("aud".into(), audience.into());
    let key = keys.active(cx).await?;
    sign(cx, keys, &key, ACCESS_TOKEN_TYPE, lifetime, claims).await
}

/// The input of [`SignToken`](crate::SignToken), between the function and the operation.
#[derive(Serialize, Deserialize)]
pub(crate) struct SignInputBody {
    pub(crate) typ: String,
    pub(crate) lifetime: Duration,
    pub(crate) claims: Map<String, Value>,
}

/// Signs the claims of a different first-party feature (OAP-2, OAP-3).
pub(crate) async fn sign_claims(
    cx: &Cx<'_>,
    keys: &Keys,
    input: SignInputBody,
) -> Result<String, AuthError> {
    let is_audience = |value: &Value| value.as_str().is_some_and(|text| !text.is_empty());
    let has_audience = match input.claims.get("aud") {
        Some(Value::Array(audiences)) => !audiences.is_empty() && audiences.iter().all(is_audience),
        Some(audience) => is_audience(audience),
        None => false,
    };
    // TOK-1: the server never issues a token without an audience.
    if !has_audience {
        return Err(invalid("claims", "no_audience"));
    }
    if input.typ.is_empty() {
        return Err(invalid("typ", "invalid"));
    }
    let key = keys.active(cx).await?;
    sign(cx, keys, &key, &input.typ, input.lifetime, input.claims).await
}

/// Adds the claims of the server to `claims`, and signs the token with `key`.
async fn sign(
    cx: &Cx<'_>,
    keys: &Keys,
    key: &StoredSigningKey,
    typ: &str,
    lifetime: Duration,
    claims: Map<String, Value>,
) -> Result<String, AuthError> {
    // A key stays in the key set for the maximum life after it stops. Thus no token can be
    // longer than that.
    if !is_lifetime(lifetime) {
        return Err(invalid("ttl", "out_of_range"));
    }
    if reserved(&claims, &SERVER_CLAIMS) {
        return Err(invalid("claims", "reserved"));
    }
    let auth = cx.auth();
    // OAP-12: an ID token has no identifier.
    let jti = if typ == ID_TOKEN_TYPE {
        None
    } else {
        let mut jti = [0; 16];
        auth.entropy().fill(&mut jti).map_err(|_| internal())?;
        Some(base64url::encode(&jti))
    };
    let payload = payload(auth, &keys.config, claims, lifetime, jti.as_deref())?;
    let unsigned = Unsigned::new(&key.kid, Some(typ), &payload);
    let signature = keys.sign(auth, key, unsigned.signing_input()).await?;
    let token = unsigned.finish(&signature);
    // TOK-3: a verifier refuses a longer token.
    if token.len() > MAX_TOKEN_LEN {
        return Err(internal().with_source("the token is longer than 16 KiB"));
    }
    Ok(token)
}

/// Gives the issuer: the base URL and the mount point (TOK-1).
pub(crate) fn issuer(auth: &Auth, config: &TokensConfig) -> String {
    format!("{}{}", auth.base_url().as_str(), config.mount)
}

fn payload(
    auth: &Auth,
    config: &TokensConfig,
    claims: Map<String, Value>,
    lifetime: Duration,
    jti: Option<&str>,
) -> Result<Vec<u8>, AuthError> {
    let issuer = issuer(auth, config);
    let claims = complete(claims, &issuer, now(auth)?, lifetime, jti).ok_or_else(internal)?;
    serde_json::to_vec(&claims).map_err(|_| internal())
}

/// Gives the claims of a sample token: a session with two factors and the longest audience
/// (TOK-5). The sample has no claim of the [`ClaimsProvider`](crate::ClaimsProvider), because
/// the callback must have a user.
pub(crate) fn sample_claims(auth: &Auth, config: &TokensConfig) -> Result<Vec<u8>, AuthError> {
    let audience = config
        .audiences
        .iter()
        .map(|audience| audience.id.as_str())
        .max_by_key(|id| id.len())
        .unwrap_or_default();
    let at = now(auth)?;
    let user = UserId::new(at, [0; 10]).map_err(|_| internal())?;
    let session = SessionId::new(at, [0; 10]).map_err(|_| internal())?;
    let amr = vec!["pwd".into(), "otp".into()];
    let claims = session_claims(user, session, audience, amr, 2);
    let jti = base64url::encode(&[0; 16]);
    payload(
        auth,
        config,
        claims.into_iter().collect(),
        DEFAULT_LIFETIME,
        Some(&jti),
    )
}
