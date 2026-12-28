//! The tokens of a provider: the seal, the server-side function and the refresh (OAC-6).

use core::time::Duration;

use pqauth_core::feature::{FeatureId, RawInput};
use pqauth_core::operation::{OperationId, Reply};
use pqauth_core::ports::BoxFuture;
use pqauth_core::{Auth, AuthError, Cx, ErrorCode};
use pqauth_crypto::seal::{self, SealPurpose, Sealed};
use pqauth_types::{IdentityId, Secret, Timestamp, UserId};
use serde::{Deserialize, Serialize, Serializer};

use crate::client::{TokenAnswer, endpoints, refresh, unavailable};
use crate::config::{OAuthClientConfig, ProviderConfig};
use crate::store::{Identity, OAuthClientStore, SealedTokens};
use crate::support::{SealedColumn, SecretText, after, internal, now};

/// The server refreshes an access token that expires in this period.
const EXPIRY_MARGIN: Duration = Duration::from_mins(1);

/// The life of the claim of one refresh. It is longer than a request to a provider.
const CLAIM_FOR: Duration = Duration::from_secs(30);

/// The time between two reads while a different caller refreshes the tokens.
const WAIT: Duration = Duration::from_millis(250);

/// The count of reads before the function stops. The reads take longer than one claim.
const MAX_READS: u32 = 130;

/// An access token of a provider for a user (OAC-6).
#[derive(Debug)]
pub struct ProviderToken {
    /// The access token. Send it only to the provider.
    pub access_token: Secret<String>,
    /// The expiry, if the provider gave one.
    pub expires_at: Option<Timestamp>,
    /// The scopes that the provider granted, in alphabetical sequence.
    pub scopes: Vec<String>,
}

/// The server-side function of the feature on [`Auth`] (OAC-6).
pub trait ProviderTokens {
    /// Gives an access token of `user` at the provider `provider`. The function refreshes an
    /// expired token through the token endpoint of the provider.
    ///
    /// Only one caller refreshes the tokens of an identity at a time. The other callers wait
    /// for its result. Thus a provider that rotates the refresh token gets each refresh token
    /// one time. If the user has more than one identity at the provider, the function uses
    /// the first-linked identity with a token.
    ///
    /// No route gives this token to a client.
    ///
    /// # Errors
    ///
    /// Returns `not_found` for an unknown provider or when the server has no token of the
    /// user, `invalid_token` when the provider refuses the refresh or the token expired with
    /// no refresh token, and `unavailable` when the provider does not answer. After
    /// `invalid_token`, the user must sign in with the provider again.
    fn provider_token<'a>(
        &'a self,
        user: UserId,
        provider: &'a str,
    ) -> BoxFuture<'a, Result<ProviderToken, AuthError>>;
}

impl ProviderTokens for Auth {
    fn provider_token<'a>(
        &'a self,
        user: UserId,
        provider: &'a str,
    ) -> BoxFuture<'a, Result<ProviderToken, AuthError>> {
        Box::pin(async move {
            let feature = self
                .features()
                .find(|feature| feature.id() == FeatureId::OAuthClient)
                .ok_or_else(|| AuthError::new(ErrorCode::NotFound))?;
            let input = serde_json::json!({ "user": user, "provider": provider }).to_string();
            let cx = Cx::system(self);
            let raw = RawInput {
                body: input.as_bytes(),
            };
            let reply = feature.call(&cx, GetProviderToken::ID, raw).await?;
            let body = Secret::new(reply.body);
            let token: TokenOutput =
                serde_json::from_slice(body.expose_secret()).map_err(|_| internal())?;
            Ok(ProviderToken {
                access_token: token.access_token.0,
                expires_at: token.expires_at,
                scopes: token.scopes,
            })
        })
    }
}

/// The operation behind [`ProviderTokens::provider_token`]. No route has it.
#[derive(Debug)]
pub(crate) struct GetProviderToken;

impl GetProviderToken {
    pub(crate) const ID: OperationId = OperationId::new("oauth_client.provider_token");
}

#[derive(Deserialize)]
pub(crate) struct TokenInput {
    user: UserId,
    provider: String,
}

/// The output between the operation and the function. `RawReply` never shows it (POL-8).
#[derive(Serialize, Deserialize)]
pub(crate) struct TokenOutput {
    access_token: SecretText,
    expires_at: Option<Timestamp>,
    scopes: Vec<String>,
}

impl Serialize for SecretText {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.0.expose_secret())
    }
}

fn seal_one(
    auth: &Auth,
    id: IdentityId,
    column: SealedColumn,
    text: &str,
) -> Result<Sealed, AuthError> {
    seal::seal(
        auth.keyring(),
        SealPurpose::OAuthTokens,
        &column.of(id),
        text.as_bytes(),
        auth.entropy(),
    )
    .map_err(|_| internal())
}

fn open_one(
    auth: &Auth,
    id: IdentityId,
    column: SealedColumn,
    sealed: &Sealed,
) -> Result<Secret<String>, AuthError> {
    let bytes = seal::open(
        auth.keyring(),
        SealPurpose::OAuthTokens,
        &column.of(id),
        sealed,
    )
    .map_err(|_| internal())?;
    let text = core::str::from_utf8(bytes.expose_secret()).map_err(|_| internal())?;
    Ok(Secret::new(text.to_owned()))
}

/// Seals the tokens of the identity `id` under the current root key (OAC-6, CRY-6).
/// `earlier` is the refresh token to keep when the answer has no new one.
pub(crate) fn seal_tokens(
    auth: &Auth,
    id: IdentityId,
    answer: &TokenAnswer,
    earlier: Option<&Secret<String>>,
    at: Timestamp,
) -> Result<SealedTokens, AuthError> {
    let refresh = answer.refresh.as_ref().or(earlier);
    Ok(SealedTokens {
        access: seal_one(
            auth,
            id,
            SealedColumn::AccessToken,
            answer.access.expose_secret(),
        )?,
        refresh: refresh
            .map(|token| seal_one(auth, id, SealedColumn::RefreshToken, token.expose_secret()))
            .transpose()?,
        access_expires_at: answer.expires_in.map(|life| after(at, life)).transpose()?,
    })
}

/// Gives the first-linked identity of `user` at `provider` that has tokens, and its scopes.
async fn find(
    store: &dyn OAuthClientStore,
    user: UserId,
    provider: &str,
) -> Result<Option<(Identity, SealedTokens, Vec<String>)>, AuthError> {
    let rows = store.list_identities(user).await?;
    Ok(rows.into_iter().find_map(|(row, scopes)| {
        let tokens = row.tokens.clone().filter(|_| row.provider == provider)?;
        Some((row, tokens, scopes))
    }))
}

/// Gives the access token of a user, after a refresh if it is necessary (OAC-6).
pub(crate) async fn provider_token(
    cx: &Cx<'_>,
    config: &OAuthClientConfig,
    store: &dyn OAuthClientStore,
    input: TokenInput,
) -> Result<Reply<TokenOutput>, AuthError> {
    let auth = cx.auth();
    let not_found = || AuthError::new(ErrorCode::NotFound);
    let provider = config.provider(&input.provider).ok_or_else(not_found)?;
    for _ in 0..MAX_READS {
        let found = find(store, input.user, &provider.definition.id).await?;
        let (row, tokens, scopes) = found.ok_or_else(not_found)?;
        let now = now(auth)?;
        let limit = after(now, EXPIRY_MARGIN)?;
        if tokens.access_expires_at.is_none_or(|expiry| expiry > limit) {
            return Ok(Reply::new(TokenOutput {
                access_token: SecretText(open_one(
                    auth,
                    row.id,
                    SealedColumn::AccessToken,
                    &tokens.access,
                )?),
                expires_at: tokens.access_expires_at,
                scopes,
            }));
        }
        let Some(sealed) = &tokens.refresh else {
            return Err(AuthError::new(ErrorCode::InvalidToken));
        };
        let until = after(now, CLAIM_FOR)?;
        if store.claim_refresh(row.id, sealed, now, until).await? {
            let fresh = refresh_now(auth, config, provider, store, &row, sealed, until).await?;
            if let Some(answer) = fresh {
                return Ok(Reply::new(TokenOutput {
                    scopes: answer.scopes.unwrap_or(scopes),
                    ..answer.token
                }));
            }
            // A sign-in replaced the tokens, or the user unlinked the provider. Read again.
            continue;
        }
        auth.timer().sleep(WAIT).await;
    }
    Err(unavailable())
}

struct Refreshed {
    token: TokenOutput,
    scopes: Option<Vec<String>>,
}

/// Refreshes the tokens of `row` with the refresh token `sealed`, under the claim that ends
/// at `until` (OAC-6).
///
/// Gives `None` when a newer row replaced the tokens during the request.
async fn refresh_now(
    auth: &Auth,
    config: &OAuthClientConfig,
    provider: &ProviderConfig,
    store: &dyn OAuthClientStore,
    row: &Identity,
    sealed: &Sealed,
    until: Timestamp,
) -> Result<Option<Refreshed>, AuthError> {
    let earlier = open_one(auth, row.id, SealedColumn::RefreshToken, sealed)?;
    // OAC-12: the token endpoint of an `OpenID` Connect provider comes from the document.
    let answer = match async {
        let endpoints = endpoints(auth, config, provider).await?;
        refresh(auth, provider, &endpoints, earlier.expose_secret()).await
    }
    .await
    {
        Ok(answer) => answer,
        Err(error) => {
            store.release_refresh(row.id, sealed, until).await?;
            return Err(error);
        }
    };
    let at = now(auth)?;
    let tokens = seal_tokens(auth, row.id, &answer, Some(&earlier), at)?;
    let scopes = answer.scopes;
    let written = store
        .finish_refresh(row.id, sealed, &tokens, scopes.as_deref(), at)
        .await?;
    Ok(written.then(|| Refreshed {
        token: TokenOutput {
            access_token: SecretText(answer.access),
            expires_at: tokens.access_expires_at,
            scopes: Vec::new(),
        },
        scopes,
    }))
}
