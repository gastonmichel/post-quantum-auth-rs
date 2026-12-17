//! The server-side functions of the feature: `auth.tokens()` (TOK-1). No route does this.

use core::fmt;
use core::time::Duration;

use pqauth_core::contracts::SigningKeys;
use pqauth_core::feature::{FeatureId, RawInput};
use pqauth_core::keys::SigningKeyInfo;
use pqauth_core::operation::{Operation as _, OperationId};
use pqauth_core::ports::BoxFuture;
use pqauth_core::{Auth, AuthError, Cx, ErrorCode};
use pqauth_jose::KeySet;
use pqauth_types::Secret;
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{Map, Value};

use crate::issue::{GetKeySet, MintInput, SignInputBody};
use crate::support::internal;

/// The operation behind [`Tokens::mint`].
pub(crate) const MINT: OperationId = OperationId::new("tokens.mint");
/// The operation behind [`SignToken::sign_token`].
pub(crate) const SIGN: OperationId = OperationId::new("tokens.sign");
/// The operation behind [`Tokens::register_key`].
pub(crate) const REGISTER: OperationId = OperationId::new("tokens.register_key");

/// The operation behind [`SignToken::issuer`].
pub(crate) const ISSUER: OperationId = OperationId::new("tokens.issuer");

/// The operation behind [`SignToken::each_key`].
pub(crate) const EACH_KEY: OperationId = OperationId::new("tokens.each_key");

/// Gives the tokens functions of an [`Auth`] value (TOK-1).
pub trait AuthTokens {
    /// Gives the server-side functions of the tokens feature.
    fn tokens(&self) -> Tokens<'_>;
}

impl AuthTokens for Auth {
    fn tokens(&self) -> Tokens<'_> {
        Tokens { auth: self }
    }
}

/// The server-side functions of the tokens feature.
///
/// Each function returns `unavailable` if the builder has no tokens feature.
#[derive(Clone, Copy)]
pub struct Tokens<'a> {
    auth: &'a Auth,
}

impl fmt::Debug for Tokens<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Tokens").finish_non_exhaustive()
    }
}

impl Tokens<'_> {
    /// Issues a token for a service identity (TOK-1).
    ///
    /// The audience must be on the list of the configuration, and `ttl` must be from 1 minute
    /// to 1 hour. `claims` cannot have a claim of
    /// [`REGISTERED_CLAIMS`](crate::REGISTERED_CLAIMS). The token has no `sid`, `amr` and
    /// `acr`, because it has no session.
    ///
    /// The result is a secret. Do not write it in a log, a URL or a cookie (TOK-5).
    ///
    /// # Errors
    ///
    /// Returns `validation_failed` for a subject, an audience, a claim or a life that is not
    /// permitted, `unavailable` if the signer does not answer, or an internal error.
    pub async fn mint(
        &self,
        subject: &str,
        audience: &str,
        claims: Map<String, Value>,
        ttl: Duration,
    ) -> Result<Secret<String>, AuthError> {
        let input = MintInput {
            subject: subject.to_owned(),
            audience: audience.to_owned(),
            claims,
            lifetime: ttl,
        };
        call(self.auth, MINT, &input).await.map(Secret::new)
    }

    /// Gives the public data of each signing key, from the oldest to the newest (CRY-4).
    ///
    /// # Errors
    ///
    /// Returns an internal error if the store fails.
    pub async fn keys(&self) -> Result<Vec<SigningKeyInfo>, AuthError> {
        self.manage()?.list(&Cx::system(self.auth)).await
    }

    /// Starts a rotation of the signing key, and gives the new key (TOK-2).
    ///
    /// The new key is in the key set at once, and it signs after 5 minutes. If no key is
    /// active, it signs at once. If a rotation is in progress, the function gives the key of
    /// that rotation.
    ///
    /// # Errors
    ///
    /// Returns `unavailable` with an external signer. Use [`Tokens::register_key`] then.
    /// Returns an internal error if a port fails.
    pub async fn rotate_key(&self) -> Result<SigningKeyInfo, AuthError> {
        self.manage()?.rotate(&Cx::system(self.auth)).await
    }

    /// Revokes the signing key `kid` in an emergency (TOK-2).
    ///
    /// The key leaves the key set immediately, and it does not sign again. If it was the
    /// active key, the next token uses a new key. A verifier can keep the old key set for 5
    /// minutes, and it accepts the tokens of the key in this time.
    ///
    /// # Errors
    ///
    /// Returns `not_found` for an unknown `kid`, or an internal error.
    pub async fn revoke_key(&self, kid: &str) -> Result<(), AuthError> {
        self.manage()?.revoke(&Cx::system(self.auth), kid).await
    }

    /// Registers the key `key` of the external signer, and starts a rotation to it (CRY-13).
    ///
    /// `key` is the identifier of the key in the signer, for example the name of a KMS key.
    /// The operator makes the key before this call. pqauth gets its public key one time.
    ///
    /// # Errors
    ///
    /// Returns `already_exists` if the key is registered, `conflict` if a rotation is in
    /// progress, `unavailable` with no external signer or if the signer does not answer, or
    /// an internal error.
    pub async fn register_key(&self, key: &str) -> Result<String, AuthError> {
        call(self.auth, REGISTER, &key).await
    }

    /// Gives the size in bytes of a sample token for this configuration (TOK-5).
    ///
    /// The sample has no claims of the [`ClaimsProvider`](crate::ClaimsProvider).
    ///
    /// # Errors
    ///
    /// Returns an internal error if the clock fails.
    pub async fn sample_token_len(&self) -> Result<usize, AuthError> {
        self.manage()?
            .sample_token_len(&Cx::system(self.auth))
            .await
    }

    fn manage(&self) -> Result<&dyn SigningKeys, AuthError> {
        self.auth
            .contracts()
            .signing_keys()
            .ok_or_else(|| AuthError::new(ErrorCode::Unavailable))
    }
}

/// The signature of a token of a different first-party feature, for example an ID token of
/// the OAuth provider (OAP-2, OAP-3).
///
/// This trait is not part of the supported API, and the semver guarantees do not include it.
/// An application uses [`Tokens::mint`], which examines the list of the audiences.
#[doc(hidden)]
pub trait SignToken {
    /// Signs `claims` as a token of the type `typ`, with the active key.
    ///
    /// The caller gives each claim, but not `iss`, `iat`, `exp` and `jti`. The server writes
    /// these four claims. An ID token has no `jti` (OAP-12). `claims` must have an `aud`. Each kind of token must have a
    /// different `typ` (TOK-3). `lifetime` is from 1 minute to 1 hour, because the key stays
    /// in the key set for that time after it stops signing (CRY-4).
    ///
    /// # Errors
    ///
    /// Returns `validation_failed` for a claim or a life that is not permitted, `unavailable`
    /// if the signer does not answer, or an internal error.
    fn sign_token<'a>(
        &'a self,
        typ: &'static str,
        lifetime: Duration,
        claims: Map<String, Value>,
    ) -> BoxFuture<'a, Result<Secret<String>, AuthError>>;

    /// Gives the issuer of the tokens: the base URL and the mount point (TOK-1). It is also the
    /// issuer of the OAuth provider (OAP-11).
    ///
    /// # Errors
    ///
    /// Returns `unavailable` with no tokens feature.
    fn issuer(&self) -> BoxFuture<'_, Result<String, AuthError>>;

    /// Gives the key set of the server, to verify a token of a first-party feature (OAP-13).
    ///
    /// # Errors
    ///
    /// Returns `unavailable` with no tokens feature, or the error of the store.
    fn key_set(&self) -> BoxFuture<'_, Result<KeySet, AuthError>>;

    /// Gives each key of the server, also the retired keys (OAP-14).
    ///
    /// Use this set only to verify a token that gives no access, for example the hint of a
    /// logout request. It also has a key that an operator revoked (TOK-2).
    ///
    /// # Errors
    ///
    /// Returns `unavailable` with no tokens feature, or the error of the store.
    fn each_key(&self) -> BoxFuture<'_, Result<KeySet, AuthError>>;
}

impl SignToken for Auth {
    fn sign_token<'a>(
        &'a self,
        typ: &'static str,
        lifetime: Duration,
        claims: Map<String, Value>,
    ) -> BoxFuture<'a, Result<Secret<String>, AuthError>> {
        Box::pin(async move {
            let input = SignInputBody {
                typ: typ.to_owned(),
                lifetime,
                claims,
            };
            call(self, SIGN, &input).await.map(Secret::new)
        })
    }

    fn issuer(&self) -> BoxFuture<'_, Result<String, AuthError>> {
        Box::pin(call(self, ISSUER, &()))
    }

    fn key_set(&self) -> BoxFuture<'_, Result<KeySet, AuthError>> {
        Box::pin(async move {
            let set: Value = call(self, GetKeySet::ID, &()).await?;
            KeySet::from_json(&set.to_string()).map_err(|_| internal())
        })
    }

    fn each_key(&self) -> BoxFuture<'_, Result<KeySet, AuthError>> {
        Box::pin(async move {
            let set: Value = call(self, EACH_KEY, &()).await?;
            KeySet::from_json(&set.to_string()).map_err(|_| internal())
        })
    }
}

/// Calls the operation `op` of the feature as a server-side call (PLT-2).
async fn call<T: DeserializeOwned>(
    auth: &Auth,
    op: OperationId,
    input: &impl Serialize,
) -> Result<T, AuthError> {
    let feature = auth
        .features()
        .find(|feature| feature.id() == FeatureId::Tokens)
        .ok_or_else(|| AuthError::new(ErrorCode::Unavailable))?;
    let body = serde_json::to_vec(input).map_err(|_| internal())?;
    let cx = Cx::system(auth);
    let reply = feature.call(&cx, op, RawInput { body: &body }).await?;
    let body = Secret::new(reply.body);
    serde_json::from_slice(body.expose_secret()).map_err(|_| internal())
}
