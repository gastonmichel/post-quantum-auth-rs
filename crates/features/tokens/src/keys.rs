//! The life of the signing keys (CRY-4, TOK-2).
//!
//! A key goes through these states: published, active, retiring and retired. Each change is
//! one conditional statement or one batch (STO-3). Thus a process can stop between two
//! changes, and a different instance continues. If an instance loses a race, it reads the
//! keys again.

use core::time::Duration;
use std::sync::Arc;

use pqauth_core::contracts::{KeyUse, MaintenanceTask, SigningKeys};
use pqauth_core::events::{Actor, Event, EventKind, Outcome, record};
use pqauth_core::keys::{SigningKeyInfo, SigningKeyState};
use pqauth_core::ports::BoxFuture;
use pqauth_core::signer::{SealedSigner, SignInput, Signer, SignerError, SignerKey};
use pqauth_core::{Auth, AuthError, Cx, ErrorCode};
use pqauth_crypto::sig::{self, SigContext, Signature, SigningKey, VerifyingKey};
use pqauth_jose::jws::Unsigned;
use pqauth_jose::{KeySet, MAX_CLOCK_SKEW, PublicJwk};
use pqauth_types::Timestamp;

use crate::config::{MAX_LIFETIME, TokensConfig};
use crate::issue::sample_claims;
use crate::store::{PrivateKey, StoredSigningKey, TokenStore};
use crate::support::{after, internal, invalid, now};

/// The time that a client can keep the key set (TOK-2). A new key is in the key set for this
/// time before it signs.
pub const KEY_SET_LIFETIME: Duration = Duration::from_mins(5);

/// The time that a key stays in the key set after it stops signing: the longest life of a
/// token and the largest clock skew of a verifier (CRY-4, TOK-3).
pub const RETIRING_TIME: Duration = MAX_LIFETIME.saturating_add(MAX_CLOCK_SKEW);

/// The count of times that one call reads the keys again after it lost a race.
const ATTEMPTS: usize = 8;

/// The length of an ML-DSA-65 signature.
const SIGNATURE_LEN: usize = 3309;

/// The maximum length of the identifier of an external key, in bytes.
const MAX_EXTERNAL_KEY_LEN: usize = 2048;

/// The signing keys of the deployment, over the store of the feature.
#[derive(Clone)]
pub(crate) struct Keys {
    pub(crate) store: Arc<dyn TokenStore>,
    pub(crate) config: Arc<TokensConfig>,
}

impl Keys {
    /// Gives the key that signs now.
    ///
    /// - It makes the published key active when its time comes.
    /// - If no key is active, for example after an emergency revocation, the published key
    ///   becomes active at once.
    /// - If there is no such key, it makes a new key that is active at once.
    pub(crate) async fn active(&self, cx: &Cx<'_>) -> Result<StoredSigningKey, AuthError> {
        for _ in 0..ATTEMPTS {
            let keys = self.store.list_live_signing_keys().await?;
            let now = now(cx.auth())?;
            let active = find(&keys, SigningKeyState::Active);
            let published = find(&keys, SigningKeyState::Published);
            match (active, published) {
                (Some(active), None) => return Ok(active.clone()),
                (Some(active), Some(published)) if published.activate_at > now => {
                    return Ok(active.clone());
                }
                (_, Some(published)) => {
                    let remove_at = after(now, RETIRING_TIME)?;
                    self.store
                        .activate_signing_key(&published.kid, now, remove_at)
                        .await?;
                }
                (None, None) => {
                    let key = self.new_key(cx.auth(), now)?;
                    self.insert_active(cx, &key).await?;
                }
            }
        }
        Err(AuthError::new(ErrorCode::Unavailable))
    }

    /// Gives the key set (TOK-2). This function writes nothing.
    pub(crate) async fn key_set(&self, cx: &Cx<'_>) -> Result<KeySet, AuthError> {
        let now = now(cx.auth())?;
        let keys = self.store.list_live_signing_keys().await?;
        let keys = keys
            .into_iter()
            .filter(|key| key.remove_at.is_none_or(|at| at > now))
            .map(|key| PublicJwk::new(key.kid, key.public_key))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|error| internal().with_source(error))?;
        KeySet::new(keys).map_err(|error| internal().with_source(error))
    }

    /// Gives each key, also the retired keys (OAP-14). This function writes nothing.
    pub(crate) async fn each_key(&self) -> Result<KeySet, AuthError> {
        let keys = self.store.list_signing_keys().await?;
        let keys = keys
            .into_iter()
            .map(|key| PublicJwk::new(key.kid, key.public_key))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|error| internal().with_source(error))?;
        KeySet::new(keys).map_err(|error| internal().with_source(error))
    }

    /// Signs `message` with `key` (CRY-4, CRY-13).
    pub(crate) async fn sign(
        &self,
        auth: &Auth,
        key: &StoredSigningKey,
        message: &[u8],
    ) -> Result<Signature, AuthError> {
        let input = SignInput::new(&key.public_key, SigContext::Jws, message);
        let result = match &key.private_key {
            PrivateKey::Sealed(seed) => {
                let kid = &key.kid;
                SealedSigner::new(auth.keyring(), auth.entropy())
                    .sign(SignerKey::Sealed { kid, seed }, input)
                    .await
            }
            PrivateKey::External(name) => {
                let signer = self.external()?;
                let signature = signer.sign(SignerKey::External(name), input).await;
                // A signature of a wrong key or of a wrong input gives a token that no
                // service accepts. Thus the server issues no such token.
                signature.and_then(|signature| {
                    sig::verify(&key.public_key, SigContext::Jws, message, &signature)
                        .map_err(|_| SignerError::Refused)
                        .map(|()| signature)
                })
            }
            PrivateKey::Erased => Err(SignerError::Refused),
        };
        result.map_err(signer_error)
    }

    /// Registers the key `name` of the external signer, and starts a rotation to it (CRY-13).
    pub(crate) async fn register(
        &self,
        cx: &Cx<'_>,
        name: &str,
    ) -> Result<SigningKeyInfo, AuthError> {
        if name.is_empty() || name.len() > MAX_EXTERNAL_KEY_LEN {
            return Err(invalid("key", "invalid"));
        }
        let public_key = self
            .external()?
            .public_key(SignerKey::External(name))
            .await
            .map_err(signer_error)?;
        let now = now(cx.auth())?;
        let key = new_row(public_key, PrivateKey::External(name.into()), now);
        // The kid is the thumbprint. Thus the same key cannot have two rows, and a revoked key
        // cannot come back.
        let keys = self.store.list_signing_keys().await?;
        if keys.iter().any(|other| other.kid == key.kid) {
            return Err(AuthError::new(ErrorCode::AlreadyExists));
        }
        if find(&keys, SigningKeyState::Published).is_some() {
            return Err(AuthError::new(ErrorCode::Conflict));
        }
        self.introduce(cx, &keys, key)
            .await?
            .ok_or_else(|| AuthError::new(ErrorCode::Conflict))
    }

    /// Writes `key` as the published key, or as the active key if no key is active. Gives
    /// `None` if a different instance changed the keys.
    async fn introduce(
        &self,
        cx: &Cx<'_>,
        keys: &[StoredSigningKey],
        mut key: StoredSigningKey,
    ) -> Result<Option<SigningKeyInfo>, AuthError> {
        let written = if let Some(active) = find(keys, SigningKeyState::Active) {
            key.state = SigningKeyState::Published;
            key.activate_at = after(key.created_at, KEY_SET_LIFETIME)?;
            let written = self
                .store
                .insert_published_signing_key(&key, &active.kid)
                .await?;
            if written {
                created(cx, &key).await;
            }
            written
        } else {
            self.insert_active(cx, &key).await?
        };
        Ok(written.then(|| key.info()))
    }

    async fn insert_active(&self, cx: &Cx<'_>, key: &StoredSigningKey) -> Result<bool, AuthError> {
        let written = self.store.insert_active_signing_key(key).await?;
        if written {
            created(cx, key).await;
        }
        Ok(written)
    }

    /// Makes a new active key with a sealed seed.
    fn new_key(&self, auth: &Auth, at: Timestamp) -> Result<StoredSigningKey, AuthError> {
        // CRY-13: with an external signer, no private key comes into the memory of the server.
        if self.config.signer.is_some() {
            return Err(AuthError::new(ErrorCode::Unavailable)
                .with_detail("The external signer has no active key. Register a key."));
        }
        let key = sig::generate(auth.entropy()).map_err(|_| internal())?;
        let jwk = PublicJwk::with_thumbprint(key.verifying_key());
        let seed = key
            .seal(auth.keyring(), jwk.kid().as_bytes(), auth.entropy())
            .map_err(|_| internal())?;
        Ok(new_row(jwk.key().clone(), PrivateKey::Sealed(seed), at))
    }

    fn external(&self) -> Result<&dyn Signer, AuthError> {
        self.config
            .signer
            .as_deref()
            .ok_or_else(|| AuthError::new(ErrorCode::Unavailable))
    }

    /// Starts a rotation if the active key is older than the interval (STO-9, TOK-2).
    async fn rotate_if_due(&self, cx: &Cx<'_>) -> Result<(), AuthError> {
        if self.config.signer.is_some() {
            return Ok(());
        }
        let keys = self.store.list_live_signing_keys().await?;
        let now = now(cx.auth())?;
        let Some(active) = find(&keys, SigningKeyState::Active) else {
            return Ok(());
        };
        let due = after(active.activate_at, self.config.rotation_interval)?;
        if due <= now && find(&keys, SigningKeyState::Published).is_none() {
            let key = self.new_key(cx.auth(), now)?;
            // `None`: a different instance started the rotation.
            self.introduce(cx, &keys, key).await?;
        }
        Ok(())
    }

    /// Seals again each seed that uses an old root key version (CRY-3).
    async fn reseal(&self, cx: &Cx<'_>) -> Result<(), AuthError> {
        let auth = cx.auth();
        let current = auth.keyring().current_version();
        for key in self.store.list_live_signing_keys().await? {
            let PrivateKey::Sealed(sealed) = &key.private_key else {
                continue;
            };
            let version = sealed.key_version().ok_or_else(internal)?;
            if version >= current {
                continue;
            }
            let row = key.kid.as_bytes();
            let seed = SigningKey::open(auth.keyring(), row, sealed)
                .map_err(|_| internal())?
                .seal(auth.keyring(), row, auth.entropy())
                .map_err(|_| internal())?;
            // `false`: a different instance did it, or the key stopped signing.
            self.store
                .reseal_signing_key(&key.kid, version, &seed)
                .await?;
        }
        Ok(())
    }

    /// Makes the published key active when its time comes.
    async fn activate_if_due(&self, cx: &Cx<'_>) -> Result<(), AuthError> {
        let keys = self.store.list_live_signing_keys().await?;
        let now = now(cx.auth())?;
        if let Some(key) = find(&keys, SigningKeyState::Published)
            && key.activate_at <= now
        {
            let remove_at = after(now, RETIRING_TIME)?;
            self.store
                .activate_signing_key(&key.kid, now, remove_at)
                .await?;
        }
        Ok(())
    }
}

impl MaintenanceTask for Keys {
    fn run<'a>(&'a self, cx: &'a Cx<'a>) -> BoxFuture<'a, Result<(), AuthError>> {
        Box::pin(async move {
            self.store.retire_signing_keys(now(cx.auth())?).await?;
            self.activate_if_due(cx).await?;
            self.rotate_if_due(cx).await?;
            self.reseal(cx).await
        })
    }
}

/// The count of the sealed seeds for each root key version, for `auth keys status` (CRY-3,
/// PLT-3).
impl KeyUse for Keys {
    fn count<'a>(&'a self, _cx: &'a Cx<'a>, version: u32) -> BoxFuture<'a, Result<u64, AuthError>> {
        Box::pin(async move {
            Ok(self
                .store
                .count_signing_keys_with_key_version(version)
                .await?)
        })
    }
}

impl SigningKeys for Keys {
    fn list<'a>(
        &'a self,
        _cx: &'a Cx<'a>,
    ) -> BoxFuture<'a, Result<Vec<SigningKeyInfo>, AuthError>> {
        Box::pin(async move {
            let keys = self.store.list_signing_keys().await?;
            Ok(keys.iter().map(StoredSigningKey::info).collect())
        })
    }

    fn rotate<'a>(&'a self, cx: &'a Cx<'a>) -> BoxFuture<'a, Result<SigningKeyInfo, AuthError>> {
        Box::pin(async move {
            for _ in 0..ATTEMPTS {
                let keys = self.store.list_live_signing_keys().await?;
                if let Some(published) = find(&keys, SigningKeyState::Published) {
                    return Ok(published.info());
                }
                let now = now(cx.auth())?;
                let key = self.new_key(cx.auth(), now)?;
                if let Some(info) = self.introduce(cx, &keys, key).await? {
                    return Ok(info);
                }
            }
            Err(AuthError::new(ErrorCode::Unavailable))
        })
    }

    fn register<'a>(
        &'a self,
        cx: &'a Cx<'a>,
        name: &'a str,
    ) -> BoxFuture<'a, Result<Option<SigningKeyInfo>, AuthError>> {
        Box::pin(async move {
            if self.config.signer.is_none() {
                return Ok(None);
            }
            Keys::register(self, cx, name).await.map(Some)
        })
    }

    fn revoke<'a>(&'a self, cx: &'a Cx<'a>, kid: &'a str) -> BoxFuture<'a, Result<(), AuthError>> {
        Box::pin(async move {
            if self.store.revoke_signing_key(kid, now(cx.auth())?).await? {
                let event = EventKind::SigningKeyRevoked(kid.to_owned());
                record(cx, Event::new(event, Outcome::Success)).await;
                return Ok(());
            }
            let keys = self.store.list_signing_keys().await?;
            if keys.iter().any(|key| key.kid == kid) {
                // The key is retired already. An operator can send the command again.
                return Ok(());
            }
            Err(AuthError::new(ErrorCode::NotFound))
        })
    }

    fn sample_token_len<'a>(&'a self, cx: &'a Cx<'a>) -> BoxFuture<'a, Result<usize, AuthError>> {
        Box::pin(async move {
            let payload = sample_claims(cx.auth(), &self.config)?;
            // The length of a thumbprint is always 43 characters.
            let kid = "A".repeat(43);
            let unsigned = Unsigned::new(&kid, Some(crate::ACCESS_TOKEN_TYPE), &payload);
            let signature = Signature::from_bytes(&[0; SIGNATURE_LEN]);
            Ok(unsigned.finish(&signature).len())
        })
    }
}

fn find(keys: &[StoredSigningKey], state: SigningKeyState) -> Option<&StoredSigningKey> {
    keys.iter().find(|key| key.state == state)
}

/// Makes a row that is active from its creation.
fn new_row(
    public_key: VerifyingKey,
    private_key: PrivateKey,
    created_at: Timestamp,
) -> StoredSigningKey {
    let jwk = PublicJwk::with_thumbprint(public_key);
    StoredSigningKey {
        kid: jwk.kid().to_owned(),
        public_key: jwk.key().clone(),
        private_key,
        state: SigningKeyState::Active,
        created_at,
        activate_at: created_at,
        retire_at: None,
        remove_at: None,
    }
}

/// Emits the event of a new key. The server makes the key, also in the request of a user.
async fn created(cx: &Cx<'_>, key: &StoredSigningKey) {
    let kind = EventKind::SigningKeyCreated(key.kid.clone());
    record(cx, Event::new(kind, Outcome::Success).actor(Actor::System)).await;
}

fn signer_error(error: SignerError) -> AuthError {
    let code = match error {
        SignerError::Unavailable => ErrorCode::Unavailable,
        _ => ErrorCode::Internal,
    };
    AuthError::new(code).with_source(error)
}
