//! The status of the root key versions (CRY-3).
//!
//! An operator can remove an old root key version when no row uses it and no
//! configuration value names it. The command `auth keys status` shows the
//! count of rows for each version.

use pqauth_types::Timestamp;

use crate::auth::Auth;
use crate::context::Cx;
use crate::error::AuthError;

/// The status of one root key version (CRY-3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyVersionStatus {
    /// The version of the root key.
    pub version: u32,
    /// `true` for the current version: the highest version of the key ring.
    pub current: bool,
    /// The count of rows that use the version.
    pub rows: u64,
}

/// The state of a signing key (CRY-4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SigningKeyState {
    /// The key is in the key set, but it does not sign yet.
    Published,
    /// The key signs. At most one key is active.
    Active,
    /// The key does not sign. It stays in the key set until its tokens are expired.
    Retiring,
    /// The key is not in the key set. An emergency revocation also gives this state.
    Retired,
}

impl SigningKeyState {
    /// Gives the value of the `state` column.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Published => "published",
            Self::Active => "active",
            Self::Retiring => "retiring",
            Self::Retired => "retired",
        }
    }

    /// Gives the state of the value `text` of the `state` column.
    #[must_use]
    pub fn from_column(text: &str) -> Option<Self> {
        [Self::Published, Self::Active, Self::Retiring, Self::Retired]
            .into_iter()
            .find(|state| state.as_str() == text)
    }
}

/// The public data of one signing key (CRY-4, TOK-2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SigningKeyInfo {
    /// The identifier of the key: the RFC 9964 thumbprint of its public key.
    pub kid: String,
    /// The state.
    pub state: SigningKeyState,
    /// `true` if an external signer holds the private key (CRY-13).
    pub external: bool,
    /// The time of creation.
    pub created_at: Timestamp,
    /// The time when the key started to sign, or when a published key starts to sign.
    pub activate_at: Timestamp,
    /// The time when the key stopped signing.
    pub retire_at: Option<Timestamp>,
    /// The time when the key leaves the key set, or left it.
    pub remove_at: Option<Timestamp>,
}

impl Auth {
    /// Gives the status of each root key version of the key ring, from the lowest
    /// version to the highest (CRY-3).
    ///
    /// The count of rows is the sum of the counts of each registered
    /// [`KeyUse`](crate::contracts::KeyUse). The kernel tables store no value under a
    /// root key version.
    ///
    /// # Errors
    ///
    /// Returns the first error of a key use.
    pub async fn key_status(&self) -> Result<Vec<KeyVersionStatus>, AuthError> {
        let cx = Cx::system(self);
        let current = self.keyring().current_version();
        let mut statuses = Vec::new();
        for version in self.keyring().versions() {
            let mut rows: u64 = 0;
            for key_use in self.contracts().key_uses() {
                rows = rows.saturating_add(key_use.count(&cx, version).await?);
            }
            statuses.push(KeyVersionStatus {
                version,
                current: version == current,
                rows,
            });
        }
        Ok(statuses)
    }
}
