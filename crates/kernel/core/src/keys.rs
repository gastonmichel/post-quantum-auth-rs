//! The status of the root key versions (CRY-3).
//!
//! An operator can remove an old root key version when no row uses it and no
//! configuration value names it. The command `auth keys status` shows the
//! count of rows for each version.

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
