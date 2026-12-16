//! The configuration of the feature (OAP-11, CRY-3).

/// The configuration of the OAuth provider.
///
/// ```
/// use pqauth_oauth_provider::OAuthProviderConfig;
///
/// let config = OAuthProviderConfig::new().subject_key_version(1);
/// # drop(config);
/// ```
#[derive(Debug, Clone, Default)]
pub struct OAuthProviderConfig {
    pub(crate) subject_key_version: Option<u32>,
}

impl OAuthProviderConfig {
    /// Makes the default configuration. The server then refuses to create a pair-wise client.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the version of the root key that makes the pair-wise subjects (OAP-3, CRY-3).
    ///
    /// The key ring must have this version. Do not change the version, and do not remove the key
    /// from the ring. If you do, each pair-wise client gets a different `sub` for each user.
    #[must_use]
    pub fn subject_key_version(mut self, version: u32) -> Self {
        self.subject_key_version = Some(version);
        self
    }
}
