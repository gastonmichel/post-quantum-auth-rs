//! The configuration of the feature (OAP-7, OAP-11, OAP-14, CRY-3).

use pqauth_core::ConfigProblem;
use pqauth_core::feature::FeatureId;

/// The configuration of the OAuth provider.
///
/// ```
/// use pqauth_oauth_provider::OAuthProviderConfig;
///
/// let config = OAuthProviderConfig::new("/authorize").subject_key_version(1);
/// # drop(config);
/// ```
#[derive(Debug, Clone)]
pub struct OAuthProviderConfig {
    pub(crate) authorization_page: String,
    pub(crate) logout_page: String,
    pub(crate) subject_key_version: Option<u32>,
}

impl OAuthProviderConfig {
    /// Makes the configuration with the authorization page of the application (OAP-7).
    ///
    /// `authorization_page` is a path of the application, for example `/authorize`. It has no
    /// query. The server adds `request_id` or `error` to it. `build` refuses a different value.
    ///
    /// The server refuses to create a pair-wise client until
    /// [`OAuthProviderConfig::subject_key_version`] has a value.
    #[must_use]
    pub fn new(authorization_page: impl Into<String>) -> Self {
        Self {
            authorization_page: authorization_page.into(),
            logout_page: String::from("/logout"),
            subject_key_version: None,
        }
    }

    /// Sets the logout page of the application (OAP-14). The default is `/logout`.
    ///
    /// `logout_page` has the same rules as the authorization page. The server adds `request_id`
    /// or `error` to it.
    #[must_use]
    pub fn logout_page(mut self, logout_page: impl Into<String>) -> Self {
        self.logout_page = logout_page.into();
        self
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

    /// Gives the problems of the settings. `build` fails if there is one (ARC-10).
    pub(crate) fn problems(&self) -> Vec<ConfigProblem> {
        let pages = [
            ("authorization_page", &self.authorization_page),
            ("logout_page", &self.logout_page),
        ];
        let incorrect = pages.into_iter().filter(|(_, page)| !is_path(page));
        incorrect
            .map(|(setting, _)| ConfigProblem::SettingOutOfRange {
                feature: FeatureId::OAuthProvider,
                setting,
            })
            .collect()
    }
}

/// Gives `true` for a path of the application, with no query and no fragment. The other
/// features have the same rule for their pages (OAC-1, ORG-3).
fn is_path(text: &str) -> bool {
    text.starts_with('/')
        && !text.starts_with("//")
        && text
            .bytes()
            .all(|byte| byte.is_ascii_graphic() && !matches!(byte, b'\\' | b'?' | b'#' | b'%'))
}
