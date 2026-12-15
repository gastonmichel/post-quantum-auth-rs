//! The configuration of the tokens feature (TOK-1, CRY-4, CRY-13).

use core::fmt;
use core::time::Duration;
use std::sync::Arc;

use pqauth_core::ConfigProblem;
use pqauth_core::feature::FeatureId;
use pqauth_core::signer::Signer;

use crate::claims::ClaimsProvider;

/// The minimum life of a token (TOK-1).
pub const MIN_LIFETIME: Duration = Duration::from_mins(1);
/// The maximum life of a token (TOK-1).
pub const MAX_LIFETIME: Duration = Duration::from_hours(1);
/// The default life of a token (TOK-1).
pub const DEFAULT_LIFETIME: Duration = Duration::from_mins(5);
/// The minimum time between two rotations. It is longer than the time that a key is in the
/// key set before and after it signs.
pub const MIN_ROTATION_INTERVAL: Duration = Duration::from_hours(24);

/// The maximum length of the identifier of an audience, in bytes.
const MAX_AUDIENCE_LEN: usize = 512;

/// A service that accepts the tokens of this server (TOK-1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Audience {
    /// The value of the `aud` claim, for example `https://api.example.com`.
    pub id: String,
    /// The life of a token for this audience, from 1 minute to 1 hour. The default is 5
    /// minutes. A longer life makes the time longer in which a token operates after a
    /// revocation.
    pub lifetime: Duration,
}

impl Audience {
    /// Makes an audience with the default life of a token.
    pub fn new(id: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            lifetime: DEFAULT_LIFETIME,
        }
    }

    /// Sets the life of a token for this audience.
    #[must_use]
    pub fn lifetime(mut self, lifetime: Duration) -> Self {
        self.lifetime = lifetime;
        self
    }
}

/// The configuration of the tokens feature.
#[derive(Clone)]
#[non_exhaustive]
pub struct TokensConfig {
    /// The permitted audiences (TOK-1). The server issues no token for a different audience.
    pub audiences: Vec<Audience>,
    /// The path where the application mounts the routes of pqauth, with no slash at the end,
    /// for example `/auth`. The issuer of each token is the base URL and this path (TOK-1).
    /// The default is no mount point.
    pub mount: String,
    /// The time between two rotations of the signing key (CRY-4). The default is 90 days, and
    /// the minimum is 1 day. [`Auth::maintenance`](pqauth_core::Auth::maintenance) starts the
    /// rotation.
    pub rotation_interval: Duration,
    /// The callback that adds claims of the application (TOK-1).
    pub claims: Option<Arc<dyn ClaimsProvider>>,
    /// The signer that holds the private keys outside this server, for example a KMS (CRY-13).
    ///
    /// With `None`, the private key is a sealed seed in the database (CRY-4). With a signer,
    /// pqauth makes no key. The operator makes each key, and the application registers it
    /// with [`Tokens::register_key`](crate::Tokens::register_key).
    pub signer: Option<Arc<dyn Signer>>,
}

impl TokensConfig {
    /// Makes a configuration with the permitted audiences and the default values.
    pub fn new(audiences: impl IntoIterator<Item = Audience>) -> Self {
        Self {
            audiences: audiences.into_iter().collect(),
            mount: String::new(),
            rotation_interval: Duration::from_hours(90 * 24),
            claims: None,
            signer: None,
        }
    }

    /// Gives the permitted audience `id`.
    pub(crate) fn audience(&self, id: &str) -> Option<&Audience> {
        self.audiences.iter().find(|audience| audience.id == id)
    }

    /// Gives each problem of the configuration (ARC-10).
    pub(crate) fn problems(&self) -> Vec<ConfigProblem> {
        let mut settings = Vec::new();
        let ids = self.audiences.iter().map(|audience| audience.id.as_str());
        let duplicate = ids
            .clone()
            .enumerate()
            .any(|(index, id)| ids.clone().take(index).any(|other| other == id));
        if duplicate || !ids.clone().all(is_audience) {
            settings.push("audiences");
        }
        if !self
            .audiences
            .iter()
            .all(|audience| is_lifetime(audience.lifetime))
        {
            settings.push("lifetime");
        }
        if !(self.mount.is_empty() || is_mount(&self.mount)) {
            settings.push("mount");
        }
        if self.rotation_interval < MIN_ROTATION_INTERVAL {
            settings.push("rotation_interval");
        }
        settings
            .into_iter()
            .map(|setting| ConfigProblem::SettingOutOfRange {
                feature: FeatureId::Tokens,
                setting,
            })
            .collect()
    }
}

impl fmt::Debug for TokensConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TokensConfig")
            .field("audiences", &self.audiences)
            .field("mount", &self.mount)
            .field("rotation_interval", &self.rotation_interval)
            .field("claims", &self.claims.is_some())
            .field("signer", &self.signer.is_some())
            .finish()
    }
}

/// Gives `true` for a life from 1 minute to 1 hour (TOK-1).
pub(crate) fn is_lifetime(lifetime: Duration) -> bool {
    (MIN_LIFETIME..=MAX_LIFETIME).contains(&lifetime)
}

fn is_audience(id: &str) -> bool {
    !id.is_empty() && id.len() <= MAX_AUDIENCE_LEN && id.bytes().all(|b| b.is_ascii_graphic())
}

fn is_mount(text: &str) -> bool {
    text.starts_with('/')
        && !text.starts_with("//")
        && !text.ends_with('/')
        && text
            .bytes()
            .all(|byte| byte.is_ascii_graphic() && !matches!(byte, b'\\' | b'?' | b'#' | b'%'))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn settings(config: &TokensConfig) -> Vec<&'static str> {
        let problems = config.problems().into_iter();
        problems
            .map(|problem| match problem {
                ConfigProblem::SettingOutOfRange {
                    feature: FeatureId::Tokens,
                    setting,
                } => setting,
                other => panic!("{other:?}"),
            })
            .collect()
    }

    fn with_lifetime(seconds: u64) -> TokensConfig {
        let lifetime = Duration::from_secs(seconds);
        TokensConfig::new([Audience::new("https://api.example.com").lifetime(lifetime)])
    }

    #[test]
    fn tok_1_the_default_life_is_5_minutes_and_the_rotation_is_each_90_days() {
        let config = TokensConfig::new([Audience::new("https://api.example.com")]);
        assert_eq!(config.audiences[0].lifetime, Duration::from_secs(300));
        assert_eq!(
            config.rotation_interval,
            Duration::from_secs(90 * 24 * 60 * 60)
        );
        assert_eq!(settings(&config), [""; 0]);
    }

    #[test]
    fn tok_1_the_life_of_a_token_is_from_1_minute_to_1_hour() {
        for seconds in [60, 3600] {
            assert_eq!(settings(&with_lifetime(seconds)), [""; 0], "{seconds}");
        }
        for seconds in [0, 59, 3601] {
            assert_eq!(settings(&with_lifetime(seconds)), ["lifetime"], "{seconds}");
        }
    }

    #[test]
    fn tok_1_an_audience_is_not_empty_and_is_in_the_list_one_time() {
        let api = || Audience::new("https://api.example.com");
        for audiences in [
            vec![Audience::new("")],
            vec![Audience::new("two words")],
            vec![Audience::new("a".repeat(513))],
            vec![api(), Audience::new("other"), api()],
        ] {
            let config = TokensConfig::new(audiences);
            assert_eq!(settings(&config), ["audiences"], "{config:?}");
        }
    }

    #[test]
    fn tok_1_the_mount_point_is_a_path() {
        let mut config = with_lifetime(300);
        for mount in ["auth", "/auth/", "//host", "/a?b", "/"] {
            config.mount = mount.into();
            assert_eq!(settings(&config), ["mount"], "{mount}");
        }
        config.mount = "/auth".into();
        assert_eq!(settings(&config), [""; 0]);
    }

    #[test]
    fn cry_4_the_rotation_interval_is_a_minimum_of_1_day() {
        let mut config = with_lifetime(300);
        config.rotation_interval = Duration::from_secs(24 * 60 * 60 - 1);
        assert_eq!(settings(&config), ["rotation_interval"]);
        config.rotation_interval = Duration::from_secs(24 * 60 * 60);
        assert_eq!(settings(&config), [""; 0]);
    }
}
