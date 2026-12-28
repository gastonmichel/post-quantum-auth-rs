//! The configuration of the feature (OAC-4 to OAC-8).

use pqauth_codec::origin::{Origin, RedirectPolicy, TrustedOrigins};
use pqauth_core::ConfigProblem;
use pqauth_core::feature::FeatureId;
use pqauth_types::Secret;

use crate::discovery::ProviderCache;
use crate::provider::ProviderDefinition;

/// One provider with the data of the client registration (OAC-4, OAC-7).
#[derive(Debug)]
#[non_exhaustive]
pub struct ProviderConfig {
    /// The definition of the provider.
    pub definition: ProviderDefinition,
    /// The client identifier that the provider gave.
    pub client_id: String,
    /// The client secret. `None` for a public client with PKCE (OAC-7).
    pub client_secret: Option<Secret<String>>,
    /// `true` to let this provider link to an account that exists through a verified
    /// address (OAC-5). The default is `false`.
    ///
    /// Do not trust a provider that gives an address to a person before a check of the
    /// mailbox. That person can get the account of a different user.
    pub trusted: bool,
    /// `true` to store the sealed access and refresh tokens (OAC-6). The default is `true`.
    pub store_tokens: bool,
    /// `true` to refuse a new person with no verified address, and a link with no address
    /// (OAC-8). The default is `true`. An identity that exists can sign in with no address.
    pub require_email: bool,
    /// More scopes that each flow asks for, in addition to the scopes of the definition.
    pub scopes: Vec<String>,
    /// The scopes that a client can ask for in the request. The default is none.
    pub optional_scopes: Vec<String>,
}

impl ProviderConfig {
    /// Makes the configuration of a client with a secret (OAC-7).
    #[must_use]
    pub fn new(
        definition: ProviderDefinition,
        client_id: impl Into<String>,
        client_secret: Secret<String>,
    ) -> Self {
        Self {
            client_secret: Some(client_secret),
            ..Self::public(definition, client_id)
        }
    }

    /// Makes the configuration of a public client. Only PKCE protects the code (OAC-7).
    #[must_use]
    pub fn public(definition: ProviderDefinition, client_id: impl Into<String>) -> Self {
        Self {
            definition,
            client_id: client_id.into(),
            client_secret: None,
            trusted: false,
            store_tokens: true,
            require_email: true,
            scopes: Vec::new(),
            optional_scopes: Vec::new(),
        }
    }

    /// Gives the scopes that each flow asks for.
    pub(crate) fn requested_scopes(&self) -> Vec<&str> {
        let mut scopes: Vec<&str> = self.definition.default_scopes.to_vec();
        for scope in &self.scopes {
            if !scopes.contains(&scope.as_str()) {
                scopes.push(scope);
            }
        }
        scopes
    }

    /// Gives the name of the first setting that is not correct.
    fn problem(&self) -> Option<&'static str> {
        let scopes = self
            .requested_scopes()
            .into_iter()
            .chain(self.optional_scopes.iter().map(String::as_str))
            // OAC-2: this engine verifies no ID token, thus it does not ask for one.
            .all(|scope| is_scope(scope) && scope != "openid");
        if !self.definition.has_valid_id() {
            Some("provider_id")
        } else if !self.definition.has_valid_endpoints() {
            Some("provider_endpoints")
        } else if self.client_id.is_empty() {
            Some("client_id")
        } else if self
            .client_secret
            .as_ref()
            .is_some_and(|s| s.expose_secret().is_empty())
        {
            Some("client_secret")
        } else if !scopes {
            Some("scopes")
        } else {
            None
        }
    }
}

/// Gives `true` for a scope token of RFC 6749 with at most 255 bytes.
pub(crate) fn is_scope(text: &str) -> bool {
    (1..=255).contains(&text.len())
        && text
            .bytes()
            .all(|byte| byte.is_ascii_graphic() && byte != b'"' && byte != b'\\')
}

/// The configuration of the feature.
#[derive(Debug)]
#[non_exhaustive]
pub struct OAuthClientConfig {
    /// The providers. The builder refuses an empty list (OAC-4).
    pub providers: Vec<ProviderConfig>,
    /// The path where the application mounts the routes of pqauth, with no slash at the end.
    /// The default is empty. The redirect URI of a provider is the base URL, this path and
    /// `/v1/oauth/callback/{provider}`. Give the same value to the HTTP service.
    pub mount: String,
    /// The origins that a redirect target can have, in addition to the base URL (API-5).
    pub redirect_origins: TrustedOrigins,
    /// The page of the application that shows an error of a callback with no valid flow.
    /// The redirect adds the query `?error=`. The default is `/sign-in/error`.
    pub error_page: String,
    /// The page of the application that asks for a second factor (API-7). The redirect adds
    /// the query `?challenge=`. The default is `/sign-in/challenge`.
    pub challenge_page: String,
    /// The cache of the discovery documents and of the key sets (OAC-11). The default is a
    /// new empty cache. An application that makes `Auth` again for each request, for example
    /// on Workers, keeps one cache and gives a clone to each configuration.
    pub provider_cache: ProviderCache,
}

impl OAuthClientConfig {
    /// Makes the configuration with the providers `providers`.
    pub fn new(providers: impl IntoIterator<Item = ProviderConfig>) -> Self {
        Self {
            providers: providers.into_iter().collect(),
            mount: String::new(),
            redirect_origins: TrustedOrigins::default(),
            error_page: String::from("/sign-in/error"),
            challenge_page: String::from("/sign-in/challenge"),
            provider_cache: ProviderCache::default(),
        }
    }

    /// Gives the configuration of the provider `id`.
    pub(crate) fn provider(&self, id: &str) -> Option<&ProviderConfig> {
        self.providers.iter().find(|p| p.definition.id == id)
    }

    /// Gives the redirect URI of the provider `id`.
    pub(crate) fn redirect_uri(&self, base: &Origin, id: &str) -> String {
        format!("{}{}/v1/oauth/callback/{id}", base.as_str(), self.mount)
    }

    /// Gives the rules for a redirect target (API-5).
    pub(crate) fn redirect_policy(&self, base: &Origin) -> RedirectPolicy {
        RedirectPolicy::new(base.clone(), self.redirect_origins.clone())
    }

    /// Gives each problem of the configuration (ARC-10).
    pub(crate) fn problems(&self) -> Vec<ConfigProblem> {
        let mut settings = Vec::new();
        if self.providers.is_empty() {
            settings.push("providers");
        }
        for (index, provider) in self.providers.iter().enumerate() {
            settings.extend(provider.problem());
            let earlier = self.providers.iter().take(index);
            if earlier
                .clone()
                .any(|other| other.definition.id == provider.definition.id)
            {
                settings.push("providers");
            }
        }
        if !(self.mount.is_empty() || is_path(&self.mount) && !self.mount.ends_with('/')) {
            settings.push("mount");
        }
        if !is_path(&self.error_page) {
            settings.push("error_page");
        }
        if !is_path(&self.challenge_page) {
            settings.push("challenge_page");
        }
        settings.dedup();
        settings
            .into_iter()
            .map(|setting| ConfigProblem::SettingOutOfRange {
                feature: FeatureId::OAuthClient,
                setting,
            })
            .collect()
    }
}

/// Gives `true` for a path of the application, with no query and no fragment.
fn is_path(text: &str) -> bool {
    text.starts_with('/')
        && !text.starts_with("//")
        && text
            .bytes()
            .all(|byte| byte.is_ascii_graphic() && !matches!(byte, b'\\' | b'?' | b'#' | b'%'))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{DISCORD, GITHUB, ProviderDefinition, ResponseMode};

    fn secret() -> Secret<String> {
        Secret::new(String::from("client-secret"))
    }

    fn github() -> ProviderConfig {
        ProviderConfig::new(GITHUB, "client-id", secret())
    }

    fn settings(config: &OAuthClientConfig) -> Vec<&'static str> {
        config
            .problems()
            .iter()
            .map(|problem| match problem {
                ConfigProblem::SettingOutOfRange { feature, setting } => {
                    assert_eq!(*feature, FeatureId::OAuthClient);
                    *setting
                }
                other => panic!("{other:?}"),
            })
            .collect()
    }

    fn with(change: impl FnOnce(&mut ProviderConfig)) -> Vec<&'static str> {
        let mut provider = github();
        change(&mut provider);
        settings(&OAuthClientConfig::new([provider]))
    }

    #[test]
    fn oac_4_the_configuration_with_the_built_in_providers_has_no_problem() {
        let discord = ProviderConfig::public(DISCORD, "client-id");
        let config = OAuthClientConfig::new([github(), discord]);
        assert_eq!(settings(&config), [""; 0]);
        assert!(config.provider("discord").is_some());
        assert!(config.provider("gitlab").is_none());
    }

    #[test]
    fn oac_4_a_configuration_with_no_provider_or_with_a_provider_two_times_is_refused() {
        assert_eq!(settings(&OAuthClientConfig::new([])), ["providers"]);
        let config = OAuthClientConfig::new([github(), github()]);
        assert_eq!(settings(&config), ["providers"]);
    }

    #[test]
    fn oac_4_a_provider_identifier_is_correct_in_a_path() {
        for id in [
            "",
            "GitHub",
            "git/hub",
            "git hub",
            "git_hub",
            "git.hub",
            "{provider}",
        ] {
            assert_eq!(
                with(|p| p.definition.id = id.into()),
                ["provider_id"],
                "{id}"
            );
        }
        assert_eq!(
            with(|p| p.definition.id = "a".repeat(33).into()),
            ["provider_id"]
        );
        assert_eq!(with(|p| p.definition.id = "a".repeat(32).into()), [""; 0]);
        assert_eq!(with(|p| p.definition.id = "my-idp-2".into()), [""; 0]);
    }

    #[test]
    fn adp_7_each_endpoint_of_a_provider_uses_https() {
        for url in [
            "http://idp.example/x",
            "idp.example",
            "https://",
            "https://user@idp.example/x",
            "https://idp.example/x#y",
            "https://idp.example/a b",
            "https://IDP.example/x",
        ] {
            let refused = ["provider_endpoints"];
            assert_eq!(
                with(|p| p.definition.authorization_url = url.into()),
                refused,
                "{url}"
            );
            assert_eq!(
                with(|p| p.definition.token_url = url.into()),
                refused,
                "{url}"
            );
            assert_eq!(
                with(|p| p.definition.profile_url = url.into()),
                refused,
                "{url}"
            );
            assert_eq!(
                with(|p| p.definition.emails_url = Some(url.into())),
                refused,
                "{url}"
            );
        }
        let url = "https://idp.example:8443/authorize?tenant=a";
        assert_eq!(
            with(|p| p.definition.authorization_url = url.into()),
            [""; 0]
        );
    }

    #[test]
    fn oac_7_a_client_has_an_identifier_and_a_secret_that_is_not_empty() {
        assert_eq!(with(|p| p.client_id.clear()), ["client_id"]);
        let empty = || Some(Secret::new(String::new()));
        assert_eq!(with(|p| p.client_secret = empty()), ["client_secret"]);
        assert_eq!(with(|p| p.client_secret = None), [""; 0]);
        let text = format!("{:?}", github());
        assert!(!text.contains("client-secret"), "{text}");
    }

    #[test]
    fn oac_2_no_flow_asks_for_the_openid_scope() {
        assert_eq!(with(|p| p.scopes = vec!["openid".into()]), ["scopes"]);
        assert_eq!(
            with(|p| p.optional_scopes = vec!["openid".into()]),
            ["scopes"]
        );
        assert_eq!(
            with(|p| p.definition.default_scopes = &["openid"]),
            ["scopes"]
        );
        assert_eq!(with(|p| p.scopes = vec!["a b".into()]), ["scopes"]);
        assert_eq!(with(|p| p.scopes = vec!["repo".into()]), [""; 0]);
    }

    #[test]
    fn oac_4_the_requested_scopes_have_no_duplicate() {
        let mut provider = github();
        provider.scopes = vec!["repo".into(), "user:email".into(), "repo".into()];
        assert_eq!(
            provider.requested_scopes(),
            ["read:user", "user:email", "repo"]
        );
    }

    #[test]
    fn api_5_the_pages_and_the_mount_point_are_paths_of_the_application() {
        for path in [
            "x",
            "//evil.example",
            "/a?b",
            "/a#b",
            "/a\\b",
            "https://x.example",
            "/a b",
        ] {
            let mut config = OAuthClientConfig::new([github()]);
            config.mount = path.into();
            config.error_page = path.into();
            config.challenge_page = path.into();
            assert_eq!(
                settings(&config),
                ["mount", "error_page", "challenge_page"],
                "{path}"
            );
        }
        let mut config = OAuthClientConfig::new([github()]);
        config.mount = "/auth/".into();
        assert_eq!(settings(&config), ["mount"]);
        config.mount = "/auth".into();
        assert_eq!(settings(&config), [""; 0]);
        let base = Origin::parse("https://app.example").unwrap();
        assert_eq!(
            config.redirect_uri(&base, "github"),
            "https://app.example/auth/v1/oauth/callback/github"
        );
    }

    #[test]
    fn api_5_only_a_form_post_provider_has_an_origin_that_can_post() {
        assert_eq!(GITHUB.form_origin(), None);
        let mut idp = ProviderDefinition::new(
            "idp",
            "IdP",
            "https://idp.example:8443/authorize?x=1",
            "https://idp.example/token",
            "https://idp.example/me",
        );
        assert_eq!(idp.form_origin(), None);
        idp.response_mode = ResponseMode::FormPost;
        assert_eq!(
            idp.form_origin().unwrap().as_str(),
            "https://idp.example:8443"
        );
    }
}
