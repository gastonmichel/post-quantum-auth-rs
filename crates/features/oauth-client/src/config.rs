//! The configuration of the feature (OAC-4 to OAC-8).

use std::sync::Arc;

use pqauth_codec::origin::{Origin, RedirectPolicy, TrustedOrigins};
use pqauth_core::ConfigProblem;
use pqauth_core::feature::FeatureId;
use pqauth_core::ports::ForeignVerifier;
use pqauth_types::Secret;

use crate::apple::AppleClientSecret;
use crate::discovery::{ProviderCache, is_issuer};
use crate::id_token::foreign_alg;
use crate::provider::{APPLE_ISSUER, OidcDefinition, ProviderDefinition};

/// One provider with the data of the client registration (OAC-4, OAC-7).
// Each flag is an independent setting of the application (OAC-5, OAC-6, OAC-8, OAC-14).
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug)]
#[non_exhaustive]
pub struct ProviderConfig {
    /// The definition of the provider.
    pub definition: ProviderDefinition,
    /// The client identifier that the provider gave.
    pub client_id: String,
    /// The client secret. `None` for a public client with PKCE (OAC-7).
    ///
    /// For a definition with the issuer of Apple, it is the ES256 JWT of [`crate::APPLE`]. The
    /// builder refuses a different text (OAC-15).
    pub client_secret: Option<Secret<String>>,
    /// `true` to let this provider link to an account that exists through a verified
    /// address (OAC-5). The default is `false`.
    ///
    /// Do not trust a provider that gives an address to a person before a check of the
    /// mailbox. That person can get the account of a different user.
    ///
    /// At Google, `trusted` links only an address that ends with `@gmail.com` or an address
    /// with the claim `hd` (OAC-13). See [`crate::GOOGLE`].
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
    /// The claims that the ID token must have, each with the texts that it can have (OAC-13).
    /// The default is none. Examples are `hd` for a domain of Google Workspace and `tid` for
    /// the permitted tenants of Microsoft.
    ///
    /// If the ID token does not have such a claim with one of its texts, a sign-in, a link and
    /// a step-up give `permission_denied`. The comparison is exact. Only an
    /// `OpenID` Connect provider has an ID token. Thus the builder refuses this setting for an
    /// OAuth 2 provider, and also a claim with no name or with no text.
    pub required_claims: Vec<(String, Vec<String>)>,
    /// More parameters for the authorization request, for example `access_type=offline` for
    /// a refresh token from Google (OAC-13). The default is none.
    ///
    /// The builder refuses a parameter that pqauth sets itself: `response_type`, `client_id`,
    /// `redirect_uri`, `state`, `code_challenge`, `code_challenge_method`, `nonce`, `scope`,
    /// `response_mode`, `max_age` and the parameter of the login hint of the definition. It
    /// also refuses `request`, `request_uri` and `claims`, an empty name and a name two times.
    /// The comparison of the names is exact.
    pub authorization_parameters: Vec<(String, String)>,
    /// `true` to accept an ID token that the client sends, for example from Google One Tap or
    /// from a native SDK (OAC-14). The default is `false`. Only an `OpenID` Connect provider
    /// can have this setting.
    ///
    /// The setting enables two routes for the provider:
    ///
    /// - `POST /v1/sign-in/oauth/{provider}/id-token/options` gives a nonce, the client
    ///   identifier and the end time. A browser also gets the cookie `__Host-pqauth.id-token`.
    /// - `POST /v1/sign-in/oauth/{provider}/id-token` gets the ID token and the nonce, and
    ///   gives a sign-in result.
    ///
    /// Google One Tap has no route of its own. The page gives the nonce and the client
    /// identifier to the script of Google. Then the page sends the token from the `callback`
    /// of the script to the sign-in route. This example shows the page:
    ///
    /// ```js
    /// const base = "/v1/sign-in/oauth/google/id-token";
    /// const post = (path, body) =>
    ///   fetch(path, {
    ///     method: "POST",
    ///     credentials: "include",
    ///     headers: { "content-type": "application/json" },
    ///     body: JSON.stringify(body),
    ///   }).then((answer) => answer.json());
    ///
    /// const options = await post(`${base}/options`, {});
    /// google.accounts.id.initialize({
    ///   client_id: options.client_id,
    ///   nonce: options.nonce,
    ///   callback: async ({ credential }) => {
    ///     const result = await post(base, { id_token: credential, nonce: options.nonce });
    ///     // `result` is a sign-in result: a session or a challenge.
    ///   },
    /// });
    /// google.accounts.id.prompt();
    /// ```
    ///
    /// pqauth does not support the mode with `login_uri`, because Google then sends a form
    /// from a different site.
    ///
    /// If `confirm_provider_sign_in` is on, a client with no cookies gets `handoff_required` for
    /// an account that exists (SES-12). Then the application uses the redirect flow in the
    /// system browser.
    pub id_token_sign_in: bool,
    /// The other client identifiers of the application at the provider, for example the
    /// client of an iOS application (OAC-14). The default is none.
    ///
    /// They apply only to a sign-in with an ID token from the client, and not to the redirect
    /// flow. The builder refuses an empty identifier, an identifier two times, and this setting
    /// without `id_token_sign_in`.
    pub native_client_ids: Vec<String>,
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
            required_claims: Vec::new(),
            authorization_parameters: Vec::new(),
            id_token_sign_in: false,
            native_client_ids: Vec::new(),
        }
    }

    /// Gives the scopes that each flow asks for. An `OpenID` Connect provider always asks for
    /// `openid` (OAC-12).
    pub(crate) fn requested_scopes(&self) -> Vec<&str> {
        let mut scopes: Vec<&str> = Vec::new();
        if self.definition.oidc.is_some() {
            scopes.push("openid");
        }
        for scope in self.definition.default_scopes {
            if !scopes.contains(scope) {
                scopes.push(scope);
            }
        }
        for scope in &self.scopes {
            if !scopes.contains(&scope.as_str()) {
                scopes.push(scope);
            }
        }
        scopes
    }

    /// Gives `true` if the claims of a verified ID token have each required claim with one of
    /// its texts (OAC-13).
    pub(crate) fn has_required_claims(
        &self,
        claims: &serde_json::Map<String, serde_json::Value>,
    ) -> bool {
        self.required_claims.iter().all(|(name, values)| {
            claims
                .get(name)
                .and_then(serde_json::Value::as_str)
                .is_some_and(|value| values.iter().any(|permitted| permitted == value))
        })
    }

    /// Gives `true` if each authorization parameter has a name that is not empty, that pqauth
    /// does not set, and that no other parameter has (OAC-13).
    fn has_valid_authorization_parameters(&self) -> bool {
        let hint = self.definition.login_hint_parameter.as_deref();
        self.authorization_parameters
            .iter()
            .enumerate()
            .all(|(index, (name, _))| {
                !name.is_empty()
                    && !RESERVED_PARAMETERS.contains(&name.as_str())
                    && hint != Some(name.as_str())
                    && !self
                        .authorization_parameters
                        .iter()
                        .take(index)
                        .any(|(other, _)| other == name)
            })
    }

    /// Gives `true` if the native client identifiers are correct (OAC-14): none without
    /// `id_token_sign_in`, no empty identifier, and no identifier two times, also not the
    /// client identifier.
    fn has_valid_native_client_ids(&self) -> bool {
        let ids = &self.native_client_ids;
        (ids.is_empty() || self.id_token_sign_in)
            && ids.iter().enumerate().all(|(index, id)| {
                !id.is_empty() && *id != self.client_id && !ids.iter().take(index).any(|o| o == id)
            })
    }

    /// Gives `false` for a definition with the issuer of Apple and a client secret that is not
    /// a client secret of Apple for the client identifier (OAC-15). An expired secret is correct.
    fn has_valid_apple_secret(&self) -> bool {
        let apple = self
            .definition
            .oidc
            .as_ref()
            .is_some_and(|oidc| oidc.issuer == APPLE_ISSUER);
        match (&self.client_secret, apple) {
            (Some(secret), true) => AppleClientSecret::parse(secret.expose_secret())
                .is_ok_and(|secret| secret.subject() == self.client_id),
            _ => true,
        }
    }

    /// Gives the client identifier and the native client identifiers (OAC-14).
    pub(crate) fn client_ids(&self) -> impl Iterator<Item = &str> {
        core::iter::once(self.client_id.as_str())
            .chain(self.native_client_ids.iter().map(String::as_str))
    }

    /// Gives the name of the first setting that is not correct.
    fn problem(&self, classical: Option<&dyn ForeignVerifier>) -> Option<&'static str> {
        let oidc = self.definition.oidc.as_ref();
        let scopes = self
            .requested_scopes()
            .into_iter()
            .chain(self.optional_scopes.iter().map(String::as_str))
            // OAC-2: the OAuth 2 engine verifies no ID token, thus it does not ask for one.
            .all(|scope| is_scope(scope) && (scope != "openid" || oidc.is_some()));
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
        } else if !self.has_valid_apple_secret() {
            // OAC-15: the client secret of Apple is a JWT that the application makes.
            Some("client_secret")
        } else if !scopes {
            Some("scopes")
        } else if !self.required_claims.is_empty()
            && (oidc.is_none()
                || self
                    .required_claims
                    .iter()
                    .any(|(name, values)| name.is_empty() || values.is_empty()))
        {
            // OAC-13: an OAuth 2 provider has no ID token.
            Some("required_claims")
        } else if !self.has_valid_authorization_parameters() {
            Some("authorization_parameters")
        } else if self.id_token_sign_in && oidc.is_none() {
            // OAC-14: an OAuth 2 provider has no ID token.
            Some("id_token_sign_in")
        } else if !self.has_valid_native_client_ids() {
            Some("native_client_ids")
        } else {
            oidc.and_then(|oidc| oidc_problem(oidc, classical))
        }
    }
}

/// The parameters of the authorization request that pqauth sets itself, and `request`,
/// `request_uri` and `claims` (OAC-13). The parameter of the login hint of a definition is
/// also refused.
const RESERVED_PARAMETERS: [&str; 13] = [
    "response_type",
    "client_id",
    "redirect_uri",
    "state",
    "code_challenge",
    "code_challenge_method",
    "nonce",
    "scope",
    "response_mode",
    "max_age",
    "request",
    "request_uri",
    "claims",
];

/// Gives the name of the first setting of an `OpenID` Connect provider that is not correct
/// (OAC-11, OAC-12).
fn oidc_problem(
    oidc: &OidcDefinition,
    classical: Option<&dyn ForeignVerifier>,
) -> Option<&'static str> {
    // OAC-12: each classical algorithm of the list needs a verifier that supports it.
    let verified = |alg| {
        foreign_alg(alg).is_none_or(|alg| classical.is_some_and(|verifier| verifier.supports(alg)))
    };
    if !is_issuer(&oidc.issuer) || !oidc.has_valid_microsoft_issuer() {
        Some("issuer")
    } else if oidc.origins().is_none() {
        Some("provider_origins")
    } else if oidc.algorithms.is_empty() {
        Some("algorithms")
    } else if !oidc.algorithms.iter().copied().all(verified) {
        Some("classical_verifier")
    } else {
        None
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
    /// The verifier of the classical ID tokens: RS256, PS256, ES256 and `EdDSA` (OAC-12,
    /// CRY-14). The default is `None`: an `OpenID` Connect provider can then use only ML-DSA.
    ///
    /// The cargo feature `interop-classical-jose` of the facade supplies the verifier. The
    /// application must also set it here. Thus a cargo feature that a different crate enables
    /// changes nothing. The builder refuses a provider with a classical algorithm that this
    /// verifier does not support.
    pub classical_verifier: Option<Arc<dyn ForeignVerifier>>,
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
            classical_verifier: None,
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
            settings.extend(provider.problem(self.classical_verifier.as_deref()));
            let earlier = self.providers.iter().take(index);
            if earlier
                .clone()
                .any(|other| other.definition.id == provider.definition.id)
            {
                settings.push("providers");
            }
            // OAC-12: one client of one issuer is one provider. OAC-13: a Microsoft group
            // shares the issuers of each tenant that it accepts.
            if let Some(this) = &provider.definition.oidc
                && earlier.clone().any(|other| {
                    (other.definition.oidc.as_ref()).is_some_and(|other| other.shares_issuers(this))
                        // OAC-14: the native client identifiers also apply.
                        && other.client_ids().any(|id| provider.client_ids().any(|own| own == id))
                })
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

    // OAC-12: an OpenID Connect provider.

    use std::sync::Arc;

    use pqauth_core::ports::{ForeignAlg, ForeignKey, ForeignVerifier, Invalid};
    use pqauth_testkit::FakeForeignVerifier;

    use crate::OidcDefinition;
    use crate::id_token::IdTokenAlg;

    const IDP: &str = "https://idp.example";

    fn oidc(issuer: &str, client_id: &str) -> ProviderConfig {
        let definition = ProviderDefinition::oidc("idp", "IdP", issuer.to_owned());
        ProviderConfig::new(definition, client_id, secret())
    }

    fn oidc_config(change: impl FnOnce(&mut OAuthClientConfig)) -> Vec<&'static str> {
        let mut config = OAuthClientConfig::new([oidc(IDP, "client-id")]);
        config.classical_verifier = Some(Arc::new(FakeForeignVerifier::new()));
        change(&mut config);
        settings(&config)
    }

    fn oidc_with(change: impl FnOnce(&mut OidcDefinition)) -> Vec<&'static str> {
        oidc_config(|config| change(config.providers[0].definition.oidc.as_mut().unwrap()))
    }

    /// A verifier that supports only RS256.
    #[derive(Debug)]
    struct OnlyRs256;

    impl ForeignVerifier for OnlyRs256 {
        fn supports(&self, alg: ForeignAlg) -> bool {
            alg == ForeignAlg::Rs256
        }
        fn check_key(&self, _: ForeignAlg, _: &ForeignKey<'_>) -> Result<(), Invalid> {
            Ok(())
        }
        fn verify(
            &self,
            _: ForeignAlg,
            _: &ForeignKey<'_>,
            _: &[u8],
            _: &[u8],
        ) -> Result<(), Invalid> {
            Err(Invalid)
        }
    }

    #[test]
    fn oac_12_the_definition_has_the_issuer_no_other_origin_and_only_rs256() {
        let definition = ProviderDefinition::oidc("idp", "IdP", IDP);
        let oidc = definition.oidc.as_ref().unwrap();
        assert_eq!(oidc.issuer, IDP);
        assert!(oidc.additional_origins.is_empty());
        assert_eq!(oidc.algorithms.as_ref(), [IdTokenAlg::Rs256]);
        assert_eq!(definition.default_scopes, ["openid", "email", "profile"]);
        assert_eq!(definition.issuer, None);
        // The present OAuth 2 providers are not OpenID Connect providers.
        assert!(GITHUB.oidc.is_none() && DISCORD.oidc.is_none());
        assert_eq!(oidc_config(|_| {}), [""; 0]);
    }

    #[test]
    fn oac_12_the_builder_refuses_a_classical_algorithm_that_no_verifier_supports() {
        assert_eq!(
            oidc_config(|config| config.classical_verifier = None),
            ["classical_verifier"]
        );
        let only_rs256 = |config: &mut OAuthClientConfig| {
            config.classical_verifier = Some(Arc::new(OnlyRs256));
        };
        assert_eq!(oidc_config(only_rs256), [""; 0]);
        for alg in [IdTokenAlg::Ps256, IdTokenAlg::Es256, IdTokenAlg::EdDsa] {
            let refused = oidc_config(|config| {
                only_rs256(config);
                let oidc = config.providers[0].definition.oidc.as_mut().unwrap();
                oidc.algorithms = vec![IdTokenAlg::Rs256, alg].into();
            });
            assert_eq!(refused, ["classical_verifier"], "{alg:?}");
        }
        // An ML-DSA provider does not need the verifier.
        let ml_dsa = oidc_config(|config| {
            config.classical_verifier = None;
            let oidc = config.providers[0].definition.oidc.as_mut().unwrap();
            oidc.algorithms = vec![
                IdTokenAlg::MlDsa44,
                IdTokenAlg::MlDsa65,
                IdTokenAlg::MlDsa87,
            ]
            .into();
        });
        assert_eq!(ml_dsa, [""; 0]);
    }

    #[test]
    fn oac_12_the_builder_refuses_an_empty_list_of_algorithms() {
        assert_eq!(
            oidc_with(|oidc| oidc.algorithms = Vec::new().into()),
            ["algorithms"]
        );
    }

    #[test]
    fn oac_12_the_builder_refuses_an_issuer_that_is_not_correct() {
        for issuer in [
            "http://idp.example",
            "https://idp.example?tenant=a",
            "https://idp.example/#",
            "https://user@idp.example",
            "https://IDP.example",
            "https://idp.example:443",
            "idp.example",
            "",
        ] {
            assert_eq!(
                oidc_with(|oidc| oidc.issuer = issuer.to_owned().into()),
                ["issuer"],
                "{issuer}"
            );
        }
        for issuer in ["https://idp.example/", "https://idp.example:8443/tenant"] {
            assert_eq!(
                oidc_with(|oidc| oidc.issuer = issuer.to_owned().into()),
                [""; 0],
                "{issuer}"
            );
        }
    }

    #[test]
    fn oac_12_the_builder_refuses_two_providers_with_the_same_issuer_and_client() {
        let two = |issuer: &str, client_id: &str| {
            let mut second = oidc(issuer, client_id);
            second.definition.id = "idp-2".into();
            oidc_config(|config| config.providers.push(second))
        };
        assert_eq!(two(IDP, "client-id"), ["providers"]);
        assert_eq!(two(IDP, "client-2"), [""; 0]);
        assert_eq!(two("https://idp.example/tenant", "client-id"), [""; 0]);
    }

    #[test]
    fn oac_12_each_additional_origin_is_an_https_origin_in_the_canonical_form() {
        for origin in [
            "http://oauth2.example",
            "https://OAUTH2.example",
            "https://oauth2.example/",
            "https://oauth2.example:443",
            "https://user@oauth2.example",
            "oauth2.example",
            "",
        ] {
            assert_eq!(
                oidc_with(|oidc| oidc.additional_origins = vec![origin.to_owned().into()].into()),
                ["provider_origins"],
                "{origin}"
            );
        }
        let good = vec![
            "https://oauth2.example".into(),
            "https://keys.example:8443".into(),
        ];
        assert_eq!(
            oidc_with(|oidc| oidc.additional_origins = good.into()),
            [""; 0]
        );
    }

    #[test]
    fn oac_12_an_openid_connect_definition_has_no_endpoint_of_the_oauth_2_engine() {
        let changes: [fn(&mut ProviderDefinition); 5] = [
            |d| d.authorization_url = "https://idp.example/x".into(),
            |d| d.token_url = "https://idp.example/x".into(),
            |d| d.profile_url = "https://idp.example/x".into(),
            |d| d.emails_url = Some("https://idp.example/x".into()),
            |d| d.issuer = Some(IDP.into()),
        ];
        for change in changes {
            let refused = oidc_config(|config| change(&mut config.providers[0].definition));
            assert_eq!(refused, ["provider_endpoints"]);
        }
    }

    #[test]
    fn oac_12_an_openid_connect_provider_always_asks_for_openid() {
        let mut provider = oidc(IDP, "client-id");
        provider.definition.default_scopes = &["email"];
        provider.scopes = vec!["openid".into(), "groups".into()];
        assert_eq!(provider.requested_scopes(), ["openid", "email", "groups"]);
        let accepted = oidc_config(|config| {
            config.providers[0].scopes = vec!["openid".into()];
            config.providers[0].optional_scopes = vec!["openid".into(), "offline_access".into()];
        });
        assert_eq!(accepted, [""; 0]);
        // The OAuth 2 engine still refuses the scope (OAC-2).
        assert_eq!(with(|p| p.scopes = vec!["openid".into()]), ["scopes"]);
    }

    #[test]
    fn oac_15_the_builder_accepts_an_openid_connect_provider_with_form_post() {
        let accepted = oidc_config(|config| {
            config.providers[0].definition.response_mode = ResponseMode::FormPost;
        });
        assert_eq!(accepted, [""; 0]);
        // An OAuth 2 provider with `form_post` stays correct.
        assert_eq!(
            with(|p| p.definition.response_mode = ResponseMode::FormPost),
            [""; 0]
        );
    }

    #[test]
    fn oac_15_api_5_the_form_of_an_openid_connect_provider_comes_from_the_issuer() {
        let mut idp = ProviderDefinition::oidc("idp", "IdP", "https://idp.example:8443/tenant");
        idp.oidc.as_mut().unwrap().additional_origins =
            vec!["https://login.idp.example".into()].into();
        assert_eq!(idp.form_origin(), None);
        idp.response_mode = ResponseMode::FormPost;
        assert_eq!(
            idp.form_origin().unwrap().as_str(),
            "https://idp.example:8443"
        );
    }

    // OAC-14: the sign-in with an ID token from the client.

    #[test]
    fn oac_14_the_sign_in_with_an_id_token_is_off_by_default() {
        let provider = oidc(IDP, "client-id");
        assert!(!provider.id_token_sign_in);
        assert_eq!(provider.native_client_ids, [""; 0]);
        let mut provider = oidc(IDP, "client-id");
        provider.id_token_sign_in = true;
        provider.native_client_ids = vec!["ios-client".into()];
        let mut config = OAuthClientConfig::new([provider]);
        config.classical_verifier = Some(Arc::new(FakeForeignVerifier::new()));
        assert_eq!(settings(&config), [""; 0]);
    }

    #[test]
    fn oac_14_the_builder_refuses_id_token_sign_in_for_an_oauth_2_provider() {
        assert_eq!(with(|p| p.id_token_sign_in = true), ["id_token_sign_in"]);
    }

    #[test]
    fn oac_14_the_builder_refuses_native_client_ids_without_id_token_sign_in() {
        let refused = oidc_config(|config| {
            config.providers[0].native_client_ids = vec!["ios-client".into()];
        });
        assert_eq!(refused, ["native_client_ids"]);
    }

    #[test]
    fn oac_14_the_builder_refuses_an_empty_or_a_duplicate_native_client_identifier() {
        for ids in [
            vec![String::new()],
            vec!["ios-client".into(), "ios-client".into()],
            vec!["client-id".into()],
        ] {
            let refused = oidc_config(|config| {
                config.providers[0].id_token_sign_in = true;
                config.providers[0].native_client_ids = ids.clone();
            });
            assert_eq!(refused, ["native_client_ids"], "{ids:?}");
        }
    }

    #[test]
    fn oac_14_two_providers_of_one_issuer_cannot_share_a_native_client_identifier() {
        let two = |first: &[&str], second_client: &str, second: &[&str]| {
            let mut other = oidc(IDP, second_client);
            other.definition.id = "idp-2".into();
            other.id_token_sign_in = !second.is_empty();
            other.native_client_ids = second.iter().map(|id| (*id).to_owned()).collect();
            oidc_config(|config| {
                config.providers[0].id_token_sign_in = true;
                config.providers[0].native_client_ids =
                    first.iter().map(|id| (*id).to_owned()).collect();
                config.providers.push(other);
            })
        };
        assert_eq!(two(&["ios-client"], "ios-client", &[]), ["providers"]);
        assert_eq!(two(&[], "client-2", &["client-id"]), ["providers"]);
        assert_eq!(
            two(&["ios-client"], "client-2", &["ios-client"]),
            ["providers"]
        );
        assert_eq!(two(&["ios-1"], "client-2", &["ios-2"]), [""; 0]);
    }
}
