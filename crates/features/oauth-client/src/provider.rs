//! The constant definition of a provider (OAC-4).

use std::borrow::Cow;

use pqauth_codec::origin::Origin;
use serde_json::Value;

use crate::discovery::is_issuer;
use crate::id_token::IdTokenAlg;
use crate::profile::{Profile, discord_profile, github_profile, standard_profile};

/// How the server sends the client secret to the token endpoint (OAC-7).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ClientAuthentication {
    /// The header `Authorization: Basic`.
    SecretBasic,
    /// The form field `client_secret`.
    SecretPost,
}

/// How the provider sends its answer to the callback (OAC-1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ResponseMode {
    /// A redirect with a query. The flow cookie is `SameSite=Lax`.
    Query,
    /// A cross-site form (`response_mode=form_post`). The flow cookie is `SameSite=None`.
    FormPost,
}

/// The function from the profile JSON, and from the JSON of the emails endpoint if the
/// provider has one, to the fields of an identity (OAC-4). It gives `None` for an answer
/// with no subject.
pub type ProfileMapping = fn(&Value, Option<&Value>) -> Option<Profile>;

/// The definition of a provider: data on top of the generic OAuth 2 engine (OAC-4).
///
/// [`GITHUB`] and [`DISCORD`] are the built-in definitions. For a different provider, start
/// with [`ProviderDefinition::new`] and set the fields. Each endpoint must use HTTPS.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct ProviderDefinition {
    /// The identifier in the route paths and in the database: 1 to 32 lowercase letters,
    /// digits or hyphens.
    ///
    /// Do not give the identifier of a provider to a different provider. The identities in
    /// the database belong to the identifier.
    ///
    /// Do not change the issuer of an `OpenID` Connect provider that has identities. A person
    /// with the same subject at the new issuer can then sign in to the account of a different
    /// user. Use a new identifier for a new issuer (OAC-12). pqauth does not store the issuer,
    /// thus it cannot find this error.
    pub id: Cow<'static, str>,
    /// The name for a person.
    pub name: Cow<'static, str>,
    /// The authorization endpoint.
    pub authorization_url: Cow<'static, str>,
    /// The token endpoint.
    pub token_url: Cow<'static, str>,
    /// The endpoint that gives the profile.
    pub profile_url: Cow<'static, str>,
    /// The endpoint that gives the addresses, if it is not the profile endpoint.
    pub emails_url: Option<Cow<'static, str>>,
    /// The scopes that each flow asks for.
    pub default_scopes: &'static [&'static str],
    /// How the server sends the client secret (OAC-7).
    pub client_authentication: ClientAuthentication,
    /// How the provider answers (OAC-1).
    pub response_mode: ResponseMode,
    /// The issuer, for a provider that sends the parameter `iss` of RFC 9207. When it is
    /// set, a callback with a different `iss` or with no `iss` fails (OAC-1).
    pub issuer: Option<Cow<'static, str>>,
    /// The name of the authorization parameter that gets the login hint. `None` for a
    /// provider with no such parameter.
    pub login_hint_parameter: Option<Cow<'static, str>>,
    /// The mapping of the profile (OAC-4). For an `OpenID` Connect provider, it reads the
    /// claims of the ID token and the userinfo answer.
    pub profile: ProfileMapping,
    /// The data of an `OpenID` Connect provider (OAC-12). `None` for a provider of the generic
    /// OAuth 2 engine.
    ///
    /// When it is set, the endpoints come from the discovery document. Then the URL fields and
    /// [`ProviderDefinition::issuer`] stay empty, or the builder refuses the definition.
    pub oidc: Option<OidcDefinition>,
}

/// The data of an `OpenID` Connect provider (OAC-11, OAC-12).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct OidcDefinition {
    /// The issuer: an HTTPS URL with no query and no fragment. The address of the discovery
    /// document comes from it (OAC-11).
    ///
    /// Do not change the issuer of a provider identifier that has identities. Use a new
    /// [`ProviderDefinition::id`] for a new issuer (OAC-12).
    pub issuer: Cow<'static, str>,
    /// The origins of the endpoints in the document that are not the origin of the issuer,
    /// for example `https://oauth2.googleapis.com`. Each one is an HTTPS origin in the
    /// canonical form (OAC-11).
    pub additional_origins: Cow<'static, [Cow<'static, str>]>,
    /// The permitted algorithms of the ID token. The default list has only RS256 (OAC-12).
    ///
    /// A classical algorithm needs the verifier of `interop-classical-jose` in
    /// [`crate::OAuthClientConfig::classical_verifier`].
    pub algorithms: Cow<'static, [IdTokenAlg]>,
}

impl OidcDefinition {
    /// Gives the additional origins. Gives `None` if one of them is not correct.
    pub(crate) fn origins(&self) -> Option<Vec<Origin>> {
        self.additional_origins
            .iter()
            .map(|text| {
                Origin::parse(text)
                    .ok()
                    .filter(|origin| origin.as_str() == text && text.starts_with("https://"))
            })
            .collect()
    }
}

/// GitHub (OAC-4). The verified primary address comes from the emails endpoint.
pub const GITHUB: ProviderDefinition = ProviderDefinition {
    id: Cow::Borrowed("github"),
    name: Cow::Borrowed("GitHub"),
    authorization_url: Cow::Borrowed("https://github.com/login/oauth/authorize"),
    token_url: Cow::Borrowed("https://github.com/login/oauth/access_token"),
    profile_url: Cow::Borrowed("https://api.github.com/user"),
    emails_url: Some(Cow::Borrowed("https://api.github.com/user/emails")),
    default_scopes: &["read:user", "user:email"],
    client_authentication: ClientAuthentication::SecretPost,
    response_mode: ResponseMode::Query,
    issuer: None,
    login_hint_parameter: Some(Cow::Borrowed("login")),
    profile: github_profile,
    oidc: None,
};

/// Discord (OAC-4).
pub const DISCORD: ProviderDefinition = ProviderDefinition {
    id: Cow::Borrowed("discord"),
    name: Cow::Borrowed("Discord"),
    authorization_url: Cow::Borrowed("https://discord.com/oauth2/authorize"),
    token_url: Cow::Borrowed("https://discord.com/api/oauth2/token"),
    profile_url: Cow::Borrowed("https://discord.com/api/users/@me"),
    emails_url: None,
    default_scopes: &["identify", "email"],
    client_authentication: ClientAuthentication::SecretBasic,
    response_mode: ResponseMode::Query,
    issuer: None,
    login_hint_parameter: None,
    profile: discord_profile,
    oidc: None,
};

/// Google (OAC-13). The issuer is `https://accounts.google.com`. The token endpoint, the key
/// set and the userinfo endpoint are on the three additional origins of Google.
///
/// In the registration at Google, add the redirect URI of the provider `google` (the base URL,
/// the mount point and `/v1/oauth/callback/google`). Google gives the `sub` and an address
/// that it verified. Each address of a Google account, also an address of a different domain,
/// has `email_verified` only after Google verified the mailbox. Thus `trusted` lets a person
/// with a verified address at Google link to the account with this address (OAC-5).
pub const GOOGLE: ProviderDefinition = ProviderDefinition {
    id: Cow::Borrowed("google"),
    name: Cow::Borrowed("Google"),
    default_scopes: &["openid", "email", "profile"],
    oidc: Some(OidcDefinition {
        issuer: Cow::Borrowed("https://accounts.google.com"),
        additional_origins: Cow::Borrowed(&[
            Cow::Borrowed("https://oauth2.googleapis.com"),
            Cow::Borrowed("https://www.googleapis.com"),
            Cow::Borrowed("https://openidconnect.googleapis.com"),
        ]),
        algorithms: Cow::Borrowed(&[IdTokenAlg::Rs256]),
    }),
    ..OIDC
};

/// GitLab.com (OAC-13). The issuer is `https://gitlab.com`. For a GitLab server of your
/// organization, use [`ProviderDefinition::gitlab_server`].
///
/// In the registration of the application at GitLab, add the redirect URI of the provider
/// `gitlab` (the base URL, the mount point and `/v1/oauth/callback/gitlab`), and select the
/// scopes `openid`, `email` and `profile`. GitLab gives a refresh token with no more scope.
///
/// GitLab sets `email_verified` only for an address that the person confirmed. On a GitLab
/// server, an administrator can confirm an address with no check of the mailbox. Set
/// `trusted` only for a server whose administrators you trust (OAC-5).
pub const GITLAB: ProviderDefinition = ProviderDefinition {
    id: Cow::Borrowed("gitlab"),
    name: Cow::Borrowed("GitLab"),
    // GitLab does not document a parameter for the login hint.
    login_hint_parameter: None,
    oidc: Some(OidcDefinition {
        issuer: Cow::Borrowed("https://gitlab.com"),
        additional_origins: Cow::Borrowed(&[]),
        algorithms: Cow::Borrowed(&[IdTokenAlg::Rs256]),
    }),
    ..OIDC
};

/// The fields of each `OpenID` Connect definition that are not data of the provider (OAC-12).
/// The endpoints come from the discovery document.
const OIDC: ProviderDefinition = ProviderDefinition {
    id: Cow::Borrowed(""),
    name: Cow::Borrowed(""),
    authorization_url: Cow::Borrowed(""),
    token_url: Cow::Borrowed(""),
    profile_url: Cow::Borrowed(""),
    emails_url: None,
    default_scopes: &["openid", "email", "profile"],
    client_authentication: ClientAuthentication::SecretBasic,
    response_mode: ResponseMode::Query,
    issuer: None,
    login_hint_parameter: Some(Cow::Borrowed("login_hint")),
    profile: standard_profile,
    oidc: None,
};

impl ProviderDefinition {
    /// Makes the definition of a generic OAuth 2 provider (OAC-4).
    ///
    /// The defaults are: no scope, HTTP Basic for the client secret, an answer in the query,
    /// no issuer, the parameter `login_hint`, and the mapping [`standard_profile`].
    pub fn new(
        id: impl Into<Cow<'static, str>>,
        name: impl Into<Cow<'static, str>>,
        authorization_url: impl Into<Cow<'static, str>>,
        token_url: impl Into<Cow<'static, str>>,
        profile_url: impl Into<Cow<'static, str>>,
    ) -> Self {
        Self {
            id: id.into(),
            name: name.into(),
            authorization_url: authorization_url.into(),
            token_url: token_url.into(),
            profile_url: profile_url.into(),
            emails_url: None,
            default_scopes: &[],
            client_authentication: ClientAuthentication::SecretBasic,
            response_mode: ResponseMode::Query,
            issuer: None,
            login_hint_parameter: Some(Cow::Borrowed("login_hint")),
            profile: standard_profile,
            oidc: None,
        }
    }

    /// Makes the definition of an `OpenID` Connect provider with the issuer `issuer` (OAC-12).
    ///
    /// The endpoints come from the discovery document of the issuer. The defaults are: the
    /// scopes `openid`, `email` and `profile`, only the algorithm RS256, no additional origin,
    /// HTTP Basic for the client secret, an answer in the query, the parameter `login_hint`,
    /// and the mapping [`standard_profile`].
    pub fn oidc(
        id: impl Into<Cow<'static, str>>,
        name: impl Into<Cow<'static, str>>,
        issuer: impl Into<Cow<'static, str>>,
    ) -> Self {
        Self {
            default_scopes: &["openid", "email", "profile"],
            oidc: Some(OidcDefinition {
                issuer: issuer.into(),
                additional_origins: Cow::Borrowed(&[]),
                algorithms: Cow::Borrowed(&[IdTokenAlg::Rs256]),
            }),
            ..Self::new(id, name, "", "", "")
        }
    }

    /// Makes the definition of the GitLab server at `address`, for example
    /// `https://example.org/gitlab` (OAC-13). The identifier is `gitlab`, and the issuer is
    /// exactly `address`. The other values and the rules for the registration are the values
    /// of [`GITLAB`].
    ///
    /// The address is an HTTPS URL with no slash at its end, no query and no fragment, with a
    /// host in lowercase letters. For a different value, the builder refuses the definition.
    #[must_use]
    pub fn gitlab_server(address: &str) -> Self {
        let issuer = if is_issuer(address) && !address.ends_with('/') {
            address.to_owned()
        } else {
            String::new()
        };
        let mut definition = GITLAB;
        if let Some(oidc) = definition.oidc.as_mut() {
            oidc.issuer = Cow::Owned(issuer);
        }
        definition
    }

    /// Makes the definition of the Auth0 tenant at `domain`, for example
    /// `example.eu.auth0.com` or a custom domain (OAC-13). The issuer is `https://{domain}/`,
    /// with the slash. `id` is the identifier of the provider.
    ///
    /// `domain` is a host in lowercase letters, with a port if it is not 443. For a different
    /// value, the builder refuses the definition.
    ///
    /// In the Auth0 application, add the redirect URI of the provider `id` to the allowed
    /// callback URLs. Auth0 gives a refresh token only for the scope `offline_access`.
    ///
    /// Auth0 sets `email_verified` for a database user only after the user opened the link of
    /// the message. For a social connection, it copies the value of the upstream provider, and
    /// a rule or an action can change it. Set `trusted` only if you control these values.
    pub fn auth0(id: impl Into<Cow<'static, str>>, domain: &str) -> Self {
        let issuer = host_url(domain).map(|url| format!("{url}/"));
        Self::oidc(id, "Auth0", issuer.unwrap_or_default())
    }

    /// Makes the definition of the Okta organization at `domain`, for example
    /// `example.okta.com` (OAC-13). `id` is the identifier of the provider.
    ///
    /// With no `authorization_server`, the issuer is `https://{domain}`: the authorization
    /// server of the organization. With a server, for example `default`, the issuer is
    /// `https://{domain}/oauth2/{server}`.
    ///
    /// `domain` is a host in lowercase letters, with a port if it is not 443. The identifier
    /// of the server has only ASCII letters and digits. For a different value, the builder
    /// refuses the definition.
    ///
    /// In the Okta application, add the redirect URI of the provider `id` to the sign-in
    /// redirect URIs. Okta gives a refresh token only for the scope `offline_access`, and only
    /// if the application permits the grant type Refresh Token.
    ///
    /// An administrator of the organization can set the address of a person. Set `trusted`
    /// only if you trust the administrators of the organization.
    pub fn okta(
        id: impl Into<Cow<'static, str>>,
        domain: &str,
        authorization_server: Option<&str>,
    ) -> Self {
        let server_is_correct = |server: &str| {
            !server.is_empty() && server.bytes().all(|byte| byte.is_ascii_alphanumeric())
        };
        let issuer = match (host_url(domain), authorization_server) {
            (Some(url), None) => url,
            (Some(url), Some(server)) if server_is_correct(server) => {
                format!("{url}/oauth2/{server}")
            }
            _ => String::new(),
        };
        Self::oidc(id, "Okta", issuer)
    }

    /// Makes the definition of the Keycloak realm `realm` on the server at `base`, for example
    /// `https://sso.example.com` (OAC-13). The issuer is `{base}/realms/{realm}`. `id` is the
    /// identifier of the provider.
    ///
    /// `base` is an HTTPS URL with no slash at its end, no query and no fragment, with a host
    /// in lowercase letters. A server before Keycloak 17 has the path `/auth` in `base`. The
    /// realm has only ASCII letters, digits, `-`, `_`, `.` and `~`, and it is not `.` or `..`.
    /// For a different value, the builder refuses the definition.
    ///
    /// In the client of the realm, add the redirect URI of the provider `id` to the valid
    /// redirect URIs. Keycloak gives a refresh token only for the scope `offline_access`.
    ///
    /// An administrator of the realm can set the address of a person and its verified state.
    /// Set `trusted` only if you trust the administrators of the realm.
    pub fn keycloak(id: impl Into<Cow<'static, str>>, base: &str, realm: &str) -> Self {
        let realm_is_correct = !realm.is_empty()
            && realm != "."
            && realm != ".."
            && realm.bytes().all(|byte| {
                byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~')
            });
        let base_is_correct = is_issuer(base) && !base.ends_with('/');
        let issuer = if realm_is_correct && base_is_correct {
            format!("{base}/realms/{realm}")
        } else {
            String::new()
        };
        Self::oidc(id, "Keycloak", issuer)
    }

    /// Gives `true` for an identifier that is correct in a path and in the database.
    pub(crate) fn has_valid_id(&self) -> bool {
        (1..=32).contains(&self.id.len())
            && self
                .id
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
    }

    /// Gives `true` if each endpoint is an HTTPS URL with no fragment. An `OpenID` Connect
    /// definition has no endpoint and no `issuer` of RFC 9207 (OAC-12).
    pub(crate) fn has_valid_endpoints(&self) -> bool {
        if self.oidc.is_some() {
            return [&self.authorization_url, &self.token_url, &self.profile_url]
                .iter()
                .all(|url| url.is_empty())
                && self.emails_url.is_none()
                && self.issuer.is_none();
        }
        [
            Some(&self.authorization_url),
            Some(&self.token_url),
            Some(&self.profile_url),
            self.emails_url.as_ref(),
        ]
        .into_iter()
        .flatten()
        .all(|url| is_endpoint(url))
    }

    /// Gives the origin that sends the form of a `form_post` provider (OAC-1, API-5).
    pub(crate) fn form_origin(&self) -> Option<Origin> {
        (self.response_mode == ResponseMode::FormPost)
            .then(|| origin_of(&self.authorization_url))
            .flatten()
    }
}

/// Gives `true` for an HTTPS URL of visible ASCII with no fragment and with an authority in the
/// canonical form. Each endpoint of a provider obeys this rule (OAC-4, OAC-11).
pub(crate) fn is_endpoint(url: &str) -> bool {
    url.starts_with("https://")
        && url.bytes().all(|byte| byte.is_ascii_graphic())
        && !url.contains('#')
        && origin_of(url).is_some()
}

/// Gives `https://{domain}` if `domain` is a host in the canonical form, with a port that is
/// not 443. Gives `None` for a different text (OAC-13).
fn host_url(domain: &str) -> Option<String> {
    let url = format!("https://{domain}");
    origin_of(&url)
        .filter(|origin| origin.as_str() == url)
        .map(|_| url)
}

/// Gives the origin of an HTTPS URL, if its authority is in the canonical form.
pub(crate) fn origin_of(url: &str) -> Option<Origin> {
    let host = url.strip_prefix("https://")?.split(['/', '?']).next()?;
    Origin::parse(&format!("https://{host}")).ok()
}
