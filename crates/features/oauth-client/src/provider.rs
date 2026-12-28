//! The constant definition of a provider (OAC-4).

use std::borrow::Cow;

use pqauth_codec::origin::Origin;
use serde_json::Value;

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
    /// The mapping of the profile (OAC-4).
    pub profile: ProfileMapping,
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
        }
    }

    /// Gives `true` for an identifier that is correct in a path and in the database.
    pub(crate) fn has_valid_id(&self) -> bool {
        (1..=32).contains(&self.id.len())
            && self
                .id
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
    }

    /// Gives `true` if each endpoint is an HTTPS URL with no fragment.
    pub(crate) fn has_valid_endpoints(&self) -> bool {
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

/// Gives the origin of an HTTPS URL, if its authority is in the canonical form.
pub(crate) fn origin_of(url: &str) -> Option<Origin> {
    let host = url.strip_prefix("https://")?.split(['/', '?']).next()?;
    Origin::parse(&format!("https://{host}")).ok()
}
