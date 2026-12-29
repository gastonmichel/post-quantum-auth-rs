//! The constant definition of a provider (OAC-4).

use std::borrow::Cow;

use pqauth_codec::origin::Origin;
use serde_json::Value;

use crate::discovery::is_issuer;
use crate::id_token::IdTokenAlg;
use crate::profile::{
    Profile, apple_profile, discord_profile, github_profile, microsoft_profile, standard_profile,
};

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
    /// The rules of Microsoft (OAC-13). Only [`ProviderDefinition::microsoft`] and
    /// [`ProviderDefinition::entra_id`] set them. Thus no other definition can use the template
    /// of the issuer.
    pub(crate) microsoft: Option<MicrosoftRule>,
}

/// The accounts that the definition of Microsoft accepts (OAC-13).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum MicrosoftAccounts {
    /// The accounts of each organization and the personal accounts (`common`).
    Common,
    /// The accounts of each organization (`organizations`).
    Organizations,
    /// The personal accounts (`consumers`). The issuer is the fixed tenant of Microsoft.
    Consumers,
}

/// The rules of Microsoft for the issuer of a definition (OAC-13).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MicrosoftRule {
    /// One tenant. The issuer is exact.
    Tenant,
    /// The personal accounts. The issuer is exactly the fixed tenant of Microsoft.
    Consumers,
    /// The group `common`. The issuer of the document is the template.
    Common,
    /// The group `organizations`. The issuer of the document is the template, and the tenant
    /// of the personal accounts is refused.
    Organizations,
}

/// The template of the issuer of the Microsoft groups. It is not an address (OAC-13).
pub(crate) const MICROSOFT_TEMPLATE: &str = "https://login.microsoftonline.com/{tenantid}/v2.0";

/// The address of the Microsoft group `common` (OAC-13).
const MICROSOFT_COMMON: &str = "https://login.microsoftonline.com/common/v2.0";

/// The address of the Microsoft group `organizations` (OAC-13).
const MICROSOFT_ORGANIZATIONS: &str = "https://login.microsoftonline.com/organizations/v2.0";

/// Gives the `issuer` that the discovery document of `issuer` must have (OAC-11, OAC-13). It
/// is the template for the address of a Microsoft group, and `issuer` for each other text. The
/// builder refuses the address of a group for each other definition.
pub(crate) fn document_issuer(issuer: &str) -> &str {
    if issuer == MICROSOFT_COMMON || issuer == MICROSOFT_ORGANIZATIONS {
        MICROSOFT_TEMPLATE
    } else {
        issuer
    }
}

/// The fixed tenant of the personal accounts of Microsoft (OAC-13).
pub(crate) const MICROSOFT_CONSUMERS: &str = "9188040d-6c67-4c5b-b112-36a304b66dad";

/// Gives the issuer of the Microsoft tenant `tenant`.
pub(crate) fn microsoft_issuer(tenant: &str) -> String {
    format!("https://login.microsoftonline.com/{tenant}/v2.0")
}

/// Gives the tenant of the issuer of a Microsoft tenant, or `None` for a different text.
pub(crate) fn microsoft_tenant(issuer: &str) -> Option<&str> {
    issuer
        .strip_prefix("https://login.microsoftonline.com/")?
        .strip_suffix("/v2.0")
        .filter(|tenant| is_tenant_id(tenant))
}

/// Gives `true` for a GUID in lowercase letters, the form of the claim `tid` (OAC-13).
pub(crate) fn is_tenant_id(text: &str) -> bool {
    let groups: Vec<&str> = text.split('-').collect();
    groups.iter().map(|group| group.len()).eq([8, 4, 4, 4, 12])
        && groups.iter().all(|group| {
            group
                .bytes()
                .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
        })
}

impl MicrosoftRule {
    /// Gives `true` for the two groups. The issuer of their document is the template.
    pub(crate) fn is_group(self) -> bool {
        matches!(self, Self::Common | Self::Organizations)
    }
}

impl OidcDefinition {
    /// Gives `true` if the issuer has the form of the Microsoft rule of the definition
    /// (OAC-13). No issuer has the braces of a template. Thus no other definition can use a
    /// template.
    pub(crate) fn has_valid_microsoft_issuer(&self) -> bool {
        let issuer = self.issuer.as_ref();
        if issuer.contains(['{', '}']) {
            return false;
        }
        match self.microsoft {
            // The address of a group gives the template in the cache. Thus only a group has it.
            None => document_issuer(issuer) == issuer,
            Some(MicrosoftRule::Tenant) => microsoft_tenant(issuer).is_some(),
            Some(MicrosoftRule::Consumers) => issuer == microsoft_issuer(MICROSOFT_CONSUMERS),
            Some(MicrosoftRule::Common) => issuer == MICROSOFT_COMMON,
            Some(MicrosoftRule::Organizations) => issuer == MICROSOFT_ORGANIZATIONS,
        }
    }

    /// Gives `true` if the two definitions can accept an ID token with the same issuer
    /// (OAC-12, OAC-13).
    pub(crate) fn shares_issuers(&self, other: &Self) -> bool {
        self.issuer == other.issuer
            || self.accepts_tenant_of(other)
            || other.accepts_tenant_of(self)
    }

    /// Gives `true` if this definition is a Microsoft group that accepts a tenant of `other`.
    fn accepts_tenant_of(&self, other: &Self) -> bool {
        let other_group = other.microsoft.is_some_and(MicrosoftRule::is_group);
        let tenant = microsoft_tenant(&other.issuer);
        match self.microsoft {
            Some(MicrosoftRule::Common) => other_group || tenant.is_some(),
            Some(MicrosoftRule::Organizations) => {
                other_group || tenant.is_some_and(|tenant| tenant != MICROSOFT_CONSUMERS)
            }
            _ => false,
        }
    }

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
/// the mount point and `/v1/oauth/callback/google`).
///
/// Google can set `email_verified` for an address that it does not control. Thus, with
/// `trusted`, the server links an address only if it ends with `@gmail.com`, or if the source
/// of the address has the claim `hd` (OAC-5, OAC-13). Each other address gets
/// `account_link_required`. This rule applies to each definition with the issuer of Google.
///
/// The administrator of a Google Workspace domain controls each address of the domain. To
/// permit only some domains, use the claim `hd` in [`crate::ProviderConfig::required_claims`].
///
/// Google gives a refresh token only with `access_type=offline` in
/// [`crate::ProviderConfig::authorization_parameters`].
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
        microsoft: None,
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
        microsoft: None,
    }),
    ..OIDC
};

/// Sign in with Apple (OAC-15). The issuer is `https://appleid.apple.com`, with no additional
/// origin. Apple answers with a form (`form_post`) from its origin, and gets the client secret in
/// the form. Apple does not document a login hint, thus the definition sends none.
///
/// The registration at Apple:
///
/// - Make a Services ID. Its identifier is the client identifier of [`crate::ProviderConfig`].
/// - Add the domain of the application and the return URL of the provider `apple` (the base
///   URL, the mount point and `/v1/oauth/callback/apple`). Apple accepts only HTTPS and no
///   `localhost`. Thus a test on a local computer must have a public HTTPS address.
/// - Make a key for Sign in with Apple. With this key, the application makes the client secret:
///   an ES256 JWT with the team identifier in `iss`, the Services ID in `sub` and the issuer in
///   `aud`. The JWT is valid for six months or less.
///
/// pqauth does not sign the client secret, because pqauth does not sign with a classical
/// algorithm (POL-5). The builder reads the JWT and refuses a different `alg`, `sub` or `aud`.
/// It does not verify the signature, and it accepts an expired JWT. Then each sign-in with Apple
/// gives `unavailable`, and the other sign-in methods continue to operate. Rotate the secret
/// before its end. The command `auth oauth apple-secret` of `pqauth-cli` reads the JWT from the
/// standard input, shows its end time, and fails if fewer than 30 days remain.
///
/// Apple gives the name of the person only at the first sign-in, in the field `user` of the form.
/// That field has no signature, thus pqauth reads only the first name and the last name from it,
/// and only for a new user. The address always comes from the ID token. An address of the
/// private relay of Apple is a usual address.
///
/// Set `trusted` only if you accept this risk: Apple verified the address when the person made
/// the Apple account. The address can be of a different domain, and the mailbox can have a
/// different owner now. Then this person can get the account with this address (OAC-5).
///
/// For a native application, add the bundle identifier to
/// [`crate::ProviderConfig::native_client_ids`] (OAC-14). The application gives the nonce of
/// pqauth to Apple with no change. That route does not get the name.
///
/// Limits:
///
/// - Apple does not document PKCE. pqauth sends the PKCE parameters. The nonce, the state and
///   the cookie protect the flow.
/// - Apple gives no `auth_time`. Thus a step-up shows only that the session at Apple is active
///   (SES-5).
/// - pqauth does not revoke the tokens at Apple when a user deletes the account or unlinks
///   Apple. Apple asks for this revocation in an application of the App Store. The application
///   must do it.
/// - The flow was not tested with the real service of Apple.
pub const APPLE: ProviderDefinition = ProviderDefinition {
    id: Cow::Borrowed("apple"),
    name: Cow::Borrowed("Apple"),
    default_scopes: &["openid", "email", "name"],
    client_authentication: ClientAuthentication::SecretPost,
    response_mode: ResponseMode::FormPost,
    login_hint_parameter: None,
    profile: apple_profile,
    oidc: Some(OidcDefinition {
        issuer: Cow::Borrowed(APPLE_ISSUER),
        additional_origins: Cow::Borrowed(&[]),
        algorithms: Cow::Borrowed(&[IdTokenAlg::Rs256]),
        microsoft: None,
    }),
    ..OIDC
};

/// The issuer of Apple (OAC-15).
pub(crate) const APPLE_ISSUER: &str = "https://appleid.apple.com";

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
                microsoft: None,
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

    /// Makes the definition of Microsoft for the accounts `accounts` (OAC-13). The identifier
    /// is `microsoft`. For one tenant, use [`ProviderDefinition::entra_id`].
    ///
    /// For [`MicrosoftAccounts::Common`] and [`MicrosoftAccounts::Organizations`], the issuer
    /// of the discovery document is the template
    /// `https://login.microsoftonline.com/{tenantid}/v2.0`. The ID token must have the claim
    /// `tid`, and its `iss` must be the template with this `tid`. The
    /// [`OidcDefinition::issuer`] of the definition is then the address of the group.
    ///
    /// The subject of the identity is `tid`, a colon and `sub`. An address is verified only if
    /// the claim `xms_edov` is `true` and the address is the claim `email` of the same source.
    /// This rule applies also with a different mapping of the profile. The userinfo endpoint is on the origin of Microsoft
    /// Graph.
    ///
    /// In the registration of the application at Microsoft, add the redirect URI of the
    /// provider `microsoft` (the base URL, the mount point and
    /// `/v1/oauth/callback/microsoft`) with the platform Web. Add the optional claims `email`
    /// and `xms_edov` to the ID token. Without them, a new person gets `email_not_verified` or
    /// `email_required` if `require_email` is on. Add the scope `offline_access` to get a
    /// refresh token.
    ///
    /// Microsoft verifies an address only when `xms_edov` is `true`. An administrator of a
    /// tenant can set the address of a person. Thus `trusted` lets each tenant with such an
    /// address link to the account with this address (OAC-5). Set it only if you accept this.
    #[must_use]
    pub fn microsoft(accounts: MicrosoftAccounts) -> Self {
        let (issuer, rule) = match accounts {
            MicrosoftAccounts::Common => (String::from(MICROSOFT_COMMON), MicrosoftRule::Common),
            MicrosoftAccounts::Organizations => (
                String::from(MICROSOFT_ORGANIZATIONS),
                MicrosoftRule::Organizations,
            ),
            MicrosoftAccounts::Consumers => (
                microsoft_issuer(MICROSOFT_CONSUMERS),
                MicrosoftRule::Consumers,
            ),
        };
        Self::microsoft_with("microsoft", issuer, rule)
    }

    /// Makes the definition of the Microsoft Entra ID tenant `tenant` (OAC-13). The issuer is
    /// `https://login.microsoftonline.com/{tenant}/v2.0`. `id` is the identifier of the
    /// provider.
    ///
    /// `tenant` is the tenant identifier: a GUID in lowercase letters. For a different value,
    /// for example a domain name, the builder refuses the definition.
    ///
    /// The other rules and the registration are the rules of
    /// [`ProviderDefinition::microsoft`]. The redirect URI is for the provider `id`.
    pub fn entra_id(id: impl Into<Cow<'static, str>>, tenant: &str) -> Self {
        let issuer = if is_tenant_id(tenant) {
            microsoft_issuer(tenant)
        } else {
            String::new()
        };
        Self::microsoft_with(id, issuer, MicrosoftRule::Tenant)
    }

    /// Makes a definition of Microsoft with the issuer `issuer` and the rule `rule`.
    fn microsoft_with(
        id: impl Into<Cow<'static, str>>,
        issuer: String,
        rule: MicrosoftRule,
    ) -> Self {
        Self {
            id: id.into(),
            name: Cow::Borrowed("Microsoft"),
            client_authentication: ClientAuthentication::SecretPost,
            profile: microsoft_profile,
            oidc: Some(OidcDefinition {
                issuer: Cow::Owned(issuer),
                additional_origins: Cow::Borrowed(&[Cow::Borrowed("https://graph.microsoft.com")]),
                algorithms: Cow::Borrowed(&[IdTokenAlg::Rs256]),
                microsoft: Some(rule),
            }),
            ..OIDC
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

    /// Gives the origin that sends the form of a `form_post` provider (OAC-1, API-5). For an
    /// `OpenID` Connect provider, it is the origin of the issuer, with no request to the
    /// provider (OAC-15).
    pub(crate) fn form_origin(&self) -> Option<Origin> {
        let url = match &self.oidc {
            Some(oidc) => &oidc.issuer,
            None => &self.authorization_url,
        };
        (self.response_mode == ResponseMode::FormPost)
            .then(|| origin_of(url))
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
