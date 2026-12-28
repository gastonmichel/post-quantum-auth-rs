//! The requests of the server to a provider: the code exchange, the refresh and the profile
//! (OAC-1, OAC-4, OAC-7, ADP-7).
//!
//! The engine never follows a redirect, and it never shows or logs a text of the provider.

use core::time::Duration;

use pqauth_codec::base64url;
use pqauth_codec::form::encode_form;
use pqauth_core::ports::{OutboundMethod, OutboundRequest, OutboundResponse, UrlSource};
use pqauth_core::{Auth, AuthError, ErrorCode};
use pqauth_types::Secret;
use serde::Deserialize;
use serde_json::Value;

use crate::config::{OAuthClientConfig, ProviderConfig, is_scope};
use crate::discovery::{Discovery, ProviderMetadata};
use crate::profile::Profile;
use crate::provider::ClientAuthentication;
use crate::support::{SecretText, internal};

/// An address of a request of the server, with the source of the address (ADP-7).
#[derive(Debug, Clone)]
pub(crate) struct Target {
    pub(crate) url: String,
    pub(crate) source: UrlSource,
}

impl Target {
    /// Gives an address from the configuration.
    fn configured(url: &str) -> Self {
        Self {
            url: url.to_owned(),
            source: UrlSource::Configuration,
        }
    }
}

/// The effective endpoints of a provider (OAC-4, OAC-11, OAC-12): from the definition for the
/// OAuth 2 engine, and from the discovery document for an `OpenID` Connect provider.
#[derive(Debug)]
pub(crate) struct Endpoints {
    /// The authorization endpoint. The browser goes to it.
    pub(crate) authorization: String,
    pub(crate) token: Target,
    /// The profile endpoint. For an `OpenID` Connect provider, the userinfo endpoint of the
    /// document, if it has one.
    pub(crate) profile: Option<Target>,
    pub(crate) emails: Option<Target>,
    /// The discovery document of an `OpenID` Connect provider.
    pub(crate) document: Option<ProviderMetadata>,
}

/// Gives the effective endpoints of `provider`. For an `OpenID` Connect provider, the function
/// gets the discovery document from the cache of `config` (OAC-11).
///
/// # Errors
///
/// `unavailable` if the server cannot get a correct document.
pub(crate) async fn endpoints(
    auth: &Auth,
    config: &OAuthClientConfig,
    provider: &ProviderConfig,
) -> Result<Endpoints, AuthError> {
    let definition = &provider.definition;
    let Some(oidc) = &definition.oidc else {
        return Ok(Endpoints {
            authorization: definition.authorization_url.clone().into_owned(),
            token: Target::configured(&definition.token_url),
            profile: Some(Target::configured(&definition.profile_url)),
            emails: definition.emails_url.as_deref().map(Target::configured),
            document: None,
        });
    };
    // The builder refuses an origin that is not correct.
    let origins = oidc.origins().ok_or_else(internal)?;
    let discovery = Discovery {
        issuer: &oidc.issuer,
        origins: &origins,
    };
    let document = config.provider_cache.document(auth, discovery).await?;
    let target = |endpoint: &crate::discovery::Endpoint| Target {
        url: endpoint.url().to_owned(),
        source: endpoint.source(),
    };
    Ok(Endpoints {
        authorization: document.authorization_endpoint().url().to_owned(),
        token: target(document.token_endpoint()),
        profile: document.userinfo_endpoint().map(target),
        emails: None,
        document: Some(document),
    })
}

/// The largest body that the engine reads, in bytes. The HTTP client has its own cap (ADP-7).
pub(crate) const MAX_BODY: usize = 256 * 1024;

/// The largest count of scopes of one identity.
const MAX_SCOPES: usize = 100;

/// The longest lifetime of an access token that the engine accepts: 10 years.
const MAX_EXPIRES_IN: u64 = 10 * 365 * 24 * 60 * 60;

/// The tokens that a provider gave.
#[derive(Debug)]
pub(crate) struct TokenAnswer {
    pub(crate) access: Secret<String>,
    pub(crate) refresh: Option<Secret<String>>,
    pub(crate) expires_in: Option<Duration>,
    /// The granted scopes. `None` when the provider gave no list: RFC 6749 then says that
    /// the list is the list of the request.
    pub(crate) scopes: Option<Vec<String>>,
    /// The ID token. Only the `OpenID` Connect engine reads it, and only from the answer to
    /// the code (OAC-2, OAC-12). pqauth never stores it (OAC-6).
    pub(crate) id_token: Option<Secret<String>>,
}

/// The JSON of the token endpoint.
#[derive(Deserialize)]
struct TokenBody {
    access_token: Option<SecretText>,
    /// A value of a different type is the same as no ID token, because the OAuth 2 engine
    /// ignores the ID token (OAC-2).
    #[serde(default)]
    id_token: Value,
    token_type: Option<String>,
    refresh_token: Option<SecretText>,
    #[serde(default)]
    expires_in: Value,
    #[serde(default)]
    scope: Value,
    error: Option<String>,
}

/// Gives the error for a provider that does not answer as the standard says.
pub(crate) fn unavailable() -> AuthError {
    AuthError::new(ErrorCode::Unavailable)
}

pub(crate) async fn send(
    auth: &Auth,
    request: OutboundRequest,
) -> Result<OutboundResponse, AuthError> {
    let client = auth.http_client().ok_or_else(internal)?;
    let response = client
        .send(request)
        .await
        .map_err(|error| unavailable().with_source(error))?;
    if response.body.len() > MAX_BODY {
        return Err(unavailable());
    }
    Ok(response)
}

pub(crate) fn headers(authorization: Option<String>) -> Vec<(String, String)> {
    let mut headers = vec![
        (String::from("accept"), String::from("application/json")),
        // GitHub refuses a request with no user agent.
        (String::from("user-agent"), String::from("pqauth")),
    ];
    headers.extend(authorization.map(|value| (String::from("authorization"), value)));
    headers
}

/// Encodes one value as a part of a form.
fn form_part(text: &str) -> String {
    let pair = encode_form([("v", text)]);
    pair.strip_prefix("v=").unwrap_or_default().to_owned()
}

/// Makes the value of the header `Authorization: Basic` (RFC 6749, section 2.3.1).
fn basic(client_id: &str, client_secret: &str) -> String {
    let pair = format!("{}:{}", form_part(client_id), form_part(client_secret));
    // HTTP Basic uses the standard base64 alphabet with padding. The two alphabets are
    // different only in the values 62 and 63. The characters of a form never give them.
    let mut text = base64url::encode(pair.as_bytes());
    while !text.len().is_multiple_of(4) {
        text.push('=');
    }
    format!("Basic {text}")
}

/// Sends `fields` to the token endpoint `endpoint` with the authentication of the client
/// (OAC-7).
async fn token_request(
    auth: &Auth,
    provider: &ProviderConfig,
    endpoint: &Target,
    mut fields: Vec<(&str, &str)>,
) -> Result<TokenAnswer, AuthError> {
    let secret = provider.client_secret.as_ref().map(Secret::expose_secret);
    let mut authorization = None;
    match (secret, provider.definition.client_authentication) {
        (Some(secret), ClientAuthentication::SecretBasic) => {
            authorization = Some(basic(&provider.client_id, secret));
        }
        (Some(secret), ClientAuthentication::SecretPost) => {
            fields.push(("client_id", &provider.client_id));
            fields.push(("client_secret", secret));
        }
        (None, _) => fields.push(("client_id", &provider.client_id)),
    }
    let mut headers = headers(authorization);
    headers.push((
        String::from("content-type"),
        String::from("application/x-www-form-urlencoded"),
    ));
    let response = send(
        auth,
        OutboundRequest {
            method: OutboundMethod::Post,
            url: endpoint.url.clone(),
            headers,
            body: encode_form(fields).into_bytes(),
            url_source: endpoint.source,
        },
    )
    .await?;
    token_answer(&response)
}

/// Reads the answer of the token endpoint.
///
/// # Errors
///
/// Returns `invalid_token` when the provider refuses the code or the refresh token, and
/// `unavailable` for each other answer. The text of the provider is never in the error.
fn token_answer(response: &OutboundResponse) -> Result<TokenAnswer, AuthError> {
    // A redirect and a different status are not an answer (OAC-1). GitHub gives an error
    // with the status 200, and the standard gives it with the status 400.
    if !matches!(response.status, 200 | 400) {
        return Err(unavailable());
    }
    let body: TokenBody = serde_json::from_slice(&response.body).map_err(|_| unavailable())?;
    if let Some(error) = body.error {
        let refused = [
            "invalid_grant",
            "bad_verification_code",
            "bad_refresh_token",
        ];
        return Err(if refused.contains(&error.as_str()) {
            AuthError::new(ErrorCode::InvalidToken)
        } else {
            unavailable()
        });
    }
    let bearer = body
        .token_type
        .is_some_and(|kind| kind.eq_ignore_ascii_case("bearer"));
    let access = body
        .access_token
        .filter(|token| response.status == 200 && bearer && is_token(token))
        .ok_or_else(unavailable)?;
    Ok(TokenAnswer {
        access: access.0,
        refresh: body.refresh_token.filter(is_token).map(|token| token.0),
        expires_in: body
            .expires_in
            .as_u64()
            .or_else(|| body.expires_in.as_str()?.parse().ok())
            .map(|seconds| Duration::from_secs(seconds.min(MAX_EXPIRES_IN))),
        scopes: body.scope.as_str().map(scope_list),
        id_token: body
            .id_token
            .as_str()
            .map(|token| Secret::new(token.to_owned())),
    })
}

/// Gives `true` for a token that is correct in a header.
fn is_token(token: &SecretText) -> bool {
    let text = token.0.expose_secret();
    !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_graphic())
}

/// Reads the list of granted scopes. The standard uses a space, and GitHub uses a comma.
fn scope_list(text: &str) -> Vec<String> {
    let mut scopes = Vec::new();
    for scope in text.split([' ', ',']).filter(|scope| is_scope(scope)) {
        if scopes.len() < MAX_SCOPES && !scopes.iter().any(|known| known == scope) {
            scopes.push(scope.to_owned());
        }
    }
    scopes
}

/// Exchanges the code for tokens, with the PKCE verifier (OAC-1).
pub(crate) async fn exchange_code(
    auth: &Auth,
    provider: &ProviderConfig,
    endpoints: &Endpoints,
    code: &str,
    verifier: &str,
    redirect_uri: &str,
) -> Result<TokenAnswer, AuthError> {
    let fields = vec![
        ("grant_type", "authorization_code"),
        ("code", code),
        ("redirect_uri", redirect_uri),
        ("code_verifier", verifier),
    ];
    token_request(auth, provider, &endpoints.token, fields).await
}

/// Gets new tokens with the refresh token (OAC-6).
pub(crate) async fn refresh(
    auth: &Auth,
    provider: &ProviderConfig,
    endpoints: &Endpoints,
    refresh_token: &str,
) -> Result<TokenAnswer, AuthError> {
    let fields = vec![
        ("grant_type", "refresh_token"),
        ("refresh_token", refresh_token),
    ];
    token_request(auth, provider, &endpoints.token, fields).await
}

pub(crate) async fn get_json(
    auth: &Auth,
    target: &Target,
    access: &Secret<String>,
) -> Result<Value, AuthError> {
    let authorization = format!("Bearer {}", access.expose_secret());
    let response = send(
        auth,
        OutboundRequest {
            method: OutboundMethod::Get,
            url: target.url.clone(),
            headers: headers(Some(authorization)),
            body: Vec::new(),
            url_source: target.source,
        },
    )
    .await?;
    if response.status != 200 {
        return Err(unavailable());
    }
    serde_json::from_slice(&response.body).map_err(|_| unavailable())
}

/// Gets the profile of the person with the access token (OAC-4).
pub(crate) async fn fetch_profile(
    auth: &Auth,
    provider: &ProviderConfig,
    endpoints: &Endpoints,
    access: &Secret<String>,
) -> Result<Profile, AuthError> {
    let definition = &provider.definition;
    let profile_url = endpoints.profile.as_ref().ok_or_else(internal)?;
    let profile = get_json(auth, profile_url, access).await?;
    let emails = match &endpoints.emails {
        Some(url) => Some(get_json(auth, url, access).await?),
        None => None,
    };
    (definition.profile)(&profile, emails.as_ref()).ok_or_else(unavailable)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(status: u16, body: &str) -> Result<TokenAnswer, ErrorCode> {
        token_answer(&OutboundResponse {
            status,
            headers: Vec::new(),
            body: body.as_bytes().to_vec(),
        })
        .map_err(|error| error.code())
    }

    #[test]
    fn oac_7_the_basic_header_encodes_the_parts_and_uses_the_standard_alphabet() {
        assert_eq!(basic("a", "b"), "Basic YTpi");
        assert_eq!(basic("a", "bc"), "Basic YTpiYw==");
        // The form encoding of `ü/ ?` is `%C3%BC%2F+%3F`.
        assert_eq!(basic("id", "ü/ ?"), "Basic aWQ6JUMzJUJDJTJGKyUzRg==");
        assert_eq!(basic("i", "~~~???"), "Basic aTolN0UlN0UlN0UlM0YlM0YlM0Y=");
        // No character gives a digit that is different in the two alphabets.
        for c in '\0'..='\u{ff}' {
            for id in ["", "a", "ab"] {
                let text = basic(id, &c.to_string().repeat(3));
                assert!(!text.contains(['-', '_']), "{c:?} {text}");
            }
        }
    }

    #[test]
    fn oac_1_the_token_answer_must_have_the_status_200_and_a_bearer_token() {
        let good = r#"{"access_token":"a","token_type":"bearer","expires_in":60,"refresh_token":"r","scope":"x y"}"#;
        let answer = read(200, good).unwrap();
        assert_eq!(answer.access.expose_secret(), "a");
        assert_eq!(answer.refresh.unwrap().expose_secret(), "r");
        assert_eq!(answer.expires_in, Some(Duration::from_mins(1)));
        assert_eq!(answer.scopes.unwrap(), ["x", "y"]);
        for status in [201, 204, 301, 302, 307, 400, 401, 500] {
            assert_eq!(
                read(status, good).unwrap_err(),
                ErrorCode::Unavailable,
                "{status}"
            );
        }
        for body in [
            "",
            "access_token=a&token_type=bearer",
            "[]",
            r#"{"token_type":"bearer"}"#,
            r#"{"access_token":"a"}"#,
            r#"{"access_token":"a","token_type":"mac"}"#,
            r#"{"access_token":"","token_type":"bearer"}"#,
            r#"{"access_token":"a\r\nx: y","token_type":"bearer"}"#,
            r#"{"access_token":1,"token_type":"bearer"}"#,
        ] {
            assert_eq!(
                read(200, body).unwrap_err(),
                ErrorCode::Unavailable,
                "{body}"
            );
        }
    }

    #[test]
    fn oac_1_a_refused_code_is_an_invalid_token_with_no_text_of_the_provider() {
        for (status, error) in [
            (400, "invalid_grant"),
            (200, "bad_verification_code"),
            (200, "bad_refresh_token"),
        ] {
            let body = format!(r#"{{"error":"{error}","error_description":"text-of-the-idp"}}"#);
            assert_eq!(read(status, &body).unwrap_err(), ErrorCode::InvalidToken);
        }
        let body = r#"{"error":"invalid_client","access_token":"a","token_type":"bearer"}"#;
        assert_eq!(read(200, body).unwrap_err(), ErrorCode::Unavailable);
    }

    #[test]
    fn oac_6_the_lifetime_is_a_number_or_a_text_and_has_a_maximum() {
        let lifetime = |text: &str| {
            let body =
                format!(r#"{{"access_token":"a","token_type":"bearer","expires_in":{text}}}"#);
            read(200, &body).unwrap().expires_in.map(|d| d.as_secs())
        };
        assert_eq!(lifetime("3600"), Some(3600));
        assert_eq!(lifetime("\"3600\""), Some(3600));
        assert_eq!(lifetime("18446744073709551615"), Some(MAX_EXPIRES_IN));
        for text in ["null", "-1", "1.5", "\"x\"", "{}"] {
            assert_eq!(lifetime(text), None, "{text}");
        }
    }

    #[test]
    fn oac_6_the_scope_list_accepts_spaces_and_commas_and_has_no_duplicate() {
        assert_eq!(scope_list("repo,user:email"), ["repo", "user:email"]);
        assert_eq!(scope_list("  a b  a "), ["a", "b"]);
        assert_eq!(scope_list(""), [""; 0]);
        let many: Vec<String> = (0..150).map(|n| n.to_string()).collect();
        assert_eq!(scope_list(&many.join(" ")).len(), MAX_SCOPES);
    }

    #[test]
    fn pol_8_the_debug_form_of_the_answer_shows_no_token() {
        let body = r#"{"access_token":"token-secret","token_type":"bearer","refresh_token":"refresh-secret"}"#;
        let text = format!("{:?}", read(200, body).unwrap());
        assert!(!text.contains("secret"), "{text}");
    }

    #[test]
    fn oac_12_pol_8_the_answer_keeps_the_id_token_and_its_debug_form_does_not_show_it() {
        let body =
            r#"{"access_token":"a","token_type":"Bearer","id_token":"header.id-token-secret.sig"}"#;
        let answer = read(200, body).unwrap();
        let text = format!("{answer:?}");
        assert!(!text.contains("secret"), "{text}");
        assert_eq!(
            answer.id_token.unwrap().expose_secret(),
            "header.id-token-secret.sig"
        );
        let none = read(200, r#"{"access_token":"a","token_type":"Bearer"}"#).unwrap();
        assert!(none.id_token.is_none());
        // OAC-2: the OAuth 2 engine ignores the ID token. Thus an ID token that is not a text
        // does not stop the answer. The `OpenID` Connect engine then has no ID token.
        let body = r#"{"access_token":"a","token_type":"Bearer","id_token":1}"#;
        assert!(read(200, body).unwrap().id_token.is_none());
    }
}
