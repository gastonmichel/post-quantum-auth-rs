//! The two discovery documents (OAP-13, RFC 8414, `OpenID` Connect Discovery 1.0).

use pqauth_core::{AuthError, Cx, ErrorCode};
use pqauth_tokens::SignToken as _;

use crate::feature::Service;
use crate::resources::PROVIDER_SCOPES;
use crate::store::ClientAuthMethod;
use crate::types::OAuthMetadataOutput;

/// The claims of the ID token and of userinfo.
const CLAIMS: [&str; 15] = [
    "iss",
    "sub",
    "aud",
    "exp",
    "iat",
    "auth_time",
    "nonce",
    "sid",
    "amr",
    "acr",
    "name",
    "picture",
    "updated_at",
    "email",
    "email_verified",
];

impl Service {
    /// Gives the metadata of the server. It has only what the server does (OAP-13).
    ///
    /// Each URL comes from the configured issuer, never from the request.
    pub(crate) async fn metadata(&self, cx: &Cx<'_>) -> Result<OAuthMetadataOutput, AuthError> {
        let issuer = cx.auth().issuer().await?;
        let url = |path: &str| format!("{issuer}{path}");
        let confidential = [ClientAuthMethod::SecretBasic, ClientAuthMethod::SecretPost];
        let confidential = confidential.map(ClientAuthMethod::as_str);
        let each = [confidential.as_slice(), &[ClientAuthMethod::None.as_str()]].concat();
        // Without a key version, the server refuses a pair-wise client (OAP-3).
        let pairwise = self.config.subject_key_version.map(|_| "pairwise");
        let subjects: Vec<&str> = ["public"].into_iter().chain(pairwise).collect();
        Ok(OAuthMetadataOutput {
            authorization_endpoint: url("/oauth2/authorize"),
            token_endpoint: url("/oauth2/token"),
            userinfo_endpoint: url("/oauth2/userinfo"),
            jwks_uri: url("/v1/jwks"),
            introspection_endpoint: url("/oauth2/introspect"),
            revocation_endpoint: url("/oauth2/revoke"),
            end_session_endpoint: url("/oauth2/end-session"),
            response_types_supported: list(&["code"]),
            response_modes_supported: list(&["query"]),
            grant_types_supported: list(&[
                "authorization_code",
                "refresh_token",
                "client_credentials",
            ]),
            code_challenge_methods_supported: list(&["S256"]),
            subject_types_supported: list(&subjects),
            id_token_signing_alg_values_supported: list(&["ML-DSA-65"]),
            token_endpoint_auth_methods_supported: list(&each),
            introspection_endpoint_auth_methods_supported: list(&confidential),
            revocation_endpoint_auth_methods_supported: list(&each),
            scopes_supported: list(&PROVIDER_SCOPES),
            claims_supported: list(&CLAIMS),
            authorization_response_iss_parameter_supported: true,
            claims_parameter_supported: false,
            request_parameter_supported: false,
            request_uri_parameter_supported: false,
            issuer,
        })
    }

    /// Gives the metadata at the root of the host. `path` is the end of the path of the request.
    /// It must be the path of the issuer (RFC 8414, section 3.1).
    pub(crate) async fn root_metadata(
        &self,
        cx: &Cx<'_>,
        path: &str,
    ) -> Result<OAuthMetadataOutput, AuthError> {
        let metadata = self.metadata(cx).await?;
        let host = cx.auth().base_url().as_str();
        if metadata.issuer == format!("{host}/{path}") {
            Ok(metadata)
        } else {
            Err(AuthError::new(ErrorCode::NotFound))
        }
    }
}

fn list(items: &[&str]) -> Vec<String> {
    items.iter().map(|&item| item.to_owned()).collect()
}
