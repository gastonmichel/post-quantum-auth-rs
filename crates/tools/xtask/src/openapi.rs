//! The `OpenAPI` document of all features that exist (API-10).
//!
//! The document comes from an `Auth` value with each feature. The fake ports of
//! `pqauth-testkit` make this value. The ports have no effect on the route table.

use pqauth_admin::{AdminConfig, AdminFeature};
use pqauth_api_keys::{ApiKeysConfig, ApiKeysFeature, PermissionSet};
use pqauth_core::Auth;
use pqauth_credentials::{Credentials, CredentialsConfig};
use pqauth_oauth_client::{
    DISCORD, GITHUB, OAuthClient, OAuthClientConfig, ProviderConfig, Secret,
};
use pqauth_oauth_provider::{OAuthProviderConfig, OAuthProviderFeature};
use pqauth_organizations::{OrganizationsConfig, OrganizationsFeature};
use pqauth_passkeys::{PasskeysConfig, PasskeysFeature};
use pqauth_passwordless::{Passwordless, PasswordlessConfig};
use pqauth_testkit::{FakeHttpClient, TestPorts, builder};
use pqauth_tokens::{Audience, TokensConfig, TokensFeature};
use pqauth_two_factor::{TwoFactor, TwoFactorConfig};

/// The committed document, relative to the workspace root.
pub const FILE: &str = "openapi.json";

/// Makes the `OpenAPI` document of the kernel routes and the routes of all features.
///
/// # Errors
///
/// Returns the text of the problem when the document cannot be made.
pub fn generate() -> Result<String, String> {
    pqauth_http::openapi::for_auth(&auth()?).map_err(|error| format!("{error:?}"))
}

/// Makes an `Auth` value with each feature and each route.
///
/// # Errors
///
/// Returns the text of the problem when the configuration is not correct.
pub fn auth() -> Result<Auth, String> {
    let ports = TestPorts::new();
    // TFA-6: the document also has the routes that exist only with this setting.
    let mut passwordless = PasswordlessConfig::default();
    passwordless.second_factor = true;
    builder(&ports)
        .and_then(|builder| {
            // PKY-13: the document also has the routes of the sign-up with a passkey.
            let mut passkeys_config = PasskeysConfig::new("Example");
            passkeys_config.sign_up_with_passkey = true;
            let passkeys = PasskeysFeature::new(
                passkeys_config,
                builder.base_url_value(),
                ports.store.clone(),
            );
            builder
                .feature(Credentials::new(
                    CredentialsConfig::default(),
                    ports.store.clone(),
                ))
                .feature(Passwordless::new(passwordless, ports.store.clone()))
                .feature(TwoFactor::new(
                    TwoFactorConfig::default(),
                    ports.store.clone(),
                ))
                .http_client(FakeHttpClient::new())
                .feature(OAuthClient::new(providers(), ports.store.clone()))
                .feature(TokensFeature::new(
                    TokensConfig::new([Audience::new("https://api.example.com")]),
                    ports.store.clone(),
                ))
                .feature(ApiKeysFeature::new(
                    ApiKeysConfig::with_fixed_permissions(PermissionSet::default()),
                    ports.store.clone(),
                ))
                .feature(OrganizationsFeature::new(
                    OrganizationsConfig::default(),
                    ports.store.clone(),
                ))
                .feature(AdminFeature::new(
                    AdminConfig::default(),
                    ports.store.clone(),
                ))
                .feature(OAuthProviderFeature::new(
                    OAuthProviderConfig::new("/authorize"),
                    ports.store.clone(),
                ))
                .feature(passkeys)
                // API-9: the route does not exist without this setting.
                .capabilities_document()
                .build()
        })
        .map_err(|error| format!("{error:?}"))
}

/// The built-in providers, with client values that have no effect on the route table.
fn providers() -> OAuthClientConfig {
    let secret = || Secret::new(String::from("client-secret"));
    OAuthClientConfig::new([
        ProviderConfig::new(GITHUB, "client", secret()),
        ProviderConfig::new(DISCORD, "client", secret()),
    ])
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]

    use super::*;
    use pqauth_core::route::Route;

    /// The operations that run a hook (ARC-8) and answer with a problem document.
    ///
    /// `oauth_client.callback` and `oauth_client.form_callback` also run hooks, but each
    /// answer of a callback is a redirect (OAC-1). Thus they are not in this list.
    const HOOK_OPERATIONS: [&str; 12] = [
        "kernel.verify_challenge",
        "credentials.sign_in",
        "credentials.verify_email",
        "passwordless.complete_email_sign_in",
        "passwordless.exchange_handoff",
        "two_factor.confirm_enrollment",
        "admin.create_user",
        "admin.delete_user",
        "admin.purge_user",
        "passkeys.sign_in_verify",
        "passkeys.sign_up_verify",
        "oauth_client.id_token_sign_in",
    ];

    /// Gives the codes of the response with the status `status` of the operation `id` in
    /// `document`. The list is empty if the operation has no such response.
    fn response_codes(document: &serde_json::Value, id: &str, status: u16) -> Vec<String> {
        let operation = document["paths"]
            .as_object()
            .unwrap()
            .values()
            .flat_map(|path| path.as_object().unwrap().values())
            .find(|operation| operation["operationId"] == id)
            .unwrap();
        let response = &operation["responses"][status.to_string()];
        let response = match response["$ref"].as_str() {
            Some(reference) => {
                let name = reference.rsplit('/').next().unwrap();
                &document["components"]["responses"][name]
            }
            None => response,
        };
        let schema = &response["content"]["application/problem+json"]["schema"];
        let parts = schema["allOf"].as_array().into_iter().flatten();
        parts
            .filter_map(|part| part["properties"]["code"]["enum"].as_array())
            .flatten()
            .map(|code| code.as_str().unwrap().to_owned())
            .collect()
    }

    #[test]
    fn api_10_arc_8_each_route_that_runs_a_hook_declares_the_codes_of_a_refusal() {
        let auth = auth().unwrap();
        let kernel: Vec<&Route> = auth.kernel_routes().collect();
        let mut marked: Vec<&str> = kernel
            .into_iter()
            .chain(auth.routes())
            .filter(|route| (route.describe)().runs_hooks)
            .map(|route| route.operation.as_str())
            .collect();
        marked.sort_unstable();
        let mut expected = HOOK_OPERATIONS;
        expected.sort_unstable();
        assert_eq!(marked, expected);
        let document: serde_json::Value = serde_json::from_str(&generate().unwrap()).unwrap();
        // The statuses are fixed numbers. Thus an incorrect map of a code to a status fails.
        let expected = [
            (422, "validation_failed"),
            (403, "permission_denied"),
            (403, "sign_up_not_permitted"),
            (403, "account_disabled"),
            (503, "hook_unavailable"),
        ];
        let mut checked: Vec<&str> = expected.iter().map(|(_, code)| *code).collect();
        let mut hook_errors: Vec<&str> = pqauth_core::hooks::HOOK_ERRORS
            .iter()
            .map(|code| code.as_str())
            .collect();
        checked.sort_unstable();
        hook_errors.sort_unstable();
        assert_eq!(checked, hook_errors);
        for id in HOOK_OPERATIONS {
            for (status, code) in expected {
                let codes = response_codes(&document, id, status);
                let count = codes.iter().filter(|listed| *listed == code).count();
                assert_eq!(count, 1, "{id} {status} {codes:?}");
            }
        }
    }

    #[test]
    fn api_10_pky_9_the_document_has_the_routes_of_the_passkeys_in_the_account() {
        let document: serde_json::Value = serde_json::from_str(&generate().unwrap()).unwrap();
        let operations = [
            ("/v1/passkeys/registration/options", "post"),
            ("/v1/passkeys/registration/verify", "post"),
            ("/v1/passkeys", "get"),
            ("/v1/passkeys/{id}", "patch"),
            ("/v1/passkeys/{id}", "delete"),
            // PKY-10: the sign-in with a passkey.
            ("/v1/sign-in/passkey/options", "post"),
            ("/v1/sign-in/passkey/verify", "post"),
        ];
        for (path, method) in operations {
            let operation = &document["paths"][path][method];
            assert!(operation.is_object(), "{method} {path}");
        }
        // API-4: the verify route issues a session, thus its body has the token transport.
        let verify = &document["paths"]["/v1/sign-in/passkey/verify"]["post"];
        let text = verify.to_string();
        assert!(text.contains("token_transport"), "{text}");
    }

    #[test]
    fn api_10_pky_13_the_document_has_the_routes_of_the_sign_up_with_a_passkey() {
        let document: serde_json::Value = serde_json::from_str(&generate().unwrap()).unwrap();
        for path in ["/v1/sign-up/passkey/options", "/v1/sign-up/passkey/verify"] {
            let operation = &document["paths"][path]["post"];
            assert!(operation.is_object(), "{path}");
        }
    }

    #[test]
    fn api_10_oac_14_the_document_has_the_routes_of_the_sign_in_with_an_id_token() {
        let document: serde_json::Value = serde_json::from_str(&generate().unwrap()).unwrap();
        let paths = &document["paths"];
        let options = &paths["/v1/sign-in/oauth/{provider}/id-token/options"]["post"];
        assert!(options.is_object(), "{options}");
        let sign_in = &paths["/v1/sign-in/oauth/{provider}/id-token"]["post"];
        assert!(sign_in.is_object(), "{sign_in}");
    }

    #[test]
    fn api_10_an_options_operation_shows_the_token_transport_and_no_session_token() {
        let document: serde_json::Value = serde_json::from_str(&generate().unwrap()).unwrap();
        for path in [
            "/v1/sign-in/passkey/options",
            "/v1/sign-in/oauth/{provider}/id-token/options",
        ] {
            let operation = &document["paths"][path]["post"];
            let input = operation["requestBody"]["content"]["application/json"].to_string();
            assert!(input.contains("token_transport"), "{path}: {input}");
            let responses = operation["responses"].to_string();
            assert!(!responses.contains("session_token"), "{path}: {responses}");
        }
    }

    #[test]
    fn api_9_the_capabilities_document_has_the_settings_of_each_feature() {
        let auth = auth().unwrap();
        let document = serde_json::to_value(pqauth_core::deployment::capabilities(&auth)).unwrap();
        assert_eq!(document["api_version"], "v1");
        assert_eq!(document["crypto_suite"], "level3");
        assert_eq!(
            document["features"],
            serde_json::json!([
                "credentials",
                "passwordless",
                "two_factor",
                "oauth_client",
                "tokens",
                "api_keys",
                "organizations",
                "admin",
                "oauth_provider",
                "passkeys",
            ])
        );
        // PWL-2: the default configuration has no typed code.
        assert_eq!(
            document["sign_in_methods"],
            serde_json::json!(["password", "email_link", "oauth", "passkey"])
        );
        assert_eq!(document["relaxed_device_confirmation"], false);
        assert_eq!(
            document["providers"],
            serde_json::json!([
                { "id": "github", "name": "GitHub" },
                { "id": "discord", "name": "Discord" },
            ])
        );
        assert_eq!(
            document["password_policy"],
            serde_json::json!({ "min_length": 15, "max_length": 256 })
        );
        let names = |field: &str| -> Vec<String> {
            let roles = document[field].as_array().unwrap().iter();
            roles
                .map(|role| role["name"].as_str().unwrap().to_owned())
                .collect()
        };
        assert_eq!(names("organization_roles"), ["admin", "member", "owner"]);
        assert_eq!(names("global_roles"), ["admin"]);
        let permissions = document["global_roles"][0]["permissions"]
            .as_array()
            .unwrap();
        assert!(permissions.contains(&serde_json::json!("user:ban")));
    }
}
