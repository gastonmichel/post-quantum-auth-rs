//! The data of the deployment that each client can read: `GET /v1/health`,
//! `GET /v1/openapi.json` and `GET /v1/config` (API-9, API-10).

use serde::Serialize;

use crate::auth::Auth;
use crate::contracts::ProviderView;

crate::described! {
    /// The answer of `GET /v1/health`. It has no version of the software.
    #[derive(Debug, Clone, PartialEq, Eq, Serialize)]
    pub struct Health {
        /// The value is always `ok`. A server that is not in operation gives no answer.
        pub status: String,
    }
}

/// Gives the liveness of the server: `GET /v1/health`.
///
/// The function reads no port and no store. Thus a database that is not available does not make
/// the orchestrator stop the server.
#[must_use]
pub fn health() -> Health {
    Health {
        status: String::from("ok"),
    }
}

crate::described! {
    /// The answer of `GET /v1/openapi.json`: an `OpenAPI` document (API-10).
    ///
    /// The HTTP binding makes the document from the route table. Thus the type has only the one
    /// field that a client reads before the other fields.
    #[derive(Debug, Serialize)]
    pub struct OpenApiDocument {
        /// The version of the `OpenAPI` specification.
        pub openapi: String,
    }
}

crate::described! {
    /// The capabilities document: the answer of `GET /v1/config` (API-9).
    ///
    /// The kernel writes the version, the suite and the features. Each feature adds its own
    /// values with [`Feature::capabilities`](crate::feature::Feature::capabilities). The route
    /// has no authentication. Thus a feature must not write a secret.
    #[derive(Debug, Clone, PartialEq, Eq, Serialize)]
    pub struct Capabilities {
        /// The version of the API: the first segment of each path (API-1).
        pub api_version: String,
        /// The crypto suite (CRY-2).
        pub crypto_suite: String,
        /// The enabled features.
        pub features: Vec<String>,
        /// The first factors of a sign-in: `password`, `email_link`, `email_code`, `oauth` and
        /// `passkey`.
        pub sign_in_methods: Vec<String>,
        /// The configured providers.
        pub providers: Vec<ProviderView>,
        /// The password policy, if a feature sets passwords (CRD-2).
        #[serde(skip_serializing_if = "Option::is_none")]
        pub password_policy: Option<PasswordPolicyView>,
        /// `true` if the application permits a typed code in place of the link (SES-10).
        pub relaxed_device_confirmation: bool,
        /// `true` if a person can sign up with a passkey and no password (PKY-13). The value is
        /// absent with no passkeys feature.
        #[serde(skip_serializing_if = "Option::is_none")]
        pub sign_up_with_passkey: Option<bool>,
        /// `true` if the server accepts classical passkeys as a second factor (PKY-3, PKY-14).
        /// Thus the client can explain a failed registration. The value is absent with no
        /// passkeys feature.
        #[serde(skip_serializing_if = "Option::is_none")]
        pub classical_passkeys: Option<bool>,
        /// The identifiers of the providers that accept an ID token from the client (OAC-14).
        /// The value is absent with no OAuth client feature.
        #[serde(skip_serializing_if = "Option::is_none")]
        pub id_token_sign_in: Option<Vec<String>>,
        /// The definitions of the roles of an organization (ACC-1).
        pub organization_roles: Vec<RoleView>,
        /// The definitions of the global roles (ACC-1).
        pub global_roles: Vec<RoleView>,
    }
}

crate::described! {
    /// The password policy in the capabilities document (CRD-2).
    #[derive(Debug, Clone, PartialEq, Eq, Serialize)]
    pub struct PasswordPolicyView {
        /// The minimum length of a password, in characters.
        pub min_length: u64,
        /// The maximum length of a password, in characters.
        pub max_length: u64,
    }
}

crate::described! {
    /// A role in the capabilities document (ACC-1).
    #[derive(Debug, Clone, PartialEq, Eq, Serialize)]
    pub struct RoleView {
        /// The name of the role.
        pub name: String,
        /// The permissions of the role, in the form `resource:action`.
        pub permissions: Vec<String>,
    }
}

/// Makes the capabilities document of `auth`: `GET /v1/config` (API-9).
///
/// The function does not examine if the application enabled the route.
#[must_use]
pub fn capabilities(auth: &Auth) -> Capabilities {
    let features = auth.features().map(|feature| feature.id().as_str());
    let mut document = Capabilities {
        api_version: String::from("v1"),
        crypto_suite: String::from("level3"),
        features: features.map(str::to_owned).collect(),
        sign_in_methods: Vec::new(),
        providers: Vec::new(),
        password_policy: None,
        relaxed_device_confirmation: false,
        sign_up_with_passkey: None,
        classical_passkeys: None,
        id_token_sign_in: None,
        organization_roles: Vec::new(),
        global_roles: Vec::new(),
    };
    for feature in auth.features() {
        feature.capabilities(&mut document);
    }
    document
}
