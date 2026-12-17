//! The test provider application of the `OpenID` conformance job (QA-5, QA-16).
//!
//! The application has the real routes of the OAuth provider, one test user, and the three
//! clients that the basic test plan uses. It also has the three pages of an application: the
//! authorization page, the sign-in and the consent (OAP-7). The pages are for the browser of the
//! suite only. Do not copy them into an application: they have no design and no help for a user.
//!
//! `cargo xtask conformance` starts the binary behind an HTTPS proxy. The application listens
//! only on `127.0.0.1`.

use core::fmt;
use core::time::Duration;
use std::error::Error;
use std::sync::{Arc, Mutex, PoisonError};

use axum::Router;
use axum::http::header::{CACHE_CONTROL, CONTENT_TYPE};
use axum::routing::get;
use pqauth_core::limits::{Limit, RateLimits};
use pqauth_core::mail::{DeliveryError, Mailer, OutboundEmail};
use pqauth_core::ports::BoxFuture;
use pqauth_core::user::ProfileUpdate;
use pqauth_core::users::{NewUser, SignUpSource, create_user_with};
use pqauth_core::{Auth, AuthBuilder, BaseUrl, Cx, Store, WithStore};
use pqauth_credentials::store::{CredentialStore, StoredPassword};
use pqauth_credentials::{Credentials, CredentialsConfig};
use pqauth_crypto::password;
use pqauth_http::{AuthService, ClientAddressSource};
use pqauth_oauth_provider::store::OAuthProviderStore;
use pqauth_oauth_provider::{
    AuthOAuthProvider as _, ClientAuthMethod, ClientCreation, OAuthProviderConfig,
    OAuthProviderFeature,
};
use pqauth_tokens::store::TokenStore;
use pqauth_tokens::{AuthTokens as _, TokensConfig, TokensFeature};
use pqauth_types::{Email, Secret};
use serde_json::{Map, Value, json};

/// The mount point of the pqauth routes.
const MOUNT: &str = "/auth";

/// One document for the three pages. Its script reads the path.
const PAGE: &str = include_str!("page.html");

/// The clients of the configuration of the test plan, with the method of each client.
const CLIENTS: [(&str, ClientAuthMethod); 3] = [
    ("client", ClientAuthMethod::SecretBasic),
    ("client_secret_post", ClientAuthMethod::SecretPost),
    ("client2", ClientAuthMethod::SecretBasic),
];

/// The values that the job gives to the application.
#[derive(Clone)]
pub struct Settings {
    /// The redirect URI of the suite.
    pub callback: String,
    /// The address of the test user.
    pub email: String,
    /// The password of the test user. It is different in each run.
    pub password: String,
}

impl fmt::Debug for Settings {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Settings")
            .field("callback", &self.callback)
            .field("email", &self.email)
            .finish_non_exhaustive()
    }
}

/// The link of the last confirmation mail (SES-10). No mail leaves the process. The page reads
/// the link, because each test of the suite uses a new browser.
#[derive(Debug, Clone, Default)]
struct Mailbox(Arc<Mutex<Option<String>>>);

impl Mailbox {
    /// Gives the link and removes it.
    fn take(&self) -> Option<String> {
        let mut link = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        link.take()
    }
}

impl Mailer for Mailbox {
    fn send<'a>(&'a self, message: &'a OutboundEmail) -> BoxFuture<'a, Result<(), DeliveryError>> {
        if let OutboundEmail::DeviceConfirmation(mail) = message {
            let mut link = self.0.lock().unwrap_or_else(PoisonError::into_inner);
            *link = Some(mail.link.clone());
        }
        Box::pin(async { Ok(()) })
    }
}

/// The application and its clients.
pub struct Provider {
    /// The routes of pqauth and the pages.
    pub router: Router,
    /// The `client_id` and the `client_secret` of each client, with the names that the
    /// configuration of the test plan uses.
    pub clients: Value,
}

/// Adds the features to `builder`, writes the test user and the clients, and makes the routes.
///
/// # Errors
///
/// An error of the configuration, of the store or of a port.
pub async fn start<S>(
    settings: &Settings,
    builder: AuthBuilder<BaseUrl, WithStore<S>>,
) -> Result<Provider, Box<dyn Error + Send + Sync>>
where
    S: Store + CredentialStore + TokenStore + OAuthProviderStore + Clone + 'static,
{
    let store = builder.store_value().clone();
    let mut tokens = TokensConfig::new([]);
    MOUNT.clone_into(&mut tokens.mount);
    let credentials = CredentialsConfig::default();
    let argon2 = credentials.argon2;
    // All the requests come from one address in a short time. Thus the usual limits stop the run.
    let many = Limit::new(100_000, Duration::from_mins(1));
    let mailbox = Mailbox::default();
    let auth = builder
        .mailer(mailbox.clone())
        .no_breach_check()
        .rate_limits(RateLimits {
            credential: many,
            token: many,
            default: many,
            identifier: many,
            ..RateLimits::default()
        })
        .feature(Credentials::new(credentials, store.clone()))
        .feature(TokensFeature::new(tokens, store.clone()))
        .feature(OAuthProviderFeature::new(
            OAuthProviderConfig::new("/authorize"),
            store.clone(),
        ))
        .build()?;
    // TOK-2: without this call, the key set is empty until the first token.
    auth.tokens().rotate_key().await?;
    write_user(&auth, &store, settings, argon2).await?;
    let clients = write_clients(&auth, &settings.callback).await?;
    let service = AuthService::builder(auth)
        .client_address(ClientAddressSource::Socket)
        .build()?;
    let html = [
        (CONTENT_TYPE, "text/html; charset=utf-8"),
        (CACHE_CONTROL, "no-store"),
    ];
    let page = get(move || async move { (html, PAGE) });
    let router = Router::new()
        .nest_service(MOUNT, pqauth_axum::service(service))
        .route("/authorize", page.clone())
        .route("/sign-in", page.clone())
        .route("/consent", page)
        .route(
            "/mail",
            get(move || async move { json!(mailbox.take()).to_string() }),
        );
    Ok(Provider { router, clients })
}

/// Writes the test user with a verified address, a password and each claim that pqauth can give.
async fn write_user<S>(
    auth: &Auth,
    store: &S,
    settings: &Settings,
    argon2: password::Argon2Params,
) -> Result<(), Box<dyn Error + Send + Sync>>
where
    S: Store + CredentialStore,
{
    let cx = Cx::system(auth);
    let secret = Secret::new(settings.password.clone());
    let hash = password::hash(&argon2, &secret, None, auth.entropy())?;
    let new = NewUser {
        email: Some(Email::new(settings.email.clone())),
        email_verified: true,
        name: Some(String::from("Test User")),
    };
    let user = create_user_with(&cx, new, SignUpSource::ServerApi, |user, at| async move {
        let password = StoredPassword {
            hash,
            pepper_version: None,
            reset_required_at: None,
            updated_at: at,
        };
        store.create_user_with_password(&user, &password, at).await
    })
    .await?;
    let update = ProfileUpdate {
        name: None,
        image_url: Some(Some("https://example.com/test-user.png")),
    };
    let at = user.email_verified_at.ok_or("the user has no time")?;
    store.change_user_profile(user.id, update, at).await?;
    Ok(())
}

/// Creates the clients, and gives them in the form of the configuration of the test plan.
async fn write_clients(auth: &Auth, callback: &str) -> Result<Value, Box<dyn Error + Send + Sync>> {
    let mut clients = Map::new();
    for (name, method) in CLIENTS {
        let mut creation = ClientCreation::new(format!("Conformance {name}"), method);
        creation.redirect_uris = vec![callback.to_owned()];
        creation.scopes = ["openid", "profile", "email", "offline_access"]
            .map(String::from)
            .to_vec();
        let created = auth.oauth_provider().create_client(&creation).await?;
        let secret = created.client_secret.ok_or("the client has no secret")?;
        let client = json!({
            "client_id": created.client.client_id,
            "client_secret": secret.0.expose_secret(),
        });
        clients.insert(name.to_owned(), client);
    }
    Ok(Value::Object(clients))
}
